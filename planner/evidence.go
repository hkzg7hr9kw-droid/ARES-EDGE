package planner

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sync/atomic"
	"time"

	"ares/broker"
	edgev1 "ares/proto/ares/edge/v1"
)

// EvidenceRecorder is the planner-side audit sink for dispatch outcomes and
// EmergencyKill events. *evidence.Chain satisfies it structurally, so the
// composition root (cmd/ares-cli -dispatch) injects the Evidence Broker
// without planner importing evidence and without broker/ or evidence/
// changing. Ingest must be fail-closed: a dispatch whose outcome cannot be
// recorded must not succeed.
type EvidenceRecorder interface {
	Ingest(ctx context.Context, rec *edgev1.EvidenceRecord, content []byte) (*edgev1.EvidenceRecord, error)
}

var recordIDSeq atomic.Uint64

type dispatchOutcomePayload struct {
	Event    string `json:"event"`
	IntentID string `json:"intent_id"`
	// IntentDigest is the canonical broker.IntentDigest (hex) of the exact
	// dispatch snapshot, present on every outcome path so the artifact
	// independently proves which intent was authorized/emitted.
	IntentDigest    string `json:"intent_digest"`
	Capability      string `json:"capability"`
	ScopeID         string `json:"scope_id"`
	Outcome         string `json:"outcome"`
	DecisionStatus  string `json:"decision_status,omitempty"`
	DecisionReason  string `json:"decision_reason,omitempty"`
	PolicyVersion   string `json:"policy_version,omitempty"`
	PlannerClientID string `json:"planner_client_id,omitempty"`
	LeaseTTLSeconds int    `json:"lease_ttl_seconds"`
	RecordedAtUnix  int64  `json:"recorded_at_unix"`
}

type emergencyKillPayload struct {
	Event          string `json:"event"`
	KillReason     string `json:"kill_reason"`
	ScopeID        string `json:"scope_id"`
	IssuedAtUnix   int64  `json:"issued_at_unix"`
	Detail         string `json:"detail"`
	RecordedAtUnix int64  `json:"recorded_at_unix"`
}

type activeDispatch struct {
	scopeID    string
	capability edgev1.Capability
}

// setRecorder wires the audit sink. The composition root normally passes it
// via Config.Recorder; the setter exists for late wiring and tests.
func (d *Dispatcher) setRecorder(recorder EvidenceRecorder) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.recorder = recorder
}

func (d *Dispatcher) recorderSnapshot() EvidenceRecorder {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.recorder
}

// EvidenceDegraded reports that an EmergencyKill event could not be recorded
// (unattributable, or the recorder rejected it). The kill itself always
// executes first; degradation only marks the audit trail incomplete so the
// composition root can fail closed at exit.
func (d *Dispatcher) EvidenceDegraded() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.evidenceDegraded
}

func (d *Dispatcher) markEvidenceDegraded(reason error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.evidenceDegraded = true
	d.evidenceDegradedReason = reason
}

// EvidenceDegradedReason returns why the audit trail is degraded, if it is.
func (d *Dispatcher) EvidenceDegradedReason() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.evidenceDegradedReason
}

func (d *Dispatcher) setActiveDispatch(intent *edgev1.Intent) {
	if intent == nil {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	d.active = &activeDispatch{
		scopeID:    intent.GetScope().GetScopeId(),
		capability: intent.GetCapability(),
	}
}

func (d *Dispatcher) clearActiveDispatch() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.active = nil
}

func (d *Dispatcher) activeDispatchSnapshot() *activeDispatch {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.active == nil {
		return nil
	}
	copied := *d.active
	return &copied
}

// recordDispatchOutcome ingests one dispatch_outcome record. Any ingest
// failure is returned so Dispatch fails closed; the dispatch outcome is
// never reported as success while unrecorded.
func (d *Dispatcher) recordDispatchOutcome(ctx context.Context, intent *edgev1.Intent, outcome string, decision *edgev1.PolicyDecision, ttl time.Duration) error {
	recorder := d.recorderSnapshot()
	if recorder == nil || intent == nil {
		return nil
	}
	digest, err := broker.IntentDigest(intent)
	if err != nil {
		return fmt.Errorf("planner: digest dispatch intent for evidence: %w", err)
	}
	payload := dispatchOutcomePayload{
		Event:           "dispatch_outcome",
		IntentID:        intent.GetIntentId(),
		IntentDigest:    hex.EncodeToString(digest[:]),
		Capability:      intent.GetCapability().String(),
		ScopeID:         intent.GetScope().GetScopeId(),
		Outcome:         outcome,
		PlannerClientID: d.clientID(),
		LeaseTTLSeconds: int(ttl / time.Second),
		RecordedAtUnix:  time.Now().UTC().Unix(),
	}
	if decision != nil {
		payload.DecisionStatus = decision.GetStatus().String()
		payload.DecisionReason = decision.GetReason()
		payload.PolicyVersion = decision.GetPolicyVersion()
	}
	content, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("planner: encode dispatch outcome artifact: %w", err)
	}
	rec := &edgev1.EvidenceRecord{
		RecordId:       fmt.Sprintf("dispatch-%s-%d-%d", intent.GetIntentId(), time.Now().UTC().UnixNano(), recordIDSeq.Add(1)),
		RecordedAtUnix: payload.RecordedAtUnix,
		ScopeId:        payload.ScopeID,
		Capability:     intent.GetCapability(),
	}
	if _, err := recorder.Ingest(ctx, rec, content); err != nil {
		return fmt.Errorf("planner: dispatch outcome ingest: %w", err)
	}
	return nil
}

// recordEmergencyKill ingests one emergency_kill record. It is invoked after
// the kill has been applied to DispatchState, so safety is never blocked by
// evidence recording. Attribution: the kill frame's scope_id when present,
// else the active dispatch's scope and capability, else the registered
// scope's ID with its sole allowed capability. If the event remains
// unattributable, or the recorder rejects it, the dispatcher is marked
// evidence-degraded and no record is written.
func (d *Dispatcher) recordEmergencyKill(kill *edgev1.EmergencyKill) {
	recorder := d.recorderSnapshot()
	if recorder == nil || kill == nil {
		return
	}
	scopeID, capability, attributable := d.attributeKill(kill)
	if !attributable {
		d.markEvidenceDegraded(fmt.Errorf("kill %s unattributable: no scope_id on frame, no active dispatch, no sole allowed capability", kill.GetReason()))
		return
	}
	payload := emergencyKillPayload{
		Event:          "emergency_kill",
		KillReason:     kill.GetReason().String(),
		ScopeID:        scopeID,
		IssuedAtUnix:   kill.GetIssuedAtUnix(),
		Detail:         kill.GetDetail(),
		RecordedAtUnix: time.Now().UTC().Unix(),
	}
	content, err := json.Marshal(payload)
	if err != nil {
		d.markEvidenceDegraded(fmt.Errorf("encode kill artifact: %w", err))
		return
	}
	rec := &edgev1.EvidenceRecord{
		RecordId:       fmt.Sprintf("kill-%s-%d-%d", kill.GetReason().String(), time.Now().UTC().UnixNano(), recordIDSeq.Add(1)),
		RecordedAtUnix: payload.RecordedAtUnix,
		ScopeId:        scopeID,
		Capability:     capability,
	}
	if _, err := recorder.Ingest(context.Background(), rec, content); err != nil {
		d.markEvidenceDegraded(fmt.Errorf("kill event ingest: %w", err))
	}
}

// attributeKill resolves scope_id and capability for a kill event under the
// fail-closed fallback rules.
func (d *Dispatcher) attributeKill(kill *edgev1.EmergencyKill) (string, edgev1.Capability, bool) {
	frameScopeID := kill.GetScopeId()
	if active := d.activeDispatchSnapshot(); active != nil && (frameScopeID == "" || frameScopeID == active.scopeID) {
		if active.capability != edgev1.Capability_CAP_UNSPECIFIED && active.scopeID != "" {
			return active.scopeID, active.capability, true
		}
	}
	scopeID := frameScopeID
	if scopeID == "" {
		if registered := d.state.RegisteredScopeID(); registered != "" {
			scopeID = registered
		}
	}
	if scopeID == "" {
		return "", edgev1.Capability_CAP_UNSPECIFIED, false
	}
	capability, ok := soleAllowedCapability(d.state)
	if !ok {
		return "", edgev1.Capability_CAP_UNSPECIFIED, false
	}
	return scopeID, capability, true
}

// soleAllowedCapability returns the state's allowed capability only when the
// set has exactly one entry; a kill frame carries no capability, so a wider
// set is unattributable by construction.
func soleAllowedCapability(state *DispatchState) (edgev1.Capability, bool) {
	allowed := state.AllowedCapabilities()
	if len(allowed) != 1 {
		return edgev1.Capability_CAP_UNSPECIFIED, false
	}
	for capability, on := range allowed {
		if on && capability != edgev1.Capability_CAP_UNSPECIFIED {
			return capability, true
		}
	}
	return edgev1.Capability_CAP_UNSPECIFIED, false
}

// clientIDSnapshot returns the handshake client ID under the mutex.
func (d *Dispatcher) clientID() string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.clientIDValue
}
