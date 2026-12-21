package planner

import (
	"context"
	"encoding/json"
	"strings"
	"sync"
	"testing"
	"time"

	"ares/evidence"
	edgev1 "ares/proto/ares/edge/v1"
)

type failingRecorder struct {
	err error
}

func (f failingRecorder) Ingest(ctx context.Context, rec *edgev1.EvidenceRecord, content []byte) (*edgev1.EvidenceRecord, error) {
	return nil, f.err
}

// tamperableStore wraps the memory vault so tests can corrupt returned
// artifact bytes after arming, simulating vault tampering without touching
// the frozen evidence package.
type tamperableStore struct {
	*evidence.MemoryArtifactStore
	tamperID string
	armed    bool
}

func (s *tamperableStore) Get(ctx context.Context, recordID string) ([]byte, bool, error) {
	blob, ok, err := s.MemoryArtifactStore.Get(ctx, recordID)
	if err == nil && ok && s.armed && recordID == s.tamperID {
		blob = []byte(`{"event":"dispatch_outcome","tampered":true}`)
	}
	return blob, ok, err
}

func armAndDispatch(t *testing.T, edge *testEdge, maxPerSec uint32, recorder EvidenceRecorder) (*plannerEnv, *evidence.Chain, *DispatchState, intentFixture) {
	t.Helper()
	caPEM, caKey := newCA(t)
	fixture := makeIntentFixture(t, maxPerSec)
	chain := evidence.New(evidence.NewMemoryArtifactStore(), nil)
	if recorder == nil {
		recorder = chain
	}
	state := NewDispatchState(fixture.scope, allowCaps(), map[edgev1.Capability]bool{}, nil)
	env := startPlannerEnv(t, caPEM, caKey, edge, state)
	env.dispatcher.setRecorder(recorder)
	return env, chain, state, fixture
}

func artifactPayloads(t *testing.T, chain *evidence.Chain) []map[string]any {
	t.Helper()
	store, ok := chain.Store().(*evidence.MemoryArtifactStore)
	if !ok {
		t.Fatal("expected memory artifact store")
	}
	out := []map[string]any{}
	for _, rec := range chain.Records() {
		blob, found, err := store.Get(context.Background(), rec.GetRecordId())
		if err != nil || !found {
			t.Fatalf("artifact for %s missing: found=%v err=%v", rec.GetRecordId(), found, err)
		}
		var payload map[string]any
		if err := json.Unmarshal(blob, &payload); err != nil {
			t.Fatalf("artifact for %s is not JSON: %v", rec.GetRecordId(), err)
		}
		out = append(out, payload)
	}
	return out
}

func TestDispatchOutcomeRecordedOnAllow(t *testing.T) {
	origInterval := heartbeatInterval
	heartbeatInterval = 5 * time.Millisecond
	t.Cleanup(func() { heartbeatInterval = origInterval })

	edge := newTestEdge("ares-edge-evidence-allow")
	edge.mu.Lock()
	edge.decision = &edgev1.PolicyDecision{
		ScopeId:       "scope-planner-e2e",
		Status:        edgev1.DecisionStatus_DECISION_ALLOW,
		Reason:        "edge executed intent",
		Capability:    edgev1.Capability_CAP_RECON_DNS,
		PolicyVersion: "v0.1",
	}
	edge.mu.Unlock()

	env, chain, _, fixture := armAndDispatch(t, edge, 10, nil)
	waitFor(t, env.dispatcher.connectedNow, "dispatcher never connected")

	final, err := env.dispatcher.Dispatch(context.Background(), fixture.intent, fixture.decision, 5*time.Second)
	if err != nil {
		t.Fatalf("Dispatch: %v", err)
	}
	if final.GetStatus() != edgev1.DecisionStatus_DECISION_ALLOW {
		t.Fatalf("expected edge ALLOW, got %s", final.GetStatus())
	}

	report := chain.Verify(context.Background())
	if !report.ChainValid || report.BrokenAt != -1 {
		t.Fatalf("evidence chain must verify after dispatch, got %+v", report)
	}
	if len(report.Entries) != 1 {
		t.Fatalf("exactly one outcome record expected, got %d", len(report.Entries))
	}
	rec := report.Entries[0].Record
	if !strings.HasPrefix(rec.GetRecordId(), "dispatch-intent-planner-e2e-") {
		t.Fatalf("unexpected record_id %q", rec.GetRecordId())
	}
	if rec.GetScopeId() != fixture.scope.GetScopeId() || rec.GetCapability() != edgev1.Capability_CAP_RECON_DNS {
		t.Fatalf("record must carry scope and capability, got %+v", rec)
	}
	if rec.GetRecordedAtUnix() <= 0 {
		t.Fatal("recorded_at_unix must be positive UTC")
	}
	payload := artifactPayloads(t, chain)[0]
	if payload["event"] != "dispatch_outcome" || payload["outcome"] != "edge_decision" ||
		payload["decision_status"] != "DECISION_ALLOW" || payload["intent_id"] != fixture.intent.GetIntentId() {
		t.Fatalf("unexpected artifact payload: %v", payload)
	}
	if env.dispatcher.EvidenceDegraded() {
		t.Fatal("clean dispatch must not mark evidence degraded")
	}
}

func TestDispatchOutcomeRecordedOnEdgeDeny(t *testing.T) {
	edge := newTestEdge("ares-edge-evidence-deny")
	edge.mu.Lock()
	edge.decision = &edgev1.PolicyDecision{
		ScopeId:    "scope-planner-e2e",
		Status:     edgev1.DecisionStatus_DECISION_DENY,
		Reason:     "policy violation at edge",
		Capability: edgev1.Capability_CAP_RECON_DNS,
	}
	edge.mu.Unlock()

	env, chain, _, fixture := armAndDispatch(t, edge, 10, nil)
	waitFor(t, env.dispatcher.connectedNow, "dispatcher never connected")

	final, err := env.dispatcher.Dispatch(context.Background(), fixture.intent, fixture.decision, 5*time.Second)
	if err != nil {
		t.Fatalf("Dispatch: %v", err)
	}
	if final.GetStatus() != edgev1.DecisionStatus_DECISION_DENY {
		t.Fatalf("expected edge DENY, got %s", final.GetStatus())
	}
	payload := artifactPayloads(t, chain)[0]
	if payload["decision_status"] != "DECISION_DENY" || payload["outcome"] != "edge_decision" {
		t.Fatalf("deny outcome must be recorded, got %v", payload)
	}
	if report := chain.Verify(context.Background()); !report.ChainValid {
		t.Fatalf("chain must verify, got %+v", report)
	}
}

func TestBrokerDenyOutcomeRecorded(t *testing.T) {
	edge := newTestEdge("ares-edge-evidence-ratelimit")
	edge.mu.Lock()
	edge.decision = &edgev1.PolicyDecision{Status: edgev1.DecisionStatus_DECISION_ALLOW, Reason: "ok"}
	edge.mu.Unlock()

	env, chain, _, fixture := armAndDispatch(t, edge, 1, nil)
	waitFor(t, env.dispatcher.connectedNow, "dispatcher never connected")

	if _, err := env.dispatcher.Dispatch(context.Background(), fixture.intent, fixture.decision, 5*time.Second); err != nil {
		t.Fatalf("first dispatch must succeed: %v", err)
	}
	if _, err := env.dispatcher.Dispatch(context.Background(), fixture.intent, fixture.decision, 5*time.Second); err == nil {
		t.Fatal("second dispatch must be rate-limited")
	}
	payloads := artifactPayloads(t, chain)
	if len(payloads) != 2 {
		t.Fatalf("expected 2 outcome records, got %d", len(payloads))
	}
	if payloads[1]["outcome"] != "broker_deny" {
		t.Fatalf("rate-limited dispatch must record broker_deny, got %v", payloads[1])
	}
	// intent_digest is present on every outcome path, deny included, and
	// equals the canonical broker digest of the dispatched intent.
	wantDigest := intentDigest(t, fixture.intent)
	for i, payload := range payloads {
		if payload["intent_digest"] != wantDigest {
			t.Fatalf("payload %d intent_digest=%v, want %s", i, payload["intent_digest"], wantDigest)
		}
	}
	if report := chain.Verify(context.Background()); !report.ChainValid {
		t.Fatalf("chain must verify, got %+v", report)
	}
}

func TestEmergencyKillRecordedWithScopeFallback(t *testing.T) {
	edge := newTestEdge("ares-edge-evidence-kill")
	edge.mu.Lock()
	edge.killOnConnect = true
	edge.mu.Unlock()

	env, chain, state, fixture := armAndDispatch(t, edge, 10, nil)
	waitFor(t, func() bool { return !state.SystemHealthy() }, "EmergencyKill did not reach dispatch state")
	waitFor(t, func() bool { return len(chain.Records()) == 1 }, "kill event was not recorded")

	rec := chain.Records()[0]
	if !strings.HasPrefix(rec.GetRecordId(), "kill-KILL_HUMAN-") {
		t.Fatalf("unexpected kill record_id %q", rec.GetRecordId())
	}
	if rec.GetScopeId() != fixture.scope.GetScopeId() {
		t.Fatalf("kill record must fall back to registered scope_id, got %q", rec.GetScopeId())
	}
	if rec.GetCapability() != edgev1.Capability_CAP_RECON_DNS {
		t.Fatalf("kill record must fall back to sole allowed capability, got %s", rec.GetCapability())
	}
	if env.dispatcher.EvidenceDegraded() {
		t.Fatalf("attributable kill must not degrade evidence: %v", env.dispatcher.EvidenceDegradedReason())
	}
	payload := artifactPayloads(t, chain)[0]
	if payload["event"] != "emergency_kill" || payload["kill_reason"] != "KILL_HUMAN" ||
		payload["detail"] != "test emergency kill" {
		t.Fatalf("unexpected kill payload: %v", payload)
	}
	if report := chain.Verify(context.Background()); !report.ChainValid {
		t.Fatalf("chain must verify, got %+v", report)
	}

	if _, err := env.dispatcher.Dispatch(context.Background(), fixture.intent, fixture.decision, 5*time.Second); err == nil {
		t.Fatal("dispatch after EmergencyKill must be denied")
	}
	if got := len(chain.Records()); got != 2 {
		t.Fatalf("broker_deny outcome must also be recorded, got %d records", got)
	}
	if report := chain.Verify(context.Background()); !report.ChainValid {
		t.Fatalf("mixed kill+outcome chain must verify, got %+v", report)
	}
}

func TestUnattributableKillMarksDegraded(t *testing.T) {
	fixture := makeIntentFixture(t, 10)
	chain := evidence.New(evidence.NewMemoryArtifactStore(), nil)
	state := NewDispatchState(fixture.scope, map[edgev1.Capability]bool{}, map[edgev1.Capability]bool{}, nil)
	dispatcher := &Dispatcher{state: state}
	dispatcher.setRecorder(chain)

	dispatcher.recordEmergencyKill(&edgev1.EmergencyKill{
		Reason: edgev1.KillReason_KILL_WATCHDOG,
		Detail: "global watchdog kill with no scope",
	})
	if !dispatcher.EvidenceDegraded() {
		t.Fatal("unattributable kill must mark evidence degraded")
	}
	if dispatcher.EvidenceDegradedReason() == nil {
		t.Fatal("degraded reason must be set")
	}
	if got := len(chain.Records()); got != 0 {
		t.Fatalf("no record may be written for an unattributable kill, got %d", got)
	}
}

func TestKillIngestFailureMarksDegraded(t *testing.T) {
	fixture := makeIntentFixture(t, 10)
	state := NewDispatchState(fixture.scope, allowCaps(), map[edgev1.Capability]bool{}, nil)
	dispatcher := &Dispatcher{state: state}
	dispatcher.setRecorder(failingRecorder{err: context.DeadlineExceeded})

	dispatcher.recordEmergencyKill(&edgev1.EmergencyKill{
		Reason:  edgev1.KillReason_KILL_SCOPE_REVOKED,
		ScopeId: fixture.scope.GetScopeId(),
	})
	if !dispatcher.EvidenceDegraded() {
		t.Fatal("failed kill ingest must mark evidence degraded")
	}
	if !strings.Contains(dispatcher.EvidenceDegradedReason().Error(), "kill event ingest") {
		t.Fatalf("unexpected degraded reason: %v", dispatcher.EvidenceDegradedReason())
	}
}

func TestDispatchOutcomeIngestFailureFailsClosed(t *testing.T) {
	edge := newTestEdge("ares-edge-evidence-failrec")
	edge.mu.Lock()
	edge.decision = &edgev1.PolicyDecision{Status: edgev1.DecisionStatus_DECISION_ALLOW, Reason: "ok"}
	edge.mu.Unlock()

	env, _, _, fixture := armAndDispatch(t, edge, 10, failingRecorder{err: context.DeadlineExceeded})
	waitFor(t, env.dispatcher.connectedNow, "dispatcher never connected")

	_, err := env.dispatcher.Dispatch(context.Background(), fixture.intent, fixture.decision, 5*time.Second)
	if err == nil {
		t.Fatal("dispatch whose outcome cannot be recorded must fail closed")
	}
	if !strings.Contains(err.Error(), "dispatch outcome ingest") {
		t.Fatalf("expected ingest failure cause, got: %v", err)
	}
}

func TestVaultTamperDetectedByVerifyChain(t *testing.T) {
	edge := newTestEdge("ares-edge-evidence-tamper")
	edge.mu.Lock()
	edge.decision = &edgev1.PolicyDecision{Status: edgev1.DecisionStatus_DECISION_ALLOW, Reason: "ok"}
	edge.mu.Unlock()

	caPEM, caKey := newCA(t)
	fixture := makeIntentFixture(t, 10)
	memory := evidence.NewMemoryArtifactStore()
	store := &tamperableStore{MemoryArtifactStore: memory}
	chain := evidence.New(store, nil)
	state := NewDispatchState(fixture.scope, allowCaps(), map[edgev1.Capability]bool{}, nil)
	env := startPlannerEnv(t, caPEM, caKey, edge, state)
	env.dispatcher.setRecorder(chain)

	waitFor(t, env.dispatcher.connectedNow, "dispatcher never connected")
	if _, err := env.dispatcher.Dispatch(context.Background(), fixture.intent, fixture.decision, 5*time.Second); err != nil {
		t.Fatalf("Dispatch: %v", err)
	}

	store.tamperID = chain.Records()[0].GetRecordId()
	store.armed = true

	report := chain.Verify(context.Background())
	if !report.ChainValid {
		t.Fatalf("hash/linkage must hold when only content was tampered, got BrokenAt=%d", report.BrokenAt)
	}
	if report.Entries[0].ContentOK {
		t.Fatal("tampered vault artifact must fail content verification")
	}
}

func TestConcurrentDispatchOutcomesRecorded(t *testing.T) {
	edge := newTestEdge("ares-edge-evidence-concurrent")
	edge.mu.Lock()
	edge.decision = &edgev1.PolicyDecision{
		ScopeId:    "scope-planner-e2e",
		Status:     edgev1.DecisionStatus_DECISION_ALLOW,
		Reason:     "ok",
		Capability: edgev1.Capability_CAP_RECON_DNS,
	}
	edge.mu.Unlock()

	env, chain, _, fixture := armAndDispatch(t, edge, 100, nil)
	waitFor(t, env.dispatcher.connectedNow, "dispatcher never connected")

	const runs = 5
	var wg sync.WaitGroup
	errs := make(chan error, runs)
	for i := 0; i < runs; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := env.dispatcher.Dispatch(context.Background(), fixture.intent, fixture.decision, 5*time.Second); err != nil {
				errs <- err
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent dispatch failed: %v", err)
	}

	report := chain.Verify(context.Background())
	if !report.ChainValid || report.BrokenAt != -1 {
		t.Fatalf("concurrently recorded chain must verify, got %+v", report)
	}
	if got := len(report.Entries); got != runs {
		t.Fatalf("exactly %d outcome records expected, got %d", runs, got)
	}
	for _, entry := range report.Entries {
		if !entry.ContentOK {
			t.Fatalf("record %d artifact must verify", entry.Index)
		}
	}
}

func TestNilRecorderRecordsNothing(t *testing.T) {
	edge := newTestEdge("ares-edge-evidence-nil")
	edge.mu.Lock()
	edge.decision = &edgev1.PolicyDecision{Status: edgev1.DecisionStatus_DECISION_ALLOW, Reason: "ok"}
	edge.mu.Unlock()

	caPEM, caKey := newCA(t)
	fixture := makeIntentFixture(t, 10)
	state := NewDispatchState(fixture.scope, allowCaps(), map[edgev1.Capability]bool{}, nil)
	env := startPlannerEnv(t, caPEM, caKey, edge, state)

	waitFor(t, env.dispatcher.connectedNow, "dispatcher never connected")
	if _, err := env.dispatcher.Dispatch(context.Background(), fixture.intent, fixture.decision, 5*time.Second); err != nil {
		t.Fatalf("dispatch without recorder must behave exactly as before: %v", err)
	}
	if env.dispatcher.EvidenceDegraded() {
		t.Fatal("nil recorder must never degrade evidence")
	}
}
