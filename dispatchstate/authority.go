package dispatchstate

import (
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"math"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"

	edgev1 "ares/proto/ares/edge/v1"
)

type Config struct {
	Recorder           Recorder
	OutstandingCap     int
	MaxIssuedSlots     int
	GapTimeout         time.Duration
	AppendDeadline     time.Duration
	CommitWaitDeadline time.Duration
	AckWaitDeadline    time.Duration
	DrainDeadline      time.Duration
	RateLimit          int // 0 => scope max_requests_per_sec
	RateWindow         time.Duration
}

func (c *Config) defaults() error {
	if c.Recorder == nil {
		return fmt.Errorf("dispatchstate: recorder required")
	}
	if c.OutstandingCap <= 0 {
		c.OutstandingCap = 1024
	}
	if c.MaxIssuedSlots <= 0 {
		c.MaxIssuedSlots = 1 << 20
	}
	if c.GapTimeout <= 0 {
		c.GapTimeout = 5 * time.Second
	}
	if c.AppendDeadline <= 0 {
		c.AppendDeadline = 2 * time.Second
	}
	if c.CommitWaitDeadline <= 0 {
		c.CommitWaitDeadline = c.GapTimeout + c.AppendDeadline
	}
	if c.AckWaitDeadline <= 0 {
		c.AckWaitDeadline = c.GapTimeout + c.AppendDeadline
	}
	if c.DrainDeadline <= 0 {
		c.DrainDeadline = 10 * time.Second
	}
	if c.RateWindow <= 0 {
		c.RateWindow = time.Second
	}
	if c.CommitWaitDeadline < c.GapTimeout+c.AppendDeadline ||
		c.AckWaitDeadline < c.GapTimeout+c.AppendDeadline ||
		c.DrainDeadline < c.GapTimeout+c.AppendDeadline {
		return fmt.Errorf("dispatchstate: deadline inequalities violated (§8.5)")
	}
	return nil
}

type lifecycle uint8

const (
	lifecycleActive lifecycle = iota
	lifecycleConsumed
	lifecycleKilled
	lifecycleReleased
)

type leaseRecord struct {
	scopeID    string
	scope      *edgev1.SignedScope
	digest     [32]byte
	generation uint64
	deadline   time.Time
	lifecycle  lifecycle
	mintSeq    uint64
	killReason string
}

type LeaseID uint64
type LeaseHandle struct {
	id       LeaseID
	instance uint64
}

func (h LeaseHandle) Valid() bool { return h.id != 0 }

type MintRequest struct {
	ScopeID  string
	Digest   [32]byte
	Deadline time.Time
}

type misuseKind uint8

const (
	misuseInvalid misuseKind = iota
	misuseForeign
	misuseConsumed
	misuseSealed
	misuseOversize
	misuseLifecycle
)

type misuseCounters struct {
	Invalid, Foreign, Consumed, Sealed, Oversize, Lifecycle uint64
}

func (m *misuseCounters) total() uint64 {
	return m.Invalid + m.Foreign + m.Consumed + m.Sealed + m.Oversize + m.Lifecycle
}

type counterSet struct {
	frozen             bool
	rateDenials        uint64
	rateDenialOverflow bool
	misuse             misuseCounters
	postRateDenials    uint64
	postMisuse         misuseCounters
	postOverflow       bool
	summary            *SummarySnapshot
}

type SummarySnapshot struct {
	RateDenials uint64
	Misuse      misuseCounters
	Overflow    bool
}

func (s SummarySnapshot) Total() uint64 { return s.RateDenials + s.Misuse.total() }

type RingEntry struct {
	Index     uint64
	Operation string
	Kind      EventKind
	ScopeID   string
	LeaseID   LeaseID
	Reference string
}

const ringCap = 16

type Authority struct {
	boundary sync.Mutex
	cfg      Config
	seq      *auditSequencer
	instance uint64
	nowFn    func() time.Time

	// state, boundary-guarded
	scope           *edgev1.SignedScope
	revoked         bool
	healthy         bool
	killReceived    bool
	killDetail      string
	generation      uint64
	degraded        bool
	degradedWhy     string
	seqExhausted    bool
	evSeqExhausted  bool
	admissionClosed bool
	reportFinalized bool
	seqHighWater    uint64
	nonces          map[string]time.Time
	linearSeq       uint64
	leases          map[LeaseID]*leaseRecord
	nextLeaseID     LeaseID
	rateWindow      []time.Time
	ring            []RingEntry
	ringOverflow    uint64
	ringIndex       uint64
	atCapDenials    uint64
	exhaustDenials  uint64
	sentinelCount   uint64
	emergencySeq    uint64

	countersMu sync.Mutex
	counters   counterSet

	safetyGateMu          sync.Mutex
	safetyInFlight        int
	adminHandlersInFlight int
	finalizing            bool
	safetyDone            chan struct{}
	finalizeMu            sync.Mutex
	snapshot              *TerminationReport

	// test seams, in-package only
	commitFinalCheckHook func()
	boundaryWaitHook     func(op string)
}

func NewAuthority(cfg Config, scope *edgev1.SignedScope) (*Authority, error) {
	if err := cfg.defaults(); err != nil {
		return nil, err
	}
	if scope == nil || scope.GetScopeId() == "" {
		return nil, fmt.Errorf("dispatchstate: signed scope required")
	}
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return nil, err
	}
	a := &Authority{
		cfg: cfg, seq: newSequencer(), instance: binary.BigEndian.Uint64(b[:]),
		nowFn: time.Now, scope: cloneScope(scope), healthy: true,
		nonces: make(map[string]time.Time), leases: make(map[LeaseID]*leaseRecord),
		safetyDone: make(chan struct{}),
	}
	if a.instance == 0 {
		a.instance = 1
	}
	go a.writerLoop()
	return a, nil
}

func cloneScope(sc *edgev1.SignedScope) *edgev1.SignedScope {
	if sc == nil {
		return nil
	}
	return proto.Clone(sc).(*edgev1.SignedScope)
}

func (a *Authority) InstanceID() uint64 { return a.instance }

// --- counters (leaf) ---

func saturatingInc(p *uint64, overflow *bool) {
	if *p == math.MaxUint64 {
		*overflow = true
		return
	}
	*p++
}

func (a *Authority) countMisuse(k misuseKind) {
	a.countersMu.Lock()
	defer a.countersMu.Unlock()
	m := &a.counters.misuse
	ov := &a.counters.rateDenialOverflow
	if a.counters.frozen {
		m = &a.counters.postMisuse
		ov = &a.counters.postOverflow
	}
	switch k {
	case misuseInvalid:
		saturatingInc(&m.Invalid, ov)
	case misuseForeign:
		saturatingInc(&m.Foreign, ov)
	case misuseConsumed:
		saturatingInc(&m.Consumed, ov)
	case misuseSealed:
		saturatingInc(&m.Sealed, ov)
	case misuseOversize:
		saturatingInc(&m.Oversize, ov)
	case misuseLifecycle:
		saturatingInc(&m.Lifecycle, ov)
	}
}

func (a *Authority) countRateDenial() {
	a.countersMu.Lock()
	defer a.countersMu.Unlock()
	if a.counters.frozen {
		saturatingInc(&a.counters.postRateDenials, &a.counters.postOverflow)
	} else {
		saturatingInc(&a.counters.rateDenials, &a.counters.rateDenialOverflow)
	}
}

// --- registration accounting (§6.4.1) ---

type registrationKind uint8

const (
	regSafety registrationKind = iota
	regAdminHandler
)

type SafetyRegistration struct {
	auth *Authority
	kind registrationKind
	once sync.Once
}

func (a *Authority) register(kind registrationKind) SafetyRegistration {
	a.safetyGateMu.Lock()
	if kind == regAdminHandler {
		a.adminHandlersInFlight++
	} else {
		a.safetyInFlight++
	}
	a.safetyGateMu.Unlock()
	return SafetyRegistration{auth: a, kind: kind}
}

func (a *Authority) RegisterAdminHandler() SafetyRegistration {
	return a.register(regAdminHandler)
}

func (r *SafetyRegistration) Done() {
	if r == nil || r.auth == nil {
		return
	}
	r.once.Do(func() {
		a := r.auth
		a.safetyGateMu.Lock()
		if r.kind == regAdminHandler {
			a.adminHandlersInFlight--
		} else {
			a.safetyInFlight--
		}
		if a.safetyInFlight+a.adminHandlersInFlight == 0 {
			close(a.safetyDone)
			a.safetyDone = make(chan struct{})
		}
		a.safetyGateMu.Unlock()
	})
}

// --- reservation core; caller holds boundary ---

type reserveResult struct {
	ticket   AuditTicket
	ring     bool // recorded in report ring, zero ticket
	notRec   bool // after freeze
	emergenc bool
}

// reserveLocked assigns a slot or ring disposition. safety ops never
// refused. Non-safety denial returns error and latches as specified.
func (a *Authority) reserveLocked(kind EventKind, safety bool, op, scopeID string, leaseID LeaseID) (reserveResult, error) {
	if a.reportFinalized {
		if safety {
			return reserveResult{notRec: true}, nil
		}
		return reserveResult{}, ErrAdmissionClosed
	}
	// Terminal ring states for safety: sealed writer, admission
	// closed, evidence-seq exhausted. Operator exhaustion alone does
	// NOT ring: chain is healthy (§6.2.8(d)).
	a.seq.mu.Lock()
	sealed := a.seq.sealed
	a.seq.mu.Unlock()
	if safety && (sealed || a.admissionClosed || a.evSeqExhausted) {
		a.appendRingLocked(op, kind, scopeID, leaseID, a.stateReferenceLocked())
		return reserveResult{ring: true}, nil
	}
	if !safety && a.admissionClosed {
		return reserveResult{}, ErrAdmissionClosed
	}
	if a.linearSeq == math.MaxUint64 {
		// evidence sequence exhaustion transition
		a.evSeqExhausted = true
		if safety {
			a.appendRingLocked(op, kind, scopeID, leaseID, "sequence: exhausted")
			return reserveResult{ring: true}, nil
		}
		a.exhaustDenials++
		return reserveResult{}, ErrEvidenceSeqExhausted
	}
	a.seq.mu.Lock()
	sealedNow := a.seq.sealed
	atCap := a.seq.outstanding >= a.cfg.OutstandingCap || len(a.seq.registry) >= a.cfg.MaxIssuedSlots
	a.seq.mu.Unlock()
	if sealedNow && !safety {
		// §6.2.8(a): reservation is impossible once sealed — zero
		// ticket, no sequence allocated, no registry growth.
		return reserveResult{}, ErrWriterSealed
	}
	if atCap {
		if !safety {
			a.atCapDenials++
			a.latchDegradedLocked("audit reservation cap exhausted")
			return reserveResult{}, ErrAuditSaturated
		}
		if a.degraded || sealedNow {
			a.appendRingLocked(op, kind, scopeID, leaseID, a.stateReferenceLocked())
			return reserveResult{ring: true}, nil
		}
		// emergency slot: assign seq, pre-failed, latch degraded
		a.linearSeq++
		slot := &auditSlot{seq: a.linearSeq, kind: kind, state: slotFailedCapacity, done: make(chan struct{})}
		a.seq.mu.Lock()
		a.seq.registry[slot.seq] = slot
		a.seq.mu.Unlock()
		a.emergencySeq = slot.seq
		a.latchDegradedLocked("audit reservation cap exhausted (emergency slot)")
		a.seq.signal()
		return reserveResult{ticket: AuditTicket{auth: a, slot: slot, seq: slot.seq, kind: kind}, emergenc: true}, nil
	}
	a.linearSeq++
	slot := &auditSlot{seq: a.linearSeq, kind: kind, state: slotReserved, done: make(chan struct{})}
	a.seq.mu.Lock()
	a.seq.registry[slot.seq] = slot
	a.seq.outstanding++
	a.seq.mu.Unlock()
	return reserveResult{ticket: AuditTicket{auth: a, slot: slot, seq: slot.seq, kind: kind}}, nil
}

func (a *Authority) stateReferenceLocked() string {
	a.seq.mu.Lock()
	defer a.seq.mu.Unlock()
	switch {
	case a.seq.sealed:
		return fmt.Sprintf("seal=%s lastAppended=%d nextExpected=%d reason=%s", a.seq.cause, a.seq.lastAppended, a.seq.nextExpected, a.seq.sealReason)
	case a.evSeqExhausted:
		return "sequence: exhausted"
	case a.admissionClosed:
		return fmt.Sprintf("shutdown lastAppended=%d", a.seq.lastAppended)
	default:
		return ""
	}
}

func (a *Authority) appendRingLocked(op string, kind EventKind, scopeID string, leaseID LeaseID, ref string) {
	a.ringIndex++
	if len(a.ring) >= ringCap {
		a.ringOverflow++
		return
	}
	a.ring = append(a.ring, RingEntry{Index: a.ringIndex, Operation: op, Kind: kind, ScopeID: scopeID, LeaseID: leaseID, Reference: ref})
}

func (a *Authority) latchDegradedLocked(reason string) bool {
	if a.degraded {
		return false
	}
	a.degraded = true
	a.degradedWhy = reason
	return true
}

func (a *Authority) MarkDegraded(reason string) bool {
	a.boundary.Lock()
	defer a.boundary.Unlock()
	return a.latchDegradedLocked(reason)
}
func (a *Authority) MarkSequenceExhausted() {
	a.boundary.Lock()
	defer a.boundary.Unlock()
	a.seqExhausted = true
}
func (a *Authority) MarkEvidenceSeqExhausted() {
	a.boundary.Lock()
	defer a.boundary.Unlock()
	a.evSeqExhausted = true
}

// --- advisory reads ---

func (a *Authority) Scope() *edgev1.SignedScope {
	a.boundary.Lock()
	defer a.boundary.Unlock()
	return cloneScope(a.scope)
}
func (a *Authority) CurrentScope(scopeID string) (*edgev1.SignedScope, bool) {
	a.boundary.Lock()
	defer a.boundary.Unlock()
	if a.scope == nil || a.scope.GetScopeId() != scopeID {
		return nil, false
	}
	return cloneScope(a.scope), true
}
func (a *Authority) Revoked(scopeID string) bool {
	a.boundary.Lock()
	defer a.boundary.Unlock()
	return a.revoked || a.killReceived
}
func (a *Authority) Healthy() bool {
	a.boundary.Lock()
	defer a.boundary.Unlock()
	return a.healthy && !a.killReceived
}
func (a *Authority) KillReceived() bool {
	a.boundary.Lock()
	defer a.boundary.Unlock()
	return a.killReceived
}
func (a *Authority) KillDetail() string {
	a.boundary.Lock()
	defer a.boundary.Unlock()
	return a.killDetail
}
func (a *Authority) Generation() uint64 {
	a.boundary.Lock()
	defer a.boundary.Unlock()
	return a.generation
}
func (a *Authority) Degraded() bool {
	a.boundary.Lock()
	defer a.boundary.Unlock()
	return a.degraded
}
func (a *Authority) SequenceExhausted() bool {
	a.boundary.Lock()
	defer a.boundary.Unlock()
	return a.seqExhausted
}
func (a *Authority) EvidenceSeqExhausted() bool {
	a.boundary.Lock()
	defer a.boundary.Unlock()
	return a.evSeqExhausted
}
func (a *Authority) AdmissionClosed() bool {
	a.boundary.Lock()
	defer a.boundary.Unlock()
	return a.admissionClosed
}
func (a *Authority) SequenceHighWater() uint64 {
	a.boundary.Lock()
	defer a.boundary.Unlock()
	return a.seqHighWater
}
func (a *Authority) RegisteredScopeID() string {
	a.boundary.Lock()
	defer a.boundary.Unlock()
	return a.scope.GetScopeId()
}

// ExitCode: precedence 3 > 5 > 4 > 0.
func (a *Authority) ExitCode() int {
	a.boundary.Lock()
	defer a.boundary.Unlock()
	return a.exitCodeLocked()
}
func (a *Authority) exitCodeLocked() int {
	switch {
	case a.degraded:
		return 3
	case a.evSeqExhausted:
		return 5
	case a.seqExhausted:
		return 4
	default:
		return 0
	}
}

// --- mint ---

func (a *Authority) admitRateLocked() bool {
	limit := a.cfg.RateLimit
	if limit <= 0 {
		limit = int(a.scope.GetMaxRequestsPerSec())
	}
	if limit <= 0 {
		return false
	}
	now := a.nowFn()
	cutoff := now.Add(-a.cfg.RateWindow)
	kept := a.rateWindow[:0]
	for _, t := range a.rateWindow {
		if t.After(cutoff) {
			kept = append(kept, t)
		}
	}
	a.rateWindow = kept
	if len(a.rateWindow) >= limit {
		return false
	}
	a.rateWindow = append(a.rateWindow, now)
	return true
}

func (a *Authority) mintDenyLocked(reason error) (LeaseHandle, AuditTicket, error) {
	// Auditable denial unless reservation impossible.
	res, rerr := a.reserveLocked(EventMintDenied, false, "mint-denied", a.scope.GetScopeId(), 0)
	if rerr != nil {
		return LeaseHandle{}, AuditTicket{}, reason
	}
	return LeaseHandle{}, res.ticket, reason
}

func (a *Authority) AdmitMint(req MintRequest) (LeaseHandle, AuditTicket, error) {
	a.boundary.Lock()
	defer a.boundary.Unlock()
	if a.admissionClosed {
		return LeaseHandle{}, AuditTicket{}, ErrAdmissionClosed
	}
	switch {
	case req.ScopeID != a.scope.GetScopeId():
		return a.mintDenyLocked(ErrScopeMismatch)
	case a.revoked || a.killReceived:
		return a.mintDenyLocked(ErrRevoked)
	case !a.healthy:
		return a.mintDenyLocked(ErrUnhealthy)
	case a.degraded:
		return a.mintDenyLocked(ErrDegraded)
	case a.seqExhausted:
		return a.mintDenyLocked(ErrSeqExhausted)
	case a.evSeqExhausted:
		return LeaseHandle{}, AuditTicket{}, ErrEvidenceSeqExhausted
	case a.scope.GetExpiresAtUnix() <= 0 || a.nowFn().Unix() >= a.scope.GetExpiresAtUnix():
		return a.mintDenyLocked(ErrScopeExpired)
	case !req.Deadline.After(a.nowFn()):
		return a.mintDenyLocked(ErrDeadlinePassed)
	}
	if !a.admitRateLocked() {
		a.countRateDenial()
		return LeaseHandle{}, AuditTicket{}, ErrRateLimited
	}
	res, err := a.reserveLocked(EventMintAdmit, false, "mint", req.ScopeID, 0)
	if err != nil {
		return LeaseHandle{}, AuditTicket{}, err
	}
	a.nextLeaseID++
	id := a.nextLeaseID
	a.leases[id] = &leaseRecord{
		scopeID: req.ScopeID, scope: cloneScope(a.scope), digest: req.Digest,
		generation: a.generation, deadline: req.Deadline, lifecycle: lifecycleActive,
		mintSeq: res.ticket.seq,
	}
	return LeaseHandle{id: id, instance: a.instance}, res.ticket, nil
}

// LeaseInfo is advisory snapshot for broker getters.
type LeaseInfo struct {
	ScopeID    string
	Generation uint64
	Deadline   time.Time
	KillReason string
	Terminal   bool
	State      string
}

func (a *Authority) LeaseInfo(h LeaseHandle) (LeaseInfo, bool) {
	a.boundary.Lock()
	defer a.boundary.Unlock()
	rec, ok := a.leases[h.id]
	if !ok || h.instance != a.instance {
		return LeaseInfo{}, false
	}
	state := []string{"active", "consumed", "killed", "released"}[rec.lifecycle]
	return LeaseInfo{ScopeID: rec.scopeID, Generation: rec.generation, Deadline: rec.deadline,
		KillReason: rec.killReason, Terminal: rec.lifecycle != lifecycleActive, State: state}, true
}

// --- commit ---

func (a *Authority) commitDenyLocked(reason error, leaseID LeaseID) (AuditTicket, error) {
	res, rerr := a.reserveLocked(EventCommitDenied, false, "commit-denied", a.scope.GetScopeId(), leaseID)
	if rerr != nil {
		return AuditTicket{}, reason
	}
	return res.ticket, reason
}

func (a *Authority) CommitLease(h LeaseHandle, digest [32]byte, c Cancellation) (AuditTicket, error) {
	a.boundary.Lock()
	defer a.boundary.Unlock()
	rec, ok := a.leases[h.id]
	if !ok || h.instance != a.instance {
		a.countMisuse(misuseLifecycle)
		return a.commitDenyLocked(ErrUnknownLease, h.id)
	}
	if a.admissionClosed {
		return AuditTicket{}, ErrAdmissionClosed
	}
	switch {
	case rec.lifecycle != lifecycleActive:
		return a.commitDenyLocked(ErrAlreadyTerminal, h.id)
	case rec.digest != digest:
		return a.commitDenyLocked(ErrDigestMismatch, h.id)
	case rec.generation != a.generation:
		return a.commitDenyLocked(fmt.Errorf("%w: generation", ErrScopeMismatch), h.id)
	case a.revoked || a.killReceived:
		return a.commitDenyLocked(ErrRevoked, h.id)
	case !a.healthy:
		return a.commitDenyLocked(ErrUnhealthy, h.id)
	case a.degraded:
		return a.commitDenyLocked(ErrDegraded, h.id)
	case a.seqExhausted:
		return a.commitDenyLocked(ErrSeqExhausted, h.id)
	case a.evSeqExhausted:
		return AuditTicket{}, ErrEvidenceSeqExhausted
	case !proto.Equal(rec.scope, a.scope):
		return a.commitDenyLocked(ErrScopeMismatch, h.id)
	case a.scope.GetExpiresAtUnix() <= 0 || a.nowFn().Unix() >= a.scope.GetExpiresAtUnix():
		return a.commitDenyLocked(ErrScopeExpired, h.id)
	}
	// mint audit must have appended (§8.2 structural)
	a.seq.mu.Lock()
	mintAppended := a.seq.lastAppended >= rec.mintSeq && rec.mintSeq != 0
	if slot := a.seq.registry[rec.mintSeq]; slot != nil && slot.state == slotAppended {
		mintAppended = true
	}
	a.seq.mu.Unlock()
	if !mintAppended {
		return a.commitDenyLocked(ErrMintAuditPending, h.id)
	}
	if !c.Valid() {
		return a.commitDenyLocked(ErrNoCancelSignal, h.id)
	}
	// (i) seam -> (ii) deadline -> (iii) cancellation -> (iv) transition
	if a.commitFinalCheckHook != nil {
		a.commitFinalCheckHook()
	}
	now := a.nowFn()
	if !rec.deadline.After(now) || (!c.deadline.IsZero() && !c.deadline.After(now)) {
		return a.commitDenyLocked(ErrDeadlinePassed, h.id)
	}
	select {
	case <-c.done:
		return a.commitDenyLocked(ErrCancelled, h.id)
	default:
	}
	res, err := a.reserveLocked(EventCommitSuccess, false, "commit", rec.scopeID, h.id)
	if err != nil {
		return AuditTicket{}, err
	}
	rec.lifecycle = lifecycleConsumed
	return res.ticket, nil
}

// --- lease lifecycle ---

func (a *Authority) KillLease(h LeaseHandle, reason string) (AuditTicket, error) {
	reg := a.register(regSafety)
	defer reg.Done()
	a.boundary.Lock()
	defer a.boundary.Unlock()
	rec, ok := a.leases[h.id]
	if !ok || h.instance != a.instance {
		a.countMisuse(misuseLifecycle)
		return AuditTicket{}, ErrUnknownLease
	}
	if rec.lifecycle != lifecycleActive {
		a.countMisuse(misuseLifecycle)
		return AuditTicket{}, ErrAlreadyTerminal
	}
	res, err := a.reserveLocked(EventLeaseKill, true, "lease-kill", rec.scopeID, h.id)
	if err != nil {
		return AuditTicket{}, err
	}
	rec.lifecycle = lifecycleKilled
	rec.killReason = reason
	if res.notRec {
		return AuditTicket{}, ErrAppliedNotRecorded
	}
	return res.ticket, nil
}

func (a *Authority) ReleaseLease(h LeaseHandle) (AuditTicket, error) {
	a.boundary.Lock()
	defer a.boundary.Unlock()
	rec, ok := a.leases[h.id]
	if !ok || h.instance != a.instance {
		a.countMisuse(misuseLifecycle)
		return AuditTicket{}, ErrUnknownLease
	}
	if rec.lifecycle != lifecycleActive {
		a.countMisuse(misuseLifecycle)
		return AuditTicket{}, ErrAlreadyTerminal
	}
	res, err := a.reserveLocked(EventLeaseRelease, false, "lease-release", rec.scopeID, h.id)
	if err != nil {
		return AuditTicket{}, err
	}
	rec.lifecycle = lifecycleReleased
	return res.ticket, nil
}

// --- safety / non-safety mutations ---

func (a *Authority) Revoke(scopeID string) (AuditTicket, error) {
	reg := a.register(regSafety)
	defer reg.Done()
	a.boundary.Lock()
	defer a.boundary.Unlock()
	if scopeID != "" && scopeID != a.scope.GetScopeId() {
		return AuditTicket{}, ErrUnknownScope
	}
	res, err := a.reserveLocked(EventRevoke, true, "revoke", a.scope.GetScopeId(), 0)
	if err != nil {
		return AuditTicket{}, err
	}
	a.revoked = true
	if res.notRec {
		return AuditTicket{}, ErrAppliedNotRecorded
	}
	return res.ticket, nil
}

func (a *Authority) Kill(detail string) (AuditTicket, error) {
	reg := a.register(regSafety)
	defer reg.Done()
	a.boundary.Lock()
	defer a.boundary.Unlock()
	res, err := a.reserveLocked(EventKillReceived, true, "kill", a.scope.GetScopeId(), 0)
	if err != nil {
		return AuditTicket{}, err
	}
	a.killReceived = true
	a.healthy = false
	a.revoked = true
	a.killDetail = detail
	if res.notRec {
		return AuditTicket{}, ErrAppliedNotRecorded
	}
	return res.ticket, nil
}

func (a *Authority) Rotate(scope *edgev1.SignedScope) (AuditTicket, error) {
	a.boundary.Lock()
	defer a.boundary.Unlock()
	if scope == nil {
		return AuditTicket{}, ErrScopeMismatch
	}
	res, err := a.reserveLocked(EventRotate, false, "rotate", scope.GetScopeId(), 0)
	if err != nil {
		return AuditTicket{}, err
	}
	a.scope = cloneScope(scope)
	return res.ticket, nil
}

func (a *Authority) SetGeneration(gen uint64) (AuditTicket, error) {
	a.boundary.Lock()
	defer a.boundary.Unlock()
	res, err := a.reserveLocked(EventGeneration, false, "generation", a.scope.GetScopeId(), 0)
	if err != nil {
		return AuditTicket{}, err
	}
	a.generation = gen
	return res.ticket, nil
}

// --- revocation outcome / ack precedence (§5.6) ---

type AckStatus int

const (
	AckAccepted AckStatus = iota
	AckRejected
	AckDegraded
	AckSequenceExhausted         // 3? enum value per design: SEQUENCE_EXHAUSTED=4 in proto; here order only
	AckEvidenceSequenceExhausted // proto 5
	AckAppliedPostShutdown       // proto 6
	AckAppliedNotRecorded        // proto 7
)

type RevocationOutcome struct {
	Applied              bool
	InChain              bool
	RecordedInReport     bool
	NotRecorded          bool
	EvidenceDegraded     bool
	EvidenceSeqExhausted bool
	OperatorSeqExhausted bool
	AdmissionClosed      bool
}

// Status applies §5.6 precedence for an applied revocation.
func (o RevocationOutcome) Status() AckStatus {
	if !o.Applied {
		return AckRejected
	}
	switch {
	case o.NotRecorded:
		return AckAppliedNotRecorded
	case o.EvidenceDegraded:
		return AckDegraded
	case o.EvidenceSeqExhausted:
		return AckEvidenceSequenceExhausted
	case o.OperatorSeqExhausted:
		return AckSequenceExhausted
	case o.AdmissionClosed:
		return AckAppliedPostShutdown
	default:
		return AckAccepted
	}
}

func (a *Authority) outcomeLocked(applied, inChain, ring, notRec bool) RevocationOutcome {
	return RevocationOutcome{
		Applied: applied, InChain: inChain, RecordedInReport: ring, NotRecorded: notRec,
		EvidenceDegraded: a.degraded, EvidenceSeqExhausted: a.evSeqExhausted,
		OperatorSeqExhausted: a.seqExhausted, AdmissionClosed: a.admissionClosed,
	}
}

// AcceptRevocation applies an authenticated command. keyID scopes the
// nonce cache as (key_id, nonce) per G1-V8-02 — a deviation from the
// §3.2 signature, which omitted keyID. It delivers and waits for its
// own audit event (outside the boundary) so InChain is ack-accurate.
func (a *Authority) AcceptRevocation(scopeID, keyID string, seq uint64, nonce string, nonceTTL time.Duration) (RevocationOutcome, AuditTicket, error) {
	reg := a.register(regSafety)
	defer reg.Done()
	a.boundary.Lock()
	if scopeID != a.scope.GetScopeId() {
		out := a.outcomeLocked(false, false, false, false)
		a.boundary.Unlock()
		return out, AuditTicket{}, ErrUnknownScope
	}
	now := a.nowFn()
	for k, exp := range a.nonces {
		if now.After(exp) {
			delete(a.nonces, k)
		}
	}
	nonceKey := keyID + "\x00" + nonce
	if _, seen := a.nonces[nonceKey]; seen {
		out := a.outcomeLocked(false, false, false, false)
		a.boundary.Unlock()
		return out, AuditTicket{}, ErrNonceReplay
	}
	exhausted := a.seqHighWater == math.MaxUint64
	if exhausted {
		a.seqExhausted = true
		if seq != math.MaxUint64 {
			out := a.outcomeLocked(false, false, false, false)
			a.boundary.Unlock()
			return out, AuditTicket{}, ErrStaleSequence
		}
	} else if seq != a.seqHighWater+1 {
		out := a.outcomeLocked(false, false, false, false)
		a.boundary.Unlock()
		return out, AuditTicket{}, ErrStaleSequence
	}
	res, err := a.reserveLocked(EventAcceptRevocation, true, "accept-revocation", scopeID, 0)
	if err != nil {
		out := a.outcomeLocked(false, false, false, false)
		a.boundary.Unlock()
		return out, AuditTicket{}, err
	}
	a.revoked = true
	if exhausted {
		a.sentinelCount++
	} else {
		a.seqHighWater = seq
		if seq == math.MaxUint64 {
			a.seqExhausted = true
		}
	}
	ttl := nonceTTL
	if ttl <= 0 {
		ttl = time.Hour
	}
	a.nonces[nonceKey] = now.Add(ttl)
	out := a.outcomeLocked(true, false, res.ring, res.notRec)
	ticket := res.ticket
	a.boundary.Unlock()

	if ticket.Valid() {
		if derr := a.DeliverAudit(ticket, AuditEvent{Payload: []byte("accept-revocation scope=" + scopeID)}); derr != nil {
			a.boundary.Lock()
			out = a.outcomeLocked(true, false, out.RecordedInReport, out.NotRecorded)
			a.boundary.Unlock()
			return out, ticket, derr
		}
		if werr := a.WaitAudit(ticket); werr != nil {
			a.boundary.Lock()
			out = a.outcomeLocked(true, false, out.RecordedInReport, out.NotRecorded)
			a.boundary.Unlock()
			return out, ticket, werr
		}
		out.InChain = true
	}
	return out, ticket, nil
}

func (a *Authority) ReserveAuditEvent(kind EventKind) (AuditTicket, error) {
	switch kind {
	case EventDispatchOutcome, EventAdminRejected, EventUnverifiedKill:
	default:
		a.countMisuse(misuseInvalid)
		return AuditTicket{}, ErrEventKindNotAllowed
	}
	a.boundary.Lock()
	defer a.boundary.Unlock()
	res, err := a.reserveLocked(kind, false, "reserve", a.scope.GetScopeId(), 0)
	if err != nil {
		return AuditTicket{}, err
	}
	return res.ticket, nil
}

// --- shutdown / finalization ---

func (a *Authority) BeginShutdown() (AuditTicket, error) {
	a.boundary.Lock()
	defer a.boundary.Unlock()
	if a.admissionClosed {
		return AuditTicket{}, ErrAdmissionClosed
	}
	a.admissionClosed = true
	a.countersMu.Lock()
	snap := SummarySnapshot{RateDenials: a.counters.rateDenials, Misuse: a.counters.misuse,
		Overflow: a.counters.rateDenialOverflow}
	a.counters.frozen = true
	a.counters.summary = &snap
	a.countersMu.Unlock()
	if snap.Total() == 0 {
		return AuditTicket{}, nil
	}
	// Reserve summary: admissionClosed just set, so bypass that check
	// by temporarily clearing — summary is the last normal reservation.
	a.admissionClosed = false
	res, err := a.reserveLocked(EventShutdownSummary, false, "shutdown-summary", a.scope.GetScopeId(), 0)
	a.admissionClosed = true
	if err != nil {
		return AuditTicket{}, err
	}
	return res.ticket, nil
}

func (a *Authority) ShutdownSummary() (SummarySnapshot, bool) {
	a.countersMu.Lock()
	defer a.countersMu.Unlock()
	if a.counters.summary == nil {
		return SummarySnapshot{}, false
	}
	return *a.counters.summary, true
}

type UnresolvedSlot struct {
	Seq   uint64
	Kind  EventKind
	State string
}

type TerminationReport struct {
	ExitCode                      int
	Degraded                      bool
	DegradedWhy                   string
	OperatorSeqExhausted          bool
	EvidenceSeqExhausted          bool
	AdmissionClosed               bool
	SealCause                     string
	SealReason                    string
	LastAppended                  uint64
	NextExpected                  uint64
	EmergencySeq                  uint64
	SeqHighWater                  uint64
	SentinelCount                 uint64
	Ring                          []RingEntry
	RingOverflow                  uint64
	Unresolved                    []UnresolvedSlot
	SafetyInFlightAtFreeze        int
	AdminHandlersInFlightAtFreeze int
	AtCapDenials                  uint64
	ExhaustionDenials             uint64
	Summary                       *SummarySnapshot
	PostRateDenials               uint64
	PostMisuse                    misuseCounters
	PostOverflow                  bool
}

func (r *TerminationReport) clone() TerminationReport {
	c := *r
	c.Ring = append([]RingEntry(nil), r.Ring...)
	c.Unresolved = append([]UnresolvedSlot(nil), r.Unresolved...)
	if r.Summary != nil {
		s := *r.Summary
		c.Summary = &s
	}
	return c
}

func (a *Authority) FinalizeTerminationReport(deadline time.Duration) TerminationReport {
	a.finalizeMu.Lock()
	defer a.finalizeMu.Unlock()
	if a.snapshot != nil {
		return a.snapshot.clone()
	}
	a.safetyGateMu.Lock()
	a.finalizing = true
	a.safetyGateMu.Unlock()
	if deadline <= 0 {
		deadline = a.cfg.DrainDeadline
	}
	end := time.Now().Add(deadline)
	for {
		a.safetyGateMu.Lock()
		total := a.safetyInFlight + a.adminHandlersInFlight
		done := a.safetyDone
		a.safetyGateMu.Unlock()
		if total == 0 || time.Now().After(end) {
			break
		}
		select {
		case <-done:
		case <-time.After(time.Until(end)):
		}
	}
	a.safetyGateMu.Lock()
	safetyAt, adminAt := a.safetyInFlight, a.adminHandlersInFlight
	a.safetyGateMu.Unlock()

	a.boundary.Lock()
	defer a.boundary.Unlock()
	a.seq.mu.Lock()
	rep := &TerminationReport{
		ExitCode: a.exitCodeLocked(), Degraded: a.degraded, DegradedWhy: a.degradedWhy,
		OperatorSeqExhausted: a.seqExhausted, EvidenceSeqExhausted: a.evSeqExhausted,
		AdmissionClosed: a.admissionClosed, SealCause: a.seq.cause.String(), SealReason: a.seq.sealReason,
		LastAppended: a.seq.lastAppended, NextExpected: a.seq.nextExpected,
		EmergencySeq: a.emergencySeq, SeqHighWater: a.seqHighWater, SentinelCount: a.sentinelCount,
		Ring: append([]RingEntry(nil), a.ring...), RingOverflow: a.ringOverflow,
		SafetyInFlightAtFreeze: safetyAt, AdminHandlersInFlightAtFreeze: adminAt,
		AtCapDenials: a.atCapDenials, ExhaustionDenials: a.exhaustDenials,
	}
	for seq, slot := range a.seq.registry {
		if slot.state != slotAppended {
			rep.Unresolved = append(rep.Unresolved, UnresolvedSlot{Seq: seq, Kind: slot.kind, State: slot.state.String()})
		}
	}
	a.seq.mu.Unlock()
	// sort unresolved by seq (insertion sort, small)
	for i := 1; i < len(rep.Unresolved); i++ {
		for j := i; j > 0 && rep.Unresolved[j].Seq < rep.Unresolved[j-1].Seq; j-- {
			rep.Unresolved[j], rep.Unresolved[j-1] = rep.Unresolved[j-1], rep.Unresolved[j]
		}
	}
	a.countersMu.Lock()
	if a.counters.summary != nil {
		s := *a.counters.summary
		rep.Summary = &s
	}
	rep.PostRateDenials = a.counters.postRateDenials
	rep.PostMisuse = a.counters.postMisuse
	rep.PostOverflow = a.counters.postOverflow
	a.countersMu.Unlock()
	a.reportFinalized = true
	a.snapshot = rep
	return rep.clone()
}
