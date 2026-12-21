package dispatchstate

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"
)

// EventKind identifies an auditable Authority operation. Values are
// assigned in commit 1 per design §11 note (1).
type EventKind uint16

const (
	EventKindUnspecified EventKind = iota
	EventMintAdmit
	EventMintDenied
	EventCommitSuccess
	EventCommitDenied
	EventLeaseKill
	EventLeaseRelease
	EventRevoke
	EventRotate
	EventGeneration
	EventKillReceived
	EventAcceptRevocation
	EventShutdownSummary
	// Non-Authority kinds reservable via ReserveAuditEvent (§8.6).
	EventDispatchOutcome
	EventAdminRejected
	EventUnverifiedKill
)

const MaxAuditPayload = 8 << 10

var (
	ErrInvalidTicket        = errors.New("dispatchstate: invalid audit ticket")
	ErrForeignTicket        = errors.New("dispatchstate: audit ticket from another authority")
	ErrTicketConsumed       = errors.New("dispatchstate: audit ticket already has an outcome")
	ErrWriterSealed         = errors.New("dispatchstate: audit writer sealed")
	ErrAuditFailed          = errors.New("dispatchstate: audit event failed to append")
	ErrAuditWaitTimeout     = errors.New("dispatchstate: audit wait timed out")
	ErrAuditSaturated       = errors.New("dispatchstate: audit reservation capacity exhausted")
	ErrEvidenceSeqExhausted = errors.New("dispatchstate: evidence sequence exhausted")
	ErrNoCancelSignal       = errors.New("dispatchstate: no cancellation signal")
	ErrCancelled            = errors.New("dispatchstate: cancelled at final check")
	ErrMintAuditPending     = errors.New("dispatchstate: mint audit event not yet appended")
	ErrAlreadyTerminal      = errors.New("dispatchstate: lease already terminal")
	ErrUnknownLease         = errors.New("dispatchstate: unknown lease handle")
	ErrAdmissionClosed      = errors.New("dispatchstate: admission closed")
	ErrAppliedNotRecorded   = errors.New("dispatchstate: safety mutation applied after report freeze, not recorded")
	ErrEventKindNotAllowed  = errors.New("dispatchstate: event kind not allowed via ReserveAuditEvent")
	ErrPayloadTooLarge      = errors.New("dispatchstate: audit payload too large")
	ErrRevoked              = errors.New("dispatchstate: scope revoked")
	ErrUnhealthy            = errors.New("dispatchstate: system unhealthy")
	ErrDegraded             = errors.New("dispatchstate: evidence degraded latch set")
	ErrSeqExhausted         = errors.New("dispatchstate: operator sequence exhausted")
	ErrRateLimited          = errors.New("dispatchstate: mint rate limit exhausted")
	ErrScopeMismatch        = errors.New("dispatchstate: scope mismatch or rotated")
	ErrScopeExpired         = errors.New("dispatchstate: signed scope expired")
	ErrDeadlinePassed       = errors.New("dispatchstate: deadline passed at final check")
	ErrDigestMismatch       = errors.New("dispatchstate: intent digest mismatch")
	ErrStaleSequence        = errors.New("dispatchstate: operator sequence not exact-next")
	ErrNonceReplay          = errors.New("dispatchstate: operator nonce replay")
	ErrUnknownScope         = errors.New("dispatchstate: unknown scope")
)

// AuditTicket is opaque, single-use, instance-bound. Zero is invalid.
type AuditTicket struct {
	auth *Authority
	slot *auditSlot
	seq  uint64
	kind EventKind
}

func (t AuditTicket) Seq() uint64     { return t.seq }
func (t AuditTicket) Kind() EventKind { return t.kind }
func (t AuditTicket) Valid() bool     { return t.auth != nil && t.slot != nil && t.seq != 0 }

type AuditEvent struct{ Payload []byte }

type FailureCode uint8

const (
	FailureUnspecified FailureCode = iota
	FailurePayloadConstruction
	FailureProducerPanic
	FailureOversizePayload
	FailureInternal
)

// FailureDiagnostic is bounded trusted data; NewFailureDiagnostic is
// the only Error() call site, outside all locks.
type FailureDiagnostic struct {
	code FailureCode
	text string
}

func NewFailureDiagnostic(code FailureCode, err error) FailureDiagnostic {
	d := FailureDiagnostic{code: code}
	if err != nil {
		s := err.Error()
		s = strings.Map(func(r rune) rune {
			if r < 0x20 || r == 0x7f {
				return ' '
			}
			return r
		}, s)
		if len(s) > 256 {
			s = s[:256]
		}
		d.text = s
	}
	return d
}
func (d FailureDiagnostic) Code() FailureCode { return d.code }
func (d FailureDiagnostic) Text() string      { return d.text }

// Recorder is the injected evidence sink, called only by the writer
// goroutine, never under the boundary.
type Recorder interface {
	Append(ctx context.Context, rec StampedRecord) error
	Close() error
}

type StampedRecord struct {
	Seq      uint64
	Kind     EventKind
	Instance uint64
	Payload  []byte
}

// MemoryRecorder is the trivial in-order sink for commit 1; the
// production writer/recorder lands in commit 6.
type MemoryRecorder struct {
	mu      sync.Mutex
	Records []StampedRecord
}

func NewMemoryRecorder() *MemoryRecorder { return &MemoryRecorder{} }
func (m *MemoryRecorder) Append(_ context.Context, rec StampedRecord) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	rec.Payload = append([]byte(nil), rec.Payload...)
	m.Records = append(m.Records, rec)
	return nil
}
func (m *MemoryRecorder) Close() error { return nil }
func (m *MemoryRecorder) Snapshot() []StampedRecord {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]StampedRecord(nil), m.Records...)
}

type slotState uint8

const (
	slotReserved slotState = iota
	slotDelivered
	slotAppended
	slotFailed
	slotFailedCapacity
	slotSealedUnresolved
)

func (s slotState) String() string {
	switch s {
	case slotReserved:
		return "reserved"
	case slotDelivered:
		return "delivered"
	case slotAppended:
		return "appended"
	case slotFailed:
		return "failed"
	case slotFailedCapacity:
		return "failed-capacity"
	default:
		return "sealed-unresolved"
	}
}

type auditSlot struct {
	seq     uint64
	kind    EventKind
	state   slotState
	payload []byte
	diag    FailureDiagnostic
	done    chan struct{} // closed on terminal outcome
}

type sealCause uint8

const (
	sealNone sealCause = iota
	sealRecorderFailure
	sealEmergencyCap
	sealEvSeqExhausted
	sealCleanDrain
)

func (c sealCause) String() string {
	switch c {
	case sealRecorderFailure:
		return "recorder-failure"
	case sealEmergencyCap:
		return "emergency-cap"
	case sealEvSeqExhausted:
		return "evidence-seq-exhausted"
	case sealCleanDrain:
		return "clean-drain"
	default:
		return "none"
	}
}

type auditSequencer struct {
	mu           sync.Mutex // seqMu, leaf
	registry     map[uint64]*auditSlot
	nextExpected uint64
	outstanding  int
	sealed       bool
	cause        sealCause
	sealReason   string
	lastAppended uint64
	gapTimer     *time.Timer
	wake         chan struct{}
}

func newSequencer() *auditSequencer {
	return &auditSequencer{registry: make(map[uint64]*auditSlot), nextExpected: 1, wake: make(chan struct{}, 1)}
}

func (s *auditSequencer) signal() {
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

// validateLocked checks provenance; caller holds seqMu.
func (a *Authority) validateTicketLocked(t AuditTicket) (*auditSlot, error) {
	if t.auth == nil || t.slot == nil || t.seq == 0 {
		a.countMisuse(misuseInvalid)
		return nil, ErrInvalidTicket
	}
	if t.auth != a {
		a.countMisuse(misuseForeign)
		return nil, ErrForeignTicket
	}
	reg, ok := a.seq.registry[t.seq]
	if !ok || reg != t.slot || t.slot.seq != t.seq || t.slot.kind != t.kind {
		a.countMisuse(misuseInvalid)
		return nil, ErrInvalidTicket
	}
	return t.slot, nil
}

func (a *Authority) DeliverAudit(t AuditTicket, ev AuditEvent) error {
	a.seq.mu.Lock()
	slot, err := a.validateTicketLocked(t)
	if err != nil {
		a.seq.mu.Unlock()
		return err
	}
	switch slot.state {
	case slotDelivered, slotAppended, slotFailed, slotFailedCapacity:
		a.countMisuse(misuseConsumed)
		a.seq.mu.Unlock()
		return ErrTicketConsumed
	case slotSealedUnresolved:
		a.countMisuse(misuseSealed)
		a.seq.mu.Unlock()
		return ErrWriterSealed
	}
	if a.seq.sealed {
		slot.state = slotSealedUnresolved
		close(slot.done)
		a.seq.outstanding--
		a.countMisuse(misuseSealed)
		a.seq.mu.Unlock()
		return ErrWriterSealed
	}
	if len(ev.Payload) > MaxAuditPayload {
		a.countMisuse(misuseOversize)
		a.seq.mu.Unlock()
		return ErrPayloadTooLarge // slot not consumed (§8.6)
	}
	slot.payload = append([]byte(nil), ev.Payload...)
	slot.state = slotDelivered
	a.seq.mu.Unlock()
	a.seq.signal()
	return nil
}

func (a *Authority) FailAudit(t AuditTicket, cause FailureDiagnostic) error {
	a.seq.mu.Lock()
	slot, err := a.validateTicketLocked(t)
	if err != nil {
		a.seq.mu.Unlock()
		return err
	}
	switch slot.state {
	case slotDelivered, slotAppended, slotFailed, slotFailedCapacity:
		a.countMisuse(misuseConsumed)
		a.seq.mu.Unlock()
		return ErrTicketConsumed
	case slotSealedUnresolved:
		a.countMisuse(misuseSealed)
		a.seq.mu.Unlock()
		return ErrWriterSealed
	}
	if a.seq.sealed {
		slot.state = slotSealedUnresolved
		close(slot.done)
		a.seq.outstanding--
		a.countMisuse(misuseSealed)
		a.seq.mu.Unlock()
		return ErrWriterSealed
	}
	slot.state = slotFailed
	slot.diag = cause
	a.seq.outstanding--
	a.seq.mu.Unlock()
	a.seq.signal()
	return nil
}

func (a *Authority) WaitAudit(t AuditTicket) error {
	a.seq.mu.Lock()
	slot, err := a.validateTicketLocked(t)
	if err != nil {
		a.seq.mu.Unlock()
		return err
	}
	// Recorded outcome precedes waiting (§6.2.2): a failed or
	// sealed-unresolved slot behind a gap may never be reached by the
	// writer, so its outcome must not wait out the deadline.
	switch slot.state {
	case slotAppended:
		a.seq.mu.Unlock()
		return nil
	case slotFailedCapacity:
		a.seq.mu.Unlock()
		return ErrAuditSaturated
	case slotFailed, slotSealedUnresolved:
		a.seq.mu.Unlock()
		return fmt.Errorf("%w: seq %d %s", ErrAuditFailed, slot.seq, slot.state)
	}
	done := slot.done
	a.seq.mu.Unlock()
	deadline := a.cfg.CommitWaitDeadline
	if a.cfg.AckWaitDeadline > deadline {
		deadline = a.cfg.AckWaitDeadline
	}
	timer := time.NewTimer(deadline)
	defer timer.Stop()
	select {
	case <-done:
	case <-timer.C:
		a.MarkDegraded("audit wait timeout")
		return ErrAuditWaitTimeout
	}
	a.seq.mu.Lock()
	defer a.seq.mu.Unlock()
	switch slot.state {
	case slotAppended:
		return nil
	case slotFailedCapacity:
		return ErrAuditSaturated
	default:
		return fmt.Errorf("%w: seq %d %s", ErrAuditFailed, slot.seq, slot.state)
	}
}

// sealLocked seals writer; caller holds seqMu. Returns true if this
// call sealed. Unresolved reserved/delivered slots become
// sealed-unresolved and waiters wake.
func (s *auditSequencer) sealLocked(cause sealCause, reason string) bool {
	if s.sealed {
		return false
	}
	s.sealed = true
	s.cause = cause
	s.sealReason = reason
	if s.gapTimer != nil {
		s.gapTimer.Stop()
	}
	for _, slot := range s.registry {
		if slot.state == slotReserved || slot.state == slotDelivered {
			slot.state = slotSealedUnresolved
			slot.payload = nil
			close(slot.done)
			s.outstanding--
		}
	}
	return true
}

func (a *Authority) writerLoop() {
	for range a.seq.wake {
		a.writerStep()
	}
}

func (a *Authority) writerStep() {
	for {
		a.seq.mu.Lock()
		if a.seq.sealed {
			a.seq.mu.Unlock()
			return
		}
		slot := a.seq.registry[a.seq.nextExpected]
		if slot == nil {
			a.seq.mu.Unlock()
			return
		}
		switch slot.state {
		case slotReserved:
			// Gap: arm timer if later events are pending.
			later := false
			for seq, s2 := range a.seq.registry {
				if seq > slot.seq && s2.state == slotDelivered {
					later = true
					break
				}
			}
			if later && a.seq.gapTimer == nil {
				seq := slot.seq
				a.seq.gapTimer = time.AfterFunc(a.cfg.GapTimeout, func() { a.onGapTimeout(seq) })
			}
			a.seq.mu.Unlock()
			return
		case slotFailed, slotFailedCapacity:
			cause := sealRecorderFailure
			if slot.state == slotFailedCapacity {
				cause = sealEmergencyCap
			}
			reason := fmt.Sprintf("audit slot %d %s", slot.seq, slot.state)
			close(slot.done)
			a.seq.sealLocked(cause, reason)
			a.seq.mu.Unlock()
			a.MarkDegraded(reason)
			return
		case slotDelivered:
			if a.seq.gapTimer != nil {
				a.seq.gapTimer.Stop()
				a.seq.gapTimer = nil
			}
			rec := StampedRecord{Seq: slot.seq, Kind: slot.kind, Instance: a.instance, Payload: slot.payload}
			a.seq.mu.Unlock()
			err := a.appendRecord(rec)
			a.seq.mu.Lock()
			if err != nil {
				slot.state = slotSealedUnresolved
				slot.payload = nil
				close(slot.done)
				a.seq.outstanding--
				reason := fmt.Sprintf("audit append failed seq %d", slot.seq)
				a.seq.sealLocked(sealRecorderFailure, reason)
				a.seq.mu.Unlock()
				a.MarkDegraded(reason)
				return
			}
			slot.state = slotAppended
			slot.payload = nil // retire payload, keep identity record
			close(slot.done)
			a.seq.outstanding--
			a.seq.lastAppended = slot.seq
			if slot.seq == ^uint64(0) {
				a.seq.nextExpected = slot.seq // never wraps; exhaustion latch governs
			} else {
				a.seq.nextExpected = slot.seq + 1
			}
			a.seq.mu.Unlock()
			// loop for next
		default:
			a.seq.mu.Unlock()
			return
		}
	}
}

func (a *Authority) appendRecord(rec StampedRecord) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("recorder panic: %v", r)
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), a.cfg.AppendDeadline)
	defer cancel()
	return a.cfg.Recorder.Append(ctx, rec)
}

func (a *Authority) onGapTimeout(seq uint64) {
	a.seq.mu.Lock()
	slot := a.seq.registry[seq]
	if a.seq.sealed || slot == nil || slot.state != slotReserved || a.seq.nextExpected != seq {
		a.seq.mu.Unlock()
		return
	}
	reason := fmt.Sprintf("audit gap seq %d", seq)
	a.seq.sealLocked(sealRecorderFailure, reason)
	a.seq.mu.Unlock()
	a.MarkDegraded(reason)
}

// Drain waits until all reserved slots append or deadline/seal.
// Commit 6 wires this into lifecycle; commit 1 exposes it for tests
// and composition-root shutdown.
func (a *Authority) Drain(deadline time.Duration) error {
	end := time.Now().Add(deadline)
	for {
		a.seq.mu.Lock()
		sealed := a.seq.sealed
		out := a.seq.outstanding
		// failed slots not yet reached by writer count as unresolved
		unresolved := 0
		for _, s := range a.seq.registry {
			if s.state == slotFailed || s.state == slotFailedCapacity {
				unresolved++
			}
		}
		a.seq.mu.Unlock()
		if out == 0 && unresolved == 0 {
			return nil
		}
		if sealed {
			return ErrAuditFailed
		}
		if time.Now().After(end) {
			a.seq.mu.Lock()
			a.seq.sealLocked(sealRecorderFailure, "shutdown drain unresolved")
			a.seq.mu.Unlock()
			a.MarkDegraded("shutdown drain unresolved")
			return ErrAuditWaitTimeout
		}
		a.seq.signal()
		time.Sleep(time.Millisecond)
	}
}

// DeliverAndWait is the producer-contract helper: deliver payload and
// wait for append. Zero ticket is a no-op (non-auditable outcome).
func (a *Authority) DeliverAndWait(t AuditTicket, payload []byte) error {
	if !t.Valid() {
		return nil
	}
	if err := a.DeliverAudit(t, AuditEvent{Payload: payload}); err != nil {
		return err
	}
	return a.WaitAudit(t)
}
