package dispatchstate

// T-F5 terminal-state ack precedence, driven through real Authority
// states for all 32 combinations (design v8 §4/§5.6):
// APPLIED_NOT_RECORDED > DEGRADED > EVIDENCE_SEQUENCE_EXHAUSTED >
// SEQUENCE_EXHAUSTED > APPLIED_POST_SHUTDOWN > ACCEPTED.
// Exit precedence 3 > 5 > 4 > 0 is independent of ack status.
// Ack enum values 6/7 are not exit codes.

import (
	"errors"
	"fmt"
	"math"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestTF5AckPrecedenceDriven32(t *testing.T) {
	for mask := 0; mask < 32; mask++ {
		degraded := mask&1 != 0
		evSeq := mask&2 != 0
		opSeq := mask&4 != 0
		admission := mask&8 != 0
		afterFreeze := mask&16 != 0
		t.Run(fmt.Sprintf("mask%02d_deg%v_ev%v_op%v_adm%v_frz%v", mask, degraded, evSeq, opSeq, admission, afterFreeze), func(t *testing.T) {
			a, _ := newTestAuthority(t)
			if degraded {
				a.MarkDegraded("tf5")
			}
			if evSeq {
				a.MarkEvidenceSeqExhausted()
			}
			seq := uint64(1)
			if opSeq {
				a.boundary.Lock()
				a.seqHighWater = math.MaxUint64
				a.boundary.Unlock()
				seq = math.MaxUint64 // sentinel
			}
			if admission {
				if _, err := a.BeginShutdown(); err != nil {
					t.Fatal(err)
				}
			}
			if afterFreeze {
				a.FinalizeTerminationReport(time.Second)
			}
			out, _, err := a.AcceptRevocation("scope-1", "key-a", seq, "nonce", time.Hour)
			if err != nil {
				t.Fatalf("accept: %v", err)
			}
			want := AckAccepted
			switch {
			case afterFreeze:
				want = AckAppliedNotRecorded
			case degraded:
				want = AckDegraded
			case evSeq:
				want = AckEvidenceSequenceExhausted
			case opSeq:
				want = AckSequenceExhausted
			case admission:
				want = AckAppliedPostShutdown
			}
			if out.Status() != want {
				t.Fatalf("status=%v want %v (outcome=%+v)", out.Status(), want, out)
			}
			// Every independent field truthful for the combination.
			if !out.Applied || !a.Revoked("scope-1") {
				t.Fatal("state not applied")
			}
			if out.EvidenceDegraded != degraded || out.EvidenceSeqExhausted != evSeq ||
				out.OperatorSeqExhausted != opSeq || out.AdmissionClosed != admission ||
				out.NotRecorded != afterFreeze {
				t.Fatalf("outcome fields untruthful: %+v", out)
			}
			ring := (evSeq || admission) && !afterFreeze
			if out.RecordedInReport != ring {
				t.Fatalf("recordedInReport=%v want %v", out.RecordedInReport, ring)
			}
			inChain := !ring && !afterFreeze
			if out.InChain != inChain {
				t.Fatalf("inChain=%v want %v", out.InChain, inChain)
			}
			wantExit := 0
			switch {
			case degraded:
				wantExit = 3
			case evSeq:
				wantExit = 5
			case opSeq:
				wantExit = 4
			}
			if a.ExitCode() != wantExit {
				t.Fatalf("exit=%d want %d (never ack enum 6/7)", a.ExitCode(), wantExit)
			}
		})
	}
	// Named pairwise spot-checks from the design text.
	pairs := []struct {
		name     string
		mask     int
		wantAck  AckStatus
		wantExit int
	}{
		{"degraded+evSeq", 1 | 2, AckDegraded, 3},
		{"evSeq+opSeq", 2 | 4, AckEvidenceSequenceExhausted, 5},
		{"opSeq+postShutdown", 4 | 8, AckSequenceExhausted, 4},
		{"postShutdown+afterFreeze", 8 | 16, AckAppliedNotRecorded, 0},
	}
	for _, p := range pairs {
		// Re-derive from the unit precedence table as a cross-check
		// that the driven masks above encode the named pairs.
		o := RevocationOutcome{Applied: true,
			EvidenceDegraded: p.mask&1 != 0, EvidenceSeqExhausted: p.mask&2 != 0,
			OperatorSeqExhausted: p.mask&4 != 0, AdmissionClosed: p.mask&8 != 0,
			NotRecorded: p.mask&16 != 0}
		if o.Status() != p.wantAck {
			t.Fatalf("pair %s status=%v want %v", p.name, o.Status(), p.wantAck)
		}
	}
}

// T-F3: FailAudit diagnostic construction — Error() runs outside all
// locks (re-entrant DeliverAudit from inside Error() completes),
// FailAudit itself invokes no producer method, text truncated and
// sanitized, no error interface retained.
func TestTF3FailAuditDiagnosticReentrancy(t *testing.T) {
	a, rec := newTestAuthority(t)
	other := reserve(t, a)  // seq1, delivered re-entrantly from Error()
	target := reserve(t, a) // seq2, failed with the diagnostic
	re := &reentrantError{auth: a, ticket: other}
	diag := NewFailureDiagnostic(FailureInternal, re)
	if re.calls.Load() != 1 {
		t.Fatalf("Error() calls=%d want 1 (construction only)", re.calls.Load())
	}
	if re.innerErr != nil {
		t.Fatalf("re-entrant DeliverAudit inside Error() failed/deadlocked: %v", re.innerErr)
	}
	if err := a.FailAudit(target, diag); err != nil {
		t.Fatal(err)
	}
	if re.calls.Load() != 1 {
		t.Fatalf("FailAudit invoked Error() again: calls=%d", re.calls.Load())
	}
	if err := a.WaitAudit(other); err != nil {
		t.Fatal(err)
	}
	if err := a.WaitAudit(target); !errors.Is(err, ErrAuditFailed) {
		t.Fatalf("wait failed: %v", err)
	}
	assertChain(t, rec, 1)
	waitFor(t, "sealed+degraded", func() bool { return isSealed(a) && a.Degraded() })

	// Truncation + sanitization of stored text.
	long := &staticError{text: strings.Repeat("x", 1000) + "\x00\x1f\x7f\n"}
	d2 := NewFailureDiagnostic(FailureProducerPanic, long)
	if len(d2.Text()) > 256 {
		t.Fatalf("diagnostic text len=%d want <=256", len(d2.Text()))
	}
	if strings.ContainsAny(d2.Text(), "\x00\x1f\x7f\n") {
		t.Fatalf("diagnostic text not sanitized: %q", d2.Text())
	}
	if d2.Code() != FailureProducerPanic {
		t.Fatalf("code=%d want FailureProducerPanic", d2.Code())
	}
	if got := NewFailureDiagnostic(FailureInternal, nil).Text(); got != "" {
		t.Fatalf("nil error text=%q want empty", got)
	}
}

type reentrantError struct {
	auth     *Authority
	ticket   AuditTicket
	calls    atomic.Int64
	innerErr error
}

func (e *reentrantError) Error() string {
	e.calls.Add(1)
	// If construction held seqMu/boundary, this would deadlock; the
	// test completing proves Error() ran outside all locks.
	e.innerErr = e.auth.DeliverAudit(e.ticket, AuditEvent{Payload: []byte("reentrant")})
	return "reentrant producer failure"
}

type staticError struct{ text string }

func (e *staticError) Error() string { return e.text }

// T-F4: there is no producer-panic guard helper API in Commit 1 (only
// the FailureProducerPanic diagnostic code; the writer-side recorder
// panic guard is covered in hardening tests). Pin the caller-side
// contract: a recovered producer panic converts to FailAudit with a
// FailureProducerPanic diagnostic and no retained error interface.
func TestTF4ProducerPanicCallerContract(t *testing.T) {
	a, rec := newTestAuthority(t)
	ticket := reserve(t, a)
	func() {
		defer func() {
			r := recover()
			if r == nil {
				t.Fatal("setup: producer did not panic")
			}
			diag := NewFailureDiagnostic(FailureProducerPanic, fmt.Errorf("producer panic: %v", r))
			if diag.Code() != FailureProducerPanic {
				t.Fatalf("code=%d", diag.Code())
			}
			if err := a.FailAudit(ticket, diag); err != nil {
				t.Fatalf("FailAudit after producer panic: %v", err)
			}
		}()
		panic("payload construction exploded")
	}()
	if err := a.WaitAudit(ticket); !errors.Is(err, ErrAuditFailed) {
		t.Fatalf("wait: %v want ErrAuditFailed", err)
	}
	assertChain(t, rec)
	waitFor(t, "degraded", func() bool { return a.Degraded() })
}
