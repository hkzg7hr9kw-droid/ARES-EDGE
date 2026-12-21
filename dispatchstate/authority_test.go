package dispatchstate

import (
	"context"
	"errors"
	"math"
	"sync"
	"testing"
	"time"

	edgev1 "ares/proto/ares/edge/v1"
)

func testScope() *edgev1.SignedScope {
	return &edgev1.SignedScope{ScopeId: "scope-1", MaxRequestsPerSec: 100000,
		ExpiresAtUnix: time.Now().Add(time.Hour).Unix(), IssuerKeyId: "k", PolicyVersion: "1"}
}

func newTestAuthority(t *testing.T) (*Authority, *MemoryRecorder) {
	t.Helper()
	rec := NewMemoryRecorder()
	a, err := NewAuthority(Config{Recorder: rec}, testScope())
	if err != nil {
		t.Fatal(err)
	}
	return a, rec
}

func mint(t *testing.T, a *Authority) LeaseHandle {
	t.Helper()
	h, ticket, err := a.AdmitMint(MintRequest{ScopeID: "scope-1", Digest: [32]byte{1}, Deadline: time.Now().Add(time.Minute)})
	if err != nil {
		t.Fatalf("mint: %v", err)
	}
	if err := a.DeliverAndWait(ticket, []byte("mint")); err != nil {
		t.Fatalf("mint audit: %v", err)
	}
	return h
}

func TestRevokeFirstBlocksCommitAndMint(t *testing.T) {
	a, _ := newTestAuthority(t)
	h := mint(t, a)
	ticket, err := a.Revoke("scope-1")
	if err != nil {
		t.Fatal(err)
	}
	_ = a.DeliverAndWait(ticket, []byte("revoke"))
	if _, err := a.CommitLease(h, [32]byte{1}, NeverCancelled()); !errors.Is(err, ErrRevoked) {
		t.Fatalf("commit after revoke: %v", err)
	}
	if _, _, err := a.AdmitMint(MintRequest{ScopeID: "scope-1", Digest: [32]byte{1}, Deadline: time.Now().Add(time.Minute)}); !errors.Is(err, ErrRevoked) {
		t.Fatalf("mint after revoke: %v", err)
	}
}

func TestCommitFirstThenRevoke(t *testing.T) {
	a, rec := newTestAuthority(t)
	h := mint(t, a)
	ticket, err := a.CommitLease(h, [32]byte{1}, NeverCancelled())
	if err != nil {
		t.Fatal(err)
	}
	if err := a.DeliverAndWait(ticket, []byte("commit")); err != nil {
		t.Fatal(err)
	}
	rt, _ := a.Revoke("scope-1")
	_ = a.DeliverAndWait(rt, []byte("revoke"))
	if _, err := a.CommitLease(h, [32]byte{1}, NeverCancelled()); err == nil {
		t.Fatal("second commit succeeded")
	}
	// Audit order contiguous 1..N
	for i, r := range rec.Snapshot() {
		if r.Seq != uint64(i+1) {
			t.Fatalf("record %d seq=%d", i, r.Seq)
		}
	}
}

func TestTicketProvenance(t *testing.T) {
	a, _ := newTestAuthority(t)
	b, _ := newTestAuthority(t)
	h := mint(t, a)
	_ = h
	ticket, err := a.ReserveAuditEvent(EventDispatchOutcome)
	if err != nil {
		t.Fatal(err)
	}
	// fabricated: correct seq/kind/auth, unregistered slot
	fake := AuditTicket{auth: a, slot: &auditSlot{seq: ticket.seq, kind: ticket.kind, state: slotAppended}, seq: ticket.seq, kind: ticket.kind}
	if err := a.DeliverAudit(fake, AuditEvent{Payload: []byte("x")}); !errors.Is(err, ErrInvalidTicket) {
		t.Fatalf("fabricated: %v", err)
	}
	if err := b.DeliverAudit(ticket, AuditEvent{Payload: []byte("x")}); !errors.Is(err, ErrForeignTicket) {
		t.Fatalf("foreign: %v", err)
	}
	if err := a.DeliverAudit(ticket, AuditEvent{Payload: []byte("x")}); err != nil {
		t.Fatal(err)
	}
	if err := a.DeliverAudit(ticket, AuditEvent{Payload: []byte("y")}); !errors.Is(err, ErrTicketConsumed) {
		t.Fatalf("duplicate: %v", err)
	}
	if err := a.WaitAudit(ticket); err != nil {
		t.Fatal(err)
	}
	// duplicate after append/retirement still consumed, not invalid
	if err := a.FailAudit(ticket, FailureDiagnostic{}); !errors.Is(err, ErrTicketConsumed) {
		t.Fatalf("fail after append: %v", err)
	}
	if _, err := a.ReserveAuditEvent(EventRevoke); !errors.Is(err, ErrEventKindNotAllowed) {
		t.Fatalf("authority kind via reserve: %v", err)
	}
}

func TestCancellationFinalCheck(t *testing.T) {
	a, _ := newTestAuthority(t)
	h := mint(t, a)
	ctx, cancel := context.WithCancel(context.Background())
	c := CancellationFromContext(ctx)
	// cancel while seam-paused inside boundary
	entered := make(chan struct{})
	release := make(chan struct{})
	a.commitFinalCheckHook = func() { close(entered); <-release }
	errCh := make(chan error, 1)
	go func() { _, err := a.CommitLease(h, [32]byte{1}, c); errCh <- err }()
	<-entered
	cancel()
	<-ctx.Done()
	close(release)
	if err := <-errCh; !errors.Is(err, ErrCancelled) {
		t.Fatalf("cancel at final check: %v", err)
	}
	if info, _ := a.LeaseInfo(h); info.State != "active" {
		t.Fatalf("lease state=%s want active", info.State)
	}
	// zero cancellation fails closed
	if _, err := a.CommitLease(h, [32]byte{1}, Cancellation{}); !errors.Is(err, ErrNoCancelSignal) {
		t.Fatalf("zero cancellation: %v", err)
	}
	// background extraction invalid
	if CancellationFromContext(context.Background()).Valid() {
		t.Fatal("background extraction must be invalid")
	}
}

func TestMintAuditPending(t *testing.T) {
	a, _ := newTestAuthority(t)
	h, ticket, err := a.AdmitMint(MintRequest{ScopeID: "scope-1", Digest: [32]byte{1}, Deadline: time.Now().Add(time.Minute)})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.CommitLease(h, [32]byte{1}, NeverCancelled()); !errors.Is(err, ErrMintAuditPending) {
		t.Fatalf("commit before mint append: %v", err)
	}
	_ = a.DeliverAndWait(ticket, []byte("mint"))
	ct, err := a.CommitLease(h, [32]byte{1}, NeverCancelled())
	if err != nil {
		t.Fatal(err)
	}
	_ = a.DeliverAndWait(ct, []byte("commit"))
}

func TestCapEmergencySafety(t *testing.T) {
	rec := NewMemoryRecorder()
	a, err := NewAuthority(Config{Recorder: rec, OutstandingCap: 1}, testScope())
	if err != nil {
		t.Fatal(err)
	}
	// fill cap with undelivered reservation
	if _, err := a.ReserveAuditEvent(EventDispatchOutcome); err != nil {
		t.Fatal(err)
	}
	// non-safety mint denied pre-mutation + degraded latch
	if _, _, err := a.AdmitMint(MintRequest{ScopeID: "scope-1", Digest: [32]byte{1}, Deadline: time.Now().Add(time.Minute)}); !errors.Is(err, ErrAuditSaturated) {
		t.Fatalf("mint at cap: %v", err)
	}
	if !a.Degraded() {
		t.Fatal("cap denial must latch degraded")
	}
	// safety revoke still applies
	if _, err := a.Revoke("scope-1"); err != nil {
		t.Fatalf("revoke at cap: %v", err)
	}
	if !a.Revoked("scope-1") {
		t.Fatal("revoke did not apply")
	}
}

func TestOperatorExhaustionSentinel(t *testing.T) {
	a, _ := newTestAuthority(t)
	a.boundary.Lock()
	a.seqHighWater = math.MaxUint64
	a.boundary.Unlock()
	out, _, err := a.AcceptRevocation("scope-1", "key-a", math.MaxUint64, "nonce-1", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if out.Status() != AckSequenceExhausted || !out.InChain || out.EvidenceDegraded {
		t.Fatalf("outcome=%+v status=%v", out, out.Status())
	}
	if a.ExitCode() != 4 {
		t.Fatalf("exit=%d want 4", a.ExitCode())
	}
	// exact replay rejected; cross-key same nonce distinct (G1-V8-02)
	if _, _, err := a.AcceptRevocation("scope-1", "key-a", math.MaxUint64, "nonce-1", time.Hour); !errors.Is(err, ErrNonceReplay) {
		t.Fatalf("replay: %v", err)
	}
	if _, _, err := a.AcceptRevocation("scope-1", "key-b", math.MaxUint64, "nonce-1", time.Hour); err != nil {
		t.Fatalf("cross-key same nonce: %v", err)
	}
	// stale rejected
	if _, _, err := a.AcceptRevocation("scope-1", "key-a", math.MaxUint64-1, "nonce-2", time.Hour); !errors.Is(err, ErrStaleSequence) {
		t.Fatalf("stale: %v", err)
	}
}

func TestAckPrecedenceAll32(t *testing.T) {
	for mask := 0; mask < 32; mask++ {
		o := RevocationOutcome{Applied: true,
			NotRecorded: mask&1 != 0, EvidenceDegraded: mask&2 != 0,
			EvidenceSeqExhausted: mask&4 != 0, OperatorSeqExhausted: mask&8 != 0,
			AdmissionClosed: mask&16 != 0}
		want := AckAccepted
		switch {
		case o.NotRecorded:
			want = AckAppliedNotRecorded
		case o.EvidenceDegraded:
			want = AckDegraded
		case o.EvidenceSeqExhausted:
			want = AckEvidenceSequenceExhausted
		case o.OperatorSeqExhausted:
			want = AckSequenceExhausted
		case o.AdmissionClosed:
			want = AckAppliedPostShutdown
		}
		if o.Status() != want {
			t.Fatalf("mask %d status=%v want %v", mask, o.Status(), want)
		}
	}
}

func TestFreezeBarrierTF10TF11(t *testing.T) {
	// T-F10: register after finalizing begins, complete before freeze => recorded
	a, _ := newTestAuthority(t)
	if _, err := a.BeginShutdown(); err != nil {
		t.Fatal(err)
	}
	reg := a.RegisterAdminHandler()
	repCh := make(chan TerminationReport, 1)
	go func() { repCh <- a.FinalizeTerminationReport(2 * time.Second) }()
	time.Sleep(20 * time.Millisecond) // finalizer in bounded wait
	out, _, err := a.AcceptRevocation("scope-1", "key-a", 1, "n1", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if out.NotRecorded || !out.RecordedInReport {
		t.Fatalf("T-F10 outcome=%+v want recorded", out)
	}
	reg.Done()
	rep := <-repCh
	if len(rep.Ring) == 0 {
		t.Fatal("T-F10 ring entry missing from frozen report")
	}
	// T-F11: after freeze => applied not recorded
	out, _, err = a.AcceptRevocation("scope-1", "key-a", 2, "n2", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if out.Status() != AckAppliedNotRecorded || !out.Applied {
		t.Fatalf("T-F11 outcome=%+v", out)
	}
	if _, err := a.Revoke("scope-1"); !errors.Is(err, ErrAppliedNotRecorded) {
		t.Fatalf("post-freeze revoke: %v", err)
	}
}

func TestBeginShutdownFrozenCounters(t *testing.T) {
	a, _ := newTestAuthority(t)
	a.countRateDenial()
	ticket, err := a.BeginShutdown()
	if err != nil {
		t.Fatal(err)
	}
	if !ticket.Valid() {
		t.Fatal("summary ticket expected")
	}
	a.countRateDenial() // post-snapshot
	snap, ok := a.ShutdownSummary()
	if !ok || snap.RateDenials != 1 {
		t.Fatalf("summary=%+v ok=%v", snap, ok)
	}
	_ = a.DeliverAndWait(ticket, []byte("summary"))
	if _, _, err := a.AdmitMint(MintRequest{ScopeID: "scope-1", Digest: [32]byte{1}, Deadline: time.Now().Add(time.Minute)}); !errors.Is(err, ErrAdmissionClosed) {
		t.Fatalf("mint after shutdown: %v", err)
	}
	// safety still applies
	out, _, err := a.AcceptRevocation("scope-1", "k", 1, "n", time.Hour)
	if err != nil || out.Status() != AckAppliedPostShutdown {
		t.Fatalf("post-shutdown revocation out=%+v err=%v", out, err)
	}
}

func TestConcurrentHammer(t *testing.T) {
	a, rec := newTestAuthority(t)
	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			h, ticket, err := a.AdmitMint(MintRequest{ScopeID: "scope-1", Digest: [32]byte{1}, Deadline: time.Now().Add(time.Minute)})
			if err != nil {
				_ = a.DeliverAndWait(ticket, []byte("mint-denied"))
				return
			}
			if err := a.DeliverAndWait(ticket, []byte("mint")); err != nil {
				return
			}
			ct, err := a.CommitLease(h, [32]byte{1}, NeverCancelled())
			_ = a.DeliverAndWait(ct, []byte("commit"))
			_ = err
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		ticket, _ := a.Revoke("scope-1")
		_ = a.DeliverAndWait(ticket, []byte("revoke"))
	}()
	wg.Wait()
	if err := a.Drain(5 * time.Second); err != nil {
		t.Fatal(err)
	}
	for i, r := range rec.Snapshot() {
		if r.Seq != uint64(i+1) {
			t.Fatalf("contiguity record %d seq %d", i, r.Seq)
		}
	}
}
