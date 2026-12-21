package dispatchstate

// T-C cap exhaustion + T-D LinearSeq exhaustion (design v8 §4,
// §6.2.5/§6.2.7).

import (
	"errors"
	"math"
	"strings"
	"testing"
	"time"
)

// T-C: mint denied pre-mutation at cap, no lease registered; commit
// denied pre-mutation, lease Active, degraded latch then denies all.
func TestTCMintCommitAtCap(t *testing.T) {
	a, rec := newAuthCfg(t, Config{OutstandingCap: 2})
	h := mint(t, a) // seq1 appended, outstanding 0
	f1 := reserve(t, a)
	f2 := reserve(t, a) // outstanding 2 = cap

	if _, _, err := a.AdmitMint(mintReq()); !errors.Is(err, ErrAuditSaturated) {
		t.Fatalf("mint at cap: %v want ErrAuditSaturated", err)
	}
	a.boundary.Lock()
	leases := len(a.leases)
	a.boundary.Unlock()
	if leases != 1 {
		t.Fatalf("leases=%d want 1 (mint denial pre-mutation)", leases)
	}
	if !a.Degraded() {
		t.Fatal("cap denial must latch degraded in same boundary section")
	}
	// Commit now denies (degraded linearized first), lease Active.
	ct, err := a.CommitLease(h, [32]byte{1}, NeverCancelled())
	if err == nil {
		t.Fatal("commit at cap/degraded succeeded")
	}
	if got := leaseState(t, a, h); got != "active" {
		t.Fatalf("lease=%s want active (pre-mutation denial)", got)
	}
	_ = ct // zero ticket at cap: denial reservation impossible
	// Drain the fillers; degraded is absorbing, mint/commit still deny
	// with auditable denial tickets now that reservation is possible.
	mustDeliver(t, a, f1, "f1")
	mustDeliver(t, a, f2, "f2")
	_, dt, err := a.AdmitMint(mintReq())
	if !errors.Is(err, ErrDegraded) {
		t.Fatalf("mint after cap drain: %v want ErrDegraded", err)
	}
	mustDeliver(t, a, dt, "mint-denied")
	ct, err = a.CommitLease(h, [32]byte{1}, NeverCancelled())
	if !errors.Is(err, ErrDegraded) {
		t.Fatalf("commit after cap drain: %v want ErrDegraded", err)
	}
	mustDeliver(t, a, ct, "commit-denied")
	if got := leaseState(t, a, h); got != "active" {
		t.Fatalf("lease=%s want active", got)
	}
	assertChain(t, rec, 1, 2, 3, 4, 5)
	if a.ExitCode() != 3 {
		t.Fatalf("exit=%d want 3", a.ExitCode())
	}
}

// T-C: commit itself hits the cap (no prior degraded latch).
func TestTCCommitHitsCapDirectly(t *testing.T) {
	a, _ := newAuthCfg(t, Config{OutstandingCap: 1})
	h := mint(t, a)
	filler := reserve(t, a) // outstanding 1 = cap
	if a.Degraded() {
		t.Fatal("setup: degraded latched early")
	}
	ct, err := a.CommitLease(h, [32]byte{1}, NeverCancelled())
	if !errors.Is(err, ErrAuditSaturated) {
		t.Fatalf("commit at cap: %v want ErrAuditSaturated", err)
	}
	if ct.Valid() {
		t.Fatal("cap denial must return zero ticket")
	}
	if got := leaseState(t, a, h); got != "active" {
		t.Fatalf("lease=%s want active", got)
	}
	if !a.Degraded() {
		t.Fatal("commit cap denial must latch degraded")
	}
	mustDeliver(t, a, filler, "filler")
}

// T-C: revocation and kill at cap apply via emergency slot; report
// identifies seq/kind/reason; chain is the contiguous prefix ending
// before the emergency sequence; nothing appends past it.
func TestTCSafetyAtCapEmergencySlotAndReport(t *testing.T) {
	for _, tc := range []struct {
		name string
		op   func(a *Authority) (AuditTicket, error)
		kind EventKind
	}{
		{"revoke", func(a *Authority) (AuditTicket, error) { return a.Revoke("scope-1") }, EventRevoke},
		{"kill", func(a *Authority) (AuditTicket, error) { return a.Kill("cap kill") }, EventKillReceived},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, rec := newAuthCfg(t, Config{OutstandingCap: 1})
			mustDeliver(t, a, reserve(t, a), "one") // seq1 appended
			filler := reserve(t, a)                 // seq2 outstanding = cap
			ticket, err := tc.op(a)
			if err != nil {
				t.Fatalf("safety at cap: %v", err)
			}
			if !ticket.Valid() || ticket.Kind() != tc.kind {
				t.Fatalf("emergency ticket valid=%v kind=%d want kind %d", ticket.Valid(), ticket.Kind(), tc.kind)
			}
			if err := a.WaitAudit(ticket); !errors.Is(err, ErrAuditSaturated) {
				t.Fatalf("wait emergency: %v want ErrAuditSaturated", err)
			}
			if !a.Revoked("scope-1") || !a.Degraded() {
				t.Fatal("safety state / degraded latch missing")
			}
			// Filler appends; writer then seals at the emergency slot.
			mustDeliver(t, a, filler, "filler")
			waitFor(t, "sealed at emergency slot", func() bool { return isSealed(a) })
			assertChain(t, rec, 1, 2) // prefix ends before emergency seq3
			// Nothing appends past the seal.
			if _, err := a.ReserveAuditEvent(EventDispatchOutcome); !errors.Is(err, ErrWriterSealed) {
				t.Fatalf("reserve past seal: %v", err)
			}
			assertChain(t, rec, 1, 2)
			rep := a.FinalizeTerminationReport(time.Second)
			if rep.EmergencySeq != ticket.Seq() {
				t.Fatalf("report emergencySeq=%d want %d", rep.EmergencySeq, ticket.Seq())
			}
			if !strings.Contains(rep.DegradedWhy, "cap") {
				t.Fatalf("report degradedWhy=%q want capacity reason", rep.DegradedWhy)
			}
			found := false
			for _, u := range rep.Unresolved {
				if u.Seq == ticket.Seq() && u.Kind == tc.kind && u.State == "failed-capacity" {
					found = true
				}
			}
			if !found {
				t.Fatalf("report unresolved=%+v want emergency seq/kind/state", rep.Unresolved)
			}
			if rep.ExitCode != 3 || rep.SealCause != "emergency-cap" {
				t.Fatalf("report exit=%d seal=%s want 3/emergency-cap", rep.ExitCode, rep.SealCause)
			}
		})
	}
}

// T-C: KillLease at cap applies via emergency slot.
func TestTCKillLeaseAtCap(t *testing.T) {
	a, _ := newAuthCfg(t, Config{OutstandingCap: 1})
	h := mint(t, a)
	filler := reserve(t, a)
	kt, err := a.KillLease(h, "cap kill-lease")
	if err != nil || !kt.Valid() {
		t.Fatalf("kill-lease at cap: valid=%v err=%v", kt.Valid(), err)
	}
	if got := leaseState(t, a, h); got != "killed" {
		t.Fatalf("lease=%s want killed", got)
	}
	mustDeliver(t, a, filler, "filler")
	waitFor(t, "sealed", func() bool { return isSealed(a) })
}

// T-C commit-first variant: commit holding the boundary completes;
// saturation latch linearized after it denies the next operation.
func TestTCCommitFirstThenSaturation(t *testing.T) {
	a, rec := newAuthCfg(t, Config{OutstandingCap: 2})
	h := mint(t, a)         // seq1
	filler := reserve(t, a) // seq2 outstanding1
	entered, release := seamPause(a)
	resCh := commitAsync(a, h, NeverCancelled())
	<-entered // commit holds boundary at final check
	reserveCh := make(chan error, 1)
	go func() {
		_, err := a.ReserveAuditEvent(EventDispatchOutcome)
		reserveCh <- err
	}()
	close(release)
	r := awaitCommit(t, resCh)
	if r.err != nil {
		t.Fatalf("commit-first: %v", r.err)
	}
	// Commit reserved seq3 (outstanding: filler+commit=2=cap), so the
	// queued reservation saturates and latches degraded.
	if err := <-reserveCh; !errors.Is(err, ErrAuditSaturated) {
		t.Fatalf("queued reserve: %v want ErrAuditSaturated", err)
	}
	if !a.Degraded() {
		t.Fatal("saturation latch missing")
	}
	mustDeliver(t, a, filler, "filler")
	mustDeliver(t, a, r.ticket, "commit")
	assertChain(t, rec, 1, 2, 3)
	if got := leaseState(t, a, h); got != "consumed" {
		t.Fatalf("lease=%s want consumed", got)
	}
	if _, _, err := a.AdmitMint(mintReq()); err == nil {
		t.Fatal("mint after saturation succeeded")
	}
}

// T-D: seed linearSeq=nextExpected-1=MaxUint64-1; MaxUint64 appends;
// next non-safety denied ErrEvidenceSeqExhausted, no wrap; mint/commit
// fail closed; safety applies + report marker; exit 5 alone, 3 combined.
func TestTDLinearSeqExhaustion(t *testing.T) {
	a, rec := newTestAuthority(t)
	h := mint(t, a) // seq1, lease for commit check
	a.boundary.Lock()
	a.linearSeq = math.MaxUint64 - 1
	a.boundary.Unlock()
	a.seq.mu.Lock()
	a.seq.nextExpected = math.MaxUint64
	a.seq.lastAppended = math.MaxUint64 - 1
	a.seq.mu.Unlock()

	last := reserve(t, a)
	if last.Seq() != math.MaxUint64 {
		t.Fatalf("reserved seq=%d want MaxUint64", last.Seq())
	}
	mustDeliver(t, a, last, "last")
	if got := nextExpected(a); got != math.MaxUint64 {
		t.Fatalf("nextExpected=%d want MaxUint64 (no wraparound)", got)
	}
	if _, err := a.ReserveAuditEvent(EventDispatchOutcome); !errors.Is(err, ErrEvidenceSeqExhausted) {
		t.Fatalf("reserve past Max: %v want ErrEvidenceSeqExhausted", err)
	}
	if !a.EvidenceSeqExhausted() || a.Degraded() {
		t.Fatalf("latches evSeq=%v degraded=%v want true/false", a.EvidenceSeqExhausted(), a.Degraded())
	}
	if a.ExitCode() != 5 {
		t.Fatalf("exit=%d want 5 (distinct from operator 4 / degraded 3)", a.ExitCode())
	}
	// No zero/reused sequence was allocated.
	a.boundary.Lock()
	linear := a.linearSeq
	a.boundary.Unlock()
	if linear != math.MaxUint64 {
		t.Fatalf("linearSeq=%d want MaxUint64", linear)
	}
	// Mint/commit fail closed.
	if _, ticket, err := a.AdmitMint(mintReq()); !errors.Is(err, ErrEvidenceSeqExhausted) || ticket.Valid() {
		t.Fatalf("mint exhausted: err=%v ticketValid=%v", err, ticket.Valid())
	}
	if _, err := a.CommitLease(h, [32]byte{1}, NeverCancelled()); !errors.Is(err, ErrEvidenceSeqExhausted) {
		t.Fatalf("commit exhausted: %v", err)
	}
	if got := leaseState(t, a, h); got != "active" {
		t.Fatalf("lease=%s want active", got)
	}
	// Safety still applies, recorded in ring with exhausted marker.
	rt, err := a.Revoke("scope-1")
	if err != nil || rt.Valid() {
		t.Fatalf("revoke exhausted: valid=%v err=%v want zero-ticket ring", rt.Valid(), err)
	}
	if !a.Revoked("scope-1") {
		t.Fatal("revoke did not apply")
	}
	// Authenticated revocation ack is EVIDENCE_SEQUENCE_EXHAUSTED.
	out, _, err := a.AcceptRevocation("scope-1", "key-a", 1, "n1", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if out.Status() != AckEvidenceSequenceExhausted || !out.RecordedInReport || out.InChain || out.EvidenceDegraded {
		t.Fatalf("outcome=%+v status=%v", out, out.Status())
	}
	// Chain is the contiguous prefix through MaxUint64.
	seqs := chainSeqs(rec)
	if len(seqs) != 2 || seqs[0] != 1 || seqs[1] != math.MaxUint64 {
		t.Fatalf("chain=%v want [1 MaxUint64]", seqs)
	}
	rep := a.FinalizeTerminationReport(time.Second)
	if rep.ExitCode != 5 || !rep.EvidenceSeqExhausted || rep.Degraded {
		t.Fatalf("report exit=%d evSeq=%v degraded=%v", rep.ExitCode, rep.EvidenceSeqExhausted, rep.Degraded)
	}
	marker := false
	for _, e := range rep.Ring {
		if strings.Contains(e.Reference, "sequence: exhausted") {
			marker = true
		}
	}
	if !marker {
		t.Fatalf("ring=%+v want exhausted-sequence marker", rep.Ring)
	}
	if rep.ExhaustionDenials == 0 {
		t.Fatal("exhaustion denials not counted in report")
	}
}

// T-D combined: degraded + evidence exhaustion exits 3, both reported.
func TestTDCombinedDegradedAndEvidenceExhaustion(t *testing.T) {
	a, _ := newTestAuthority(t)
	a.boundary.Lock()
	a.linearSeq = math.MaxUint64
	a.boundary.Unlock()
	if _, err := a.ReserveAuditEvent(EventDispatchOutcome); !errors.Is(err, ErrEvidenceSeqExhausted) {
		t.Fatalf("reserve: %v", err)
	}
	if a.ExitCode() != 5 {
		t.Fatalf("exit=%d want 5 before degradation", a.ExitCode())
	}
	a.MarkDegraded("combined test")
	if a.ExitCode() != 3 {
		t.Fatalf("exit=%d want 3 (3 > 5)", a.ExitCode())
	}
	out, _, err := a.AcceptRevocation("scope-1", "k", 1, "n", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if out.Status() != AckDegraded || !out.EvidenceDegraded || !out.EvidenceSeqExhausted {
		t.Fatalf("outcome=%+v status=%v want DEGRADED with both latches", out, out.Status())
	}
	rep := a.FinalizeTerminationReport(time.Second)
	if rep.ExitCode != 3 || !rep.Degraded || !rep.EvidenceSeqExhausted {
		t.Fatalf("report exit=%d degraded=%v evSeq=%v", rep.ExitCode, rep.Degraded, rep.EvidenceSeqExhausted)
	}
}

// T-D safety variant: the MaxUint64 slot itself is a safety mutation.
func TestTDSafetyReservesMaxSeq(t *testing.T) {
	a, rec := newTestAuthority(t)
	a.boundary.Lock()
	a.linearSeq = math.MaxUint64 - 1
	a.boundary.Unlock()
	a.seq.mu.Lock()
	a.seq.nextExpected = math.MaxUint64
	a.seq.mu.Unlock()
	rt, err := a.Revoke("scope-1")
	if err != nil || rt.Seq() != math.MaxUint64 {
		t.Fatalf("revoke seq=%d err=%v want MaxUint64 ticket", rt.Seq(), err)
	}
	mustDeliver(t, a, rt, "revoke")
	kt, err := a.Kill("after exhaustion")
	if err != nil || kt.Valid() {
		t.Fatalf("kill after exhaustion: valid=%v err=%v want ring", kt.Valid(), err)
	}
	if !a.KillReceived() || a.ExitCode() != 5 || a.Degraded() {
		t.Fatalf("kill=%v exit=%d degraded=%v", a.KillReceived(), a.ExitCode(), a.Degraded())
	}
	assertChain(t, rec, math.MaxUint64)
}
