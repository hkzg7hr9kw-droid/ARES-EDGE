package dispatchstate

// T-E shutdown summary + T-F1/F2/F6/F7/F8/F9/F10/F11/F12/F13
// terminal-state matrix (design v8 §4, §6.2.8, §6.4.1 snapshot
// freeze as sole reporting barrier).

import (
	"errors"
	"fmt"
	"math"
	"reflect"
	"strings"
	"testing"
	"time"
)

// T-E: rate denials recorded; summary reserved before drain, appends
// as final event in correct sequence; clean drain exits 0.
func TestTESummaryFinalEventCleanDrain(t *testing.T) {
	a, rec := newAuthCfg(t, Config{RateLimit: 1, RateWindow: time.Hour})
	h := mint(t, a) // seq1
	if _, _, err := a.AdmitMint(mintReq()); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("second mint: %v want ErrRateLimited", err)
	}
	summaryTicket, err := a.BeginShutdown()
	if err != nil {
		t.Fatal(err)
	}
	if !summaryTicket.Valid() || summaryTicket.Kind() != EventShutdownSummary || summaryTicket.Seq() != 2 {
		t.Fatalf("summary ticket seq=%d kind=%d want 2/shutdown-summary", summaryTicket.Seq(), summaryTicket.Kind())
	}
	snap, ok := a.ShutdownSummary()
	if !ok || snap.RateDenials != 1 {
		t.Fatalf("snapshot=%+v ok=%v want rateDenials=1", snap, ok)
	}
	mustDeliver(t, a, summaryTicket, "summary rate=1")
	if err := a.Drain(2 * time.Second); err != nil {
		t.Fatalf("clean drain: %v", err)
	}
	assertChain(t, rec, 1, 2)
	records := rec.Snapshot()
	if records[1].Kind != EventShutdownSummary {
		t.Fatal("summary is not the final chain event")
	}
	rep := a.FinalizeTerminationReport(time.Second)
	if rep.ExitCode != 0 || len(rep.Unresolved) != 0 || !rep.AdmissionClosed {
		t.Fatalf("report exit=%d unresolved=%v admissionClosed=%v", rep.ExitCode, rep.Unresolved, rep.AdmissionClosed)
	}
	_ = h
	// Second BeginShutdown is refused; summary reserved exactly once.
	if _, err := a.BeginShutdown(); !errors.Is(err, ErrAdmissionClosed) {
		t.Fatalf("second BeginShutdown: %v", err)
	}
}

// T-E/T-F9: after BeginShutdown every non-safety op denies
// ErrAdmissionClosed with zero ticket and no state change; safety ops
// apply with ring disposition. The two populations never share an
// error or ack.
func TestTEF9AdmissionClosureScope(t *testing.T) {
	a, _ := newTestAuthority(t)
	h := mint(t, a)
	genBefore := a.Generation()
	if _, err := a.BeginShutdown(); err != nil {
		t.Fatal(err)
	}
	if _, ticket, err := a.AdmitMint(mintReq()); !errors.Is(err, ErrAdmissionClosed) || ticket.Valid() {
		t.Fatalf("mint: err=%v ticketValid=%v", err, ticket.Valid())
	}
	if ticket, err := a.CommitLease(h, [32]byte{1}, NeverCancelled()); !errors.Is(err, ErrAdmissionClosed) || ticket.Valid() {
		t.Fatalf("commit: err=%v ticketValid=%v", err, ticket.Valid())
	}
	rotated := testScope()
	rotated.PolicyVersion = "2"
	if ticket, err := a.Rotate(rotated); !errors.Is(err, ErrAdmissionClosed) || ticket.Valid() {
		t.Fatalf("rotate: err=%v ticketValid=%v", err, ticket.Valid())
	}
	if ticket, err := a.SetGeneration(genBefore + 1); !errors.Is(err, ErrAdmissionClosed) || ticket.Valid() {
		t.Fatalf("generation: err=%v ticketValid=%v", err, ticket.Valid())
	}
	if ticket, err := a.ReleaseLease(h); !errors.Is(err, ErrAdmissionClosed) || ticket.Valid() {
		t.Fatalf("release: err=%v ticketValid=%v", err, ticket.Valid())
	}
	if ticket, err := a.ReserveAuditEvent(EventDispatchOutcome); !errors.Is(err, ErrAdmissionClosed) || ticket.Valid() {
		t.Fatalf("reserve: err=%v ticketValid=%v", err, ticket.Valid())
	}
	// No state changed.
	if a.Generation() != genBefore || a.Scope().GetPolicyVersion() != "1" {
		t.Fatal("admission-closed denial mutated scope/generation")
	}
	if got := leaseState(t, a, h); got != "active" {
		t.Fatalf("lease=%s want active", got)
	}
	// Safety population applies, zero ticket, nil error (ring).
	kt, err := a.KillLease(h, "shutdown kill")
	if err != nil || kt.Valid() {
		t.Fatalf("kill-lease after shutdown: valid=%v err=%v want ring success", kt.Valid(), err)
	}
	if got := leaseState(t, a, h); got != "killed" {
		t.Fatalf("lease=%s want killed", got)
	}
	rt, err := a.Revoke("scope-1")
	if err != nil || rt.Valid() || !a.Revoked("scope-1") {
		t.Fatalf("revoke after shutdown: valid=%v err=%v revoked=%v", rt.Valid(), err, a.Revoked("scope-1"))
	}
	killTicket, err := a.Kill("shutdown kill-all")
	if err != nil || killTicket.Valid() || !a.KillReceived() {
		t.Fatalf("kill after shutdown: valid=%v err=%v", killTicket.Valid(), err)
	}
	out, _, err := a.AcceptRevocation("scope-1", "k", 1, "n", time.Hour)
	if err != nil || out.Status() != AckAppliedPostShutdown || !out.RecordedInReport {
		t.Fatalf("accept after shutdown: out=%+v err=%v", out, err)
	}
	rep := a.FinalizeTerminationReport(time.Second)
	if len(rep.Ring) != 4 {
		t.Fatalf("ring=%+v want 4 safety entries", rep.Ring)
	}
	wantOps := []string{"lease-kill", "revoke", "kill", "accept-revocation"}
	for i, op := range wantOps {
		if rep.Ring[i].Operation != op {
			t.Fatalf("ring[%d]=%s want %s (invocation order)", i, rep.Ring[i].Operation, op)
		}
	}
	if rep.ExitCode != 0 {
		t.Fatalf("exit=%d want 0 (clean shutdown safety is not degradation)", rep.ExitCode)
	}
}

// T-E: summary reservation failure paths (cap full / sequence
// exhausted / sealed at shutdown) — chain not claimed complete.
func TestTESummaryReservationFailure(t *testing.T) {
	// Cap full.
	a, _ := newAuthCfg(t, Config{OutstandingCap: 1, RateLimit: 1, RateWindow: time.Hour})
	mint(t, a)
	if _, _, err := a.AdmitMint(mintReq()); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("rate denial setup: %v", err)
	}
	filler := reserve(t, a) // cap full
	if _, err := a.BeginShutdown(); !errors.Is(err, ErrAuditSaturated) {
		t.Fatalf("BeginShutdown at cap: %v want ErrAuditSaturated", err)
	}
	if !a.AdmissionClosed() || !a.Degraded() || a.ExitCode() != 3 {
		t.Fatalf("admission=%v degraded=%v exit=%d", a.AdmissionClosed(), a.Degraded(), a.ExitCode())
	}
	if snap, ok := a.ShutdownSummary(); !ok || snap.RateDenials != 1 {
		t.Fatalf("frozen snapshot lost on summary failure: %+v ok=%v", snap, ok)
	}
	mustDeliver(t, a, filler, "filler")

	// Evidence sequence exhausted at shutdown.
	b, _ := newTestAuthority(t)
	b.countRateDenial()
	b.boundary.Lock()
	b.linearSeq = math.MaxUint64
	b.boundary.Unlock()
	if _, err := b.BeginShutdown(); !errors.Is(err, ErrEvidenceSeqExhausted) {
		t.Fatalf("BeginShutdown exhausted: %v want ErrEvidenceSeqExhausted", err)
	}
	if !b.EvidenceSeqExhausted() || b.Degraded() || b.ExitCode() != 5 {
		t.Fatalf("evSeq=%v degraded=%v exit=%d want true/false/5", b.EvidenceSeqExhausted(), b.Degraded(), b.ExitCode())
	}

	// Sealed writer at shutdown.
	c, _ := sealByRecorderFailure(t)
	c.countRateDenial() // post-seal counter so a summary is owed
	if _, err := c.BeginShutdown(); !errors.Is(err, ErrWriterSealed) {
		t.Fatalf("BeginShutdown sealed: %v want ErrWriterSealed", err)
	}
	if c.ExitCode() != 3 {
		t.Fatalf("exit=%d want 3", c.ExitCode())
	}
}

// T-E: unresolved drain exits 3 with report; frozen payload unchanged
// by post-snapshot activity (see also T-A9).
func TestTEUnresolvedDrainExits3(t *testing.T) {
	a, _ := newTestAuthority(t)
	pending := reserve(t, a)
	if _, err := a.BeginShutdown(); err != nil {
		t.Fatal(err)
	}
	if err := a.Drain(60 * time.Millisecond); !errors.Is(err, ErrAuditWaitTimeout) {
		t.Fatalf("drain unresolved: %v want ErrAuditWaitTimeout", err)
	}
	if !a.Degraded() || a.ExitCode() != 3 {
		t.Fatalf("degraded=%v exit=%d want true/3", a.Degraded(), a.ExitCode())
	}
	rep := a.FinalizeTerminationReport(time.Second)
	if rep.ExitCode != 3 || len(rep.Unresolved) != 1 || rep.Unresolved[0].Seq != pending.Seq() {
		t.Fatalf("report exit=%d unresolved=%+v", rep.ExitCode, rep.Unresolved)
	}
	// Late delivery after drain-seal is rejected.
	if err := a.DeliverAudit(pending, AuditEvent{Payload: []byte("late")}); !errors.Is(err, ErrWriterSealed) {
		t.Fatalf("late deliver: %v want ErrWriterSealed", err)
	}
}

// T-F1: post-seal safety mutations (recorder-failure seal) apply,
// ring-recorded in invocation order referencing the seal point,
// DEGRADED ack, mint/commit deny, exit stays 3, no append past seal.
func TestTF1PostSealSafetyMutations(t *testing.T) {
	mem := NewMemoryRecorder()
	a := newAuthScope(t, Config{Recorder: &failRecorder{mem: mem, failFrom: 3}}, testScope())
	h := mint(t, a)                       // seq1
	mustDeliver(t, a, reserve(t, a), "x") // seq2
	bad := reserve(t, a)                  // seq3 append fails, seals
	if err := a.DeliverAudit(bad, AuditEvent{Payload: []byte("bad")}); err != nil {
		t.Fatal(err)
	}
	_ = a.WaitAudit(bad)
	waitFor(t, "sealed+degraded", func() bool { return isSealed(a) && a.Degraded() })

	rt, err := a.Revoke("scope-1")
	if err != nil || rt.Valid() || !a.Revoked("scope-1") {
		t.Fatalf("revoke post-seal: valid=%v err=%v", rt.Valid(), err)
	}
	kt, err := a.Kill("post-seal kill")
	if err != nil || kt.Valid() || !a.KillReceived() {
		t.Fatalf("kill post-seal: valid=%v err=%v", kt.Valid(), err)
	}
	lt, err := a.KillLease(h, "post-seal lease kill")
	if err != nil || lt.Valid() {
		t.Fatalf("kill-lease post-seal: valid=%v err=%v", lt.Valid(), err)
	}
	if got := leaseState(t, a, h); got != "killed" {
		t.Fatalf("lease=%s want killed", got)
	}
	out, _, err := a.AcceptRevocation("scope-1", "k", 1, "n", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if out.Status() != AckDegraded || !out.Applied || out.InChain || !out.RecordedInReport || !out.EvidenceDegraded {
		t.Fatalf("outcome=%+v status=%v want DEGRADED recorded not in-chain", out, out.Status())
	}
	if _, _, err := a.AdmitMint(mintReq()); err == nil {
		t.Fatal("mint post-seal succeeded")
	}
	h2 := LeaseHandle{id: 999, instance: a.instance}
	if _, err := a.CommitLease(h2, [32]byte{1}, NeverCancelled()); err == nil {
		t.Fatal("commit post-seal succeeded")
	}
	assertChain(t, mem, 1, 2) // no append past seal
	if a.ExitCode() != 3 {
		t.Fatalf("exit=%d want 3", a.ExitCode())
	}
	rep := a.FinalizeTerminationReport(time.Second)
	wantOps := []string{"revoke", "kill", "lease-kill", "accept-revocation"}
	if len(rep.Ring) != len(wantOps) {
		t.Fatalf("ring=%+v want %d entries", rep.Ring, len(wantOps))
	}
	for i, op := range wantOps {
		if rep.Ring[i].Operation != op {
			t.Fatalf("ring[%d]=%s want %s", i, rep.Ring[i].Operation, op)
		}
		if !strings.Contains(rep.Ring[i].Reference, "seal=recorder-failure") ||
			!strings.Contains(rep.Ring[i].Reference, "lastAppended=2") {
			t.Fatalf("ring[%d] reference=%q want seal point reference", i, rep.Ring[i].Reference)
		}
	}
}

// T-F2: clean-shutdown revocation linearized before freeze, plus
// during-drain variant and rejected-command variants.
func TestTF2CleanShutdownRevocation(t *testing.T) {
	// Main: BeginShutdown + summary + clean drain, then revocation.
	a, rec := newTestAuthority(t)
	_ = a.DeliverAudit(AuditTicket{}, AuditEvent{Payload: []byte("x")}) // misuse -> summary owed
	summaryTicket, err := a.BeginShutdown()
	if err != nil {
		t.Fatal(err)
	}
	mustDeliver(t, a, summaryTicket, "summary")
	if err := a.Drain(2 * time.Second); err != nil {
		t.Fatal(err)
	}
	out, ticket, err := a.AcceptRevocation("scope-1", "k", 1, "n1", time.Hour)
	if err != nil {
		t.Fatalf("post-shutdown revocation refused: %v (must not be ErrAdmissionClosed)", err)
	}
	if out.Status() != AckAppliedPostShutdown || !out.Applied || out.InChain ||
		!out.RecordedInReport || out.EvidenceDegraded || ticket.Valid() {
		t.Fatalf("outcome=%+v status=%v ticketValid=%v", out, out.Status(), ticket.Valid())
	}
	if !a.Revoked("scope-1") || a.ExitCode() != 0 {
		t.Fatalf("revoked=%v exit=%d want true/0", a.Revoked("scope-1"), a.ExitCode())
	}
	if _, _, err := a.AdmitMint(mintReq()); !errors.Is(err, ErrAdmissionClosed) {
		t.Fatalf("mint: %v want ErrAdmissionClosed", err)
	}
	rep := a.FinalizeTerminationReport(time.Second)
	if len(rep.Ring) != 1 || rep.Ring[0].Operation != "accept-revocation" {
		t.Fatalf("frozen ring=%+v want revocation entry", rep.Ring)
	}
	if rep.ExitCode != 0 {
		t.Fatalf("exit=%d want 0", rep.ExitCode)
	}
	assertChain(t, rec, 1) // complete admitted prefix incl. summary

	// Variant: revocation during drain (reservation still pending).
	b, _ := newTestAuthority(t)
	pending := reserve(t, b)
	if _, err := b.BeginShutdown(); err != nil {
		t.Fatal(err)
	}
	out, _, err = b.AcceptRevocation("scope-1", "k", 1, "n1", time.Hour)
	if err != nil || out.Status() != AckAppliedPostShutdown || !out.RecordedInReport {
		t.Fatalf("during-drain outcome=%+v err=%v", out, err)
	}
	mustDeliver(t, b, pending, "pending")
	if err := b.Drain(2 * time.Second); err != nil {
		t.Fatal(err)
	}
	if b.ExitCode() != 0 {
		t.Fatalf("exit=%d want 0", b.ExitCode())
	}

	// Rejected variants in shutdown state apply nothing.
	c, _ := newTestAuthority(t)
	if _, err := c.BeginShutdown(); err != nil {
		t.Fatal(err)
	}
	if out, _, err := c.AcceptRevocation("scope-1", "k", 99, "stale", time.Hour); !errors.Is(err, ErrStaleSequence) || out.Applied {
		t.Fatalf("stale: out=%+v err=%v want REJECTED", out, err)
	}
	if out, _, err := c.AcceptRevocation("other-scope", "k", 1, "n", time.Hour); !errors.Is(err, ErrUnknownScope) || out.Applied {
		t.Fatalf("unknown scope: out=%+v err=%v want REJECTED", out, err)
	}
	if c.Revoked("scope-1") {
		t.Fatal("rejected command applied state")
	}
	if _, _, err := c.AcceptRevocation("scope-1", "k", 1, "n1", time.Hour); err != nil {
		t.Fatal(err)
	}
	hw := c.SequenceHighWater()
	if out, _, err := c.AcceptRevocation("scope-1", "k", 2, "n1", time.Hour); !errors.Is(err, ErrNonceReplay) || out.Applied {
		t.Fatalf("replay: out=%+v err=%v want REJECTED", out, err)
	}
	if c.SequenceHighWater() != hw {
		t.Fatal("rejected replay advanced high-water")
	}
}

// T-F6: registered in-flight mutation completes before freeze →
// recorded; held past deadline → freeze anyway, count recorded,
// later linearization is not-recorded.
func TestTF6FinalizationBarrierInFlight(t *testing.T) {
	// Within deadline: finalizer waits, mutation records.
	a, _ := newTestAuthority(t)
	h := mint(t, a)
	if _, err := a.BeginShutdown(); err != nil {
		t.Fatal(err)
	}
	reg := a.RegisterAdminHandler()
	repCh := make(chan TerminationReport, 1)
	go func() { repCh <- a.FinalizeTerminationReport(5 * time.Second) }()
	time.Sleep(30 * time.Millisecond) // finalizer in bounded wait (hang guard only)
	kt, err := a.KillLease(h, "in-flight kill")
	if err != nil || kt.Valid() {
		t.Fatalf("in-flight kill-lease: valid=%v err=%v want ring success", kt.Valid(), err)
	}
	reg.Done()
	rep := <-repCh
	if len(rep.Ring) != 1 || rep.Ring[0].Operation != "lease-kill" {
		t.Fatalf("ring=%+v want recorded lease-kill", rep.Ring)
	}

	// Timeout variant: safety registration held past deadline.
	b, _ := newTestAuthority(t)
	if _, err := b.BeginShutdown(); err != nil {
		t.Fatal(err)
	}
	held := b.register(regSafety)
	admin := b.RegisterAdminHandler()
	rep = b.FinalizeTerminationReport(60 * time.Millisecond)
	if rep.SafetyInFlightAtFreeze != 1 || rep.AdminHandlersInFlightAtFreeze != 1 {
		t.Fatalf("in-flight at freeze safety=%d admin=%d want 1/1",
			rep.SafetyInFlightAtFreeze, rep.AdminHandlersInFlightAtFreeze)
	}
	// Mutation linearizing after freeze: state applies, explicit
	// not-recorded, never a recorded ack.
	if _, err := b.Revoke("scope-1"); !errors.Is(err, ErrAppliedNotRecorded) {
		t.Fatalf("post-freeze revoke: %v want ErrAppliedNotRecorded", err)
	}
	if !b.Revoked("scope-1") {
		t.Fatal("post-freeze revoke did not apply state")
	}
	held.Done()
	admin.Done()
	rep2 := b.FinalizeTerminationReport(time.Second)
	if !reflect.DeepEqual(rep, rep2) {
		t.Fatal("frozen snapshot changed after late mutation")
	}
}

// T-F10 strengthened: register after finalizing begins, complete
// before freeze → recorded ack + ring entry in frozen report.
// T-F11 strengthened: linearize after freeze → APPLIED_NOT_RECORDED,
// state applied, snapshot untouched; registration-after-freeze same.
func TestTF10TF11Strengthened(t *testing.T) {
	a, _ := newTestAuthority(t)
	if _, err := a.BeginShutdown(); err != nil {
		t.Fatal(err)
	}
	reg := a.RegisterAdminHandler()
	repCh := make(chan TerminationReport, 1)
	go func() { repCh <- a.FinalizeTerminationReport(5 * time.Second) }()
	time.Sleep(30 * time.Millisecond)
	out, _, err := a.AcceptRevocation("scope-1", "key-a", 1, "n1", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if out.Status() != AckAppliedPostShutdown || out.NotRecorded || !out.RecordedInReport {
		t.Fatalf("T-F10 outcome=%+v status=%v want recorded post-shutdown", out, out.Status())
	}
	reg.Done()
	rep := <-repCh
	found := false
	for _, e := range rep.Ring {
		if e.Operation == "accept-revocation" && e.Kind == EventAcceptRevocation {
			found = true
		}
	}
	if !found {
		t.Fatalf("T-F10 ring=%+v missing accept-revocation entry", rep.Ring)
	}
	// T-F11: after freeze.
	out, _, err = a.AcceptRevocation("scope-1", "key-a", 2, "n2", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if out.Status() != AckAppliedNotRecorded || !out.Applied || out.RecordedInReport || out.InChain {
		t.Fatalf("T-F11 outcome=%+v status=%v", out, out.Status())
	}
	if !a.Revoked("scope-1") {
		t.Fatal("T-F11 state not applied")
	}
	rep2 := a.FinalizeTerminationReport(time.Second)
	if !reflect.DeepEqual(rep, rep2) {
		t.Fatal("T-F11 snapshot mutated by post-freeze revocation")
	}
	// Registration-after-freeze variant: identical disposition.
	late := a.RegisterAdminHandler()
	out, _, err = a.AcceptRevocation("scope-1", "key-a", 3, "n3", time.Hour)
	if err != nil || out.Status() != AckAppliedNotRecorded {
		t.Fatalf("register-after-freeze outcome=%+v err=%v", out, err)
	}
	late.Done()
}

// T-F12: admin handler in flight at finalization — (i) invalid
// command rejected, (ii) held past deadline counted + not-recorded,
// (iii) accepted after freeze applies not-recorded, exit unchanged.
func TestTF12AdminHandlerInFlightVariants(t *testing.T) {
	// (i) invalid command released within deadline.
	a, _ := newTestAuthority(t)
	if _, err := a.BeginShutdown(); err != nil {
		t.Fatal(err)
	}
	reg := a.RegisterAdminHandler()
	repCh := make(chan TerminationReport, 1)
	go func() { repCh <- a.FinalizeTerminationReport(5 * time.Second) }()
	time.Sleep(30 * time.Millisecond)
	out, _, err := a.AcceptRevocation("scope-1", "k", 42, "bad", time.Hour)
	if !errors.Is(err, ErrStaleSequence) || out.Applied || out.Status() != AckRejected {
		t.Fatalf("(i) outcome=%+v err=%v want REJECTED", out, err)
	}
	if a.Revoked("scope-1") {
		t.Fatal("(i) invalid command applied state")
	}
	reg.Done()
	rep := <-repCh
	if len(rep.Ring) != 0 {
		t.Fatalf("(i) ring=%+v want empty", rep.Ring)
	}

	// (ii) handler held past finalize deadline.
	b, _ := newTestAuthority(t)
	if _, err := b.BeginShutdown(); err != nil {
		t.Fatal(err)
	}
	held := b.RegisterAdminHandler()
	rep = b.FinalizeTerminationReport(60 * time.Millisecond)
	if rep.AdminHandlersInFlightAtFreeze != 1 {
		t.Fatalf("(ii) admin in-flight=%d want 1", rep.AdminHandlersInFlightAtFreeze)
	}
	out, _, err = b.AcceptRevocation("scope-1", "k", 1, "n1", time.Hour)
	if err != nil || out.Status() != AckAppliedNotRecorded || !b.Revoked("scope-1") {
		t.Fatalf("(ii) outcome=%+v err=%v revoked=%v", out, err, b.Revoked("scope-1"))
	}
	held.Done()

	// (iii) handler accepted after freeze.
	c, _ := newTestAuthority(t)
	if _, err := c.BeginShutdown(); err != nil {
		t.Fatal(err)
	}
	rep = c.FinalizeTerminationReport(time.Second)
	late := c.RegisterAdminHandler()
	out, _, err = c.AcceptRevocation("scope-1", "k", 1, "n1", time.Hour)
	if err != nil || out.Status() != AckAppliedNotRecorded || !c.Revoked("scope-1") {
		t.Fatalf("(iii) outcome=%+v err=%v", out, err)
	}
	if c.ExitCode() != rep.ExitCode {
		t.Fatalf("(iii) exit changed %d -> %d", rep.ExitCode, c.ExitCode())
	}
	late.Done()
}

// T-F7: post-freeze safety mutations apply with explicit not-recorded
// response; frozen snapshot byte-identical; exit unchanged.
func TestTF7PostFreezeSafetySnapshotIdentical(t *testing.T) {
	a, _ := newTestAuthority(t)
	h := mint(t, a)
	if _, err := a.BeginShutdown(); err != nil {
		t.Fatal(err)
	}
	rep := a.FinalizeTerminationReport(time.Second)
	exitBefore := a.ExitCode()

	if _, err := a.Revoke("scope-1"); !errors.Is(err, ErrAppliedNotRecorded) {
		t.Fatalf("post-freeze revoke: %v", err)
	}
	if _, err := a.Kill("post-freeze kill"); !errors.Is(err, ErrAppliedNotRecorded) {
		t.Fatalf("post-freeze kill: %v", err)
	}
	if _, err := a.KillLease(h, "post-freeze"); !errors.Is(err, ErrAppliedNotRecorded) {
		t.Fatalf("post-freeze kill-lease: %v", err)
	}
	out, _, err := a.AcceptRevocation("scope-1", "k", 1, "n", time.Hour)
	if err != nil || out.Status() != AckAppliedNotRecorded || out.RecordedInReport {
		t.Fatalf("post-freeze accept: out=%+v err=%v", out, err)
	}
	if !a.Revoked("scope-1") || !a.KillReceived() || leaseState(t, a, h) != "killed" {
		t.Fatal("post-freeze state did not apply")
	}
	rep2 := a.FinalizeTerminationReport(time.Second)
	if !reflect.DeepEqual(rep, rep2) {
		t.Fatal("frozen snapshot not identical after post-freeze mutations")
	}
	if a.ExitCode() != exitBefore {
		t.Fatalf("exit changed %d -> %d", exitBefore, a.ExitCode())
	}
}

// T-F8: finalization idempotence + snapshot immutability.
func TestTF8FinalizeIdempotenceImmutability(t *testing.T) {
	a, _ := newTestAuthority(t)
	_ = a.DeliverAudit(AuditTicket{}, AuditEvent{Payload: []byte("x")})
	summaryTicket, err := a.BeginShutdown()
	if err != nil {
		t.Fatal(err)
	}
	mustDeliver(t, a, summaryTicket, "summary")
	if _, err := a.Revoke("scope-1"); err != nil { // ring entry
		t.Fatal(err)
	}
	rep1 := a.FinalizeTerminationReport(time.Second)
	rep2 := a.FinalizeTerminationReport(time.Second)
	if !reflect.DeepEqual(rep1, rep2) {
		t.Fatal("second finalize differs")
	}
	// Mutating the returned value must not affect Authority state.
	rep1.Ring[0].Operation = "tampered"
	rep1.Summary.RateDenials = 999
	rep1.ExitCode = 99
	rep1.Ring = append(rep1.Ring, RingEntry{Operation: "injected"})
	rep3 := a.FinalizeTerminationReport(time.Second)
	if !reflect.DeepEqual(rep2, rep3) {
		t.Fatalf("snapshot affected by caller mutation:\n%+v\n%+v", rep2, rep3)
	}
	// Post-freeze counter increments do not appear in the snapshot.
	_ = a.DeliverAudit(AuditTicket{}, AuditEvent{Payload: []byte("x")})
	a.countRateDenial()
	rep4 := a.FinalizeTerminationReport(time.Second)
	if !reflect.DeepEqual(rep2, rep4) {
		t.Fatal("post-freeze counters leaked into snapshot")
	}
}

// T-F13: operator-sequence exhaustion (a)–(f). Signature/target/
// expiry rejection lives in the commit 3/4 verifier, not Authority;
// Authority-level rejects (stale/replay/unknown-scope) are covered.
func TestTF13OperatorExhaustion(t *testing.T) {
	// Drive realistically: seed high-water Max-1, accept Max (latches).
	a, rec := newTestAuthority(t)
	h := mint(t, a)
	a.boundary.Lock()
	a.seqHighWater = math.MaxUint64 - 1
	a.boundary.Unlock()
	out, _, err := a.AcceptRevocation("scope-1", "key-a", math.MaxUint64, "nonce-max", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	// (b) sentinel-adjacent: Max command applies, in-chain, ack
	// SEQUENCE_EXHAUSTED, degraded false, exit 4.
	if out.Status() != AckSequenceExhausted || !out.InChain || !out.OperatorSeqExhausted || out.EvidenceDegraded {
		t.Fatalf("(b) outcome=%+v status=%v", out, out.Status())
	}
	if a.ExitCode() != 4 || a.Degraded() || a.SequenceHighWater() != math.MaxUint64 {
		t.Fatalf("exit=%d degraded=%v hw=%d", a.ExitCode(), a.Degraded(), a.SequenceHighWater())
	}
	// (a) local safety ops chain-audited normally; mint/commit deny.
	kt, err := a.KillLease(h, "op-exhausted kill")
	if err != nil || !kt.Valid() {
		t.Fatalf("(a) kill-lease: valid=%v err=%v want chain ticket", kt.Valid(), err)
	}
	mustDeliver(t, a, kt, "lease-kill")
	rt, err := a.Revoke("scope-1")
	if err != nil || !rt.Valid() {
		t.Fatalf("(a) revoke: valid=%v err=%v", rt.Valid(), err)
	}
	mustDeliver(t, a, rt, "revoke")
	killT, err := a.Kill("op-exhausted kill-all")
	if err != nil || !killT.Valid() {
		t.Fatalf("(a) kill: valid=%v err=%v", killT.Valid(), err)
	}
	mustDeliver(t, a, killT, "kill")
	if _, dt, err := a.AdmitMint(mintReq()); err == nil {
		t.Fatal("(a) mint succeeded at operator exhaustion")
	} else {
		mustDeliver(t, a, dt, "mint-denied")
	}
	// (c) exact replay rejected; (c2) cross-key same nonce distinct.
	if out, _, err := a.AcceptRevocation("scope-1", "key-a", math.MaxUint64, "nonce-max", time.Hour); !errors.Is(err, ErrNonceReplay) || out.Applied {
		t.Fatalf("(c) replay out=%+v err=%v", out, err)
	}
	out, _, err = a.AcceptRevocation("scope-1", "key-b", math.MaxUint64, "nonce-max", time.Hour)
	if err != nil || out.Status() != AckSequenceExhausted || !out.InChain {
		t.Fatalf("(c2) cross-key out=%+v err=%v", out, err)
	}
	// (d) fresh-nonce repeat applies idempotently, recorded in chain,
	// high-water never moves, sentinel count grows.
	out, _, err = a.AcceptRevocation("scope-1", "key-a", math.MaxUint64, "nonce-fresh", time.Hour)
	if err != nil || !out.Applied || !out.InChain {
		t.Fatalf("(d) repeat out=%+v err=%v", out, err)
	}
	if a.SequenceHighWater() != math.MaxUint64 {
		t.Fatal("(d) high-water moved/wrapped")
	}
	// (e) stale + unknown scope rejected exactly as elsewhere.
	if out, _, err := a.AcceptRevocation("scope-1", "key-a", math.MaxUint64-1, "stale", time.Hour); !errors.Is(err, ErrStaleSequence) || out.Applied {
		t.Fatalf("(e) stale out=%+v err=%v", out, err)
	}
	if out, _, err := a.AcceptRevocation("nope", "key-a", math.MaxUint64, "x", time.Hour); !errors.Is(err, ErrUnknownScope) || out.Applied {
		t.Fatalf("(e) unknown scope out=%+v err=%v", out, err)
	}
	rep := a.FinalizeTerminationReport(time.Second)
	if rep.ExitCode != 4 || rep.SentinelCount != 2 || rep.SeqHighWater != math.MaxUint64 || rep.Degraded {
		t.Fatalf("report exit=%d sentinel=%d hw=%d degraded=%v", rep.ExitCode, rep.SentinelCount, rep.SeqHighWater, rep.Degraded)
	}
	// Chain contiguous throughout (evidence healthy).
	for i, r := range rec.Snapshot() {
		if r.Seq != uint64(i+1) {
			t.Fatalf("chain record %d seq=%d", i, r.Seq)
		}
	}

	// (d) ring overflow bound: sentinel repeats after admission
	// closure ring-record with overflow counted, allocation bounded.
	b, _ := newTestAuthority(t)
	b.boundary.Lock()
	b.seqHighWater = math.MaxUint64
	b.boundary.Unlock()
	if _, err := b.BeginShutdown(); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 20; i++ {
		out, _, err := b.AcceptRevocation("scope-1", "k", math.MaxUint64, fmt.Sprintf("n%d", i), time.Hour)
		if err != nil || out.Status() != AckSequenceExhausted {
			t.Fatalf("(d) ring repeat %d out=%+v err=%v", i, out, err)
		}
	}
	repB := b.FinalizeTerminationReport(time.Second)
	if len(repB.Ring) != ringCap || repB.RingOverflow != 20-ringCap {
		t.Fatalf("(d) ring len=%d overflow=%d want %d/%d", len(repB.Ring), repB.RingOverflow, ringCap, 20-ringCap)
	}
	if repB.SentinelCount != 20 || repB.ExitCode != 4 {
		t.Fatalf("(d) sentinel=%d exit=%d", repB.SentinelCount, repB.ExitCode)
	}

	// (f) combined states follow §5.6 + exit precedence.
	combos := []struct {
		name     string
		drive    func(a *Authority)
		wantAck  AckStatus
		wantExit int
	}{
		{"degraded", func(a *Authority) { a.MarkDegraded("x") }, AckDegraded, 3},
		{"evSeq", func(a *Authority) { a.MarkEvidenceSeqExhausted() }, AckEvidenceSequenceExhausted, 5},
		{"admissionClosed", func(a *Authority) { _, _ = a.BeginShutdown() }, AckSequenceExhausted, 4},
		{"afterFreeze", func(a *Authority) { a.FinalizeTerminationReport(time.Second) }, AckAppliedNotRecorded, 4},
	}
	for _, tc := range combos {
		t.Run("combined-"+tc.name, func(t *testing.T) {
			c, _ := newTestAuthority(t)
			c.boundary.Lock()
			c.seqHighWater = math.MaxUint64
			c.boundary.Unlock()
			tc.drive(c)
			out, _, err := c.AcceptRevocation("scope-1", "k", math.MaxUint64, "n", time.Hour)
			if err != nil {
				t.Fatal(err)
			}
			if out.Status() != tc.wantAck || !out.OperatorSeqExhausted {
				t.Fatalf("outcome=%+v status=%v want %v", out, out.Status(), tc.wantAck)
			}
			if c.ExitCode() != tc.wantExit {
				t.Fatalf("exit=%d want %d", c.ExitCode(), tc.wantExit)
			}
		})
	}
}
