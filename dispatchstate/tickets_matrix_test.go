package dispatchstate

// T-A1…T-A10 ticket provenance matrix (design v8 §4 correction A,
// §6.2.2 precedence: provenance → single-use → sealed).

import (
	"errors"
	"fmt"
	"testing"
	"time"
)

// T-A1: fabricated variants all ErrInvalidTicket; sequence/chain unmoved.
func TestTA1FabricatedTicketVariants(t *testing.T) {
	a, rec := newTestAuthority(t)
	genuine := reserve(t, a)
	mustDeliver(t, a, genuine, "genuine") // seq1 appended + retired

	variants := map[string]AuditTicket{
		"zero":         {},
		"nil slot":     {auth: a, seq: 1, kind: EventDispatchOutcome},
		"unregistered": {auth: a, slot: &auditSlot{seq: 1, kind: EventDispatchOutcome}, seq: 1, kind: EventDispatchOutcome},
		"fabricated appended-state after retirement": {auth: a, slot: &auditSlot{seq: 1, kind: EventDispatchOutcome, state: slotAppended, done: make(chan struct{})}, seq: 1, kind: EventDispatchOutcome},
		"genuine slot wrong kind":                    {auth: a, slot: genuine.slot, seq: genuine.seq, kind: EventRevoke},
		"genuine slot wrong seq":                     {auth: a, slot: genuine.slot, seq: genuine.seq + 100, kind: genuine.kind},
		"seq zero with slot":                         {auth: a, slot: genuine.slot, seq: 0, kind: genuine.kind},
	}
	for name, fake := range variants {
		if err := a.DeliverAudit(fake, AuditEvent{Payload: []byte("x")}); !errors.Is(err, ErrInvalidTicket) {
			t.Errorf("%s deliver: %v want ErrInvalidTicket", name, err)
		}
		if err := a.FailAudit(fake, FailureDiagnostic{}); !errors.Is(err, ErrInvalidTicket) {
			t.Errorf("%s fail: %v want ErrInvalidTicket", name, err)
		}
		if err := a.WaitAudit(fake); !errors.Is(err, ErrInvalidTicket) {
			t.Errorf("%s wait: %v want ErrInvalidTicket", name, err)
		}
	}
	if got := nextExpected(a); got != 2 {
		t.Fatalf("nextExpected=%d want 2 (invalid tickets never advance)", got)
	}
	assertChain(t, rec, 1)
	if c := countersOf(a); c.misuse.Invalid == 0 {
		t.Fatal("invalid misuse not counted")
	}
	if a.Degraded() {
		t.Fatal("fabricated tickets must not degrade (T-A9)")
	}
}

// T-A2: foreign-instance ticket, same seq/kind.
func TestTA2ForeignTicket(t *testing.T) {
	a, recA := newTestAuthority(t)
	b, recB := newTestAuthority(t)
	ta := reserve(t, a)
	tb := reserve(t, b)
	if ta.Seq() != tb.Seq() || ta.Kind() != tb.Kind() {
		t.Fatal("setup: want same seq/kind on both authorities")
	}
	if err := b.DeliverAudit(ta, AuditEvent{Payload: []byte("x")}); !errors.Is(err, ErrForeignTicket) {
		t.Fatalf("foreign deliver: %v", err)
	}
	if err := b.FailAudit(ta, FailureDiagnostic{}); !errors.Is(err, ErrForeignTicket) {
		t.Fatalf("foreign fail: %v", err)
	}
	if err := b.WaitAudit(ta); !errors.Is(err, ErrForeignTicket) {
		t.Fatalf("foreign wait: %v", err)
	}
	assertChain(t, recB)
	if c := countersOf(b); c.misuse.Foreign != 3 {
		t.Fatalf("foreign misuse=%d want 3", c.misuse.Foreign)
	}
	// Genuine tickets unaffected on both sides.
	mustDeliver(t, a, ta, "a")
	mustDeliver(t, b, tb, "b")
	assertChain(t, recA, 1)
	assertChain(t, recB, 1)
}

// T-A3: duplicate delivery; overlapping duplicate-after-seal stays
// ErrTicketConsumed, never ErrWriterSealed.
func TestTA3DuplicateDeliveryAndAfterSeal(t *testing.T) {
	mem := NewMemoryRecorder()
	a := newAuthScope(t, Config{Recorder: &failRecorder{mem: mem, failFrom: 2}}, testScope())
	t1 := reserve(t, a)
	mustDeliver(t, a, t1, "one")
	if err := a.DeliverAudit(t1, AuditEvent{Payload: []byte("dup")}); !errors.Is(err, ErrTicketConsumed) {
		t.Fatalf("duplicate: %v", err)
	}
	// Seal the writer via a failing second append.
	t2 := reserve(t, a)
	if err := a.DeliverAudit(t2, AuditEvent{Payload: []byte("two")}); err != nil {
		t.Fatal(err)
	}
	_ = a.WaitAudit(t2)
	waitFor(t, "sealed", func() bool { return isSealed(a) })
	if err := a.DeliverAudit(t1, AuditEvent{Payload: []byte("dup")}); !errors.Is(err, ErrTicketConsumed) {
		t.Fatalf("duplicate after seal: %v want ErrTicketConsumed (precedence)", err)
	}
	if err := a.FailAudit(t1, FailureDiagnostic{}); !errors.Is(err, ErrTicketConsumed) {
		t.Fatalf("fail after append+seal: %v want ErrTicketConsumed", err)
	}
	assertChain(t, mem, 1)
}

// T-A4: deliver-after-fail; writer seals at the failed slot; overlap
// after sealing still consumed.
func TestTA4DeliverAfterFail(t *testing.T) {
	a, rec := newTestAuthority(t)
	t1 := reserve(t, a)
	if err := a.FailAudit(t1, NewFailureDiagnostic(FailureInternal, errors.New("producer failed"))); err != nil {
		t.Fatal(err)
	}
	if err := a.DeliverAudit(t1, AuditEvent{Payload: []byte("late")}); !errors.Is(err, ErrTicketConsumed) {
		t.Fatalf("deliver after fail: %v", err)
	}
	if err := a.WaitAudit(t1); !errors.Is(err, ErrAuditFailed) {
		t.Fatalf("wait failed slot: %v want ErrAuditFailed", err)
	}
	waitFor(t, "sealed at failed slot", func() bool { return isSealed(a) })
	waitFor(t, "degraded", func() bool { return a.Degraded() })
	if err := a.DeliverAudit(t1, AuditEvent{Payload: []byte("late")}); !errors.Is(err, ErrTicketConsumed) {
		t.Fatalf("deliver after fail+seal: %v want ErrTicketConsumed", err)
	}
	assertChain(t, rec)
	if a.ExitCode() != 3 {
		t.Fatalf("exit=%d want 3", a.ExitCode())
	}
	rep := a.FinalizeTerminationReport(time.Second)
	if len(rep.Unresolved) != 1 || rep.Unresolved[0].Seq != 1 || rep.Unresolved[0].State != "failed" {
		t.Fatalf("report unresolved=%+v want failed seq1", rep.Unresolved)
	}
}

// T-A4 variant: failed slot behind a gap — WaitAudit must return the
// recorded failure outcome immediately (§6.2.2 WaitAudit precedence),
// not wait out the deadline.
func TestTA4WaitFailedSlotBehindGap(t *testing.T) {
	a, _ := newAuthCfg(t, Config{GapTimeout: 50 * time.Millisecond, AppendDeadline: 50 * time.Millisecond,
		CommitWaitDeadline: 100 * time.Millisecond, AckWaitDeadline: 100 * time.Millisecond, DrainDeadline: 100 * time.Millisecond})
	_ = reserve(t, a) // seq1 gap, never delivered
	t2 := reserve(t, a)
	if err := a.FailAudit(t2, FailureDiagnostic{}); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	if err := a.WaitAudit(t2); !errors.Is(err, ErrAuditFailed) {
		t.Fatalf("wait failed behind gap: %v want ErrAuditFailed", err)
	}
	if elapsed := time.Since(start); elapsed > 90*time.Millisecond {
		t.Fatalf("WaitAudit took %v; recorded outcome must return immediately", elapsed)
	}
}

// T-A5: fail-after-deliver rejected; event appends; no degradation.
// Fail-after-append-and-retire is consumed, never invalid.
func TestTA5FailAfterDeliverAndAppend(t *testing.T) {
	a, rec := newTestAuthority(t)
	t1 := reserve(t, a)
	if err := a.DeliverAudit(t1, AuditEvent{Payload: []byte("one")}); err != nil {
		t.Fatal(err)
	}
	if err := a.FailAudit(t1, FailureDiagnostic{}); !errors.Is(err, ErrTicketConsumed) {
		t.Fatalf("fail after deliver: %v", err)
	}
	if err := a.WaitAudit(t1); err != nil {
		t.Fatal(err)
	}
	if err := a.FailAudit(t1, FailureDiagnostic{}); !errors.Is(err, ErrTicketConsumed) {
		t.Fatalf("fail after append/retire: %v want ErrTicketConsumed", err)
	}
	assertChain(t, rec, 1)
	if a.Degraded() || isSealed(a) {
		t.Fatal("rejected duplicate must not degrade/seal")
	}
	// Mint/commit continue (T-A9).
	h := mint(t, a)
	ct, err := a.CommitLease(h, [32]byte{1}, NeverCancelled())
	if err != nil {
		t.Fatal(err)
	}
	mustDeliver(t, a, ct, "commit")
}

// T-A6: post-seal delivery/failure of genuine unconsumed ticket;
// fabricated/foreign after seal keep provenance errors.
func TestTA6PostSealDeliveryPrecedence(t *testing.T) {
	mem := NewMemoryRecorder()
	a := newAuthScope(t, Config{Recorder: &failRecorder{mem: mem, failFrom: 2}}, testScope())
	mustDeliver(t, a, reserve(t, a), "one")
	pending := reserve(t, a) // seq2 will fail append and seal
	held := reserve(t, a)    // seq3 genuine, unconsumed at seal
	heldFail := reserve(t, a)
	if err := a.DeliverAudit(pending, AuditEvent{Payload: []byte("two")}); err != nil {
		t.Fatal(err)
	}
	_ = a.WaitAudit(pending)
	waitFor(t, "sealed", func() bool { return isSealed(a) })

	if err := a.DeliverAudit(held, AuditEvent{Payload: []byte("three")}); !errors.Is(err, ErrWriterSealed) {
		t.Fatalf("post-seal deliver: %v want ErrWriterSealed", err)
	}
	if err := a.FailAudit(heldFail, FailureDiagnostic{}); !errors.Is(err, ErrWriterSealed) {
		t.Fatalf("post-seal fail: %v want ErrWriterSealed", err)
	}
	if err := a.WaitAudit(held); !errors.Is(err, ErrAuditFailed) {
		t.Fatalf("wait sealed-unresolved: %v want ErrAuditFailed", err)
	}
	fake := AuditTicket{auth: a, slot: &auditSlot{seq: 3, kind: EventDispatchOutcome, state: slotAppended}, seq: 3, kind: EventDispatchOutcome}
	if err := a.DeliverAudit(fake, AuditEvent{Payload: []byte("x")}); !errors.Is(err, ErrInvalidTicket) {
		t.Fatalf("fabricated after seal: %v want ErrInvalidTicket", err)
	}
	other, _ := newTestAuthority(t)
	foreign := reserve(t, other)
	if err := a.DeliverAudit(foreign, AuditEvent{Payload: []byte("x")}); !errors.Is(err, ErrForeignTicket) {
		t.Fatalf("foreign after seal: %v want ErrForeignTicket", err)
	}
	assertChain(t, mem, 1) // pre-seal contiguous prefix
	if c := countersOf(a); c.misuse.Sealed == 0 {
		t.Fatal("sealed misuse not counted")
	}
	// No new non-safety sequence is allocated post-seal (§6.2.8(a):
	// zero ticket, no sequence; reservation impossible when sealed).
	if _, err := a.ReserveAuditEvent(EventDispatchOutcome); !errors.Is(err, ErrWriterSealed) {
		t.Fatalf("reserve after seal: %v want ErrWriterSealed, zero ticket", err)
	}
}

// T-A7: interleaved invalid deliveries never advance the sequence.
func TestTA7InvalidInterleaved(t *testing.T) {
	a, rec := newTestAuthority(t)
	other, _ := newTestAuthority(t)
	foreign := reserve(t, other)
	for i := 1; i <= 10; i++ {
		ticket := reserve(t, a)
		_ = a.DeliverAudit(AuditTicket{}, AuditEvent{Payload: []byte("bad")})
		_ = a.DeliverAudit(foreign, AuditEvent{Payload: []byte("bad")})
		fake := AuditTicket{auth: a, slot: &auditSlot{seq: ticket.seq, kind: ticket.kind}, seq: ticket.seq, kind: ticket.kind}
		_ = a.DeliverAudit(fake, AuditEvent{Payload: []byte("bad")})
		mustDeliver(t, a, ticket, fmt.Sprintf("ev-%d", i))
	}
	assertChain(t, rec, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10)
	if a.Degraded() {
		t.Fatal("misuse must not degrade")
	}
}

// T-A8: stamped seq/kind/instance come from the slot, not payload claims.
func TestTA8StampedFromSlot(t *testing.T) {
	a, rec := newTestAuthority(t)
	ticket, err := a.ReserveAuditEvent(EventAdminRejected)
	if err != nil {
		t.Fatal(err)
	}
	mustDeliver(t, a, ticket, "seq=999 kind=revoke instance=0 forged-claims")
	records := rec.Snapshot()
	if len(records) != 1 {
		t.Fatalf("records=%d want 1", len(records))
	}
	r := records[0]
	if r.Seq != ticket.Seq() || r.Kind != EventAdminRejected || r.Instance != a.InstanceID() {
		t.Fatalf("stamped seq=%d kind=%d instance=%d; want slot values %d/%d/%d",
			r.Seq, r.Kind, r.Instance, ticket.Seq(), EventAdminRejected, a.InstanceID())
	}
}

// T-A9: misuse counted, appears in summary/report, mint/commit continue,
// no latch. Post-snapshot misuse increments only post counters and the
// reserved summary payload is byte-identical.
func TestTA9MisuseCountersAndFrozenSummary(t *testing.T) {
	a, rec := newTestAuthority(t)
	other, _ := newTestAuthority(t)
	foreign := reserve(t, other)
	_ = a.DeliverAudit(AuditTicket{}, AuditEvent{Payload: []byte("x")}) // invalid
	_ = a.DeliverAudit(foreign, AuditEvent{Payload: []byte("x")})       // foreign
	t1 := reserve(t, a)
	mustDeliver(t, a, t1, "one")
	_ = a.DeliverAudit(t1, AuditEvent{Payload: []byte("dup")}) // consumed
	_ = a.FailAudit(t1, FailureDiagnostic{})                   // consumed
	if a.Degraded() || a.ExitCode() != 0 {
		t.Fatal("misuse latched degradation")
	}
	h := mint(t, a)
	ct, err := a.CommitLease(h, [32]byte{1}, NeverCancelled())
	if err != nil {
		t.Fatalf("commit after misuse: %v", err)
	}
	mustDeliver(t, a, ct, "commit")

	summaryTicket, err := a.BeginShutdown()
	if err != nil {
		t.Fatal(err)
	}
	snap, ok := a.ShutdownSummary()
	if !ok {
		t.Fatal("summary snapshot missing")
	}
	if snap.Misuse.Invalid != 1 || snap.Misuse.Foreign != 1 || snap.Misuse.Consumed != 2 {
		t.Fatalf("summary misuse=%+v want invalid1 foreign1 consumed2", snap.Misuse)
	}
	payload := []byte(fmt.Sprintf("summary rate=%d invalid=%d foreign=%d consumed=%d",
		snap.RateDenials, snap.Misuse.Invalid, snap.Misuse.Foreign, snap.Misuse.Consumed))
	// Post-snapshot misuse: only post counters move.
	_ = a.DeliverAudit(AuditTicket{}, AuditEvent{Payload: []byte("x")})
	_ = a.DeliverAudit(foreign, AuditEvent{Payload: []byte("x")})
	snap2, _ := a.ShutdownSummary()
	if snap2 != snap {
		t.Fatalf("frozen summary changed: %+v -> %+v", snap, snap2)
	}
	mustDeliver(t, a, summaryTicket, string(payload))
	records := rec.Snapshot()
	last := records[len(records)-1]
	if string(last.Payload) != string(payload) || last.Kind != EventShutdownSummary {
		t.Fatalf("summary record payload=%q kind=%d", last.Payload, last.Kind)
	}
	rep := a.FinalizeTerminationReport(time.Second)
	if rep.Summary == nil || *rep.Summary != snap {
		t.Fatalf("report summary=%+v want %+v", rep.Summary, snap)
	}
	if rep.PostMisuse.Invalid != 1 || rep.PostMisuse.Foreign != 1 {
		t.Fatalf("post misuse=%+v want invalid1 foreign1", rep.PostMisuse)
	}
}

// T-A10: provenance after retirement + registry bound via MaxIssuedSlots.
func TestTA10RetirementAndRegistryBound(t *testing.T) {
	a, rec := newTestAuthority(t)
	t1 := reserve(t, a)
	mustDeliver(t, a, t1, "one")
	// Payload retired, identity record remains.
	a.seq.mu.Lock()
	retired := a.seq.registry[1] != nil && a.seq.registry[1].payload == nil
	a.seq.mu.Unlock()
	if !retired {
		t.Fatal("appended slot payload not retired / identity record pruned")
	}
	if err := a.WaitAudit(t1); err != nil {
		t.Fatalf("wait retired genuine: %v", err)
	}
	if err := a.DeliverAudit(t1, AuditEvent{Payload: []byte("dup")}); !errors.Is(err, ErrTicketConsumed) {
		t.Fatalf("duplicate retired genuine: %v", err)
	}
	fake := AuditTicket{auth: a, slot: &auditSlot{seq: 1, kind: t1.kind, state: slotAppended, done: make(chan struct{})}, seq: 1, kind: t1.kind}
	if err := a.DeliverAudit(fake, AuditEvent{Payload: []byte("x")}); !errors.Is(err, ErrInvalidTicket) {
		t.Fatalf("fabricated appended-state: %v", err)
	}
	assertChain(t, rec, 1)

	// Registry bound: MaxIssuedSlots=3; three reservations succeed
	// (delivered/appended, identity records retained), the next
	// non-safety reservation takes the §6.2.5 capacity path and a
	// safety mutation still applies via the emergency slot.
	b, recB := newAuthCfg(t, Config{MaxIssuedSlots: 3, OutstandingCap: 100})
	for i := 0; i < 3; i++ {
		mustDeliver(t, b, reserve(t, b), "ev")
	}
	if _, err := b.ReserveAuditEvent(EventDispatchOutcome); !errors.Is(err, ErrAuditSaturated) {
		t.Fatalf("reservation beyond registry bound: %v want ErrAuditSaturated", err)
	}
	if !b.Degraded() {
		t.Fatal("registry-bound denial must latch degraded")
	}
	// Safety at bound while degraded: ring disposition, state applies.
	rt, err := b.Revoke("scope-1")
	if err != nil || rt.Valid() {
		t.Fatalf("revoke at registry bound: ticket valid=%v err=%v want zero ticket ring", rt.Valid(), err)
	}
	if !b.Revoked("scope-1") {
		t.Fatal("revoke did not apply at registry bound")
	}
	assertChain(t, recB, 1, 2, 3)
	rep := b.FinalizeTerminationReport(time.Second)
	if len(rep.Ring) != 1 || rep.Ring[0].Operation != "revoke" {
		t.Fatalf("ring=%+v want one revoke entry", rep.Ring)
	}

	// Emergency-slot variant: bound reached without prior degradation,
	// safety mutation gets the one emergency slot beyond the cap.
	c, _ := newAuthCfg(t, Config{MaxIssuedSlots: 2, OutstandingCap: 100})
	mustDeliver(t, c, reserve(t, c), "ev")
	mustDeliver(t, c, reserve(t, c), "ev")
	kt, err := c.Kill("bound kill")
	if err != nil || !kt.Valid() {
		t.Fatalf("kill at bound: valid=%v err=%v want emergency ticket", kt.Valid(), err)
	}
	if err := c.WaitAudit(kt); !errors.Is(err, ErrAuditSaturated) {
		t.Fatalf("wait emergency slot: %v want ErrAuditSaturated", err)
	}
	if !c.KillReceived() || !c.Degraded() {
		t.Fatal("kill/emergency degraded latch missing")
	}
	repC := c.FinalizeTerminationReport(time.Second)
	if repC.EmergencySeq != kt.Seq() {
		t.Fatalf("emergency seq=%d want %d", repC.EmergencySeq, kt.Seq())
	}
}
