package dispatchstate

// T-H1…T-H8 hardening + base tests 4/5/8 gaps (design v8 §4, §8).

import (
	"errors"
	"fmt"
	"math"
	"strings"
	"sync"
	"testing"
	"time"

	edgev1 "ares/proto/ares/edge/v1"
)

// Base 4: mint-after-revoke/kill/degraded/exhausted denies, each with
// its typed error and ticket disposition.
func TestBase4MintAfterTerminalStates(t *testing.T) {
	cases := []struct {
		name       string
		drive      func(t *testing.T, a *Authority)
		wantErr    error
		wantTicket bool
	}{
		{"revoke", func(t *testing.T, a *Authority) {
			ticket, _ := a.Revoke("scope-1")
			mustDeliver(t, a, ticket, "revoke")
		}, ErrRevoked, true},
		{"kill", func(t *testing.T, a *Authority) {
			ticket, _ := a.Kill("k")
			mustDeliver(t, a, ticket, "kill")
		}, ErrRevoked, true},
		{"degraded", func(t *testing.T, a *Authority) { a.MarkDegraded("x") }, ErrDegraded, true},
		{"operatorExhausted", func(t *testing.T, a *Authority) { a.MarkSequenceExhausted() }, ErrSeqExhausted, true},
		{"evidenceExhausted", func(t *testing.T, a *Authority) { a.MarkEvidenceSeqExhausted() }, ErrEvidenceSeqExhausted, false},
		{"admissionClosed", func(t *testing.T, a *Authority) { _, _ = a.BeginShutdown() }, ErrAdmissionClosed, false},
		{"scopeMismatch", func(t *testing.T, a *Authority) {}, ErrScopeMismatch, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a, _ := newTestAuthority(t)
			tc.drive(t, a)
			req := mintReq()
			if tc.name == "scopeMismatch" {
				req.ScopeID = "other"
			}
			h, ticket, err := a.AdmitMint(req)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("mint err=%v want %v", err, tc.wantErr)
			}
			if h.Valid() {
				t.Fatal("denied mint returned a valid handle")
			}
			if ticket.Valid() != tc.wantTicket {
				t.Fatalf("denial ticket valid=%v want %v", ticket.Valid(), tc.wantTicket)
			}
			if ticket.Valid() {
				if ticket.Kind() != EventMintDenied {
					t.Fatalf("denial kind=%d want mint-denied", ticket.Kind())
				}
				mustDeliver(t, a, ticket, "mint-denied")
			}
		})
	}
	// Expired scope and passed deadline.
	expired := testScope()
	expired.ExpiresAtUnix = time.Now().Add(-time.Hour).Unix()
	a := newAuthScope(t, Config{}, expired)
	if _, ticket, err := a.AdmitMint(mintReq()); !errors.Is(err, ErrScopeExpired) {
		t.Fatalf("expired mint: %v", err)
	} else {
		mustDeliver(t, a, ticket, "mint-denied")
	}
	b, _ := newTestAuthority(t)
	req := mintReq()
	req.Deadline = time.Now().Add(-time.Second)
	if _, ticket, err := b.AdmitMint(req); !errors.Is(err, ErrDeadlinePassed) {
		t.Fatalf("past-deadline mint: %v", err)
	} else {
		mustDeliver(t, b, ticket, "mint-denied")
	}
}

// T-H1 (Authority level): mint audit failure — commit denied even with
// handle presented, both before the writer seals (mint-pending) and
// after (degraded). Broker-level lease-killed path is in broker tests.
func TestTH1MintAuditFailureCommitDenied(t *testing.T) {
	a, _ := newTestAuthority(t)
	gap := reserve(t, a) // seq1 gap keeps writer from sealing at seq2
	h, mintTicket, err := a.AdmitMint(mintReq())
	if err != nil {
		t.Fatal(err)
	}
	if err := a.FailAudit(mintTicket, NewFailureDiagnostic(FailureInternal, errors.New("mint audit failed"))); err != nil {
		t.Fatal(err)
	}
	ct, err := a.CommitLease(h, [32]byte{1}, NeverCancelled())
	if !errors.Is(err, ErrMintAuditPending) {
		t.Fatalf("commit with failed mint audit (pre-seal): %v want ErrMintAuditPending", err)
	}
	// Denial ticket is seq3; deliver gap first so chain can proceed to
	// the failed mint slot and seal.
	mustDeliver(t, a, gap, "gap")
	waitFor(t, "sealed+degraded", func() bool { return isSealed(a) && a.Degraded() })
	if err := a.DeliverAudit(ct, AuditEvent{Payload: []byte("commit-denied")}); !errors.Is(err, ErrWriterSealed) {
		t.Fatalf("denial delivery post-seal: %v", err)
	}
	if _, err := a.CommitLease(h, [32]byte{1}, NeverCancelled()); !errors.Is(err, ErrDegraded) {
		t.Fatalf("commit post-seal: %v want ErrDegraded", err)
	}
	if got := leaseState(t, a, h); got == "consumed" {
		t.Fatal("lease consumed despite mint audit failure")
	}
}

// T-H2: lifecycle matrix — first terminal transition wins, exactly one
// success ticket, concurrent variants exactly-one.
func TestTH2LifecycleMatrix(t *testing.T) {
	ops := map[string]func(a *Authority, h LeaseHandle) (AuditTicket, error){
		"commit": func(a *Authority, h LeaseHandle) (AuditTicket, error) {
			return a.CommitLease(h, [32]byte{1}, NeverCancelled())
		},
		"kill":    func(a *Authority, h LeaseHandle) (AuditTicket, error) { return a.KillLease(h, "matrix") },
		"release": func(a *Authority, h LeaseHandle) (AuditTicket, error) { return a.ReleaseLease(h) },
	}
	wantState := map[string]string{"commit": "consumed", "kill": "killed", "release": "released"}
	for first, op := range ops {
		for second, op2 := range ops {
			t.Run(first+"-then-"+second, func(t *testing.T) {
				a, rec := newTestAuthority(t)
				h := mint(t, a)
				t1, err := op(a, h)
				if err != nil {
					t.Fatalf("first %s: %v", first, err)
				}
				mustDeliver(t, a, t1, first)
				t2, err := op2(a, h)
				if err == nil {
					t.Fatalf("second %s succeeded after %s", second, first)
				}
				if t2.Valid() {
					mustDeliver(t, a, t2, "denied")
				}
				if got := leaseState(t, a, h); got != wantState[first] {
					t.Fatalf("state=%s want %s", got, wantState[first])
				}
				for i, r := range rec.Snapshot() {
					if r.Seq != uint64(i+1) {
						t.Fatalf("chain gap at %d seq=%d", i, r.Seq)
					}
				}
			})
		}
	}
	// Concurrent pairs: exactly one winner, exactly one success ticket.
	pairs := [][2]string{{"kill", "release"}, {"kill", "commit"}, {"release", "commit"}, {"commit", "commit"}, {"kill", "kill"}}
	for _, pair := range pairs {
		for iter := 0; iter < 20; iter++ {
			a, _ := newTestAuthority(t)
			h := mint(t, a)
			var wg sync.WaitGroup
			results := make([]commitResult, 2)
			for i, name := range pair {
				wg.Add(1)
				go func(i int, name string) {
					defer wg.Done()
					ticket, err := ops[name](a, h)
					results[i] = commitResult{ticket, err}
				}(i, name)
			}
			wg.Wait()
			wins := 0
			for i, r := range results {
				if r.err == nil {
					wins++
					if got := leaseState(t, a, h); got != wantState[pair[i]] {
						t.Fatalf("%v iter%d winner %s but state=%s", pair, iter, pair[i], got)
					}
				}
			}
			// Deliver in sequence order: DeliverAndWait on a later
			// slot while an earlier slot is undelivered would trip
			// the gap timer by construction.
			ordered := append([]commitResult(nil), results...)
			if ordered[0].ticket.Seq() > ordered[1].ticket.Seq() {
				ordered[0], ordered[1] = ordered[1], ordered[0]
			}
			for _, r := range ordered {
				if r.ticket.Valid() {
					mustDeliver(t, a, r.ticket, "outcome")
				}
			}
			if wins != 1 {
				t.Fatalf("%v iter%d wins=%d want exactly 1", pair, iter, wins)
			}
		}
	}
	// Unknown / foreign / zero handles.
	a, _ := newTestAuthority(t)
	b, _ := newTestAuthority(t)
	foreign := mint(t, b)
	for name, h := range map[string]LeaseHandle{"zero": {}, "foreign": foreign, "unknown": {id: 4242, instance: a.instance}} {
		if _, err := a.KillLease(h, "x"); !errors.Is(err, ErrUnknownLease) {
			t.Errorf("%s kill: %v want ErrUnknownLease", name, err)
		}
		if _, err := a.ReleaseLease(h); !errors.Is(err, ErrUnknownLease) {
			t.Errorf("%s release: %v want ErrUnknownLease", name, err)
		}
		ct, err := a.CommitLease(h, [32]byte{1}, NeverCancelled())
		if !errors.Is(err, ErrUnknownLease) {
			t.Errorf("%s commit: %v want ErrUnknownLease", name, err)
		}
		if ct.Valid() {
			mustDeliver(t, a, ct, "commit-denied")
		}
	}
	if c := countersOf(a); c.misuse.Lifecycle == 0 {
		t.Fatal("lifecycle misuse not counted")
	}
}

// T-H3: writer (recorder) panic recovered → sealed, degraded,
// authorization never resumes.
func TestTH3WriterPanicSealsDegraded(t *testing.T) {
	mem := NewMemoryRecorder()
	a := newAuthScope(t, Config{Recorder: &panicRecorder{mem: mem}}, testScope())
	ticket := reserve(t, a)
	if err := a.DeliverAudit(ticket, AuditEvent{Payload: []byte("boom")}); err != nil {
		t.Fatal(err)
	}
	if err := a.WaitAudit(ticket); !errors.Is(err, ErrAuditFailed) {
		t.Fatalf("wait panicked append: %v want ErrAuditFailed", err)
	}
	waitFor(t, "sealed+degraded", func() bool { return isSealed(a) && a.Degraded() })
	if _, _, err := a.AdmitMint(mintReq()); err == nil {
		t.Fatal("mint resumed after writer panic")
	}
	// Safety still applies via ring.
	if _, err := a.Revoke("scope-1"); err != nil || !a.Revoked("scope-1") {
		t.Fatalf("revoke after panic: err=%v revoked=%v", err, a.Revoked("scope-1"))
	}
	if a.ExitCode() != 3 {
		t.Fatalf("exit=%d want 3", a.ExitCode())
	}
	assertChain(t, mem)
}

// T-H5: deadline-relationship config validation (§8.5) + constructor
// fail-closed checks.
func TestTH5ConfigValidation(t *testing.T) {
	rec := NewMemoryRecorder()
	bad := []struct {
		name string
		cfg  Config
		sc   *edgev1.SignedScope
	}{
		{"nil recorder", Config{}, testScope()},
		{"nil scope", Config{Recorder: rec}, nil},
		{"empty scope id", Config{Recorder: rec}, &edgev1.SignedScope{}},
		{"commit wait too short", Config{Recorder: rec, GapTimeout: 5 * time.Second, AppendDeadline: 2 * time.Second, CommitWaitDeadline: time.Second}, testScope()},
		{"ack wait too short", Config{Recorder: rec, GapTimeout: 5 * time.Second, AppendDeadline: 2 * time.Second, AckWaitDeadline: time.Second}, testScope()},
		{"drain too short", Config{Recorder: rec, GapTimeout: 5 * time.Second, AppendDeadline: 2 * time.Second, DrainDeadline: time.Second}, testScope()},
	}
	for _, tc := range bad {
		if _, err := NewAuthority(tc.cfg, tc.sc); err == nil {
			t.Errorf("%s: NewAuthority succeeded, want error", tc.name)
		}
	}
	// Boundary equality is accepted.
	okCfg := Config{Recorder: rec, GapTimeout: 100 * time.Millisecond, AppendDeadline: 100 * time.Millisecond,
		CommitWaitDeadline: 200 * time.Millisecond, AckWaitDeadline: 200 * time.Millisecond, DrainDeadline: 200 * time.Millisecond}
	if _, err := NewAuthority(okCfg, testScope()); err != nil {
		t.Fatalf("equality config rejected: %v", err)
	}
}

// T-H5 variant: commit-wait timeout latches degraded and suppresses
// even if the append later succeeds.
func TestTH5WaitTimeoutSuppressesLaterAppend(t *testing.T) {
	cfg := Config{GapTimeout: 30 * time.Millisecond, AppendDeadline: 30 * time.Millisecond,
		CommitWaitDeadline: 60 * time.Millisecond, AckWaitDeadline: 60 * time.Millisecond, DrainDeadline: 60 * time.Millisecond}
	a, rec := newAuthCfg(t, cfg)
	h, mintTicket, err := a.AdmitMint(mintReq())
	if err != nil {
		t.Fatal(err)
	}
	// Producer stalls: wait times out, degraded latches.
	if err := a.WaitAudit(mintTicket); !errors.Is(err, ErrAuditWaitTimeout) {
		t.Fatalf("wait: %v want ErrAuditWaitTimeout", err)
	}
	if !a.Degraded() {
		t.Fatal("wait timeout must latch degraded")
	}
	// Append later succeeds — authorization does not resume.
	mustDeliver(t, a, mintTicket, "mint")
	assertChain(t, rec, 1)
	ct, err := a.CommitLease(h, [32]byte{1}, NeverCancelled())
	if !errors.Is(err, ErrDegraded) {
		t.Fatalf("commit after wait timeout: %v want ErrDegraded", err)
	}
	mustDeliver(t, a, ct, "commit-denied")
}

// T-H6: ReserveAuditEvent allowlist, payload cap, cross-instance.
func TestTH6ReserveAuditEventValidation(t *testing.T) {
	a, rec := newTestAuthority(t)
	allowed := []EventKind{EventDispatchOutcome, EventAdminRejected, EventUnverifiedKill}
	for _, kind := range allowed {
		ticket, err := a.ReserveAuditEvent(kind)
		if err != nil || ticket.Kind() != kind {
			t.Fatalf("allowed kind %d: err=%v ticketKind=%d", kind, err, ticket.Kind())
		}
		mustDeliver(t, a, ticket, "ev")
	}
	denied := []EventKind{EventKindUnspecified, EventMintAdmit, EventMintDenied, EventCommitSuccess,
		EventCommitDenied, EventLeaseKill, EventLeaseRelease, EventRevoke, EventRotate,
		EventGeneration, EventKillReceived, EventAcceptRevocation, EventShutdownSummary, EventKind(999)}
	before := countersOf(a).misuse.Invalid
	for _, kind := range denied {
		ticket, err := a.ReserveAuditEvent(kind)
		if !errors.Is(err, ErrEventKindNotAllowed) || ticket.Valid() {
			t.Errorf("kind %d: err=%v valid=%v want ErrEventKindNotAllowed zero ticket", kind, err, ticket.Valid())
		}
	}
	if got := countersOf(a).misuse.Invalid - before; got != uint64(len(denied)) {
		t.Fatalf("invalid misuse delta=%d want %d", got, len(denied))
	}
	if a.Degraded() {
		t.Fatal("allowlist misuse must not degrade")
	}
	// Payload cap: exactly Max ok; Max+1 rejected without consuming.
	ticket := reserve(t, a)
	if err := a.DeliverAudit(ticket, AuditEvent{Payload: make([]byte, MaxAuditPayload+1)}); !errors.Is(err, ErrPayloadTooLarge) {
		t.Fatalf("oversize: %v want ErrPayloadTooLarge", err)
	}
	if err := a.DeliverAudit(ticket, AuditEvent{Payload: make([]byte, MaxAuditPayload)}); err != nil {
		t.Fatalf("exact-cap payload after oversize rejection: %v (slot must not be consumed)", err)
	}
	if err := a.WaitAudit(ticket); err != nil {
		t.Fatal(err)
	}
	// Oversize precedence: consumed beats oversize; provenance beats both.
	if err := a.DeliverAudit(ticket, AuditEvent{Payload: make([]byte, MaxAuditPayload+1)}); !errors.Is(err, ErrTicketConsumed) {
		t.Fatalf("oversize duplicate: %v want ErrTicketConsumed", err)
	}
	if err := a.DeliverAudit(AuditTicket{}, AuditEvent{Payload: make([]byte, MaxAuditPayload+1)}); !errors.Is(err, ErrInvalidTicket) {
		t.Fatalf("oversize fabricated: %v want ErrInvalidTicket", err)
	}
	if c := countersOf(a); c.misuse.Oversize != 1 {
		t.Fatalf("oversize misuse=%d want 1", c.misuse.Oversize)
	}
	// Cross-instance delivery rejected.
	b, _ := newTestAuthority(t)
	tb := reserve(t, b)
	if err := a.DeliverAudit(tb, AuditEvent{Payload: []byte("x")}); !errors.Is(err, ErrForeignTicket) {
		t.Fatalf("cross-instance: %v want ErrForeignTicket", err)
	}
	mustDeliver(t, b, tb, "b")
	// Cap: reserve at cap saturates + degrades.
	c, _ := newAuthCfg(t, Config{OutstandingCap: 1})
	_ = reserve(t, c)
	if _, err := c.ReserveAuditEvent(EventDispatchOutcome); !errors.Is(err, ErrAuditSaturated) {
		t.Fatalf("reserve at cap: %v want ErrAuditSaturated", err)
	}
	if !c.Degraded() {
		t.Fatal("cap reserve must latch degraded")
	}
	_ = rec
}

// T-H7: MarkDegraded idempotence, first-reason retention, and
// degradation-vs-commit linearization in both orders.
func TestTH7MarkDegradedLinearization(t *testing.T) {
	a, _ := newTestAuthority(t)
	if !a.MarkDegraded("first reason") {
		t.Fatal("first MarkDegraded must return true")
	}
	if a.MarkDegraded("second reason") {
		t.Fatal("second MarkDegraded must be idempotent false")
	}
	rep := a.FinalizeTerminationReport(time.Second)
	if rep.DegradedWhy != "first reason" {
		t.Fatalf("degradedWhy=%q want first reason retained", rep.DegradedWhy)
	}

	// Degraded-first: commit denies.
	b, _ := newTestAuthority(t)
	hb := mint(t, b)
	b.MarkDegraded("before commit")
	ct, err := b.CommitLease(hb, [32]byte{1}, NeverCancelled())
	if !errors.Is(err, ErrDegraded) {
		t.Fatalf("degraded-first commit: %v", err)
	}
	mustDeliver(t, b, ct, "commit-denied")
	if got := leaseState(t, b, hb); got != "active" {
		t.Fatalf("lease=%s want active", got)
	}

	// Commit-first: commit holding boundary completes; MarkDegraded
	// linearizes after and denies the next mint/commit.
	c, _ := newTestAuthority(t)
	hc := mint(t, c)
	entered, release := seamPause(c)
	resCh := commitAsync(c, hc, NeverCancelled())
	<-entered
	degradedCh := make(chan bool, 1)
	go func() { degradedCh <- c.MarkDegraded("after commit") }()
	close(release)
	r := awaitCommit(t, resCh)
	if r.err != nil {
		t.Fatalf("commit-first: %v", r.err)
	}
	mustDeliver(t, c, r.ticket, "commit")
	if !<-degradedCh {
		t.Fatal("MarkDegraded after commit must latch")
	}
	if _, dt, err := c.AdmitMint(mintReq()); !errors.Is(err, ErrDegraded) {
		t.Fatalf("mint after latch: %v", err)
	} else {
		mustDeliver(t, c, dt, "mint-denied")
	}
}

// Base 8a: interleaving stress — concurrent shuffled delivery appends
// exactly 1..N contiguous ascending.
func TestBase8aInterleavingStress(t *testing.T) {
	a, rec := newTestAuthority(t)
	const n = 100
	tickets := make([]AuditTicket, n)
	for i := range tickets {
		tickets[i] = reserve(t, a)
	}
	var wg sync.WaitGroup
	for i := n - 1; i >= 0; i-- { // reverse-order concurrent delivery
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_ = a.DeliverAudit(tickets[i], AuditEvent{Payload: []byte(fmt.Sprintf("ev-%d", i+1))})
		}(i)
	}
	wg.Wait()
	if err := a.Drain(5 * time.Second); err != nil {
		t.Fatal(err)
	}
	records := rec.Snapshot()
	if len(records) != n {
		t.Fatalf("records=%d want %d", len(records), n)
	}
	for i, r := range records {
		if r.Seq != uint64(i+1) {
			t.Fatalf("record %d seq=%d want %d", i, r.Seq, i+1)
		}
	}
}

// Base 8b: delayed producer — writer appends nothing past a gap, then
// appends in order.
func TestBase8bDelayedProducerGap(t *testing.T) {
	a, rec := newTestAuthority(t)
	t1 := reserve(t, a)
	t2 := reserve(t, a)
	t3 := reserve(t, a)
	if err := a.DeliverAudit(t3, AuditEvent{Payload: []byte("three")}); err != nil {
		t.Fatal(err)
	}
	if err := a.DeliverAudit(t2, AuditEvent{Payload: []byte("two")}); err != nil {
		t.Fatal(err)
	}
	// Give the writer a chance to (incorrectly) skip; it must not.
	time.Sleep(50 * time.Millisecond)
	assertChain(t, rec)
	mustDeliver(t, a, t1, "one")
	if err := a.WaitAudit(t2); err != nil {
		t.Fatal(err)
	}
	if err := a.WaitAudit(t3); err != nil {
		t.Fatal(err)
	}
	assertChain(t, rec, 1, 2, 3)
	payloads := []string{}
	for _, r := range rec.Snapshot() {
		payloads = append(payloads, string(r.Payload))
	}
	if strings.Join(payloads, ",") != "one,two,three" {
		t.Fatalf("payload order=%v", payloads)
	}
}

// Base 8c: gap timeout → degraded, seal, late delivery rejected,
// report lists gap unresolved, chain ends at gap-1.
func TestBase8cGapTimeout(t *testing.T) {
	cfg := Config{GapTimeout: 60 * time.Millisecond}
	a, rec := newAuthCfg(t, cfg)
	mustDeliver(t, a, reserve(t, a), "one") // seq1
	gap := reserve(t, a)                    // seq2 never delivered (until late)
	t3 := reserve(t, a)
	if err := a.DeliverAudit(t3, AuditEvent{Payload: []byte("three")}); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "gap seal+degraded", func() bool { return isSealed(a) && a.Degraded() })
	assertChain(t, rec, 1) // ends at gap-1
	if err := a.DeliverAudit(gap, AuditEvent{Payload: []byte("late")}); !errors.Is(err, ErrWriterSealed) {
		t.Fatalf("late gap delivery: %v want ErrWriterSealed", err)
	}
	if err := a.WaitAudit(t3); !errors.Is(err, ErrAuditFailed) {
		t.Fatalf("wait past gap: %v want ErrAuditFailed", err)
	}
	rep := a.FinalizeTerminationReport(time.Second)
	if rep.ExitCode != 3 || rep.LastAppended != 1 {
		t.Fatalf("report exit=%d lastAppended=%d", rep.ExitCode, rep.LastAppended)
	}
	found := false
	for _, u := range rep.Unresolved {
		if u.Seq == gap.Seq() {
			found = true
		}
	}
	if !found {
		t.Fatalf("report unresolved=%+v missing gap seq", rep.Unresolved)
	}
}

// Base 8d: producer failure marker — degraded-terminate, no skip.
func TestBase8dProducerFailureMarker(t *testing.T) {
	a, rec := newTestAuthority(t)
	mustDeliver(t, a, reserve(t, a), "one")
	t2 := reserve(t, a)
	t3 := reserve(t, a)
	if err := a.DeliverAudit(t3, AuditEvent{Payload: []byte("three")}); err != nil {
		t.Fatal(err)
	}
	if err := a.FailAudit(t2, NewFailureDiagnostic(FailurePayloadConstruction, errors.New("cannot build"))); err != nil {
		t.Fatal(err)
	}
	if err := a.WaitAudit(t2); !errors.Is(err, ErrAuditFailed) {
		t.Fatalf("wait failed: %v", err)
	}
	waitFor(t, "sealed", func() bool { return isSealed(a) })
	assertChain(t, rec, 1) // seq3 never skips the failed seq2
	if err := a.WaitAudit(t3); !errors.Is(err, ErrAuditFailed) {
		t.Fatalf("wait seq3: %v want ErrAuditFailed", err)
	}
}

// Base 8e (Authority ack side): writer append failure → waiter
// observes failure, DEGRADED ack, state applied. Emission suppression
// is broker-level (broker matrix tests).
func TestBase8eWriterFailureDegradedAck(t *testing.T) {
	mem := NewMemoryRecorder()
	a := newAuthScope(t, Config{Recorder: &failRecorder{mem: mem, failFrom: 1}}, testScope())
	out, _, err := a.AcceptRevocation("scope-1", "k", 1, "n", time.Hour)
	if err == nil {
		t.Fatal("accept with failing recorder must surface audit error")
	}
	if !out.Applied || out.InChain || !out.EvidenceDegraded || out.Status() != AckDegraded {
		t.Fatalf("outcome=%+v status=%v want applied DEGRADED not in-chain", out, out.Status())
	}
	if !a.Revoked("scope-1") || a.ExitCode() != 3 {
		t.Fatalf("revoked=%v exit=%d", a.Revoked("scope-1"), a.ExitCode())
	}
	assertChain(t, mem)
}

// Base 5 extension: hammer with kill/rotate/generation/release/
// reserve mixed in; chain contiguity under -race.
func TestBase5HammerMixedOps(t *testing.T) {
	a, rec := newTestAuthority(t)
	var wg sync.WaitGroup
	deliver := func(ticket AuditTicket, payload string) {
		if ticket.Valid() {
			_ = a.DeliverAndWait(ticket, []byte(payload))
		}
	}
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			h, ticket, err := a.AdmitMint(mintReq())
			deliver(ticket, "mint")
			if err != nil {
				return
			}
			ct, _ := a.CommitLease(h, [32]byte{1}, NeverCancelled())
			deliver(ct, "commit")
		}()
	}
	for i := 0; i < 5; i++ {
		wg.Add(4)
		go func() { defer wg.Done(); ticket, _ := a.Rotate(testScope()); deliver(ticket, "rotate") }()
		go func() { defer wg.Done(); ticket, _ := a.SetGeneration(0); deliver(ticket, "generation") }()
		go func() {
			defer wg.Done()
			if ticket, err := a.ReserveAuditEvent(EventDispatchOutcome); err == nil {
				deliver(ticket, "outcome")
			}
		}()
		go func() {
			defer wg.Done()
			h, ticket, err := a.AdmitMint(mintReq())
			deliver(ticket, "mint")
			if err == nil {
				kt, _ := a.KillLease(h, "hammer")
				deliver(kt, "lease-kill")
			}
		}()
	}
	wg.Add(1)
	go func() { defer wg.Done(); ticket, _ := a.Kill("hammer kill"); deliver(ticket, "kill") }()
	wg.Wait()
	if err := a.Drain(5 * time.Second); err != nil {
		t.Fatalf("drain: %v", err)
	}
	for i, r := range rec.Snapshot() {
		if r.Seq != uint64(i+1) {
			t.Fatalf("contiguity record %d seq=%d", i, r.Seq)
		}
	}
	if !a.KillReceived() {
		t.Fatal("kill did not apply")
	}
}

// Operator exhaustion never wraps and never degrades by itself
// (base 9, Authority side; full T-F13 in shutdown matrix).
func TestBase9OperatorExhaustionNoWrap(t *testing.T) {
	a, _ := newTestAuthority(t)
	a.boundary.Lock()
	a.seqHighWater = math.MaxUint64
	a.boundary.Unlock()
	for i := 0; i < 3; i++ {
		out, _, err := a.AcceptRevocation("scope-1", "k", math.MaxUint64, fmt.Sprintf("n%d", i), time.Hour)
		if err != nil || out.Status() != AckSequenceExhausted || out.EvidenceDegraded {
			t.Fatalf("sentinel %d out=%+v err=%v", i, out, err)
		}
	}
	if a.SequenceHighWater() != math.MaxUint64 || a.Degraded() || a.ExitCode() != 4 {
		t.Fatalf("hw=%d degraded=%v exit=%d", a.SequenceHighWater(), a.Degraded(), a.ExitCode())
	}
	// Mint denies; ErrRevoked wins here because the sentinel
	// revocations applied (isolated ErrSeqExhausted mint denial is
	// pinned in TestBase4MintAfterTerminalStates).
	if _, dt, err := a.AdmitMint(mintReq()); !errors.Is(err, ErrRevoked) {
		t.Fatalf("mint: %v want ErrRevoked", err)
	} else {
		mustDeliver(t, a, dt, "mint-denied")
	}
}
