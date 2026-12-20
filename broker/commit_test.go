package broker

import (
	"context"
	"testing"
	"time"
)

// R2 commit gate: happy path consumes exactly once; a second commit fails.
func TestCommitExecutionConsumesExactlyOnce(t *testing.T) {
	b, _, sc := newTestBroker(t, 100)
	intent := httpIntent(sc)
	lease, _, err := b.Dispatch(context.Background(), intent, allowDecision(), time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if err := b.AuthorizeExecution(lease, intent); err != nil {
		t.Fatal(err)
	}
	if err := b.CommitExecution(context.Background(), lease, intent); err != nil {
		t.Fatalf("CommitExecution: %v", err)
	}
	if lease.state.lifecycle.Load() != leaseConsumed {
		t.Fatalf("state=%d, want consumed", lease.state.lifecycle.Load())
	}
	if err := b.CommitExecution(context.Background(), lease, intent); err == nil {
		t.Fatal("second commit succeeded")
	}
	lease.Release()
	if lease.Consume() {
		t.Fatal("committed lease resurrected by Release")
	}
}

// R2: watchdog kill between authorization and commit prevents commitment.
func TestCommitExecutionAfterWatchdogKillFails(t *testing.T) {
	b, _, sc := newTestBroker(t, 100)
	intent := httpIntent(sc)
	lease, _, err := b.Dispatch(context.Background(), intent, allowDecision(), time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if err := b.AuthorizeExecution(lease, intent); err != nil {
		t.Fatal(err)
	}
	b.killLease(lease, "intent ttl expired")
	if err := b.CommitExecution(context.Background(), lease, intent); err == nil {
		t.Fatal("commit succeeded after watchdog kill")
	}
	if lease.state.lifecycle.Load() != leaseKilled {
		t.Fatalf("state=%d, want killed", lease.state.lifecycle.Load())
	}
}

// R2: expiry is enforced synchronously by Consume itself, with no watchdog
// ever running (lease constructed directly, deadline already passed).
func TestConsumeEnforcesDeadlineWithoutWatchdog(t *testing.T) {
	lease := &Lease{state: &leaseState{
		deadline:     time.Now().Add(-time.Second),
		watchdogStop: make(chan struct{}),
	}}
	if lease.Consume() {
		t.Fatal("expired lease consumed")
	}
	if lease.state.lifecycle.Load() != leaseKilled {
		t.Fatalf("state=%d, want killed (expiry wins synchronously)", lease.state.lifecycle.Load())
	}
	if lease.KillReason() == "" {
		t.Fatal("expiry kill reason not recorded")
	}
	lease.Release()
	if lease.Consume() {
		t.Fatal("expired lease resurrected")
	}
}

// R2: commit revalidates deadline and cancellation at the gate.
func TestCommitExecutionExpiredAndCancelledFail(t *testing.T) {
	b, _, sc := newTestBroker(t, 100)
	intent := httpIntent(sc)

	lease, _, err := b.Dispatch(context.Background(), intent, allowDecision(), 30*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	if err := b.AuthorizeExecution(lease, intent); err != nil {
		t.Fatal(err)
	}
	time.Sleep(60 * time.Millisecond) // past deadline; watchdog may or may not have run
	if err := b.CommitExecution(context.Background(), lease, intent); err == nil {
		t.Fatal("commit succeeded after expiry")
	}

	lease2, _, err := b.Dispatch(context.Background(), intent, allowDecision(), time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := b.CommitExecution(ctx, lease2, intent); err == nil {
		t.Fatal("commit succeeded with cancelled context")
	}
	if lease2.state.lifecycle.Load() == leaseConsumed {
		t.Fatal("cancelled commit consumed the lease")
	}
}

// Generation TOCTOU, generation-first ordering: CommitExecution is paused
// deterministically before b.mu acquisition while the policy generation
// advances G→G+1. On release, final validation inside the critical section
// must see G+1, reject the stale lease, and leave it unconsumed.
func TestCommitExecutionGenerationFirstRejectsStaleLease(t *testing.T) {
	b, _, sc := newTestBroker(t, 100)
	intent := httpIntent(sc)
	lease, _, err := b.Dispatch(context.Background(), intent, allowDecision(), time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if err := b.AuthorizeExecution(lease, intent); err != nil {
		t.Fatal(err)
	}
	gen := b.PolicyGeneration()

	entered := make(chan struct{})
	release := make(chan struct{})
	b.commitBeforeLockHook = func() {
		close(entered)
		<-release
	}
	commitErr := make(chan error, 1)
	go func() { commitErr <- b.CommitExecution(context.Background(), lease, intent) }()

	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("commit never reached pre-lock seam")
	}
	// Commit is paused before the lock, so the generation update proceeds.
	b.SetPolicyGeneration(gen + 1)
	close(release)

	select {
	case err := <-commitErr:
		if err == nil {
			t.Fatal("stale-generation commit succeeded after generation advanced")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("commit never returned after release")
	}
	if lease.state.lifecycle.Load() == leaseConsumed {
		t.Fatal("stale-generation commit consumed the lease")
	}
	if got := b.PolicyGeneration(); got != gen+1 {
		t.Fatalf("generation=%d, want %d", got, gen+1)
	}
	lease.Release()
}

// Generation TOCTOU, commit-first ordering: the seam signals from inside
// the commit critical section (b.mu held, immediately before the CAS) and
// blocks there. SetPolicyGeneration must not complete until the commit
// returns; afterwards the lease is Consumed under G and generation is G+1
// (commit linearized before the update).
func TestCommitExecutionCommitFirstSerializesGenerationUpdate(t *testing.T) {
	b, _, sc := newTestBroker(t, 100)
	intent := httpIntent(sc)
	lease, _, err := b.Dispatch(context.Background(), intent, allowDecision(), time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	gen := b.PolicyGeneration()

	entered := make(chan struct{})
	release := make(chan struct{})
	b.commitLockedHook = func() {
		close(entered)
		<-release
	}
	commitErr := make(chan error, 1)
	go func() { commitErr <- b.CommitExecution(context.Background(), lease, intent) }()

	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("commit never entered critical section")
	}
	// b.mu is held by the commit: prove it directly (deterministic), which
	// proves SetPolicyGeneration cannot complete in this window.
	if b.mu.TryLock() {
		b.mu.Unlock()
		t.Fatal("b.mu not held inside commit critical section")
	}
	setDone := make(chan struct{})
	go func() {
		b.SetPolicyGeneration(gen + 1)
		close(setDone)
	}()
	select {
	case <-setDone:
		t.Fatal("SetPolicyGeneration completed while commit held b.mu")
	default:
	}
	close(release)

	select {
	case err := <-commitErr:
		if err != nil {
			t.Fatalf("commit-first CommitExecution: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("commit never returned after release")
	}
	select {
	case <-setDone:
	case <-time.After(5 * time.Second):
		t.Fatal("SetPolicyGeneration never completed after commit returned")
	}
	if lease.state.lifecycle.Load() != leaseConsumed {
		t.Fatalf("state=%d, want consumed (commit linearized before generation update)", lease.state.lifecycle.Load())
	}
	if got := b.PolicyGeneration(); got != gen+1 {
		t.Fatalf("generation=%d, want %d", got, gen+1)
	}
	lease.Release()
}

// Deadline at the commit point: commitLockedHook pauses inside the critical
// section; the lease deadline passes while paused. On resume, the final
// synchronous deadline check (immediately before the CAS, after the hook)
// must kill the lease and fail the commit — the CAS must never consume an
// expired lease. (Planner-level zero-frame assertion for expiry lives in
// planner/commit_gate_test.go.)
func TestCommitExecutionDeadlineExpiresWhileHookPaused(t *testing.T) {
	b, _, sc := newTestBroker(t, 100)
	intent := httpIntent(sc)
	lease, _, err := b.Dispatch(context.Background(), intent, allowDecision(), 150*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	if err := b.AuthorizeExecution(lease, intent); err != nil {
		t.Fatal(err)
	}

	entered := make(chan struct{})
	release := make(chan struct{})
	b.commitLockedHook = func() {
		close(entered)
		<-release
	}
	commitErr := make(chan error, 1)
	go func() { commitErr <- b.CommitExecution(context.Background(), lease, intent) }()

	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("commit never entered critical section")
	}
	// Let the deadline pass while the hook is blocked inside b.mu.
	time.Sleep(300 * time.Millisecond)
	close(release)

	select {
	case err := <-commitErr:
		if err == nil {
			t.Fatal("commit succeeded after deadline expired during hook pause")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("commit never returned after release")
	}
	if got := lease.state.lifecycle.Load(); got != leaseKilled {
		t.Fatalf("state=%d, want leaseKilled (%d); lease must never reach leaseConsumed (%d)", got, leaseKilled, leaseConsumed)
	}
	lease.Release()
	if lease.Consume() {
		t.Fatal("expired lease resurrected after failed commit")
	}
}
