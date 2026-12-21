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
	if lifecycleOf(lease) != leaseConsumed {
		t.Fatalf("state=%s, want consumed", lifecycleOf(lease))
	}
	if err := b.CommitExecution(context.Background(), lease, intent); err == nil {
		t.Fatal("second commit succeeded")
	}
	lease.Release()
	if tryConsume(b, lease, intent) {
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
	if lifecycleOf(lease) != leaseKilled {
		t.Fatalf("state=%s, want killed", lifecycleOf(lease))
	}
}

// G1: commit deadline/cancellation/revocation/generation linearize in
// the Authority boundary. commitBeforeLockHook pauses before the
// boundary; mutations during the pause must win. Seam-inside-boundary
// variants (deadline/cancel at final check) are dispatchstate tests.
func TestCommitExecutionExpiredAndCancelledFail(t *testing.T) {
	b, _, sc := newTestBroker(t, 100)
	intent := httpIntent(sc)
	lease, _, err := b.Dispatch(context.Background(), intent, allowDecision(), 30*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(60 * time.Millisecond)
	if err := b.CommitExecution(context.Background(), lease, intent); err == nil {
		t.Fatal("commit succeeded after expiry")
	}
	lease2, _, err := b.Dispatch(context.Background(), intent, allowDecision(), time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	<-ctx.Done()
	if err := b.CommitExecution(ctx, lease2, intent); err == nil {
		t.Fatal("commit succeeded with cancelled context")
	}
	if lifecycleOf(lease2) == leaseConsumed {
		t.Fatal("cancelled commit consumed the lease")
	}
}

func TestCommitExecutionGenerationFirstRejectsStaleLease(t *testing.T) {
	b, _, sc := newTestBroker(t, 100)
	intent := httpIntent(sc)
	lease, _, err := b.Dispatch(context.Background(), intent, allowDecision(), time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	gen := b.PolicyGeneration()
	entered := make(chan struct{})
	release := make(chan struct{})
	b.commitBeforeLockHook = func() { close(entered); <-release }
	commitErr := make(chan error, 1)
	go func() { commitErr <- b.CommitExecution(context.Background(), lease, intent) }()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("commit never reached seam")
	}
	b.SetPolicyGeneration(gen + 1)
	close(release)
	select {
	case err := <-commitErr:
		if err == nil {
			t.Fatal("stale-generation commit succeeded")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("commit never returned")
	}
	if lifecycleOf(lease) == leaseConsumed {
		t.Fatal("stale-generation commit consumed the lease")
	}
	lease.Release()
}

// Revoke-first (G1 invariant): revocation linearizing while commit is
// paused before the boundary blocks commit; lease not consumed.
func TestCommitExecutionRevokeFirstBlocks(t *testing.T) {
	b, state, sc := newTestBroker(t, 100)
	intent := httpIntent(sc)
	lease, _, err := b.Dispatch(context.Background(), intent, allowDecision(), time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	entered := make(chan struct{})
	release := make(chan struct{})
	b.commitBeforeLockHook = func() { close(entered); <-release }
	commitErr := make(chan error, 1)
	go func() { commitErr <- b.CommitExecution(context.Background(), lease, intent) }()
	<-entered
	state.revoke()
	close(release)
	if err := <-commitErr; err == nil {
		t.Fatal("commit succeeded after revocation linearized first")
	}
	if lifecycleOf(lease) == leaseConsumed {
		t.Fatal("revoke-first commit consumed lease")
	}
	lease.Release()
}

// Cancel while paused before boundary: observable cancellation wins,
// lease remains Active (G2 semantics preserved).
func TestCommitExecutionCancelledWhilePaused(t *testing.T) {
	b, _, sc := newTestBroker(t, 100)
	intent := httpIntent(sc)
	lease, _, err := b.Dispatch(context.Background(), intent, allowDecision(), time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	entered := make(chan struct{})
	release := make(chan struct{})
	b.commitBeforeLockHook = func() { close(entered); <-release }
	commitErr := make(chan error, 1)
	go func() { commitErr <- b.CommitExecution(ctx, lease, intent) }()
	<-entered
	cancel()
	<-ctx.Done()
	close(release)
	if err := <-commitErr; err == nil {
		t.Fatal("commit succeeded after cancellation")
	}
	if got := lifecycleOf(lease); got != leaseActive {
		t.Fatalf("state=%s, want active", got)
	}
	lease.Release()
}

// Deadline passes while paused (watchdog isolated): final deadline
// check denies; lease remains Active per design §3.5, never consumed.
func TestCommitExecutionDeadlineExpiresWhilePaused(t *testing.T) {
	b, _, sc := newTestBroker(t, 100)
	intent := httpIntent(sc)
	lease, _, err := b.Dispatch(context.Background(), intent, allowDecision(), 300*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	lease.state.stopWatchdog()
	select {
	case <-lease.state.watchdogDone:
	case <-time.After(5 * time.Second):
		t.Fatal("watchdog did not exit")
	}
	entered := make(chan struct{})
	release := make(chan struct{})
	b.commitBeforeLockHook = func() { close(entered); <-release }
	commitErr := make(chan error, 1)
	go func() { commitErr <- b.CommitExecution(context.Background(), lease, intent) }()
	<-entered
	if wait := time.Until(lease.state.deadline) + 100*time.Millisecond; wait > 0 {
		time.Sleep(wait)
	}
	close(release)
	if err := <-commitErr; err == nil {
		t.Fatal("commit succeeded after deadline")
	}
	if got := lifecycleOf(lease); got == leaseConsumed {
		t.Fatal("expired lease consumed")
	}
	lease.Release()
}
