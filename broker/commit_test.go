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
