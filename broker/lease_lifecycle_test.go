package broker

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// R2: kill-vs-consume race — exactly one terminal transition wins, and the
// loser observes failure. Repeated from a common barrier under -race.
func TestLeaseKillVsConsumeExactlyOneWinner(t *testing.T) {
	const iterations = 300
	var consumeWins, killWins atomic.Int64
	for i := 0; i < iterations; i++ {
		b, _, sc := newTestBroker(t, 100000)
		intent := httpIntent(sc)
		lease, _, err := b.Dispatch(context.Background(), intent, allowDecision(), time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		cp := *lease
		var expired atomic.Int64
		b.OnLeaseExpired = func(l *Lease) { expired.Add(1) }
		start := make(chan struct{})
		var wg sync.WaitGroup
		var consumed bool
		wg.Add(2)
		go func() { defer wg.Done(); <-start; consumed = tryConsume(b, &cp, intent) }()
		go func() { defer wg.Done(); <-start; b.killLease(lease, "race kill") }()
		close(start)
		wg.Wait()

		state := lifecycleOf(lease)
		switch {
		case consumed:
			consumeWins.Add(1)
			if state != leaseConsumed {
				t.Fatalf("iter %d: consume won but state=%s", i, state)
			}
			if expired.Load() != 0 {
				t.Fatalf("iter %d: OnLeaseExpired fired after consume won", i)
			}
		default:
			killWins.Add(1)
			if state != leaseKilled {
				t.Fatalf("iter %d: kill won but state=%s consumed=%v", i, state, consumed)
			}
			if expired.Load() != 1 {
				t.Fatalf("iter %d: OnLeaseExpired=%d, want 1", i, expired.Load())
			}
		}
		// Terminal: nothing resurrects, whichever won.
		lease.Release()
		cp.Release()
		b.killLease(lease, "second kill")
		if tryConsume(b, lease, intent) || tryConsume(b, &cp, intent) {
			t.Fatalf("iter %d: terminal lease resurrected", i)
		}
		if err := b.AuthorizeExecution(lease, httpIntent(sc)); err == nil {
			t.Fatalf("iter %d: terminal lease authorized execution", i)
		}
	}
	t.Logf("consume wins=%d kill wins=%d of %d", consumeWins.Load(), killWins.Load(), iterations)
}

// R2: every terminal transition is final — expiration, cancellation,
// release, consume, kill — and no later transition resurrects the lease.
func TestLeaseTerminalTransitionsAreFinal(t *testing.T) {
	t.Run("release then everything fails", func(t *testing.T) {
		b, _, sc := newTestBroker(t, 25)
		intent := httpIntent(sc)
		lease, _, err := b.Dispatch(context.Background(), intent, allowDecision(), time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		lease.Release()
		if lifecycleOf(lease) != leaseReleased {
			t.Fatal("release must win Active→Released")
		}
		b.killLease(lease, "after release")
		if tryConsume(b, lease, intent) {
			t.Fatal("released lease consumed")
		}
		if lease.KillReason() != "" {
			t.Fatal("kill after release must not record a kill")
		}
		if err := b.AuthorizeExecution(lease, httpIntent(sc)); err == nil {
			t.Fatal("released lease authorized")
		}
	})
	t.Run("consume then kill/release cannot resurrect", func(t *testing.T) {
		b, _, sc := newTestBroker(t, 25)
		var expired atomic.Int64
		b.OnLeaseExpired = func(l *Lease) { expired.Add(1) }
		intent := httpIntent(sc)
		lease, _, err := b.Dispatch(context.Background(), intent, allowDecision(), time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		if !tryConsume(b, lease, intent) {
			t.Fatal("first consume must win")
		}
		b.killLease(lease, "after consume")
		lease.Release()
		if expired.Load() != 0 || lease.KillReason() != "" {
			t.Fatal("kill after consume must be a no-op")
		}
		if tryConsume(b, lease, intent) {
			t.Fatal("consumed lease consumed again")
		}
	})
	t.Run("kill then consume/release cannot resurrect", func(t *testing.T) {
		b, _, sc := newTestBroker(t, 25)
		intent := httpIntent(sc)
		lease, _, err := b.Dispatch(context.Background(), intent, allowDecision(), time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		b.killLease(lease, "explicit kill")
		lease.Release()
		if tryConsume(b, lease, intent) {
			t.Fatal("killed lease consumed")
		}
		if err := b.AuthorizeExecution(lease, httpIntent(sc)); err == nil {
			t.Fatal("killed lease authorized")
		}
	})
	t.Run("expiration kills and stays terminal", func(t *testing.T) {
		b, _, sc := newTestBroker(t, 25)
		intent := httpIntent(sc)
		lease, _, err := b.Dispatch(context.Background(), intent, allowDecision(), 20*time.Millisecond)
		if err != nil {
			t.Fatal(err)
		}
		deadline := time.Now().Add(2 * time.Second)
		for lifecycleOf(lease) == leaseActive && time.Now().Before(deadline) {
			time.Sleep(2 * time.Millisecond)
		}
		if lifecycleOf(lease) != leaseKilled {
			t.Fatal("expired lease must be killed by watchdog")
		}
		lease.Release()
		if tryConsume(b, lease, intent) {
			t.Fatal("expired lease consumed after release")
		}
	})
	t.Run("context cancellation kills and stays terminal", func(t *testing.T) {
		b, _, sc := newTestBroker(t, 25)
		ctx, cancel := context.WithCancel(context.Background())
		intent := httpIntent(sc)
		lease, _, err := b.Dispatch(ctx, intent, allowDecision(), time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		cancel()
		deadline := time.Now().Add(2 * time.Second)
		for lifecycleOf(lease) == leaseActive && time.Now().Before(deadline) {
			time.Sleep(2 * time.Millisecond)
		}
		if lifecycleOf(lease) != leaseKilled {
			t.Fatal("cancelled lease must be killed by watchdog")
		}
		lease.Release()
		if tryConsume(b, lease, intent) {
			t.Fatal("cancelled lease consumed after release")
		}
	})
	t.Run("release races consume and kill: one winner", func(t *testing.T) {
		for i := 0; i < 200; i++ {
			b, _, sc := newTestBroker(t, 100000)
			intent := httpIntent(sc)
			lease, _, err := b.Dispatch(context.Background(), intent, allowDecision(), time.Minute)
			if err != nil {
				t.Fatal(err)
			}
			start := make(chan struct{})
			var wg sync.WaitGroup
			var consumed atomic.Bool
			wg.Add(3)
			go func() { defer wg.Done(); <-start; consumed.Store(tryConsume(b, lease, intent)) }()
			go func() { defer wg.Done(); <-start; b.killLease(lease, "race") }()
			go func() { defer wg.Done(); <-start; lease.Release() }()
			close(start)
			wg.Wait()
			state := lifecycleOf(lease)
			if consumed.Load() && state != leaseConsumed {
				t.Fatalf("iter %d: consume reported win, state=%s", i, state)
			}
			if state == leaseActive {
				t.Fatalf("iter %d: no terminal transition won", i)
			}
			if tryConsume(b, lease, intent) {
				t.Fatalf("iter %d: terminal lease resurrected", i)
			}
		}
	})
}
