package dispatchstate

// T-B1…T-B11 cancellation matrix (design v8 §4 correction B, §3.5).
// Cancellation tests synchronize on Done() closed / Err() non-nil,
// never merely on cancel() having returned [V7-W].

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// seamPause installs the final-check seam; commit blocks inside the
// boundary until release is closed.
func seamPause(a *Authority) (entered chan struct{}, release chan struct{}) {
	entered = make(chan struct{})
	release = make(chan struct{})
	var once sync.Once
	a.commitFinalCheckHook = func() {
		once.Do(func() { close(entered) })
		<-release
	}
	return entered, release
}

type commitResult struct {
	ticket AuditTicket
	err    error
}

func commitAsync(a *Authority, h LeaseHandle, c Cancellation) chan commitResult {
	ch := make(chan commitResult, 1)
	go func() {
		ticket, err := a.CommitLease(h, [32]byte{1}, c)
		ch <- commitResult{ticket, err}
	}()
	return ch
}

func awaitCommit(t *testing.T, ch chan commitResult) commitResult {
	t.Helper()
	select {
	case r := <-ch:
		return r
	case <-time.After(5 * time.Second):
		t.Fatal("commit never returned")
		return commitResult{}
	}
}

// T-B1 + T-B8: already cancelled and observed before extraction/final
// check → denied, lease Active, auditable denial.
func TestTB1B8AlreadyCancelledObserved(t *testing.T) {
	a, rec := newTestAuthority(t)
	h := mint(t, a)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	<-ctx.Done() // observed, not merely requested
	if ctx.Err() == nil {
		t.Fatal("setup: Err must be non-nil")
	}
	c := CancellationFromContext(ctx) // extraction after cancellation (T-B8)
	ticket, err := a.CommitLease(h, [32]byte{1}, c)
	if !errors.Is(err, ErrCancelled) {
		t.Fatalf("commit: %v want ErrCancelled", err)
	}
	if got := leaseState(t, a, h); got != "active" {
		t.Fatalf("lease=%s want active", got)
	}
	if !ticket.Valid() || ticket.Kind() != EventCommitDenied {
		t.Fatalf("denial ticket valid=%v kind=%d want commit-denied", ticket.Valid(), ticket.Kind())
	}
	mustDeliver(t, a, ticket, "commit-denied")
	assertChain(t, rec, 1, 2)
}

// T-B2: bridge-stall regression. Cancellation observable while commit
// is seam-paused inside the boundary; a test-local goroutine
// simulating the v5 bridge is deliberately never released until after
// the assertion. Outcome must not depend on it.
func TestTB2BridgeStallRegression(t *testing.T) {
	a, _ := newTestAuthority(t)
	h := mint(t, a)
	ctx, cancel := context.WithCancel(context.Background())
	c := CancellationFromContext(ctx)
	entered, release := seamPause(a)
	resCh := commitAsync(a, h, c)
	<-entered
	bridgeRelease := make(chan struct{})
	bridgeDone := make(chan struct{})
	go func() { // simulated v5 bridge: stalled forever during the test
		defer close(bridgeDone)
		<-bridgeRelease
	}()
	defer func() { close(bridgeRelease); <-bridgeDone }()
	cancel()
	<-ctx.Done() // synchronized on closure before releasing the seam
	close(release)
	r := awaitCommit(t, resCh)
	if !errors.Is(r.err, ErrCancelled) {
		t.Fatalf("commit: %v want ErrCancelled despite stalled bridge", r.err)
	}
	if got := leaseState(t, a, h); got != "active" {
		t.Fatalf("lease=%s want active", got)
	}
	mustDeliver(t, a, r.ticket, "commit-denied")
}

// T-B2 companion: cancel racing seam release — either linearization
// wins; assert the XOR (denied+Active XOR consumed), never a third
// outcome.
func TestTB2CompanionCancelRaceXOR(t *testing.T) {
	for i := 0; i < 30; i++ {
		a, _ := newTestAuthority(t)
		h := mint(t, a)
		ctx, cancel := context.WithCancel(context.Background())
		c := CancellationFromContext(ctx)
		entered, release := seamPause(a)
		resCh := commitAsync(a, h, c)
		<-entered
		go cancel() // Done may or may not be closed at the final check
		close(release)
		r := awaitCommit(t, resCh)
		denied := errors.Is(r.err, ErrCancelled) && leaseState(t, a, h) == "active"
		consumed := r.err == nil && leaseState(t, a, h) == "consumed"
		if denied == consumed {
			t.Fatalf("iter %d: err=%v state=%s; want exactly one linearization", i, r.err, leaseState(t, a, h))
		}
		mustDeliver(t, a, r.ticket, "outcome")
		cancel()
	}
}

// T-B3: manual source cancelled while seam-paused inside the boundary.
func TestTB3ManualCancelWhileSeamPaused(t *testing.T) {
	a, _ := newTestAuthority(t)
	h := mint(t, a)
	c := NewCancellation()
	entered, release := seamPause(a)
	resCh := commitAsync(a, h, c)
	<-entered
	done := make(chan struct{})
	go func() { c.Cancel(); close(done) }()
	<-done // channel closure completed before the final select
	select {
	case <-c.Done():
	default:
		t.Fatal("manual Done not closed after Cancel returned")
	}
	close(release)
	r := awaitCommit(t, resCh)
	if !errors.Is(r.err, ErrCancelled) {
		t.Fatalf("commit: %v want ErrCancelled", r.err)
	}
	if got := leaseState(t, a, h); got != "active" {
		t.Fatalf("lease=%s want active", got)
	}
	c.Cancel() // idempotent
	mustDeliver(t, a, r.ticket, "commit-denied")
}

// T-B4: cancel after consumption — no rollback, exactly one attempt.
func TestTB4CancelAfterConsumption(t *testing.T) {
	a, rec := newTestAuthority(t)
	h := mint(t, a)
	ctx, cancel := context.WithCancel(context.Background())
	ticket, err := a.CommitLease(h, [32]byte{1}, CancellationFromContext(ctx))
	if err != nil {
		t.Fatal(err)
	}
	cancel()
	<-ctx.Done()
	mustDeliver(t, a, ticket, "commit")
	if got := leaseState(t, a, h); got != "consumed" {
		t.Fatalf("lease=%s want consumed (no rollback)", got)
	}
	dt, err := a.CommitLease(h, [32]byte{1}, NeverCancelled())
	if !errors.Is(err, ErrAlreadyTerminal) {
		t.Fatalf("second commit: %v want ErrAlreadyTerminal", err)
	}
	mustDeliver(t, a, dt, "commit-denied")
	assertChain(t, rec, 1, 2, 3) // mint, commit, commit-denied
}

// T-B5: lease deadline and extracted context deadline expiring while
// seam-paused deny; deadline is evaluated before cancellation when
// both hold.
func TestTB5DeadlineBeforeTransitionAndCancel(t *testing.T) {
	// Lease deadline passes while paused.
	a, _ := newTestAuthority(t)
	deadline := time.Now().Add(120 * time.Millisecond)
	h, ticket, err := a.AdmitMint(MintRequest{ScopeID: "scope-1", Digest: [32]byte{1},
		Deadline: deadline})
	if err != nil {
		t.Fatal(err)
	}
	mustDeliver(t, a, ticket, "mint")
	entered, release := seamPause(a)
	resCh := commitAsync(a, h, NeverCancelled())
	<-entered
	// NB: do not call Authority reads here — commit holds the boundary
	// at the seam; poll the captured deadline instead.
	waitFor(t, "lease deadline passed", func() bool { return !deadline.After(time.Now()) })
	close(release)
	r := awaitCommit(t, resCh)
	if !errors.Is(r.err, ErrDeadlinePassed) {
		t.Fatalf("lease deadline: %v want ErrDeadlinePassed", r.err)
	}
	if got := leaseState(t, a, h); got != "active" {
		t.Fatalf("lease=%s want active", got)
	}
	mustDeliver(t, a, r.ticket, "commit-denied")

	// Context deadline + cancellation both hold at final check:
	// deadline wins (evaluated first).
	b, _ := newTestAuthority(t)
	hb := mint(t, b)
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Millisecond)
	defer cancel()
	c := CancellationFromContext(ctx)
	entered, release = seamPause(b)
	resCh = commitAsync(b, hb, c)
	<-entered
	<-ctx.Done() // both deadline passed and Done closed
	close(release)
	r = awaitCommit(t, resCh)
	if !errors.Is(r.err, ErrDeadlinePassed) {
		t.Fatalf("ctx deadline+cancel: %v want ErrDeadlinePassed (deadline first)", r.err)
	}
	if got := leaseState(t, b, hb); got != "active" {
		t.Fatalf("lease=%s want active", got)
	}
	mustDeliver(t, b, r.ticket, "commit-denied")
}

// T-B6: concurrent cancel/commit hammer, exactly one linearization
// per iteration under -race.
func TestTB6CancelCommitHammerXOR(t *testing.T) {
	for i := 0; i < 50; i++ {
		a, _ := newTestAuthority(t)
		h := mint(t, a)
		ctx, cancel := context.WithCancel(context.Background())
		c := CancellationFromContext(ctx)
		var wg sync.WaitGroup
		wg.Add(2)
		var r commitResult
		go func() { defer wg.Done(); cancel() }()
		go func() {
			defer wg.Done()
			ticket, err := a.CommitLease(h, [32]byte{1}, c)
			r = commitResult{ticket, err}
		}()
		wg.Wait()
		denied := errors.Is(r.err, ErrCancelled) && leaseState(t, a, h) == "active"
		consumed := r.err == nil && leaseState(t, a, h) == "consumed"
		if denied == consumed {
			t.Fatalf("iter %d: err=%v state=%s", i, r.err, leaseState(t, a, h))
		}
		mustDeliver(t, a, r.ticket, "outcome")
	}
}

// T-B9: nil-Done context extraction is invalid and fails closed;
// NeverCancelled is the explicit opt-in that commits.
func TestTB9NilDoneFailsClosed(t *testing.T) {
	a, _ := newTestAuthority(t)
	h := mint(t, a)
	if CancellationFromContext(context.Background()).Valid() {
		t.Fatal("background extraction must be invalid")
	}
	if CancellationFromContext(nil).Valid() {
		t.Fatal("nil context extraction must be invalid")
	}
	if (Cancellation{}).Valid() {
		t.Fatal("zero Cancellation must be invalid")
	}
	ticket, err := a.CommitLease(h, [32]byte{1}, CancellationFromContext(context.Background()))
	if !errors.Is(err, ErrNoCancelSignal) {
		t.Fatalf("commit nil-Done: %v want ErrNoCancelSignal", err)
	}
	if got := leaseState(t, a, h); got != "active" {
		t.Fatalf("lease=%s want active", got)
	}
	mustDeliver(t, a, ticket, "commit-denied")
	ct, err := a.CommitLease(h, [32]byte{1}, NeverCancelled())
	if err != nil {
		t.Fatalf("NeverCancelled commit: %v", err)
	}
	mustDeliver(t, a, ct, "commit")
	if got := leaseState(t, a, h); got != "consumed" {
		t.Fatalf("lease=%s want consumed", got)
	}
}

// shiftingContext returns a different Done channel on every call.
type shiftingContext struct {
	chans     []chan struct{}
	doneCalls atomic.Int64
	dlCalls   atomic.Int64
}

func (s *shiftingContext) Deadline() (time.Time, bool) { s.dlCalls.Add(1); return time.Time{}, false }
func (s *shiftingContext) Done() <-chan struct{} {
	n := s.doneCalls.Add(1)
	return s.chans[n-1]
}
func (s *shiftingContext) Err() error    { return nil }
func (s *shiftingContext) Value(any) any { return nil }

var _ context.Context = (*shiftingContext)(nil)

// T-B10: extraction stores the first Done channel; exactly one Done()
// call; closing a later channel has no effect, closing the first denies.
func TestTB10ChannelIdentity(t *testing.T) {
	sc := &shiftingContext{chans: []chan struct{}{make(chan struct{}), make(chan struct{}), make(chan struct{})}}
	c := CancellationFromContext(sc)
	if got := sc.doneCalls.Load(); got != 1 {
		t.Fatalf("Done() calls=%d want exactly 1", got)
	}
	if got := sc.dlCalls.Load(); got != 1 {
		t.Fatalf("Deadline() calls=%d want exactly 1", got)
	}
	if c.Done() != (<-chan struct{})(sc.chans[0]) {
		t.Fatal("extracted channel is not the first Done() channel")
	}
	a, _ := newTestAuthority(t)
	h := mint(t, a)
	close(sc.chans[1]) // later-returned channel: no effect
	ct, err := a.CommitLease(h, [32]byte{1}, c)
	if err != nil {
		t.Fatalf("commit after closing later channel: %v", err)
	}
	mustDeliver(t, a, ct, "commit")
	if got := sc.doneCalls.Load(); got != 1 {
		t.Fatalf("Done() calls after commit=%d want 1 (no second call in boundary)", got)
	}
	// Closing the first channel denies a fresh lease.
	h2 := mint(t, a)
	close(sc.chans[0])
	ticket, err := a.CommitLease(h2, [32]byte{1}, c)
	if !errors.Is(err, ErrCancelled) {
		t.Fatalf("commit after closing first channel: %v want ErrCancelled", err)
	}
	if got := leaseState(t, a, h2); got != "active" {
		t.Fatalf("lease=%s want active", got)
	}
	mustDeliver(t, a, ticket, "commit-denied")
}

// lyingContext: Done never closes, Err() non-nil after extraction.
type lyingContext struct{ done chan struct{} }

func (l *lyingContext) Deadline() (time.Time, bool) { return time.Time{}, false }
func (l *lyingContext) Done() <-chan struct{}       { return l.done }
func (l *lyingContext) Err() error                  { return context.Canceled }
func (l *lyingContext) Value(any) any               { return nil }

// T-B11: documented caller-owned-context contract — the boundary
// observes only the extracted channel, so a lying context commits if
// Authority checks pass; revocation/degraded still deny independently.
func TestTB11LyingContextContract(t *testing.T) {
	a, _ := newTestAuthority(t)
	h := mint(t, a)
	c := CancellationFromContext(&lyingContext{done: make(chan struct{})})
	if !c.Valid() {
		t.Fatal("lying context extraction should be valid (Done non-nil)")
	}
	ct, err := a.CommitLease(h, [32]byte{1}, c)
	if err != nil {
		t.Fatalf("lying-context commit: %v (contract: channel is the signal)", err)
	}
	mustDeliver(t, a, ct, "commit")

	// Revocation denies independently of the lying channel.
	b, _ := newTestAuthority(t)
	hb := mint(t, b)
	rt, _ := b.Revoke("scope-1")
	mustDeliver(t, b, rt, "revoke")
	if _, err := b.CommitLease(hb, [32]byte{1}, c); !errors.Is(err, ErrRevoked) {
		t.Fatalf("revoked+lying: %v want ErrRevoked", err)
	}
	// Degraded denies independently.
	d, _ := newTestAuthority(t)
	hd := mint(t, d)
	d.MarkDegraded("test")
	if _, err := d.CommitLease(hd, [32]byte{1}, c); !errors.Is(err, ErrDegraded) {
		t.Fatalf("degraded+lying: %v want ErrDegraded", err)
	}
}
