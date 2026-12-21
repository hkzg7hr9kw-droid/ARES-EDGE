package broker

// G1 Commit 2 broker-side matrix (design v8 §4): single-Authority
// identity, reviewed surface pin, audit-before-emission (base 8e/8f),
// mint audit failure lease killed (T-H1). Base 1/2/3 already exist:
// TestCommitExecutionRevokeFirstBlocks (revoke-first seam),
// TestCommitExecutionConsumesExactlyOnce (commit-first), and
// TestExecuteCommitGateBlocksPreflightMutations/revoke (preflight
// revoke → zero outbound requests) in http_test.go.

import (
	"context"
	"errors"
	"reflect"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"ares/dispatchstate"
)

// seqRecorder is a dispatchstate.Recorder double: records appended
// seqs, optionally failing/blocking a chosen seq.
type seqRecorder struct {
	mu         sync.Mutex
	seqs       []uint64
	failFrom   uint64 // 0 = never fail
	blockSeq   uint64 // 0 = never block
	respectCtx bool
	entered    chan struct{}
	release    chan struct{}
	once       sync.Once
}

func (r *seqRecorder) Append(ctx context.Context, rec dispatchstate.StampedRecord) error {
	if r.blockSeq != 0 && rec.Seq == r.blockSeq {
		r.once.Do(func() { close(r.entered) })
		if r.respectCtx {
			select {
			case <-r.release:
			case <-ctx.Done():
				return ctx.Err()
			}
		} else {
			<-r.release
		}
	}
	if r.failFrom != 0 && rec.Seq >= r.failFrom {
		return errors.New("recorder failure (test)")
	}
	r.mu.Lock()
	r.seqs = append(r.seqs, rec.Seq)
	r.mu.Unlock()
	return nil
}
func (r *seqRecorder) Close() error { return nil }
func (r *seqRecorder) snapshot() []uint64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]uint64(nil), r.seqs...)
}

func brokerWithRecorder(t *testing.T, cfg dispatchstate.Config) (*Broker, *dispatchstate.Authority, *seqRecorder) {
	t.Helper()
	sc := signedScope(t, "scope-broker-1", 100)
	rec := &seqRecorder{entered: make(chan struct{}), release: make(chan struct{})}
	cfg.Recorder = rec
	auth, err := dispatchstate.NewAuthority(cfg, sc)
	if err != nil {
		t.Fatal(err)
	}
	return New(auth), auth, rec
}

// Single-Authority pointer identity across broker construction paths
// that exist: New(auth), lease binding, nil-auth fail-closed.
func TestG1SingleAuthorityIdentityBroker(t *testing.T) {
	b, state, sc := newTestBroker(t, 100)
	if b.Authority() != state.auth {
		t.Fatal("broker Authority is not the construction Authority pointer")
	}
	intent := httpIntent(sc)
	lease, _, err := b.Dispatch(context.Background(), intent, allowDecision(), time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if lease.auth != state.auth {
		t.Fatal("lease bound to a different Authority instance")
	}
	lease.Release()
	// Nil authority fails closed on both paths.
	nb := New(nil)
	if _, _, err := nb.Dispatch(context.Background(), intent, allowDecision(), time.Minute); err == nil {
		t.Fatal("nil-authority Dispatch succeeded")
	}
	if err := nb.CommitExecution(context.Background(), lease, intent); err == nil {
		t.Fatal("nil-authority CommitExecution succeeded")
	}
}

// Reviewed broker surface pin. NOTE (flagged for review): Broker
// exposes Authority() — any holder can call typed Authority
// operations directly, bypassing broker binding checks (though never
// the Authority boundary itself). Recommendation: narrow to
// composition-root-only or remove once dispatcher wiring lands;
// pinned here so the surface cannot grow silently. Prod code is not
// changed in Commit 2 (tests only).
func TestG1BrokerSurfacePinned(t *testing.T) {
	wantBroker := []string{"Authority", "AuthorizeExecution", "CommitExecution", "Dispatch", "PolicyGeneration", "SetPolicyGeneration"}
	// OnLeaseExpired is an exported field (watchdog callback, outside
	// all locks), not a method; pinned via field check below.
	var got []string
	bt := reflect.TypeOf(&Broker{})
	for i := 0; i < bt.NumMethod(); i++ {
		got = append(got, bt.Method(i).Name)
	}
	sort.Strings(got)
	if !reflect.DeepEqual(got, wantBroker) {
		t.Fatalf("Broker surface changed:\ngot  %v\nwant %v", got, wantBroker)
	}
	wantLease := []string{"Capability", "Deadline", "Generation", "IntentID", "KillReason", "Release", "ScopeID"}
	got = nil
	lt := reflect.TypeOf(&Lease{})
	for i := 0; i < lt.NumMethod(); i++ {
		got = append(got, lt.Method(i).Name)
	}
	sort.Strings(got)
	if !reflect.DeepEqual(got, wantLease) {
		t.Fatalf("Lease surface changed:\ngot  %v\nwant %v", got, wantLease)
	}
	// No stray dispatch-state fields; exactly one Authority pointer
	// per holder type (embedded walk).
	for _, typ := range []reflect.Type{reflect.TypeOf(Broker{}), reflect.TypeOf(Lease{}), reflect.TypeOf(leaseState{})} {
		authPtrs := 0
		for i := 0; i < typ.NumField(); i++ {
			f := typ.Field(i)
			if f.Name == "stateMu" || f.Name == "sequencer" {
				t.Errorf("%s has stray field %s", typ.Name(), f.Name)
			}
			if f.Type == reflect.TypeOf(&dispatchstate.Authority{}) {
				authPtrs++
			}
			if f.Anonymous {
				t.Errorf("%s embeds %s (no embedded state holders)", typ.Name(), f.Type)
			}
		}
		want := 1
		if typ.Name() == "leaseState" {
			want = 0
		}
		if authPtrs != want {
			t.Errorf("%s Authority pointers=%d want %d", typ.Name(), authPtrs, want)
		}
	}
}

// T-H1 broker level: mint audit append failure → lease killed, never
// exposed, Dispatch denied, degraded latched.
func TestG1MintAuditFailureLeaseKilled(t *testing.T) {
	// Fail the mint append (seq1).
	b2, auth2, rec2 := brokerWithRecorder(t, dispatchstate.Config{})
	rec2.failFrom = 1
	sc := signedScope(t, "scope-broker-1", 100)
	intent := httpIntent(sc)
	lease, dec, err := b2.Dispatch(context.Background(), intent, allowDecision(), time.Minute)
	if err == nil || lease != nil {
		t.Fatalf("Dispatch with failing mint audit: lease=%v err=%v want denial", lease, err)
	}
	if dec == nil || !strings.Contains(dec.GetReason(), "mint audit") {
		t.Fatalf("decision=%+v want mint-audit denial", dec)
	}
	if !auth2.Degraded() {
		t.Fatal("mint audit failure must latch degraded")
	}
	rep := auth2.FinalizeTerminationReport(time.Second)
	foundKill := false
	for _, e := range rep.Ring {
		if e.Operation == "lease-kill" {
			foundKill = true
		}
	}
	if !foundKill {
		t.Fatalf("ring=%+v want lease-kill record (lease killed, never usable)", rep.Ring)
	}
	if got := rec2.snapshot(); len(got) != 0 {
		t.Fatalf("chain=%v want empty (mint never appended)", got)
	}
}

// Base 8e broker level: commit audit append failure suppresses
// emission; lease stays Consumed; degraded.
func TestG1CommitAuditFailureSuppressesEmission(t *testing.T) {
	b, auth, rec := brokerWithRecorder(t, dispatchstate.Config{})
	rec.failFrom = 2 // mint seq1 appends, commit seq2 fails
	sc := signedScope(t, "scope-broker-1", 100)
	intent := httpIntent(sc)
	lease, _, err := b.Dispatch(context.Background(), intent, allowDecision(), time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	err = b.CommitExecution(context.Background(), lease, intent)
	if err == nil || !strings.Contains(err.Error(), "emission suppressed") {
		t.Fatalf("CommitExecution: %v want emission-suppressed error", err)
	}
	if got := lifecycleOf(lease); got != leaseConsumed {
		t.Fatalf("lease=%s want consumed (no retry/resurrection)", got)
	}
	if !auth.Degraded() || auth.ExitCode() != 3 {
		t.Fatalf("degraded=%v exit=%d", auth.Degraded(), auth.ExitCode())
	}
	if got := rec.snapshot(); len(got) != 1 || got[0] != 1 {
		t.Fatalf("chain=%v want [1] prefix", got)
	}
	if err := b.CommitExecution(context.Background(), lease, intent); err == nil {
		t.Fatal("second commit succeeded after audit failure")
	}
}

// Base 8f: blocked append blocks CommitExecution return; release
// emits (returns success) exactly once. Append-timeout variant
// suppresses.
func TestG1AuditBeforeEmissionBlockedAppend(t *testing.T) {
	b, _, rec := brokerWithRecorder(t, dispatchstate.Config{})
	rec.blockSeq = 2 // commit append blocks
	sc := signedScope(t, "scope-broker-1", 100)
	intent := httpIntent(sc)
	lease, _, err := b.Dispatch(context.Background(), intent, allowDecision(), time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- b.CommitExecution(context.Background(), lease, intent) }()
	<-rec.entered // writer is inside Append for the commit event
	select {
	case err := <-done:
		t.Fatalf("CommitExecution returned %v before audit append completed", err)
	case <-time.After(100 * time.Millisecond):
	}
	close(rec.release)
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("CommitExecution after release: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("CommitExecution never returned after append release")
	}
	if got := lifecycleOf(lease); got != leaseConsumed {
		t.Fatalf("lease=%s want consumed", got)
	}
	if got := rec.snapshot(); len(got) != 2 {
		t.Fatalf("chain=%v want mint+commit", got)
	}
	if err := b.CommitExecution(context.Background(), lease, intent); err == nil {
		t.Fatal("second commit succeeded (exactly-once violated)")
	}
}

func TestG1AuditAppendTimeoutSuppresses(t *testing.T) {
	cfg := dispatchstate.Config{
		GapTimeout: 50 * time.Millisecond, AppendDeadline: 50 * time.Millisecond,
		CommitWaitDeadline: 100 * time.Millisecond, AckWaitDeadline: 100 * time.Millisecond,
		DrainDeadline: 100 * time.Millisecond,
	}
	b, auth, rec := brokerWithRecorder(t, cfg)
	rec.blockSeq = 2
	rec.respectCtx = true // recorder honors append deadline ctx
	sc := signedScope(t, "scope-broker-1", 100)
	intent := httpIntent(sc)
	lease, _, err := b.Dispatch(context.Background(), intent, allowDecision(), time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	err = b.CommitExecution(context.Background(), lease, intent)
	if err == nil {
		t.Fatal("CommitExecution succeeded despite append timeout")
	}
	if got := lifecycleOf(lease); got != leaseConsumed {
		t.Fatalf("lease=%s want consumed", got)
	}
	if !auth.Degraded() {
		t.Fatal("append timeout must latch degraded")
	}
	close(rec.release)
}
