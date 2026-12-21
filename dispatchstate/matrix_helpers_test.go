package dispatchstate

// Commit 2 (G1 design v8 §4/§9) shared helpers for the deterministic
// contract matrix. Ordering assertions use seams/seeded state; polling
// below is only a hang guard for asynchronous writer outcomes, never
// the ordering mechanism under test.

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	edgev1 "ares/proto/ares/edge/v1"
)

func newAuthCfg(t *testing.T, cfg Config) (*Authority, *MemoryRecorder) {
	t.Helper()
	rec := NewMemoryRecorder()
	if cfg.Recorder == nil {
		cfg.Recorder = rec
	}
	a, err := NewAuthority(cfg, testScope())
	if err != nil {
		t.Fatal(err)
	}
	return a, rec
}

func newAuthScope(t *testing.T, cfg Config, sc *edgev1.SignedScope) *Authority {
	t.Helper()
	if cfg.Recorder == nil {
		cfg.Recorder = NewMemoryRecorder()
	}
	a, err := NewAuthority(cfg, sc)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func mintReq() MintRequest {
	return MintRequest{ScopeID: "scope-1", Digest: [32]byte{1}, Deadline: time.Now().Add(time.Minute)}
}

func mustDeliver(t *testing.T, a *Authority, ticket AuditTicket, payload string) {
	t.Helper()
	if err := a.DeliverAndWait(ticket, []byte(payload)); err != nil {
		t.Fatalf("deliver seq=%d: %v", ticket.Seq(), err)
	}
}

func reserve(t *testing.T, a *Authority) AuditTicket {
	t.Helper()
	ticket, err := a.ReserveAuditEvent(EventDispatchOutcome)
	if err != nil {
		t.Fatalf("reserve: %v", err)
	}
	return ticket
}

func chainSeqs(rec *MemoryRecorder) []uint64 {
	var out []uint64
	for _, r := range rec.Snapshot() {
		out = append(out, r.Seq)
	}
	return out
}

func assertChain(t *testing.T, rec *MemoryRecorder, want ...uint64) {
	t.Helper()
	got := chainSeqs(rec)
	if len(got) != len(want) {
		t.Fatalf("chain seqs=%v want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("chain seqs=%v want %v", got, want)
		}
	}
}

func waitFor(t *testing.T, msg string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("timeout waiting for %s", msg)
}

func isSealed(a *Authority) bool {
	a.seq.mu.Lock()
	defer a.seq.mu.Unlock()
	return a.seq.sealed
}

func nextExpected(a *Authority) uint64 {
	a.seq.mu.Lock()
	defer a.seq.mu.Unlock()
	return a.seq.nextExpected
}

func countersOf(a *Authority) counterSet {
	a.countersMu.Lock()
	defer a.countersMu.Unlock()
	return a.counters
}

func leaseState(t *testing.T, a *Authority, h LeaseHandle) string {
	t.Helper()
	info, ok := a.LeaseInfo(h)
	if !ok {
		t.Fatal("lease not found")
	}
	return info.State
}

// failRecorder fails Append for seq >= failFrom (or all when failFrom==0
// is never used; set failFrom=1 to fail everything).
type failRecorder struct {
	mem      *MemoryRecorder
	failFrom uint64
}

func (r *failRecorder) Append(ctx context.Context, rec StampedRecord) error {
	if rec.Seq >= r.failFrom {
		return errors.New("recorder failure (test)")
	}
	return r.mem.Append(ctx, rec)
}
func (r *failRecorder) Close() error { return nil }

type panicRecorder struct{ mem *MemoryRecorder }

func (r *panicRecorder) Append(context.Context, StampedRecord) error {
	panic("recorder panic (test)")
}
func (r *panicRecorder) Close() error { return nil }

// blockRecorder blocks Append of blockSeq until released (or ctx done
// when respectCtx), signalling entry exactly once.
type blockRecorder struct {
	mem        *MemoryRecorder
	blockSeq   uint64
	respectCtx bool
	entered    chan struct{}
	release    chan struct{}
	once       sync.Once
}

func newBlockRecorder(blockSeq uint64, respectCtx bool) *blockRecorder {
	return &blockRecorder{mem: NewMemoryRecorder(), blockSeq: blockSeq,
		respectCtx: respectCtx, entered: make(chan struct{}), release: make(chan struct{})}
}

func (r *blockRecorder) Append(ctx context.Context, rec StampedRecord) error {
	if rec.Seq == r.blockSeq {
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
	return r.mem.Append(ctx, rec)
}
func (r *blockRecorder) Close() error { return nil }

// sealByRecorderFailure drives a fresh authority to the sealed state:
// seq1 appends, seq2 append fails and seals the writer.
func sealByRecorderFailure(t *testing.T) (*Authority, *MemoryRecorder) {
	t.Helper()
	mem := NewMemoryRecorder()
	a := newAuthScope(t, Config{Recorder: &failRecorder{mem: mem, failFrom: 2}}, testScope())
	mustDeliver(t, a, reserve(t, a), "one")
	bad := reserve(t, a)
	if err := a.DeliverAudit(bad, AuditEvent{Payload: []byte("two")}); err != nil {
		t.Fatal(err)
	}
	if err := a.WaitAudit(bad); !errors.Is(err, ErrAuditFailed) {
		t.Fatalf("wait failing slot: %v", err)
	}
	waitFor(t, "writer sealed", func() bool { return isSealed(a) })
	waitFor(t, "degraded latch", func() bool { return a.Degraded() })
	return a, mem
}
