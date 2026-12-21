package planner

import (
	"context"
	"testing"
	"time"

	"ares/broker"
	"ares/pipe"
	edgev1 "ares/proto/ares/edge/v1"
)

// R2 commit gate at the planner boundary: kill/revocation, expiry, and
// cancellation injected between authorization and commitment must each
// error with ZERO outbound frames; the happy path emits exactly one.
func TestCommitGateBlocksEmission(t *testing.T) {
	newDispatcher := func(t *testing.T) (*Dispatcher, *DispatchState, intentFixture) {
		t.Helper()
		fixture := makeIntentFixture(t, 10)
		state := NewDispatchState(fixture.scope, allowCaps(), map[edgev1.Capability]bool{}, nil)
		d := &Dispatcher{
			state:     state,
			broker:    broker.New(state.Authority()),
			recorder:  &capturingRecorder{},
			session:   pipe.NewClientSession(0),
			outbound:  make(chan *edgev1.PipeDataFrame, 4),
			decisions: make(chan *edgev1.PipeDataFrame, 1),
			started:   make(chan struct{}),
			connected: true,
		}
		return d, state, fixture
	}
	assertNoFrame := func(t *testing.T, d *Dispatcher) {
		t.Helper()
		select {
		case frame := <-d.outbound:
			t.Fatalf("frame emitted despite failed commit: intent=%q", frame.GetIntent().GetIntentId())
		default:
		}
	}

	t.Run("emergency kill between authorization and commit", func(t *testing.T) {
		d, state, fixture := newDispatcher(t)
		d.beforeEmit = func() {
			func() {
				ticket, _ := state.Authority().Kill("test kill")
				_ = state.Authority().DeliverAndWait(ticket, []byte("kill"))
			}()
		}
		if _, err := d.Dispatch(context.Background(), fixture.intent, fixture.decision, time.Minute); err == nil {
			t.Fatal("Dispatch succeeded after kill")
		}
		assertNoFrame(t, d)
	})

	t.Run("expiry between authorization and commit", func(t *testing.T) {
		d, _, fixture := newDispatcher(t)
		d.beforeEmit = func() { time.Sleep(90 * time.Millisecond) }
		if _, err := d.Dispatch(context.Background(), fixture.intent, fixture.decision, 40*time.Millisecond); err == nil {
			t.Fatal("Dispatch succeeded after lease expiry")
		}
		assertNoFrame(t, d)
	})

	t.Run("cancellation between authorization and commit", func(t *testing.T) {
		d, _, fixture := newDispatcher(t)
		ctx, cancel := context.WithCancel(context.Background())
		d.beforeEmit = cancel
		if _, err := d.Dispatch(ctx, fixture.intent, fixture.decision, time.Minute); err == nil {
			t.Fatal("Dispatch succeeded after cancellation")
		}
		assertNoFrame(t, d)
	})

	t.Run("stale policy generation between authorization and commit", func(t *testing.T) {
		d, _, fixture := newDispatcher(t)
		// Lease is minted and authorized under generation 0; advancing the
		// generation before the commit gate must reject it with zero frames.
		d.beforeEmit = func() { d.broker.SetPolicyGeneration(1) }
		if _, err := d.Dispatch(context.Background(), fixture.intent, fixture.decision, time.Minute); err == nil {
			t.Fatal("Dispatch succeeded under stale policy generation")
		}
		assertNoFrame(t, d)
	})

	t.Run("happy path emits exactly one frame", func(t *testing.T) {
		d, _, fixture := newDispatcher(t)
		d.decisions <- &edgev1.PipeDataFrame{Decision: &edgev1.PolicyDecision{Status: edgev1.DecisionStatus_DECISION_ALLOW}}
		if _, err := d.Dispatch(context.Background(), fixture.intent, fixture.decision, time.Minute); err != nil {
			t.Fatalf("Dispatch: %v", err)
		}
		select {
		case <-d.outbound:
		default:
			t.Fatal("no frame emitted on happy path")
		}
		assertNoFrame(t, d) // exactly one
	})
}
