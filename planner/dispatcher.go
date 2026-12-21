package planner

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"sync"
	"time"

	"ares/broker"
	"ares/pipe"
	edgev1 "ares/proto/ares/edge/v1"
	"google.golang.org/protobuf/proto"
)

const (
	// decisionWait caps how long Dispatch blocks for the Edge's return-path
	// PolicyDecision after emitting the intent frame.
	decisionWait = 30 * time.Second
)

// heartbeatInterval is the control-plane heartbeat cadence (10s in
// production; test-only code may shorten it).
var heartbeatInterval = 10 * time.Second

// Config configures a Dispatcher.
type Config struct {
	// ClientID identifies this planner in HandshakeRequest.
	ClientID string
	// ServerAddr and ServerName target the Edge endpoint.
	ServerAddr string
	ServerName string
	// CAPEM verifies the Edge; CertPEM/KeyPEM present the planner leaf.
	CAPEM   []byte
	CertPEM []byte
	KeyPEM  []byte
	// BackoffBase overrides the reconnect backoff base (0 = 1s).
	BackoffBase time.Duration
	// Recorder receives one evidence record per dispatch outcome and per
	// EmergencyKill. It is optional; nil disables evidence recording.
	// *evidence.Chain from the composition root satisfies the interface.
	Recorder EvidenceRecorder
}

// Dispatcher composes the planner dispatch pipeline over the frozen
// pipe.TransportClient: Evaluate and Reverify happen upstream; Dispatch
// adds the broker lease gate and emits the intent frame only under a live
// single-use lease.
type Dispatcher struct {
	client    *pipe.TransportClient
	state     *DispatchState
	broker    *broker.Broker
	recorder  EvidenceRecorder
	session   *pipe.ClientSession
	outbound  chan *edgev1.PipeDataFrame
	decisions chan *edgev1.PipeDataFrame

	mu                     sync.Mutex
	connected              bool
	startOnce              sync.Once
	started                chan struct{}
	clientIDValue          string
	evidenceDegraded       bool
	evidenceDegradedReason error
	active                 *activeDispatch
	// beforeEmit, when set, runs after lease authorization and before the
	// atomic commit gate and frame emission. Test-only seam (unexported,
	// nil in production) used to prove caller mutation, kill, expiry, and
	// cancellation at the authorization-to-emission boundary cannot alter
	// or produce the emitted frame.
	beforeEmit func()
}

// NewDispatcher builds a Dispatcher dialing serverAddr with real mTLS.
func NewDispatcher(cfg Config, state *DispatchState) (*Dispatcher, error) {
	client, err := pipe.NewTransportClient(cfg.ServerAddr, cfg.ServerName, cfg.CAPEM, cfg.CertPEM, cfg.KeyPEM)
	if err != nil {
		return nil, fmt.Errorf("planner: build transport client: %w", err)
	}
	return newDispatcherWithClient(cfg, state, client), nil
}

// NewDispatcherWithDialer overrides the dial path (loopback transports such
// as bufconn in tests), mirroring pipe.NewTransportClientWithDialer.
func NewDispatcherWithDialer(
	dialer func(ctx context.Context) (edgev1.PipeTransportClient, func() error, error),
	tlsConfig *tls.Config,
	cfg Config,
	state *DispatchState,
) *Dispatcher {
	client := pipe.NewTransportClientWithDialer(dialer, tlsConfig)
	return newDispatcherWithClient(cfg, state, client)
}

// newDispatcherWithClient assembles the dispatcher around a ready client.
func newDispatcherWithClient(cfg Config, state *DispatchState, client *pipe.TransportClient) *Dispatcher {
	d := &Dispatcher{
		state:     state,
		session:   pipe.NewClientSession(0),
		outbound:  make(chan *edgev1.PipeDataFrame, 16),
		decisions: make(chan *edgev1.PipeDataFrame, 16),
		started:   make(chan struct{}),
	}
	d.recorder = cfg.Recorder
	d.clientIDValue = cfg.ClientID
	if cfg.BackoffBase > 0 {
		client.BackoffBase = cfg.BackoffBase
	}
	client.ClientID = cfg.ClientID
	client.OnData = func(frame *edgev1.PipeDataFrame) {
		if frame.GetDecision() != nil {
			select {
			case d.decisions <- frame:
			default:
			}
		}
	}
	client.OnControl = func(frame *edgev1.PipeControlFrame) {
		if kill := frame.GetKill(); kill != nil {
			if auth := state.Authority(); auth != nil {
				ticket, _ := auth.Kill(kill.GetDetail())
				_ = auth.DeliverAndWait(ticket, []byte("kill-received"))
			}
			d.recordEmergencyKill(kill)
		}
	}
	d.client = client
	d.broker = broker.New(state.Authority())
	return d
}

// Start launches the reconnecting pipe session. It is idempotent.
func (d *Dispatcher) Start(ctx context.Context) {
	d.startOnce.Do(func() {
		go func() {
			_ = d.client.RunWithReconnect(ctx, d.session, d.runConnection)
			d.mu.Lock()
			d.connected = false
			d.mu.Unlock()
		}()
	})
}

// runConnection pumps outbound data frames and heartbeats for one live
// connection. Returning non-nil triggers the frozen reconnect loop.
func (d *Dispatcher) runConnection(ctx context.Context, streams *pipe.PipeStreams) error {
	d.mu.Lock()
	d.connected = true
	d.mu.Unlock()
	defer func() {
		d.mu.Lock()
		d.connected = false
		d.mu.Unlock()
	}()

	ticker := time.NewTicker(heartbeatInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case frame := <-d.outbound:
			if err := streams.Data.Send(frame); err != nil {
				return fmt.Errorf("planner: send data frame: %w", err)
			}
		case <-ticker.C:
			epoch, seq, err := d.session.NextControlFrame()
			if err != nil {
				return fmt.Errorf("planner: allocate control frame: %w", err)
			}
			beat := &edgev1.PipeControlFrame{
				Epoch:    epoch,
				Sequence: seq,
				Payload: &edgev1.PipeControlFrame_Heartbeat{
					Heartbeat: &edgev1.Heartbeat{SentAtUnix: time.Now().UTC().Unix()},
				},
			}
			if err := streams.Control.Send(beat); err != nil {
				return fmt.Errorf("planner: send heartbeat: %w", err)
			}
		}
	}
}

func (d *Dispatcher) connectedNow() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.connected
}

// WaitConnected blocks until the pipe session's current connection attempt
// has completed (mTLS handshake committed and both streams live) or ctx is
// done. Single-shot callers such as cmd/ares-cli -dispatch must call it
// after Start: the connection is established asynchronously, and an
// immediate Dispatch would otherwise always lose that race and fail closed
// with "pipe session not connected".
func (d *Dispatcher) WaitConnected(ctx context.Context) error {
	ticker := time.NewTicker(2 * time.Millisecond)
	defer ticker.Stop()
	for {
		if d.connectedNow() {
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("planner: pipe session did not connect before deadline: %w", ctx.Err())
		case <-ticker.C:
		}
	}
}

// emit frames the intent under the session's current epoch and sequence
// only while the connection is live; otherwise it fails closed.
func (d *Dispatcher) emit(ctx context.Context, intent *edgev1.Intent, prior *edgev1.PolicyDecision) error {
	if !d.connectedNow() {
		return errors.New("planner: pipe session not connected; frame not emitted")
	}
	epoch, seq, err := d.session.NextDataFrame()
	if err != nil {
		return fmt.Errorf("planner: allocate data frame: %w", err)
	}
	frame := &edgev1.PipeDataFrame{
		Epoch:    epoch,
		Sequence: seq,
		Intent:   intent,
		Decision: prior,
	}
	select {
	case d.outbound <- frame:
		return nil
	case <-ctx.Done():
		return fmt.Errorf("planner: emit frame cancelled: %w", ctx.Err())
	}
}

// Dispatch runs the broker lease gate and emits the intent frame to the
// Edge only after the broker's atomic commit gate consumes the single-use
// lease, then waits for the return-path PolicyDecision. Any denial or
// transport failure fails closed; a lease committed before an emit failure
// stays consumed.
func (d *Dispatcher) Dispatch(ctx context.Context, intent *edgev1.Intent, prior *edgev1.PolicyDecision, ttl time.Duration) (*edgev1.PolicyDecision, error) {
	// Snapshot first: every step below (active-dispatch tracking, broker
	// lease gate, authorization, frame emission, evidence attribution) must
	// act on the exact intent/decision authorized here. The caller's
	// originals are never read again, so post-authorization mutation of
	// them cannot change what is emitted or recorded.
	if intent != nil {
		intent = proto.Clone(intent).(*edgev1.Intent)
	}
	if prior != nil {
		prior = proto.Clone(prior).(*edgev1.PolicyDecision)
	}
	d.setActiveDispatch(intent)
	defer d.clearActiveDispatch()
	lease, deny, err := d.broker.Dispatch(ctx, intent, prior, ttl)
	if err != nil {
		if rerr := d.recordDispatchOutcome(ctx, intent, "broker_deny", deny, ttl); rerr != nil {
			return nil, fmt.Errorf("planner: %w", rerr)
		}
		return deny, fmt.Errorf("planner: %w", err)
	}
	if err := d.broker.AuthorizeExecution(lease, intent); err != nil {
		lease.Release()
		if rerr := d.recordDispatchOutcome(ctx, intent, "authorize_failed", nil, ttl); rerr != nil {
			return nil, fmt.Errorf("planner: %w", rerr)
		}
		return nil, fmt.Errorf("planner: %w", err)
	}
	if d.beforeEmit != nil {
		d.beforeEmit()
	}
	// Atomic commit gate: revalidate (binding, generation, revocation,
	// deadline, cancellation) and consume the lease as the single commit
	// point. A watchdog kill, expiry, or cancellation landing after
	// AuthorizeExecution but before this CAS prevents emission entirely;
	// authorization alone never emits.
	if err := d.broker.CommitExecution(ctx, lease, intent); err != nil {
		lease.Release() // stops watchdog; terminal lifecycle unchanged
		if rerr := d.recordDispatchOutcome(ctx, intent, "commit_failed", nil, ttl); rerr != nil {
			return nil, fmt.Errorf("planner: %w", rerr)
		}
		return nil, fmt.Errorf("planner: lease commit failed, frame not emitted: %w", err)
	}
	if err := d.emit(ctx, intent, prior); err != nil {
		// Lease is already Consumed (terminal): no retry, no resurrection.
		// Release only stops watchdog enforcement.
		lease.Release()
		if rerr := d.recordDispatchOutcome(ctx, intent, "emit_failed", nil, ttl); rerr != nil {
			return nil, fmt.Errorf("planner: %w", rerr)
		}
		return nil, err
	}
	waitCtx, cancel := context.WithTimeout(ctx, decisionWait)
	defer cancel()
	select {
	case frame := <-d.decisions:
		lease.Release()
		decision := frame.GetDecision()
		if rerr := d.recordDispatchOutcome(ctx, intent, "edge_decision", decision, ttl); rerr != nil {
			return nil, fmt.Errorf("planner: %w", rerr)
		}
		return decision, nil
	case <-waitCtx.Done():
		lease.Release()
		outcome := "timeout"
		if ctx.Err() != nil {
			outcome = "cancelled"
		}
		if rerr := d.recordDispatchOutcome(ctx, intent, outcome, nil, ttl); rerr != nil {
			return nil, fmt.Errorf("planner: %w", rerr)
		}
		if ctx.Err() != nil {
			return nil, fmt.Errorf("planner: dispatch cancelled awaiting edge decision: %w", ctx.Err())
		}
		return nil, errors.New("planner: timed out awaiting edge decision; execution lease released")
	}
}
