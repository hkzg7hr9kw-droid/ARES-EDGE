package planner

import (
	"context"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/test/bufconn"
	"google.golang.org/protobuf/proto"

	"ares/pipe"
	edgev1 "ares/proto/ares/edge/v1"
)

func allowCaps() map[edgev1.Capability]bool {
	return map[edgev1.Capability]bool{edgev1.Capability_CAP_RECON_DNS: true}
}

func TestEndToEndDispatchRoundTrip(t *testing.T) {
	origInterval := heartbeatInterval
	heartbeatInterval = 5 * time.Millisecond
	t.Cleanup(func() { heartbeatInterval = origInterval })

	caPEM, caKey := newCA(t)
	fixture := makeIntentFixture(t, 10)
	edge := newTestEdge("ares-edge-e2e")
	edge.mu.Lock()
	edge.decision = &edgev1.PolicyDecision{
		ScopeId:    fixture.scope.GetScopeId(),
		Status:     edgev1.DecisionStatus_DECISION_ALLOW,
		Reason:     "edge executed intent",
		Capability: edgev1.Capability_CAP_RECON_DNS,
	}
	edge.mu.Unlock()
	state := NewDispatchState(fixture.scope, allowCaps(), map[edgev1.Capability]bool{}, nil)
	env := startPlannerEnv(t, caPEM, caKey, edge, state)

	waitFor(t, env.dispatcher.connectedNow, "dispatcher never connected over bufconn mTLS")

	final, err := env.dispatcher.Dispatch(context.Background(), fixture.intent, fixture.decision, 5*time.Second)
	if err != nil {
		t.Fatalf("Dispatch: %v", err)
	}
	if final.GetStatus() != edgev1.DecisionStatus_DECISION_ALLOW {
		t.Fatalf("expected edge ALLOW, got %s (%s)", final.GetStatus(), final.GetReason())
	}
	edge.mu.Lock()
	frames := len(edge.dataFrames)
	edge.mu.Unlock()
	if frames != 1 {
		t.Fatalf("expected exactly 1 data frame at edge, got %d", frames)
	}
	if got := edge.dataFrames[0].GetIntent().GetIntentId(); got != fixture.intent.GetIntentId() {
		t.Fatalf("edge received wrong intent_id %q", got)
	}
	waitFor(t, func() bool {
		edge.mu.Lock()
		defer edge.mu.Unlock()
		for _, f := range edge.controlFrames {
			if f.GetHeartbeat() != nil {
				return true
			}
		}
		return false
	}, "expected at least one heartbeat on control plane")
}

func TestWrongCADialFailsClosed(t *testing.T) {
	serverCAPEM, serverCAKey := newCA(t)
	fixture := makeIntentFixture(t, 10)
	edge := newTestEdge("ares-edge-wrongca")
	state := NewDispatchState(fixture.scope, allowCaps(), map[edgev1.Capability]bool{}, nil)

	wrongCAPEM, wrongCAKey := newCA(t)
	serverCert, serverKey := generateTestCert(t, serverCAPEM, serverCAKey, true)
	serverProvider, err := pipe.NewCertProvider(serverCert, serverKey)
	if err != nil {
		t.Fatalf("NewCertProvider(server): %v", err)
	}
	serverTLS, err := pipe.NewMTLSConfig(true, serverCAPEM, serverProvider)
	if err != nil {
		t.Fatalf("NewMTLSConfig(server): %v", err)
	}
	grpcServer := grpc.NewServer(grpc.Creds(credentials.NewTLS(serverTLS)))
	edgev1.RegisterPipeTransportServer(grpcServer, edge)
	lis := bufconn.Listen(1024 * 1024)
	go func() { _ = grpcServer.Serve(lis) }()
	t.Cleanup(grpcServer.Stop)

	clientCert, clientKey := generateTestCert(t, wrongCAPEM, wrongCAKey, false)
	clientProvider, err := pipe.NewCertProvider(clientCert, clientKey)
	if err != nil {
		t.Fatalf("NewCertProvider(client): %v", err)
	}
	clientTLS, err := pipe.NewMTLSConfig(false, wrongCAPEM, clientProvider)
	if err != nil {
		t.Fatalf("NewMTLSConfig(client): %v", err)
	}
	clientTLS.ServerName = "localhost"

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	dispatcher := NewDispatcherWithDialer(bufconnDialer(t, lis, clientTLS), clientTLS, Config{
		ClientID:    "planner-wrongca",
		BackoffBase: 20 * time.Millisecond,
	}, state)
	dispatcher.Start(ctx)

	if _, err := dispatcher.Dispatch(ctx, fixture.intent, fixture.decision, 2*time.Second); err == nil {
		t.Fatal("dispatch with untrusted CA must fail closed")
	}
	edge.mu.Lock()
	frames := len(edge.dataFrames)
	edge.mu.Unlock()
	if frames != 0 {
		t.Fatalf("no frame may reach the edge without trusted CA, got %d", frames)
	}
}

func TestEmergencyKillMidDispatchDenies(t *testing.T) {
	caPEM, caKey := newCA(t)
	fixture := makeIntentFixture(t, 10)
	edge := newTestEdge("ares-edge-kill")
	edge.mu.Lock()
	edge.killOnConnect = true
	edge.mu.Unlock()
	state := NewDispatchState(fixture.scope, allowCaps(), map[edgev1.Capability]bool{}, nil)
	env := startPlannerEnv(t, caPEM, caKey, edge, state)

	waitFor(t, func() bool { return !state.SystemHealthy() }, "EmergencyKill did not reach dispatch state via control plane")

	_, err := env.dispatcher.Dispatch(context.Background(), fixture.intent, fixture.decision, 5*time.Second)
	if err == nil {
		t.Fatal("dispatch after EmergencyKill must be denied")
	}
	if !strings.Contains(err.Error(), "not in healthy dispatch state") {
		t.Fatalf("expected unhealthy denial, got: %v", err)
	}
	edge.mu.Lock()
	frames := len(edge.dataFrames)
	edge.mu.Unlock()
	if frames != 0 {
		t.Fatalf("no frame may be emitted after EmergencyKill, got %d", frames)
	}
}

func TestScopeRotationBeforeEmissionDenied(t *testing.T) {
	caPEM, caKey := newCA(t)
	fixture := makeIntentFixture(t, 10)
	edge := newTestEdge("ares-edge-rotate")
	state := NewDispatchState(fixture.scope, allowCaps(), map[edgev1.Capability]bool{}, nil)
	env := startPlannerEnv(t, caPEM, caKey, edge, state)

	waitFor(t, env.dispatcher.connectedNow, "dispatcher never connected")

	amended, ok := proto.Clone(fixture.scope).(*edgev1.SignedScope)
	if !ok {
		t.Fatal("proto.Clone scope")
	}
	amended.MaxRequestsPerSec = amended.GetMaxRequestsPerSec() + 1
	func() {
		ticket, _ := state.Authority().Rotate(amended)
		_ = state.Authority().DeliverAndWait(ticket, []byte("rotate"))
	}()

	_, err := env.dispatcher.Dispatch(context.Background(), fixture.intent, fixture.decision, 5*time.Second)
	if err == nil {
		t.Fatal("dispatch after scope rotation must be denied")
	}
	if !strings.Contains(err.Error(), "rotated") {
		t.Fatalf("expected rotation denial, got: %v", err)
	}
}

func TestRateLimitExhaustionDenied(t *testing.T) {
	caPEM, caKey := newCA(t)
	fixture := makeIntentFixture(t, 1)
	edge := newTestEdge("ares-edge-ratelimit")
	edge.mu.Lock()
	edge.decision = &edgev1.PolicyDecision{Status: edgev1.DecisionStatus_DECISION_ALLOW, Reason: "ok"}
	edge.mu.Unlock()
	state := NewDispatchState(fixture.scope, allowCaps(), map[edgev1.Capability]bool{}, nil)
	env := startPlannerEnv(t, caPEM, caKey, edge, state)

	waitFor(t, env.dispatcher.connectedNow, "dispatcher never connected")

	if _, err := env.dispatcher.Dispatch(context.Background(), fixture.intent, fixture.decision, 5*time.Second); err != nil {
		t.Fatalf("first dispatch within rate budget must succeed: %v", err)
	}
	_, err := env.dispatcher.Dispatch(context.Background(), fixture.intent, fixture.decision, 5*time.Second)
	if err == nil {
		t.Fatal("second dispatch exceeding max_requests_per_sec must be denied")
	}
	if !strings.Contains(err.Error(), "max_requests_per_sec") {
		t.Fatalf("expected rate-limit denial, got: %v", err)
	}
}

func TestInvalidCAPEMFailsAtConstruction(t *testing.T) {
	fixture := makeIntentFixture(t, 10)
	state := NewDispatchState(fixture.scope, allowCaps(), map[edgev1.Capability]bool{}, nil)
	if _, err := NewDispatcher(Config{
		ClientID:   "planner-offline",
		ServerAddr: "127.0.0.1:1",
		ServerName: "localhost",
		CAPEM:      []byte("-----BEGIN CERTIFICATE-----\ninvalid\n-----END CERTIFICATE-----\n"),
	}, state); err == nil {
		t.Fatal("invalid CA PEM must fail at dispatcher construction")
	}
}

func TestDispatchWithoutEdgeDecisionTimesOutFailClosed(t *testing.T) {
	caPEM, caKey := newCA(t)
	fixture := makeIntentFixture(t, 10)
	edge := newTestEdge("ares-edge-silent")
	state := NewDispatchState(fixture.scope, allowCaps(), map[edgev1.Capability]bool{}, nil)
	env := startPlannerEnv(t, caPEM, caKey, edge, state)

	waitFor(t, env.dispatcher.connectedNow, "dispatcher never connected")

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if _, err := env.dispatcher.Dispatch(ctx, fixture.intent, fixture.decision, 5*time.Second); err == nil {
		t.Fatal("dispatch without an edge decision must time out and fail closed")
	}
}

// TestFrozenGatesDropReplayAndStaleEpoch drives the real pipe.TransportServer
// data-plane gates with a raw mTLS client: the first frame is admitted once,
// then replayed and stale-epoch frames are dropped without invoking OnData.
func TestFrozenGatesDropReplayAndStaleEpoch(t *testing.T) {
	caPEM, caKey := newCA(t)
	serverCert, serverKey := generateTestCert(t, caPEM, caKey, true)
	serverProvider, err := pipe.NewCertProvider(serverCert, serverKey)
	if err != nil {
		t.Fatalf("NewCertProvider(server): %v", err)
	}
	serverTLS, err := pipe.NewMTLSConfig(true, caPEM, serverProvider)
	if err != nil {
		t.Fatalf("NewMTLSConfig(server): %v", err)
	}

	var mu sync.Mutex
	admitted := 0
	dropped := []string{}
	srv := pipe.NewTransportServer("ares-edge-gates")
	srv.OnData = func(peerID string, frame *edgev1.PipeDataFrame) {
		mu.Lock()
		admitted++
		mu.Unlock()
	}
	srv.OnDroppedFrame = func(plane string, epoch, seq uint64, reason error) {
		mu.Lock()
		dropped = append(dropped, reason.Error())
		mu.Unlock()
	}
	grpcServer := grpc.NewServer(grpc.Creds(credentials.NewTLS(serverTLS)))
	edgev1.RegisterPipeTransportServer(grpcServer, srv)
	lis := bufconn.Listen(1024 * 1024)
	go func() { _ = grpcServer.Serve(lis) }()
	t.Cleanup(grpcServer.Stop)

	clientCert, clientKey := generateTestCert(t, caPEM, caKey, false)
	clientProvider, err := pipe.NewCertProvider(clientCert, clientKey)
	if err != nil {
		t.Fatalf("NewCertProvider(client): %v", err)
	}
	clientTLS, err := pipe.NewMTLSConfig(false, caPEM, clientProvider)
	if err != nil {
		t.Fatalf("NewMTLSConfig(client): %v", err)
	}
	clientTLS.ServerName = "localhost"

	conn, err := grpc.NewClient("passthrough:///bufnet", grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
		return lis.DialContext(ctx)
	}), grpc.WithTransportCredentials(credentials.NewTLS(clientTLS)))
	if err != nil {
		t.Fatalf("grpc.NewClient: %v", err)
	}
	defer conn.Close()
	client := edgev1.NewPipeTransportClient(conn)

	resp, err := client.Handshake(context.Background(), &edgev1.HandshakeRequest{
		ClientId:      "gate-probe",
		ProposedEpoch: 1,
		Nonce:         []byte("0123456789abcdef"),
		IssuedAtUnix:  time.Now().Unix(),
	})
	if err != nil || !resp.GetAccepted() {
		t.Fatalf("handshake must be accepted, got resp=%v err=%v", resp, err)
	}

	stream, err := client.DataStream(context.Background())
	if err != nil {
		t.Fatalf("DataStream: %v", err)
	}
	frame := &edgev1.PipeDataFrame{Epoch: 1, Sequence: 1, Intent: &edgev1.Intent{IntentId: "probe"}}
	if err := stream.Send(frame); err != nil {
		t.Fatalf("Send admitted frame: %v", err)
	}
	if err := stream.Send(frame); err != nil {
		t.Fatalf("Send replayed frame: %v", err)
	}
	stale := &edgev1.PipeDataFrame{Epoch: 0, Sequence: 2, Intent: &edgev1.Intent{IntentId: "probe-stale"}}
	if err := stream.Send(stale); err != nil {
		t.Fatalf("Send stale-epoch frame: %v", err)
	}

	waitFor(t, func() bool {
		mu.Lock()
		defer mu.Unlock()
		return len(dropped) >= 2
	}, "frozen gates did not drop replay/stale frames")

	mu.Lock()
	defer mu.Unlock()
	if admitted != 1 {
		t.Fatalf("exactly one frame may be admitted, got %d", admitted)
	}
}

func TestWaitConnectedReturnsOnceSessionIsLive(t *testing.T) {
	caPEM, caKey := newCA(t)
	fixture := makeIntentFixture(t, 10)
	edge := newTestEdge("ares-edge-wait")
	state := NewDispatchState(fixture.scope, allowCaps(), map[edgev1.Capability]bool{}, nil)
	env := startPlannerEnv(t, caPEM, caKey, edge, state)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := env.dispatcher.WaitConnected(ctx); err != nil {
		t.Fatalf("WaitConnected must return nil once the bufconn session is live: %v", err)
	}
}

func TestWaitConnectedTimesOutWhenEdgeIsUnreachable(t *testing.T) {
	fixture := makeIntentFixture(t, 10)
	state := NewDispatchState(fixture.scope, allowCaps(), map[edgev1.Capability]bool{}, nil)
	caPEM, caKey := newCA(t)
	serverCert, serverKey := generateTestCert(t, caPEM, caKey, true)
	serverProvider, err := pipe.NewCertProvider(serverCert, serverKey)
	if err != nil {
		t.Fatalf("NewCertProvider(server): %v", err)
	}
	serverTLS, err := pipe.NewMTLSConfig(true, caPEM, serverProvider)
	if err != nil {
		t.Fatalf("NewMTLSConfig(server): %v", err)
	}
	grpcServer := grpc.NewServer(grpc.Creds(credentials.NewTLS(serverTLS)))
	edgev1.RegisterPipeTransportServer(grpcServer, newTestEdge("ares-edge-unreachable"))
	lis := bufconn.Listen(1024 * 1024)
	t.Cleanup(grpcServer.Stop)

	clientCert, clientKey := generateTestCert(t, caPEM, caKey, false)
	clientProvider, err := pipe.NewCertProvider(clientCert, clientKey)
	if err != nil {
		t.Fatalf("NewCertProvider(client): %v", err)
	}
	clientTLS, err := pipe.NewMTLSConfig(false, caPEM, clientProvider)
	if err != nil {
		t.Fatalf("NewMTLSConfig(client): %v", err)
	}
	clientTLS.ServerName = "localhost"

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	dispatcher := NewDispatcherWithDialer(bufconnDialer(t, lis, clientTLS), clientTLS, Config{
		ClientID:    "planner-wait-timeout",
		BackoffBase: 20 * time.Millisecond,
	}, state)
	dispatcher.Start(ctx)

	waitCtx, waitCancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer waitCancel()
	if err := dispatcher.WaitConnected(waitCtx); err == nil {
		t.Fatal("WaitConnected must fail closed when no edge ever accepts the connection")
	}
}
