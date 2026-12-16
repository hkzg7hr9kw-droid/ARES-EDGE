package edge

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"ares/pipe"
	"ares/planner"
	"ares/policy"
	edgev1 "ares/proto/ares/edge/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/test/bufconn"
)

// --- test PKI (test-only mirrors of the frozen pipe test setup) ---

func mustCertKey(t *testing.T, caPEM []byte, caKey ed25519.PrivateKey) (certPEM []byte, keyPEM []byte) {
	t.Helper()
	return generateTestCert(t, caPEM, caKey, true)
}

func pemEncodeCert(t *testing.T, der []byte) []byte {
	t.Helper()
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func pemEncodeKey(t *testing.T, key ed25519.PrivateKey) []byte {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatalf("MarshalPKCS8PrivateKey: %v", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
}

func generateTestCA(t *testing.T) ([]byte, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "ares-edge-test-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	return pemEncodeCert(t, der), priv
}

func generateTestCert(t *testing.T, caPEM []byte, caKey ed25519.PrivateKey, isServer bool) ([]byte, []byte) {
	t.Helper()
	block, _ := pem.Decode(caPEM)
	if block == nil {
		t.Fatal("decode CA PEM")
	}
	caCert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: "ares-edge-test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
	}
	if isServer {
		tmpl.DNSNames = []string{"localhost"}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, pub, caKey)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	return pemEncodeCert(t, der), pemEncodeKey(t, priv)
}

// --- intent fixtures ---

type intentFixture struct {
	scope    *edgev1.SignedScope
	intent   *edgev1.Intent
	decision *edgev1.PolicyDecision
}

func makeEdgeIntentFixture(t *testing.T, issuerKeyID string, issuerKey ed25519.PrivateKey, expiresAt int64) intentFixture {
	t.Helper()
	ring := policy.NewStaticKeyRing(map[string]ed25519.PublicKey{issuerKeyID: issuerKey.Public().(ed25519.PublicKey)})
	scope := &edgev1.SignedScope{
		ScopeId:           "scope-edge-e2e",
		AuthorizedTargets: []string{"example.com"},
		MaxRequestsPerSec: 100,
		ExpiresAtUnix:     expiresAt,
		IssuerKeyId:       issuerKeyID,
		PolicyVersion:     "v0.1",
	}
	if _, err := policy.SignScope(issuerKey, scope); err != nil {
		t.Fatalf("SignScope: %v", err)
	}
	intent := &edgev1.Intent{
		IntentId:   "intent-edge-e2e",
		Capability: edgev1.Capability_CAP_RECON_DNS,
		Scope:      scope,
		Request:    &edgev1.Intent_Dns{Dns: &edgev1.DNSRequest{Hostname: "example.com", RecordType: "A"}},
	}
	decision := policy.Evaluate(policy.EvalInput{
		Intent:              intent,
		ExecutionID:         "exec-edge-e2e",
		NowUTCUnix:          uint64(time.Now().UTC().Unix()),
		AllowedCapabilities: map[edgev1.Capability]bool{edgev1.Capability_CAP_RECON_DNS: true},
		RequireHITLCaps:     map[edgev1.Capability]bool{},
	}, ring)
	if decision.GetStatus() != edgev1.DecisionStatus_DECISION_ALLOW {
		t.Fatalf("fixture decision must be ALLOW, got %s", decision.GetStatus())
	}
	return intentFixture{scope: scope, intent: intent, decision: decision}
}

// --- mock executors ---

type fakeDNSExecutor struct {
	mu       sync.Mutex
	invoked  int
	summary  string
	lookupFn LookupFunc
}

func (f *fakeDNSExecutor) Execute(ctx context.Context, intent *edgev1.Intent) (string, error) {
	f.mu.Lock()
	f.invoked++
	f.mu.Unlock()
	if f.lookupFn != nil {
		if _, err := f.lookupFn(ctx, intent.GetDns().GetHostname(), "A"); err != nil {
			return "", err
		}
	}
	return f.summary, nil
}

func (f *fakeDNSExecutor) invocationCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.invoked
}

type blockingExecutor struct {
	started   chan struct{}
	release   chan struct{}
	cancelled atomicBool
}

type atomicBool struct {
	mu sync.Mutex
	v  bool
}

func (b *atomicBool) store(v bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.v = v
}

func (b *atomicBool) load() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.v
}

func newBlockingExecutor() *blockingExecutor {
	return &blockingExecutor{started: make(chan struct{}), release: make(chan struct{})}
}

func (b *blockingExecutor) Execute(ctx context.Context, _ *edgev1.Intent) (string, error) {
	close(b.started)
	select {
	case <-ctx.Done():
		b.cancelled.store(true)
		return "", ctx.Err()
	case <-b.release:
		return "blocking executor finished", nil
	}
}

// --- server harness ---

type edgeEnv struct {
	server     *Server
	grpcServer *grpc.Server
	listener   *bufconn.Listener
	caPEM      []byte
	caKey      ed25519.PrivateKey
}

func startEdgeBufconn(t *testing.T, server *Server, caPEM []byte, caKey ed25519.PrivateKey) *edgeEnv {
	t.Helper()
	lis := bufconn.Listen(1024 * 1024)
	grpcServer := grpc.NewServer(grpc.Creds(credentials.NewTLS(server.TLSConfig())))
	edgev1.RegisterPipeTransportServer(grpcServer, server)
	go func() { _ = grpcServer.Serve(lis) }()
	t.Cleanup(grpcServer.Stop)
	return &edgeEnv{server: server, grpcServer: grpcServer, listener: lis, caPEM: caPEM, caKey: caKey}
}

func bufconnDialerFor(t *testing.T, env *edgeEnv, clientTLS *tls.Config) func(ctx context.Context) (edgev1.PipeTransportClient, func() error, error) {
	t.Helper()
	return func(ctx context.Context) (edgev1.PipeTransportClient, func() error, error) {
		conn, err := grpc.NewClient(
			"passthrough:///bufnet",
			grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
				return env.listener.DialContext(ctx)
			}),
			grpc.WithTransportCredentials(credentials.NewTLS(clientTLS)),
		)
		if err != nil {
			return nil, nil, err
		}
		return edgev1.NewPipeTransportClient(conn), conn.Close, nil
	}
}

// dispatchOverEdge runs the real planner.Dispatcher dispatch pipeline
// (Evaluate → Reverify → broker lease → emit) against the bufconn edge.
func dispatchOverEdge(t *testing.T, env *edgeEnv, fixture intentFixture) (*edgev1.PolicyDecision, error) {
	t.Helper()
	clientCert, clientKey := generateTestCert(t, env.caPEM, env.caKey, false)
	clientProvider, err := pipe.NewCertProvider(clientCert, clientKey)
	if err != nil {
		t.Fatalf("NewCertProvider(client): %v", err)
	}
	clientTLS, err := pipe.NewMTLSConfig(false, env.caPEM, clientProvider)
	if err != nil {
		t.Fatalf("NewMTLSConfig(client): %v", err)
	}
	clientTLS.ServerName = "localhost"

	state := planner.NewDispatchState(fixture.scope, map[edgev1.Capability]bool{edgev1.Capability_CAP_RECON_DNS: true}, map[edgev1.Capability]bool{}, nil)
	dispatcher := planner.NewDispatcherWithDialer(bufconnDialerFor(t, env, clientTLS), clientTLS, planner.Config{
		ClientID:    "planner-edge-test",
		BackoffBase: 20 * time.Millisecond,
	}, state)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	dispatcher.Start(ctx)
	deadline := time.Now().Add(5 * time.Second)
	for {
		final, err := dispatcher.Dispatch(ctx, fixture.intent, fixture.decision, 5*time.Second)
		if err == nil || !strings.Contains(err.Error(), "session not connected") || time.Now().After(deadline) {
			return final, err
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// --- raw pipe client (watchdog / negative-case probes) ---

type rawPipeClient struct {
	conn    *grpc.ClientConn
	client  edgev1.PipeTransportClient
	data    edgev1.PipeTransport_DataStreamClient
	control edgev1.PipeTransport_ControlStreamClient
	epoch   uint64
	dataSeq uint64
	ctrlSeq uint64
	dataMu  sync.Mutex
}

func dialRawClient(t *testing.T, env *edgeEnv, caPEM []byte, caKey ed25519.PrivateKey) *rawPipeClient {
	t.Helper()
	certPEM, keyPEM := generateTestCert(t, caPEM, caKey, false)
	provider, err := pipe.NewCertProvider(certPEM, keyPEM)
	if err != nil {
		t.Fatalf("NewCertProvider(raw): %v", err)
	}
	tlsCfg, err := pipe.NewMTLSConfig(false, caPEM, provider)
	if err != nil {
		t.Fatalf("NewMTLSConfig(raw): %v", err)
	}
	tlsCfg.ServerName = "localhost"
	conn, err := grpc.NewClient("passthrough:///bufnet", grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
		return env.listener.DialContext(ctx)
	}), grpc.WithTransportCredentials(credentials.NewTLS(tlsCfg)))
	if err != nil {
		t.Fatalf("grpc.NewClient(raw): %v", err)
	}
	client := edgev1.NewPipeTransportClient(conn)
	resp, err := client.Handshake(context.Background(), &edgev1.HandshakeRequest{
		ClientId:      "raw-probe",
		ProposedEpoch: 1,
		Nonce:         []byte("0123456789abcdef"),
		IssuedAtUnix:  time.Now().Unix(),
	})
	if err != nil || !resp.GetAccepted() {
		t.Fatalf("raw handshake: resp=%v err=%v", resp, err)
	}
	return &rawPipeClient{conn: conn, client: client, epoch: resp.GetActiveEpoch()}
}

func (c *rawPipeClient) openData(t *testing.T) {
	t.Helper()
	stream, err := c.client.DataStream(context.Background())
	if err != nil {
		t.Fatalf("raw DataStream: %v", err)
	}
	c.data = stream
}

func (c *rawPipeClient) openControl(t *testing.T) {
	t.Helper()
	stream, err := c.client.ControlStream(context.Background())
	if err != nil {
		t.Fatalf("raw ControlStream: %v", err)
	}
	c.control = stream
}

func (c *rawPipeClient) nextDataSeq() uint64 {
	c.dataMu.Lock()
	defer c.dataMu.Unlock()
	c.dataSeq++
	return c.dataSeq
}

func (c *rawPipeClient) nextCtrlSeq() uint64 {
	c.ctrlSeq++
	return c.ctrlSeq
}

func (c *rawPipeClient) sendData(frame *edgev1.PipeDataFrame) error {
	frame.Epoch = c.epoch
	frame.Sequence = c.nextDataSeq()
	return c.data.Send(frame)
}

func (c *rawPipeClient) recvData(timeout time.Duration) (*edgev1.PipeDataFrame, error) {
	type result struct {
		frame *edgev1.PipeDataFrame
		err   error
	}
	ch := make(chan result, 1)
	go func() {
		frame, err := c.data.Recv()
		ch <- result{frame, err}
	}()
	select {
	case r := <-ch:
		return r.frame, r.err
	case <-time.After(timeout):
		return nil, errors.New("timed out awaiting data response")
	}
}

func (c *rawPipeClient) sendKill(reason edgev1.KillReason, detail string) error {
	return c.control.Send(&edgev1.PipeControlFrame{
		Epoch:    c.epoch,
		Sequence: c.nextCtrlSeq(),
		Payload: &edgev1.PipeControlFrame_Kill{Kill: &edgev1.EmergencyKill{
			Reason: reason,
			Detail: detail,
		}},
	})
}

func (c *rawPipeClient) close() {
	_ = c.conn.Close()
}

func fmtPorts(values ...int) []uint32 {
	out := make([]uint32, 0, len(values))
	for _, v := range values {
		out = append(out, uint32(v))
	}
	return out
}

// --- scenario 1: bufconn mTLS end-to-end planner dispatch → edge execute ---

func TestEndToEndDispatchAllowOverBufconn(t *testing.T) {
	caPEM, caKey := generateTestCA(t)
	serverCertPEM, serverKeyPEM := mustCertKey(t, caPEM, caKey)
	issuerKeyID := "edge-test-issuer"
	_, issuerKey, _ := ed25519.GenerateKey(rand.Reader)
	fixture := makeEdgeIntentFixture(t, issuerKeyID, issuerKey, time.Now().Add(time.Hour).Unix())

	server, err := NewServer(Config{
		ServerID:    "ares-edge-e2e",
		CAPEM:       caPEM,
		CertPEM:     serverCertPEM,
		KeyPEM:      serverKeyPEM,
		AllowedCaps: []edgev1.Capability{edgev1.Capability_CAP_RECON_DNS},
		IssuerKeys:  map[string]ed25519.PublicKey{issuerKeyID: issuerKey.Public().(ed25519.PublicKey)},
		Executors: map[edgev1.Capability]Executor{
			edgev1.Capability_CAP_RECON_DNS: &fakeDNSExecutor{summary: "dns hostname=example.com type=A answers=[93.184.216.34]"},
		},
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	env := startEdgeBufconn(t, server, caPEM, caKey)

	final, err := dispatchOverEdge(t, env, fixture)
	if err != nil {
		t.Fatalf("Dispatch: %v", err)
	}
	if final.GetStatus() != edgev1.DecisionStatus_DECISION_ALLOW {
		t.Fatalf("expected edge ALLOW, got %s (%s)", final.GetStatus(), final.GetReason())
	}
	if !strings.Contains(final.GetReason(), "dns hostname=example.com") {
		t.Fatalf("expected executor summary in reason, got %q", final.GetReason())
	}
}

// --- scenario 2: real-listener mTLS 1.3 round-trip ---

func TestEndToEndDispatchAllowOverRealListener(t *testing.T) {
	caPEM, caKey := generateTestCA(t)
	serverCertPEM, serverKeyPEM := mustCertKey(t, caPEM, caKey)
	issuerKeyID := "edge-test-issuer"
	_, issuerKey, _ := ed25519.GenerateKey(rand.Reader)
	fixture := makeEdgeIntentFixture(t, issuerKeyID, issuerKey, time.Now().Add(time.Hour).Unix())

	server, err := NewServer(Config{
		ServerID:    "ares-edge-real",
		CAPEM:       caPEM,
		CertPEM:     serverCertPEM,
		KeyPEM:      serverKeyPEM,
		AllowedCaps: []edgev1.Capability{edgev1.Capability_CAP_RECON_DNS},
		IssuerKeys:  map[string]ed25519.PublicKey{issuerKeyID: issuerKey.Public().(ed25519.PublicKey)},
		Executors: map[edgev1.Capability]Executor{
			edgev1.Capability_CAP_RECON_DNS: &fakeDNSExecutor{summary: "dns hostname=example.com type=A answers=[93.184.216.34]"},
		},
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = lis.Close() })
	grpcServer := grpc.NewServer(grpc.Creds(credentials.NewTLS(server.TLSConfig())))
	edgev1.RegisterPipeTransportServer(grpcServer, server)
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

	state := planner.NewDispatchState(fixture.scope, map[edgev1.Capability]bool{edgev1.Capability_CAP_RECON_DNS: true}, map[edgev1.Capability]bool{}, nil)
	dispatcher, err := planner.NewDispatcher(planner.Config{
		ClientID:    "planner-real-listener",
		ServerAddr:  lis.Addr().String(),
		ServerName:  "localhost",
		CAPEM:       caPEM,
		CertPEM:     clientCert,
		KeyPEM:      clientKey,
		BackoffBase: 20 * time.Millisecond,
	}, state)
	if err != nil {
		t.Fatalf("NewDispatcher: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	dispatcher.Start(ctx)

	var final *edgev1.PolicyDecision
	deadline := time.Now().Add(5 * time.Second)
	for {
		final, err = dispatcher.Dispatch(ctx, fixture.intent, fixture.decision, 5*time.Second)
		if err == nil || !strings.Contains(err.Error(), "session not connected") || time.Now().After(deadline) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err != nil {
		t.Fatalf("Dispatch: %v", err)
	}
	if final.GetStatus() != edgev1.DecisionStatus_DECISION_ALLOW {
		t.Fatalf("expected edge ALLOW over real listener, got %s (%s)", final.GetStatus(), final.GetReason())
	}
}

// --- scenarios 3-6: negative admission over the raw pipe ---

func buildTestServer(t *testing.T, executors map[edgev1.Capability]Executor) (*Server, []byte, ed25519.PrivateKey, string, ed25519.PrivateKey) {
	t.Helper()
	caPEM, caKey := generateTestCA(t)
	serverCertPEM, serverKeyPEM := mustCertKey(t, caPEM, caKey)
	issuerKeyID := "edge-test-issuer"
	_, issuerKey, _ := ed25519.GenerateKey(rand.Reader)
	server, err := NewServer(Config{
		ServerID:    "ares-edge-negatives",
		CAPEM:       caPEM,
		CertPEM:     serverCertPEM,
		KeyPEM:      serverKeyPEM,
		AllowedCaps: []edgev1.Capability{edgev1.Capability_CAP_RECON_DNS},
		IssuerKeys:  map[string]ed25519.PublicKey{issuerKeyID: issuerKey.Public().(ed25519.PublicKey)},
		Executors:   executors,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	return server, caPEM, caKey, issuerKeyID, issuerKey
}

func TestMissingAndNonAllowDecisionsDenied(t *testing.T) {
	spy := &fakeDNSExecutor{summary: "should never run"}
	server, caPEM, caKey, issuerKeyID, issuerKey := buildTestServer(t, map[edgev1.Capability]Executor{
		edgev1.Capability_CAP_RECON_DNS: spy,
	})
	env := startEdgeBufconn(t, server, caPEM, caKey)
	fixture := makeEdgeIntentFixture(t, issuerKeyID, issuerKey, time.Now().Add(time.Hour).Unix())
	raw := dialRawClient(t, env, caPEM, caKey)
	defer raw.close()
	raw.openData(t)

	if err := raw.sendData(&edgev1.PipeDataFrame{Intent: fixture.intent}); err != nil {
		t.Fatalf("send missing-decision frame: %v", err)
	}
	resp, err := raw.recvData(5 * time.Second)
	if err != nil {
		t.Fatalf("recv missing-decision response: %v", err)
	}
	if resp.GetDecision().GetStatus() != edgev1.DecisionStatus_DECISION_DENY || !strings.Contains(resp.GetDecision().GetReason(), "missing decision") {
		t.Fatalf("expected missing-decision DENY, got %+v", resp.GetDecision())
	}

	deferFrame := &edgev1.PipeDataFrame{Intent: fixture.intent, Decision: &edgev1.PolicyDecision{
		ScopeId: fixture.scope.GetScopeId(), Capability: edgev1.Capability_CAP_RECON_DNS,
		Status: edgev1.DecisionStatus_DECISION_DEFER, Reason: "hitl",
	}}
	if err := raw.sendData(deferFrame); err != nil {
		t.Fatalf("send defer frame: %v", err)
	}
	resp, err = raw.recvData(5 * time.Second)
	if err != nil {
		t.Fatalf("recv defer response: %v", err)
	}
	if resp.GetDecision().GetStatus() != edgev1.DecisionStatus_DECISION_DENY || !strings.Contains(resp.GetDecision().GetReason(), "not ALLOW") {
		t.Fatalf("expected non-ALLOW DENY, got %+v", resp.GetDecision())
	}

	if got := spy.invocationCount(); got != 0 {
		t.Fatalf("executor must never be invoked on denied frames, got %d", got)
	}
}

func TestDecisionIntentBindingMismatchDenied(t *testing.T) {
	server, caPEM, caKey, issuerKeyID, issuerKey := buildTestServer(t, nil)
	env := startEdgeBufconn(t, server, caPEM, caKey)
	fixture := makeEdgeIntentFixture(t, issuerKeyID, issuerKey, time.Now().Add(time.Hour).Unix())
	raw := dialRawClient(t, env, caPEM, caKey)
	defer raw.close()
	raw.openData(t)

	mismatch := &edgev1.PolicyDecision{
		ScopeId: "scope-something-else", Capability: edgev1.Capability_CAP_RECON_DNS,
		Status: edgev1.DecisionStatus_DECISION_ALLOW, Reason: "ok",
	}
	if err := raw.sendData(&edgev1.PipeDataFrame{Intent: fixture.intent, Decision: mismatch}); err != nil {
		t.Fatalf("send mismatched frame: %v", err)
	}
	resp, err := raw.recvData(5 * time.Second)
	if err != nil {
		t.Fatalf("recv mismatch response: %v", err)
	}
	if !strings.Contains(resp.GetDecision().GetReason(), "mismatch") {
		t.Fatalf("expected binding-mismatch DENY, got %+v", resp.GetDecision())
	}
}

func TestDisallowedCapabilityRejected(t *testing.T) {
	server, caPEM, caKey, issuerKeyID, issuerKey := buildTestServer(t, nil)
	env := startEdgeBufconn(t, server, caPEM, caKey)
	fixture := makeEdgeIntentFixture(t, issuerKeyID, issuerKey, time.Now().Add(time.Hour).Unix())
	raw := dialRawClient(t, env, caPEM, caKey)
	defer raw.close()
	raw.openData(t)

	httpIntent := &edgev1.Intent{
		IntentId:   "intent-edge-http",
		Capability: edgev1.Capability_CAP_RECON_HTTP,
		Scope:      fixture.scope,
		Request:    &edgev1.Intent_Http{Http: &edgev1.HTTPRequest{Url: "http://example.com/", Method: "GET"}},
	}
	httpDecision := &edgev1.PolicyDecision{
		ScopeId:    fixture.scope.GetScopeId(),
		Capability: edgev1.Capability_CAP_RECON_HTTP,
		Status:     edgev1.DecisionStatus_DECISION_ALLOW,
		Reason:     "planner allow",
	}
	if err := raw.sendData(&edgev1.PipeDataFrame{Intent: httpIntent, Decision: httpDecision}); err != nil {
		t.Fatalf("send http frame: %v", err)
	}
	resp, err := raw.recvData(5 * time.Second)
	if err != nil {
		t.Fatalf("recv response: %v", err)
	}
	if !strings.Contains(resp.GetDecision().GetReason(), "not allowed on this edge") {
		t.Fatalf("expected capability-not-allowed DENY, got %+v", resp.GetDecision())
	}
}

func TestForgedAndExpiredScopeRejected(t *testing.T) {
	server, caPEM, caKey, issuerKeyID, issuerKey := buildTestServer(t, nil)
	env := startEdgeBufconn(t, server, caPEM, caKey)
	raw := dialRawClient(t, env, caPEM, caKey)
	defer raw.close()
	raw.openData(t)

	// Forged scope: signed by an issuer the Edge does not trust.
	_, forgerKey, _ := ed25519.GenerateKey(rand.Reader)
	forged := makeEdgeIntentFixture(t, "other-issuer", forgerKey, time.Now().Add(time.Hour).Unix())
	if err := raw.sendData(&edgev1.PipeDataFrame{Intent: forged.intent, Decision: forged.decision}); err != nil {
		t.Fatalf("send forged frame: %v", err)
	}
	resp, err := raw.recvData(5 * time.Second)
	if err != nil {
		t.Fatalf("recv forged response: %v", err)
	}
	if resp.GetDecision().GetStatus() != edgev1.DecisionStatus_DECISION_DENY {
		t.Fatalf("forged scope must be denied, got %+v", resp.GetDecision())
	}

	// Expired scope: valid issuer signature, UTC expiry in the past. The
	// planner-side decision is crafted as ALLOW so only the Edge-side
	// policy re-evaluation (which fails on expiry) matters.
	expiredScope := &edgev1.SignedScope{
		ScopeId:           "scope-edge-e2e",
		AuthorizedTargets: []string{"example.com"},
		MaxRequestsPerSec: 100,
		ExpiresAtUnix:     time.Now().Add(-time.Hour).Unix(),
		IssuerKeyId:       issuerKeyID,
		PolicyVersion:     "v0.1",
	}
	if _, err := policy.SignScope(issuerKey, expiredScope); err != nil {
		t.Fatalf("SignScope expired: %v", err)
	}
	expiredIntent := &edgev1.Intent{
		IntentId:   "intent-edge-e2e",
		Capability: edgev1.Capability_CAP_RECON_DNS,
		Scope:      expiredScope,
		Request:    &edgev1.Intent_Dns{Dns: &edgev1.DNSRequest{Hostname: "example.com", RecordType: "A"}},
	}
	expiredDecision := &edgev1.PolicyDecision{
		ScopeId:    expiredScope.GetScopeId(),
		Capability: edgev1.Capability_CAP_RECON_DNS,
		Status:     edgev1.DecisionStatus_DECISION_ALLOW,
		Reason:     "planner allow",
	}
	if err := raw.sendData(&edgev1.PipeDataFrame{Intent: expiredIntent, Decision: expiredDecision}); err != nil {
		t.Fatalf("send expired frame: %v", err)
	}
	resp, err = raw.recvData(5 * time.Second)
	if err != nil {
		t.Fatalf("recv expired response: %v", err)
	}
	if resp.GetDecision().GetStatus() != edgev1.DecisionStatus_DECISION_DENY {
		t.Fatalf("expired scope must be denied, got %+v", resp.GetDecision())
	}
}

// --- scenario 7: EmergencyKill → SAFE_STATE ---

func TestEmergencyKillSafeStateBlocksSubsequentFrames(t *testing.T) {
	caPEM, caKey := generateTestCA(t)
	serverCertPEM, serverKeyPEM := mustCertKey(t, caPEM, caKey)
	issuerKeyID := "edge-test-issuer"
	_, issuerKey, _ := ed25519.GenerateKey(rand.Reader)
	fixture := makeEdgeIntentFixture(t, issuerKeyID, issuerKey, time.Now().Add(time.Hour).Unix())

	blocking := newBlockingExecutor()
	server, err := NewServer(Config{
		ServerID:    "ares-edge-kill",
		CAPEM:       caPEM,
		CertPEM:     serverCertPEM,
		KeyPEM:      serverKeyPEM,
		AllowedCaps: []edgev1.Capability{edgev1.Capability_CAP_RECON_DNS},
		IssuerKeys:  map[string]ed25519.PublicKey{issuerKeyID: issuerKey.Public().(ed25519.PublicKey)},
		Executors: map[edgev1.Capability]Executor{
			edgev1.Capability_CAP_RECON_DNS: blocking,
		},
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	env := startEdgeBufconn(t, server, caPEM, caKey)

	dispatchDone := make(chan *edgev1.PolicyDecision, 1)
	dispatchErr := make(chan error, 1)
	go func() {
		final, err := dispatchOverEdge(t, env, fixture)
		if err != nil {
			dispatchErr <- err
			return
		}
		dispatchDone <- final
	}()

	select {
	case <-blocking.started:
	case <-time.After(5 * time.Second):
		t.Fatal("executor never started")
	}

	watchdog := dialRawClient(t, env, caPEM, caKey)
	defer watchdog.close()
	watchdog.openControl(t)
	if err := watchdog.sendKill(edgev1.KillReason_KILL_WATCHDOG, "test kill mid-execution"); err != nil {
		t.Fatalf("send kill: %v", err)
	}

	select {
	case final := <-dispatchDone:
		if final.GetStatus() != edgev1.DecisionStatus_DECISION_DENY || !strings.Contains(final.GetReason(), "safe state") {
			t.Fatalf("in-flight execution must be cancelled into safe state, got %+v", final)
		}
	case err := <-dispatchErr:
		t.Fatalf("dispatch errored instead of denying: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("kill did not cancel the in-flight execution")
	}
	if !blocking.cancelled.load() {
		t.Fatal("blocking executor must observe context cancellation")
	}

	raw := dialRawClient(t, env, caPEM, caKey)
	defer raw.close()
	raw.openData(t)
	if err := raw.sendData(&edgev1.PipeDataFrame{Intent: fixture.intent, Decision: fixture.decision}); err != nil {
		t.Fatalf("send post-kill frame: %v", err)
	}
	resp, err := raw.recvData(5 * time.Second)
	if err != nil {
		t.Fatalf("recv post-kill response: %v", err)
	}
	if resp.GetDecision().GetStatus() != edgev1.DecisionStatus_DECISION_DENY || !strings.Contains(resp.GetDecision().GetReason(), "safe state") {
		t.Fatalf("post-kill frame must be denied in safe state, got %+v", resp.GetDecision())
	}
	if _, reason, _ := server.state.Killed(); reason != edgev1.KillReason_KILL_WATCHDOG {
		t.Fatalf("safe state must latch the kill reason, got %s", reason)
	}
}

// --- scenario 8: replay / stale-epoch frames dropped, never admitted ---

func TestReplayAndStaleEpochFramesDropped(t *testing.T) {
	server, caPEM, caKey, issuerKeyID, issuerKey := buildTestServer(t, map[edgev1.Capability]Executor{
		edgev1.Capability_CAP_RECON_DNS: &fakeDNSExecutor{summary: "dns ok"},
	})
	env := startEdgeBufconn(t, server, caPEM, caKey)
	fixture := makeEdgeIntentFixture(t, issuerKeyID, issuerKey, time.Now().Add(time.Hour).Unix())

	var droppedMu sync.Mutex
	dropped := 0
	server.OnDroppedFrame = func(_ string, _, _ uint64, _ error) {
		droppedMu.Lock()
		dropped++
		droppedMu.Unlock()
	}

	raw := dialRawClient(t, env, caPEM, caKey)
	defer raw.close()
	raw.openData(t)

	frame := &edgev1.PipeDataFrame{Intent: fixture.intent, Decision: fixture.decision}
	if err := raw.sendData(frame); err != nil {
		t.Fatalf("send first frame: %v", err)
	}
	first, err := raw.recvData(5 * time.Second)
	if err != nil {
		t.Fatalf("first frame must be answered: %v", err)
	}

	replay := &edgev1.PipeDataFrame{Epoch: first.GetEpoch(), Sequence: first.GetSequence(), Intent: fixture.intent, Decision: fixture.decision}
	if err := raw.data.Send(replay); err != nil {
		t.Fatalf("send replay frame: %v", err)
	}
	if _, err := raw.recvData(300 * time.Millisecond); err == nil {
		t.Fatal("replayed frame must be dropped, not answered")
	}
	if err := raw.data.Send(&edgev1.PipeDataFrame{Epoch: 0, Sequence: 99, Intent: fixture.intent, Decision: fixture.decision}); err != nil {
		t.Fatalf("send stale frame: %v", err)
	}
	droppedCount := func() int {
		droppedMu.Lock()
		defer droppedMu.Unlock()
		return dropped
	}
	deadline := time.Now().Add(5 * time.Second)
	for droppedCount() < 2 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if count := droppedCount(); count < 2 {
		t.Fatalf("expected at least 2 gate drops (replay + stale epoch), got %d", count)
	}
}

// --- scenario 11: cert rotation ---

func TestCertReloadSwapsIdentityAndRejectsInvalidPEM(t *testing.T) {
	caPEM, caKey := generateTestCA(t)
	serverCertPEM, serverKeyPEM := mustCertKey(t, caPEM, caKey)
	issuerKeyID := "edge-test-issuer"
	_, issuerKey, _ := ed25519.GenerateKey(rand.Reader)
	server, err := NewServer(Config{
		ServerID:    "ares-edge-rotate",
		CAPEM:       caPEM,
		CertPEM:     serverCertPEM,
		KeyPEM:      serverKeyPEM,
		AllowedCaps: []edgev1.Capability{edgev1.Capability_CAP_RECON_DNS},
		IssuerKeys:  map[string]ed25519.PublicKey{issuerKeyID: issuerKey.Public().(ed25519.PublicKey)},
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	newCert, newKey := generateTestCert(t, caPEM, caKey, true)
	if err := server.ReloadCert(newCert, newKey); err != nil {
		t.Fatalf("ReloadCert: %v", err)
	}
	if err := server.ReloadCert([]byte("not a certificate"), newKey); err == nil {
		t.Fatal("invalid PEM reload must fail closed")
	}
	block, _ := pem.Decode(newCert)
	if block == nil {
		t.Fatal("decode rotated cert")
	}
	current, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	leaf, err := server.provider.GetCertificate(nil)
	if err != nil {
		t.Fatalf("GetCertificate: %v", err)
	}
	parsed, err := x509.ParseCertificate(leaf.Certificate[0])
	if err != nil {
		t.Fatalf("parse current leaf: %v", err)
	}
	if !parsed.Equal(current) {
		t.Fatal("failed reload must keep the previously loaded certificate")
	}
}
