package planner

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"

	"ares/pipe"
	"ares/policy"
	edgev1 "ares/proto/ares/edge/v1"
)

// --- test PKI helpers (test-only mirrors of the frozen pipe test setup) ---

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
		Subject:               pkix.Name{CommonName: "ares-planner-test-ca"},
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
		Subject:      pkix.Name{CommonName: "ares-planner-test"},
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

// --- test edge ---

type testEdge struct {
	edgev1.UnimplementedPipeTransportServer
	serverID string

	mu            sync.Mutex
	gates         map[string]*pipe.SessionGate
	dataFrames    []*edgev1.PipeDataFrame
	controlFrames []*edgev1.PipeControlFrame
	dropped       []string
	decision      *edgev1.PolicyDecision
	killOnConnect bool
}

func newTestEdge(serverID string) *testEdge {
	return &testEdge{serverID: serverID, gates: make(map[string]*pipe.SessionGate)}
}

func (e *testEdge) peerGate(ctx context.Context) (*pipe.SessionGate, error) {
	leaf, err := pipe.DefaultClientLeafVerifier(ctx)
	if err != nil {
		return nil, status.Error(codes.Unauthenticated, err.Error())
	}
	sum := sha256.Sum256(leaf.Raw)
	peerID := hex.EncodeToString(sum[:8])
	e.mu.Lock()
	defer e.mu.Unlock()
	gate, ok := e.gates[peerID]
	if !ok {
		gate = pipe.NewSessionGate(0)
		e.gates[peerID] = gate
	}
	return gate, nil
}

func (e *testEdge) Handshake(ctx context.Context, req *edgev1.HandshakeRequest) (*edgev1.HandshakeResponse, error) {
	gate, err := e.peerGate(ctx)
	if err != nil {
		return nil, err
	}
	if err := gate.AdvanceEpoch(req.GetProposedEpoch()); err != nil {
		return &edgev1.HandshakeResponse{
			Accepted:     false,
			ServerId:     e.serverID,
			RejectReason: err.Error(),
			ActiveEpoch:  gate.Epoch(),
		}, nil
	}
	return &edgev1.HandshakeResponse{Accepted: true, ActiveEpoch: gate.Epoch(), ServerId: e.serverID}, nil
}

func (e *testEdge) DataStream(srv edgev1.PipeTransport_DataStreamServer) error {
	gate, err := e.peerGate(srv.Context())
	if err != nil {
		return err
	}
	for {
		in, err := srv.Recv()
		if errors.Is(err, context.Canceled) || status.Code(err) == codes.Canceled {
			return nil
		}
		if err != nil {
			return err
		}
		if gerr := gate.AcceptData(in.GetEpoch(), in.GetSequence()); gerr != nil {
			e.mu.Lock()
			e.dropped = append(e.dropped, fmt.Sprintf("data:%d:%d:%v", in.GetEpoch(), in.GetSequence(), gerr))
			e.mu.Unlock()
			continue
		}
		e.mu.Lock()
		e.dataFrames = append(e.dataFrames, in)
		decision := e.decision
		e.mu.Unlock()
		if decision != nil {
			if serr := srv.Send(&edgev1.PipeDataFrame{Epoch: in.GetEpoch(), Sequence: in.GetSequence(), Decision: decision}); serr != nil {
				return serr
			}
		}
	}
}

func (e *testEdge) ControlStream(srv edgev1.PipeTransport_ControlStreamServer) error {
	gate, err := e.peerGate(srv.Context())
	if err != nil {
		return err
	}
	e.mu.Lock()
	killOnConnect := e.killOnConnect
	e.mu.Unlock()
	if killOnConnect {
		if serr := srv.Send(&edgev1.PipeControlFrame{
			Epoch:    1,
			Sequence: 1,
			Payload: &edgev1.PipeControlFrame_Kill{Kill: &edgev1.EmergencyKill{
				Reason: edgev1.KillReason_KILL_HUMAN,
				Detail: "test emergency kill",
			}},
		}); serr != nil {
			return serr
		}
	}
	for {
		in, err := srv.Recv()
		if errors.Is(err, context.Canceled) || status.Code(err) == codes.Canceled {
			return nil
		}
		if err != nil {
			return err
		}
		if gerr := gate.AcceptControl(in.GetEpoch(), in.GetSequence()); gerr != nil {
			continue
		}
		e.mu.Lock()
		e.controlFrames = append(e.controlFrames, in)
		e.mu.Unlock()
	}
}

// --- planner env over bufconn mTLS ---

type plannerEnv struct {
	dispatcher *Dispatcher
	edge       *testEdge
	cancel     context.CancelFunc
}

func bufconnDialer(t *testing.T, lis *bufconn.Listener, tlsCfg *tls.Config) func(ctx context.Context) (edgev1.PipeTransportClient, func() error, error) {
	t.Helper()
	return func(ctx context.Context) (edgev1.PipeTransportClient, func() error, error) {
		conn, err := grpc.NewClient(
			"passthrough:///bufnet",
			grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
				return lis.DialContext(ctx)
			}),
			grpc.WithTransportCredentials(credentials.NewTLS(tlsCfg)),
		)
		if err != nil {
			return nil, nil, err
		}
		return edgev1.NewPipeTransportClient(conn), conn.Close, nil
	}
}

func startPlannerEnv(t *testing.T, caPEM []byte, caKey ed25519.PrivateKey, edge *testEdge, state *DispatchState) *plannerEnv {
	t.Helper()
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
	edgev1.RegisterPipeTransportServer(grpcServer, edge)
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

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	dispatcher := NewDispatcherWithDialer(bufconnDialer(t, lis, clientTLS), clientTLS, Config{
		ClientID:    "planner-test-client",
		BackoffBase: 20 * time.Millisecond,
	}, state)
	dispatcher.Start(ctx)
	return &plannerEnv{dispatcher: dispatcher, edge: edge, cancel: cancel}
}

func newCA(t *testing.T) ([]byte, ed25519.PrivateKey) {
	t.Helper()
	return generateTestCA(t)
}

// signed intent fixtures

type intentFixture struct {
	scope    *edgev1.SignedScope
	intent   *edgev1.Intent
	decision *edgev1.PolicyDecision
}

func makeIntentFixture(t *testing.T, maxPerSec uint32) intentFixture {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	issuerKeyID := "planner-test-issuer"
	ring := policy.NewStaticKeyRing(map[string]ed25519.PublicKey{issuerKeyID: priv.Public().(ed25519.PublicKey)})
	now := time.Now().UTC()
	scope := &edgev1.SignedScope{
		ScopeId:           "scope-planner-e2e",
		AuthorizedTargets: []string{"example.com"},
		MaxRequestsPerSec: maxPerSec,
		ExpiresAtUnix:     now.Add(time.Hour).Unix(),
		IssuerKeyId:       issuerKeyID,
		PolicyVersion:     "v0.1",
	}
	if _, err := policy.SignScope(priv, scope); err != nil {
		t.Fatalf("SignScope: %v", err)
	}
	intent := &edgev1.Intent{
		IntentId:   "intent-planner-e2e",
		Capability: edgev1.Capability_CAP_RECON_DNS,
		Scope:      scope,
		Request:    &edgev1.Intent_Dns{Dns: &edgev1.DNSRequest{Hostname: "example.com", RecordType: "A"}},
	}
	decision := policy.Evaluate(policy.EvalInput{
		Intent:              intent,
		ExecutionID:         "exec-planner-e2e",
		NowUTCUnix:          uint64(now.Unix()),
		AllowedCapabilities: map[edgev1.Capability]bool{edgev1.Capability_CAP_RECON_DNS: true},
		RequireHITLCaps:     map[edgev1.Capability]bool{},
	}, ring)
	if decision.GetStatus() != edgev1.DecisionStatus_DECISION_ALLOW {
		t.Fatalf("fixture decision must be ALLOW, got %s", decision.GetStatus())
	}
	return intentFixture{scope: scope, intent: intent, decision: decision}
}

func waitFor(t *testing.T, cond func() bool, msg string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal(msg)
}
