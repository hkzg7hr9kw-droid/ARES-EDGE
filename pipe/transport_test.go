package pipe

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	edgev1 "ares/proto/ares/edge/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
)

type droppedEvent struct {
	plane  string
	epoch  uint64
	seq    uint64
	reason error
}

func pemEncodeCert(t *testing.T, der []byte) []byte {
	t.Helper()
	buf := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if buf == nil {
		t.Fatal("pem.EncodeToMemory failed")
	}
	return buf
}

func pemDecodeCert(t *testing.T, caPEM []byte) *x509.Certificate {
	t.Helper()
	block, _ := pem.Decode(caPEM)
	if block == nil {
		t.Fatal("failed to decode CA PEM")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	return cert
}

func pemEncodeKey(t *testing.T, key ed25519.PrivateKey) []byte {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatalf("MarshalPKCS8PrivateKey: %v", err)
	}
	buf := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	if buf == nil {
		t.Fatal("pem.EncodeToMemory failed")
	}
	return buf
}

func generateTestCA(t *testing.T) ([]byte, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "ares-test-ca"},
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

func generateTestCert(t *testing.T, caPEM []byte, caKey ed25519.PrivateKey, cn string, isServer bool) ([]byte, []byte) {
	t.Helper()
	caCert := pemDecodeCert(t, caPEM)
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
	}
	if isServer {
		tmpl.DNSNames = []string{"localhost"}
		tmpl.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, pub, caKey)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	return pemEncodeCert(t, der), pemEncodeKey(t, priv)
}

type testEnv struct {
	lis        *bufconn.Listener
	srv        *TransportServer
	client     *TransportClient
	caPEM      []byte
	clientCert []byte
	clientKey  []byte
}

func startTestServer(t *testing.T) testEnv {
	t.Helper()
	caPEM, caKey := generateTestCA(t)
	serverCert, serverKey := generateTestCert(t, caPEM, caKey, "ares-edge", true)
	clientCert, clientKey := generateTestCert(t, caPEM, caKey, "ares-client", false)

	serverProvider, err := NewCertProvider(serverCert, serverKey)
	if err != nil {
		t.Fatalf("NewCertProvider(server): %v", err)
	}
	serverTLS, err := NewMTLSConfig(true, caPEM, serverProvider)
	if err != nil {
		t.Fatalf("NewMTLSConfig(server): %v", err)
	}

	srv := NewTransportServer("ares-edge-1")
	grpcServer := grpc.NewServer(grpc.Creds(credentials.NewTLS(serverTLS)))
	edgev1.RegisterPipeTransportServer(grpcServer, srv)
	lis := bufconn.Listen(1024 * 1024)
	go func() { _ = grpcServer.Serve(lis) }()
	t.Cleanup(grpcServer.Stop)

	clientProvider, err := NewCertProvider(clientCert, clientKey)
	if err != nil {
		t.Fatalf("NewCertProvider(client): %v", err)
	}
	clientTLS, err := NewMTLSConfig(false, caPEM, clientProvider)
	if err != nil {
		t.Fatalf("NewMTLSConfig(client): %v", err)
	}
	clientTLS.ServerName = "localhost"
	client := newBufconnClient(t, lis, clientTLS)
	return testEnv{lis: lis, srv: srv, client: client, caPEM: caPEM, clientCert: clientCert, clientKey: clientKey}
}

func newBufconnClient(t *testing.T, lis *bufconn.Listener, tlsCfg *tls.Config) *TransportClient {
	t.Helper()
	return NewTransportClientWithDialer(
		bufconnDialer(t, lis, tlsCfg),
		tlsCfg,
	)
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

func dialRawPeer(t *testing.T, lis *bufconn.Listener, caPEM, certPEM, keyPEM []byte, withCert bool) (edgev1.PipeTransportClient, func() error) {
	t.Helper()
	caPool := x509.NewCertPool()
	if !caPool.AppendCertsFromPEM(caPEM) {
		t.Fatal("failed to parse CA PEM")
	}
	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS13,
		RootCAs:    caPool,
		ServerName: "localhost",
	}
	if withCert {
		cert, err := tls.X509KeyPair(certPEM, keyPEM)
		if err != nil {
			t.Fatalf("X509KeyPair: %v", err)
		}
		tlsCfg.Certificates = []tls.Certificate{cert}
	}
	conn, err := grpc.NewClient(
		"passthrough:///bufnet",
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
			return lis.DialContext(ctx)
		}),
		grpc.WithTransportCredentials(credentials.NewTLS(tlsCfg)),
	)
	if err != nil {
		t.Fatalf("grpc.NewClient: %v", err)
	}
	return edgev1.NewPipeTransportClient(conn), conn.Close
}

func TestTransportServerRejectsStreamsBeforeHandshake(t *testing.T) {
	env := startTestServer(t)
	peer, closeFn := dialRawPeer(t, env.lis, env.caPEM, env.clientCert, env.clientKey, true)
	defer closeFn()
	ctx := context.Background()
	stream, err := peer.ControlStream(ctx)
	if err != nil {
		t.Fatalf("ControlStream open: %v", err)
	}
	// The server may reject the stream before the frame is accepted.
	_ = stream.Send(&edgev1.PipeControlFrame{Epoch: 1, Sequence: 1})
	_ = stream.CloseSend()
	if _, err := stream.Recv(); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("got %v, want FailedPrecondition", err)
	}
	dataStream, err := peer.DataStream(ctx)
	if err != nil {
		t.Fatalf("DataStream open: %v", err)
	}
	_ = dataStream.Send(&edgev1.PipeDataFrame{Epoch: 1, Sequence: 1})
	_ = dataStream.CloseSend()
	if _, err := dataStream.Recv(); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("got %v, want FailedPrecondition", err)
	}
}

func TestTransportServerHandshakeCommitsEpochAndRejectsRegression(t *testing.T) {
	env := startTestServer(t)
	peer, closeFn := dialRawPeer(t, env.lis, env.caPEM, env.clientCert, env.clientKey, true)
	defer closeFn()
	ctx := context.Background()

	resp, err := peer.Handshake(ctx, &edgev1.HandshakeRequest{
		ClientId:      "ares-client",
		ProposedEpoch: 1,
	})
	if err != nil {
		t.Fatalf("Handshake: %v", err)
	}
	if !resp.GetAccepted() || resp.GetActiveEpoch() != 1 || resp.GetServerId() != "ares-edge-1" {
		t.Fatalf("unexpected response: %+v", resp)
	}

	resp, err = peer.Handshake(ctx, &edgev1.HandshakeRequest{ClientId: "ares-client", ProposedEpoch: 1})
	if err != nil {
		t.Fatalf("Handshake(replay epoch): %v", err)
	}
	if resp.GetAccepted() {
		t.Fatal("epoch regression must be rejected")
	}
	// Fix C: the rejection reports the Edge's committed epoch so a client
	// that lost the accepted response can resync instead of spinning on a
	// dead epoch. Reporting it commits nothing: the session epoch stays 1.
	if resp.GetActiveEpoch() != 1 {
		t.Fatalf("rejected handshake must report the committed epoch for resync: got %d, want 1", resp.GetActiveEpoch())
	}

	// Fix C recovery path: a retry proposing the committed epoch is rejected
	// but lets the client resync; the next proposal (committed + 1) commits.
	resp, err = peer.Handshake(ctx, &edgev1.HandshakeRequest{ClientId: "ares-client", ProposedEpoch: 2})
	if err != nil {
		t.Fatalf("Handshake(advance): %v", err)
	}
	if !resp.GetAccepted() || resp.GetActiveEpoch() != 2 {
		t.Fatalf("unexpected response: %+v", resp)
	}

	resp, err = peer.Handshake(ctx, &edgev1.HandshakeRequest{ClientId: "ares-client", ProposedEpoch: 4})
	if err != nil {
		t.Fatalf("Handshake(advance): %v", err)
	}
	if !resp.GetAccepted() || resp.GetActiveEpoch() != 4 {
		t.Fatalf("unexpected response: %+v", resp)
	}
}

func TestTransportServerDropsReplayedAndStaleEpochFrames(t *testing.T) {
	env := startTestServer(t)
	srv := env.srv
	peer, closeFn := dialRawPeer(t, env.lis, env.caPEM, env.clientCert, env.clientKey, true)
	defer closeFn()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var mu sync.Mutex
	var admitted []uint64
	var drops []droppedEvent
	srv.OnControl = func(_ string, frame *edgev1.PipeControlFrame) {
		mu.Lock()
		defer mu.Unlock()
		admitted = append(admitted, frame.GetSequence())
	}
	srv.OnDroppedFrame = func(plane string, epoch, seq uint64, reason error) {
		mu.Lock()
		defer mu.Unlock()
		drops = append(drops, droppedEvent{plane: plane, epoch: epoch, seq: seq, reason: reason})
	}

	if _, err := peer.Handshake(ctx, &edgev1.HandshakeRequest{ClientId: "ares-client", ProposedEpoch: 1}); err != nil {
		t.Fatalf("Handshake: %v", err)
	}
	stream, err := peer.ControlStream(ctx)
	if err != nil {
		t.Fatalf("ControlStream: %v", err)
	}
	for _, seq := range []uint64{1, 2, 3} {
		if err := stream.Send(&edgev1.PipeControlFrame{Epoch: 1, Sequence: seq}); err != nil {
			t.Fatalf("Send(seq=%d): %v", seq, err)
		}
	}
	_ = stream.Send(&edgev1.PipeControlFrame{Epoch: 1, Sequence: 2}) // replay: dropped
	_ = stream.Send(&edgev1.PipeControlFrame{Epoch: 0, Sequence: 4}) // stale epoch: dropped
	_ = stream.Send(&edgev1.PipeControlFrame{Epoch: 9, Sequence: 5}) // unknown epoch: dropped
	if err := stream.CloseSend(); err != nil {
		t.Fatalf("CloseSend: %v", err)
	}
	if _, err := stream.Recv(); !errors.Is(err, io.EOF) {
		t.Fatalf("stream close: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(admitted) != 3 {
		t.Fatalf("admitted sequences %v, want [1 2 3]", admitted)
	}
	for i, seq := range admitted {
		if seq != uint64(i+1) {
			t.Fatalf("admitted[%d] = %d, want %d", i, seq, i+1)
		}
	}
	if len(drops) != 3 {
		t.Fatalf("drop reasons recorded: %v", drops)
	}
	want := []error{ErrReplay, ErrEpochMismatch, ErrEpochMismatch}
	for i, d := range drops {
		if d.plane != "control" {
			t.Fatalf("drops[%d].plane = %q, want control", i, d.plane)
		}
		if !errors.Is(d.reason, want[i]) {
			t.Fatalf("drops[%d].reason = %v, want %v", i, d.reason, want[i])
		}
	}
}

func TestTransportServerSequenceExhaustionTearsDownStream(t *testing.T) {
	env := startTestServer(t)
	srv := env.srv
	peer, closeFn := dialRawPeer(t, env.lis, env.caPEM, env.clientCert, env.clientKey, true)
	defer closeFn()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	admitted := make(chan uint64, 8)
	srv.OnControl = func(_ string, frame *edgev1.PipeControlFrame) {
		admitted <- frame.GetSequence()
	}

	if _, err := peer.Handshake(ctx, &edgev1.HandshakeRequest{ClientId: "ares-client", ProposedEpoch: 1}); err != nil {
		t.Fatalf("Handshake: %v", err)
	}
	stream, err := peer.ControlStream(ctx)
	if err != nil {
		t.Fatalf("ControlStream: %v", err)
	}
	if err := stream.Send(&edgev1.PipeControlFrame{Epoch: 1, Sequence: ^uint64(0)}); err != nil {
		t.Fatalf("Send(max seq): %v", err)
	}
	select {
	case seq := <-admitted:
		if seq != ^uint64(0) {
			t.Fatalf("admitted seq = %d, want %d", seq, ^uint64(0))
		}
	case <-time.After(2 * time.Second):
		t.Fatal("frame at max sequence was not admitted")
	}
	_ = stream.Send(&edgev1.PipeControlFrame{Epoch: 1, Sequence: 2})
	if _, err := stream.Recv(); status.Code(err) != codes.ResourceExhausted {
		t.Fatalf("got %v, want ResourceExhausted (stream teardown forces epoch rotation)", err)
	}
}

func TestTransportServerEpochAdvanceResetsBothPlanes(t *testing.T) {
	env := startTestServer(t)
	srv := env.srv
	peer, closeFn := dialRawPeer(t, env.lis, env.caPEM, env.clientCert, env.clientKey, true)
	defer closeFn()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	controlAdmitted := make(chan uint64, 8)
	dataAdmitted := make(chan uint64, 8)
	srv.OnControl = func(_ string, frame *edgev1.PipeControlFrame) {
		controlAdmitted <- frame.GetSequence()
	}
	srv.OnData = func(_ string, frame *edgev1.PipeDataFrame) {
		dataAdmitted <- frame.GetSequence()
	}

	if _, err := peer.Handshake(ctx, &edgev1.HandshakeRequest{ClientId: "ares-client", ProposedEpoch: 5}); err != nil {
		t.Fatalf("Handshake: %v", err)
	}
	dataStream, err := peer.DataStream(ctx)
	if err != nil {
		t.Fatalf("DataStream: %v", err)
	}
	controlStream, err := peer.ControlStream(ctx)
	if err != nil {
		t.Fatalf("ControlStream: %v", err)
	}
	if err := dataStream.Send(&edgev1.PipeDataFrame{Epoch: 5, Sequence: 1}); err != nil {
		t.Fatalf("Send data: %v", err)
	}
	if err := controlStream.Send(&edgev1.PipeControlFrame{Epoch: 5, Sequence: 1}); err != nil {
		t.Fatalf("Send control: %v", err)
	}
	select {
	case seq := <-dataAdmitted:
		if seq != 1 {
			t.Fatalf("data admitted seq = %d, want 1", seq)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("frame from committed epoch was not admitted on data plane")
	}
	select {
	case seq := <-controlAdmitted:
		if seq != 1 {
			t.Fatalf("control admitted seq = %d, want 1", seq)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("frame from committed epoch was not admitted on control plane")
	}
	_ = dataStream.CloseSend()
	_ = controlStream.CloseSend()

	if _, err := peer.Handshake(ctx, &edgev1.HandshakeRequest{ClientId: "ares-client", ProposedEpoch: 6}); err != nil {
		t.Fatalf("Handshake(6): %v", err)
	}
	dataStream2, err := peer.DataStream(ctx)
	if err != nil {
		t.Fatalf("DataStream(2): %v", err)
	}
	controlStream2, err := peer.ControlStream(ctx)
	if err != nil {
		t.Fatalf("ControlStream(2): %v", err)
	}
	if err := dataStream2.Send(&edgev1.PipeDataFrame{Epoch: 6, Sequence: 1}); err != nil {
		t.Fatalf("Send data(new epoch): %v", err)
	}
	if err := controlStream2.Send(&edgev1.PipeControlFrame{Epoch: 6, Sequence: 1}); err != nil {
		t.Fatalf("Send control(new epoch): %v", err)
	}
	select {
	case seq := <-dataAdmitted:
		if seq != 1 {
			t.Fatalf("data admitted seq after advance = %d, want 1", seq)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("seq 1 after epoch advance was not admitted on data plane")
	}
	select {
	case seq := <-controlAdmitted:
		if seq != 1 {
			t.Fatalf("control admitted seq after advance = %d, want 1", seq)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("seq 1 after epoch advance was not admitted on control plane")
	}
}

func TestTransportServerRejectsUnauthenticatedClient(t *testing.T) {
	env := startTestServer(t)
	peer, closeFn := dialRawPeer(t, env.lis, env.caPEM, env.clientCert, env.clientKey, false)
	defer closeFn()

	_, err := peer.Handshake(context.Background(), &edgev1.HandshakeRequest{ClientId: "anon", ProposedEpoch: 1})
	code := status.Code(err)
	if code != codes.Unauthenticated && code != codes.Unavailable {
		t.Fatalf("got %v, want Unauthenticated or Unavailable (TLS-level rejection)", err)
	}
}

func TestTransportClientEndToEndEpochAndSequencing(t *testing.T) {
	env := startTestServer(t)
	srv := env.srv
	client := env.client
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	controlAdmitted := make(chan uint64, 8)
	dataAdmitted := make(chan uint64, 8)
	srv.OnControl = func(_ string, f *edgev1.PipeControlFrame) {
		controlAdmitted <- f.GetSequence()
	}
	srv.OnData = func(_ string, f *edgev1.PipeDataFrame) {
		dataAdmitted <- f.GetSequence()
	}

	session := NewClientSession(0)
	err := client.RunWithReconnect(ctx, session, func(ctx context.Context, streams *PipeStreams) error {
		for i := 0; i < 3; i++ {
			epoch, seq, err := session.NextControlFrame()
			if err != nil {
				return err
			}
			if err := streams.Control.Send(&edgev1.PipeControlFrame{
				Epoch: epoch, Sequence: seq,
				Payload: &edgev1.PipeControlFrame_Heartbeat{Heartbeat: &edgev1.Heartbeat{SentAtUnix: time.Now().Unix()}},
			}); err != nil {
				return err
			}
			epoch, seq, err = session.NextDataFrame()
			if err != nil {
				return err
			}
			if err := streams.Data.Send(&edgev1.PipeDataFrame{
				Epoch:    epoch,
				Sequence: seq,
				Intent:   &edgev1.Intent{IntentId: "i-1", Capability: edgev1.Capability_CAP_RECON_DNS},
			}); err != nil {
				return err
			}
		}
		_ = streams.Control.CloseSend()
		_ = streams.Data.CloseSend()
		for i := 0; i < 3; i++ {
			select {
			case <-controlAdmitted:
			case <-time.After(2 * time.Second):
				return errors.New("timed out waiting for control frames")
			}
		}
		for i := 0; i < 3; i++ {
			select {
			case <-dataAdmitted:
			case <-time.After(2 * time.Second):
				return errors.New("timed out waiting for data frames")
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("RunWithReconnect: %v", err)
	}
	if session.ProposeEpoch() != 2 {
		t.Fatalf("client epoch commit incorrect: next proposal = %d, want 2", session.ProposeEpoch())
	}
}

func generateTestCertWithSANs(t *testing.T, caPEM []byte, caKey ed25519.PrivateKey, cn string, uris, dnsNames []string) *x509.Certificate {
	t.Helper()
	caCert := pemDecodeCert(t, caPEM)
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
	}
	for _, raw := range uris {
		parsed, err := url.Parse(raw)
		if err != nil {
			t.Fatalf("url.Parse(%q): %v", raw, err)
		}
		tmpl.URIs = append(tmpl.URIs, parsed)
	}
	tmpl.DNSNames = dnsNames
	der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, pub, caKey)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	return cert
}

func TestClientIdentityPrefersExplicitSANs(t *testing.T) {
	caPEM, caKey := generateTestCA(t)

	uriCert := generateTestCertWithSANs(t, caPEM, caKey, "decoy-cn", []string{"ares://edge/client-1"}, nil)
	if got := clientIdentity(uriCert); got != "uri:ares://edge/client-1" {
		t.Fatalf("URI SAN identity = %q, want uri:ares://edge/client-1", got)
	}

	dnsCert := generateTestCertWithSANs(t, caPEM, caKey, "decoy-cn", nil, []string{"client.example.test"})
	if got := clientIdentity(dnsCert); got != "dns:client.example.test" {
		t.Fatalf("DNS SAN identity = %q, want dns:client.example.test", got)
	}

	cnOnly, _ := generateTestCert(t, caPEM, caKey, "ares-client", false)
	leaf := pemDecodeCert(t, cnOnly)
	got := clientIdentity(leaf)
	if !strings.HasPrefix(got, "cert:") {
		t.Fatalf("identity without SANs must fall back to the certificate fingerprint, never the CommonName: got %q", got)
	}

	// Rotation stability: a reissued certificate (new key) carrying the same
	// logical URI SAN maps to the same transport identity.
	rotated := generateTestCertWithSANs(t, caPEM, caKey, "decoy-cn", []string{"ares://edge/client-1"}, nil)
	if clientIdentity(rotated) != clientIdentity(uriCert) {
		t.Fatal("rotation with the same logical SAN must preserve the transport identity")
	}
}

func TestTransportClientResyncsAfterLostHandshakeResponse(t *testing.T) {
	env := startTestServer(t)
	client := env.client
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// The Edge committed epoch 5 in a handshake whose response the client
	// never received; the client's local epoch is still 4.
	raw, closeFn := dialRawPeer(t, env.lis, env.caPEM, env.clientCert, env.clientKey, true)
	resp, err := raw.Handshake(context.Background(), &edgev1.HandshakeRequest{ClientId: "ares-client", ProposedEpoch: 5})
	if err != nil || !resp.GetAccepted() || resp.GetActiveEpoch() != 5 {
		t.Fatalf("pre-commit handshake: resp=%+v err=%v", resp, err)
	}
	closeFn()

	session := NewClientSession(4)
	err = client.RunWithReconnect(ctx, session, func(ctx context.Context, streams *PipeStreams) error {
		// The rejected retry carrying proposed_epoch=5 must resync the
		// session to the committed epoch 5 and propose 6, not spin forever.
		epoch, seq, err := session.NextControlFrame()
		if err != nil || epoch != 6 || seq != 1 {
			return fmt.Errorf("after resync NextControlFrame = (%d, %d, %v), want (6, 1, nil)", epoch, seq, err)
		}
		return streams.Control.Send(&edgev1.PipeControlFrame{
			Epoch:    epoch,
			Sequence: seq,
			Payload:  &edgev1.PipeControlFrame_Heartbeat{Heartbeat: &edgev1.Heartbeat{SentAtUnix: time.Now().Unix()}},
		})
	})
	if err != nil {
		t.Fatalf("RunWithReconnect: %v", err)
	}
	if session.ProposeEpoch() != 7 {
		t.Fatalf("session must be committed to epoch 6 after resync; next proposal = %d, want 7", session.ProposeEpoch())
	}
}

// rejectingServer always refuses handshakes, optionally reporting a
// committed epoch, to exercise Fix C client-side resync guardrails.
type rejectingServer struct {
	edgev1.UnimplementedPipeTransportServer
	rejectReason string
	activeEpoch  uint64
}

func (s *rejectingServer) Handshake(context.Context, *edgev1.HandshakeRequest) (*edgev1.HandshakeResponse, error) {
	return &edgev1.HandshakeResponse{
		Accepted:     false,
		ServerId:     "stub",
		RejectReason: s.rejectReason,
		ActiveEpoch:  s.activeEpoch,
	}, nil
}

func startRejectingServer(t *testing.T, reason string, activeEpoch uint64) *TransportClient {
	t.Helper()
	caPEM, caKey := generateTestCA(t)
	serverCert, serverKey := generateTestCert(t, caPEM, caKey, "ares-edge", true)
	serverProvider, err := NewCertProvider(serverCert, serverKey)
	if err != nil {
		t.Fatalf("NewCertProvider(server): %v", err)
	}
	serverTLS, err := NewMTLSConfig(true, caPEM, serverProvider)
	if err != nil {
		t.Fatalf("NewMTLSConfig(server): %v", err)
	}
	grpcServer := grpc.NewServer(grpc.Creds(credentials.NewTLS(serverTLS)))
	edgev1.RegisterPipeTransportServer(grpcServer, &rejectingServer{rejectReason: reason, activeEpoch: activeEpoch})
	lis := bufconn.Listen(1024 * 1024)
	go func() { _ = grpcServer.Serve(lis) }()
	t.Cleanup(grpcServer.Stop)

	clientCert, clientKey := generateTestCert(t, caPEM, caKey, "ares-client", false)
	clientProvider, err := NewCertProvider(clientCert, clientKey)
	if err != nil {
		t.Fatalf("NewCertProvider(client): %v", err)
	}
	clientTLS, err := NewMTLSConfig(false, caPEM, clientProvider)
	if err != nil {
		t.Fatalf("NewMTLSConfig(client): %v", err)
	}
	clientTLS.ServerName = "localhost"
	return newBufconnClient(t, lis, clientTLS)
}

func TestRunWithReconnectBoundsConsecutiveResyncs(t *testing.T) {
	client := startRejectingServer(t, ErrEpochRegression.Error(), 100)
	client.BackoffBase = time.Millisecond
	session := NewClientSession(0)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	err := client.RunWithReconnect(ctx, session, func(context.Context, *PipeStreams) error { return nil })
	if err == nil || !strings.Contains(err.Error(), "consecutive handshake resyncs") {
		t.Fatalf("pathological server walking the client epoch must abort: %v", err)
	}
}

func TestResyncNeverFiresOnNonEpochRejections(t *testing.T) {
	client := startRejectingServer(t, "deny: identity not authorized", 99)
	session := NewClientSession(0)
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	client.BackoffBase = time.Millisecond
	_ = client.RunWithReconnect(ctx, session, func(context.Context, *PipeStreams) error { return nil })
	if session.ProposeEpoch() != 1 {
		t.Fatalf("non-epoch rejection must not move the client epoch; next proposal = %d, want 1", session.ProposeEpoch())
	}
}
