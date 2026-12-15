package pipe

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"strings"
	"sync"
	"time"

	edgev1 "ares/proto/ares/edge/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
)

// DefaultClientLeafVerifier extracts the verified client leaf certificate
// from a gRPC server context. It fails closed unless the peer authenticated
// over TLS with a certificate chain that the server fully verified.
func DefaultClientLeafVerifier(ctx context.Context) (*x509.Certificate, error) {
	p, ok := peer.FromContext(ctx)
	if !ok || p.AuthInfo == nil || p.AuthInfo.AuthType() != "tls" {
		return nil, errors.New("pipe: peer did not authenticate over TLS")
	}
	tlsInfo, ok := p.AuthInfo.(credentials.TLSInfo)
	if !ok {
		return nil, errors.New("pipe: unsupported peer auth type")
	}
	if len(tlsInfo.State.VerifiedChains) == 0 || len(tlsInfo.State.VerifiedChains[0]) == 0 {
		return nil, errors.New("pipe: no verified client certificate")
	}
	return tlsInfo.State.VerifiedChains[0][0], nil
}

// clientIdentity derives the transport identity of a verified peer from
// explicit SANs only (Fix D): a URI SAN if present, else a DNS SAN. The
// CommonName is never trusted for identity. A certificate carrying no SAN
// falls back to its SHA-256 fingerprint, so every credential is its own
// identity and nothing identity-bearing is implied by a CN. SAN-based
// identity is rotation-stable: a reissued certificate carrying the same
// logical SAN maps to the same peer session.
//
// This identity keys transport state (session gates) only. It is distinct
// from authorization: what a peer may do is decided exclusively by the
// signed-scope policy engine, never by the certificate identity.
func clientIdentity(leaf *x509.Certificate) string {
	for _, uri := range leaf.URIs {
		if uri != nil && uri.String() != "" {
			return "uri:" + uri.String()
		}
	}
	if len(leaf.DNSNames) > 0 && strings.TrimSpace(leaf.DNSNames[0]) != "" {
		return "dns:" + strings.TrimSpace(leaf.DNSNames[0])
	}
	sum := sha256.Sum256(leaf.Raw)
	return "cert:" + hex.EncodeToString(sum[:8])
}

type serverSession struct {
	peerID string
	gate   *SessionGate
}

// TransportServer implements edgev1.PipeTransportServer on the Edge side.
// It accepts a ControlStream or DataStream only after a committed handshake,
// and drops (DROP) any frame violating the epoch/sequence invariant without
// invoking frame callbacks.
type TransportServer struct {
	edgev1.UnimplementedPipeTransportServer

	ServerID string

	mu       sync.Mutex
	sessions map[string]*serverSession

	// OnControl is invoked only for admitted control frames.
	OnControl func(peerID string, frame *edgev1.PipeControlFrame)
	// OnData is invoked only for admitted data frames.
	OnData func(peerID string, frame *edgev1.PipeDataFrame)
	// OnDroppedFrame is invoked for each frame dropped by the epoch/sequence
	// gates, with the plane ("control"/"data"), frame header, and reason.
	OnDroppedFrame func(plane string, epoch, seq uint64, reason error)
}

// NewTransportServer creates an Edge-side transport server.
func NewTransportServer(serverID string) *TransportServer {
	return &TransportServer{
		ServerID: serverID,
		sessions: make(map[string]*serverSession),
	}
}

func (s *TransportServer) reject(reason string) *edgev1.HandshakeResponse {
	return &edgev1.HandshakeResponse{
		Accepted:     false,
		ServerId:     s.ServerID,
		RejectReason: reason,
	}
}

// Handshake performs mTLS client identity verification and commits the
// client's monotonic epoch proposal. A rejected proposal reports the peer's
// currently committed epoch in active_epoch (Fix C): a client that lost the
// HandshakeResponse of an accepted earlier handshake resyncs to it and
// proposes CommittedEpoch + 1 instead of retrying a dead epoch forever.
func (s *TransportServer) Handshake(ctx context.Context, req *edgev1.HandshakeRequest) (*edgev1.HandshakeResponse, error) {
	leaf, err := DefaultClientLeafVerifier(ctx)
	if err != nil {
		return nil, status.Error(codes.Unauthenticated, err.Error())
	}
	peerID := clientIdentity(leaf)
	if req.GetProposedEpoch() == 0 {
		return s.reject("epoch proposal must be non-zero"), nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	st, ok := s.sessions[peerID]
	if !ok {
		st = &serverSession{peerID: peerID, gate: NewSessionGate(0)}
		s.sessions[peerID] = st
	}
	if err := st.gate.AdvanceEpoch(req.GetProposedEpoch()); err != nil {
		rej := s.reject(err.Error())
		rej.ActiveEpoch = st.gate.Epoch()
		return rej, nil
	}
	return &edgev1.HandshakeResponse{
		Accepted:    true,
		ActiveEpoch: st.gate.Epoch(),
		ServerId:    s.ServerID,
	}, nil
}

func (s *TransportServer) sessionFor(ctx context.Context) (*serverSession, error) {
	leaf, err := DefaultClientLeafVerifier(ctx)
	if err != nil {
		return nil, status.Error(codes.Unauthenticated, err.Error())
	}
	peerID := clientIdentity(leaf)
	s.mu.Lock()
	defer s.mu.Unlock()
	st, ok := s.sessions[peerID]
	if !ok {
		return nil, status.Error(codes.FailedPrecondition, "pipe: handshake not committed")
	}
	return st, nil
}

func (s *TransportServer) drop(plane string, epoch, seq uint64, reason error) {
	if s.OnDroppedFrame != nil {
		s.OnDroppedFrame(plane, epoch, seq, reason)
	}
}

// ControlStream accepts control frames only after handshake commitment and
// drops stale-epoch or replayed frames. Sequence exhaustion tears down the
// stream with codes.ResourceExhausted to force epoch rotation.
func (s *TransportServer) ControlStream(srv edgev1.PipeTransport_ControlStreamServer) error {
	st, err := s.sessionFor(srv.Context())
	if err != nil {
		return err
	}
	for {
		in, err := srv.Recv()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		if gerr := st.gate.AcceptControl(in.GetEpoch(), in.GetSequence()); gerr != nil {
			s.drop("control", in.GetEpoch(), in.GetSequence(), gerr)
			if errors.Is(gerr, ErrSequenceExhaustion) {
				return status.Error(codes.ResourceExhausted, gerr.Error())
			}
			continue // DROP: replay or stale/unknown epoch.
		}
		if s.OnControl != nil {
			s.OnControl(st.peerID, in)
		}
	}
}

// DataStream accepts data frames only after handshake commitment and drops
// stale-epoch or replayed frames. Sequence exhaustion tears down the stream
// with codes.ResourceExhausted to force epoch rotation.
func (s *TransportServer) DataStream(srv edgev1.PipeTransport_DataStreamServer) error {
	st, err := s.sessionFor(srv.Context())
	if err != nil {
		return err
	}
	for {
		in, err := srv.Recv()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		if gerr := st.gate.AcceptData(in.GetEpoch(), in.GetSequence()); gerr != nil {
			s.drop("data", in.GetEpoch(), in.GetSequence(), gerr)
			if errors.Is(gerr, ErrSequenceExhaustion) {
				return status.Error(codes.ResourceExhausted, gerr.Error())
			}
			continue // DROP: replay or stale/unknown epoch.
		}
		if s.OnData != nil {
			s.OnData(st.peerID, in)
		}
	}
}

// ClientSession tracks the client-side epoch and the independent control and
// data sequence counters.
type ClientSession struct {
	mu         sync.Mutex
	epoch      uint64
	controlSeq uint64
	dataSeq    uint64
}

// NewClientSession creates a client session starting at epoch. The first
// handshake proposes epoch + 1.
func NewClientSession(epoch uint64) *ClientSession {
	return &ClientSession{epoch: epoch}
}

// ProposeEpoch returns current + 1 for the next handshake.
func (s *ClientSession) ProposeEpoch() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.epoch + 1
}

// CommitEpoch adopts the epoch committed by the Edge, rejecting regressions.
// Both per-plane sequence counters reset to 0 in the same critical section so
// every new epoch starts its sequence spaces cleanly at 1 with no stale
// carryover from a prior epoch (Fix A).
func (s *ClientSession) CommitEpoch(newEpoch uint64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if newEpoch <= s.epoch {
		return ErrEpochRegression
	}
	s.epoch = newEpoch
	s.controlSeq = 0
	s.dataSeq = 0
	return nil
}

// ResyncEpoch adopts the Edge's currently committed epoch after a rejected
// handshake (Fix C lost-response recovery: the Edge committed epoch E, the
// client missed the HandshakeResponse, and its retry proposing E is rejected
// as a regression). Unlike CommitEpoch, adopting the epoch the Edge already
// committed is not a regression, and the sequence counters reset so the next
// proposal is CommittedEpoch + 1 with clean sequence spaces. Through
// TransportClient, streams open only after the next handshake is accepted
// and committed, so no frame is ever emitted under the resynced epoch
// before CommitEpoch(CommittedEpoch + 1) succeeds.
func (s *ClientSession) ResyncEpoch(committedEpoch uint64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if committedEpoch < s.epoch {
		return ErrEpochRegression
	}
	s.epoch = committedEpoch
	s.controlSeq = 0
	s.dataSeq = 0
	return nil
}

// NextControlFrame allocates the next control frame header from the
// control stream's independent sequence space. It fails closed with
// ErrSequenceExhaustion rather than wrapping the sequence.
func (s *ClientSession) NextControlFrame() (epoch, seq uint64, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.controlSeq == math.MaxUint64 {
		return 0, 0, ErrSequenceExhaustion
	}
	s.controlSeq++
	return s.epoch, s.controlSeq, nil
}

// NextDataFrame allocates the next data frame header from the data stream's
// independent sequence space. It fails closed with ErrSequenceExhaustion
// rather than wrapping the sequence.
func (s *ClientSession) NextDataFrame() (epoch, seq uint64, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.dataSeq == math.MaxUint64 {
		return 0, 0, ErrSequenceExhaustion
	}
	s.dataSeq++
	return s.epoch, s.dataSeq, nil
}

// PipeStreams bundles live stream handles after a committed handshake.
type PipeStreams struct {
	Control edgev1.PipeTransport_ControlStreamClient
	Data    edgev1.PipeTransport_DataStreamClient
}

// TransportClient dials the Edge over mTLS and maintains a reconnecting
// session with epoch negotiation and independent per-stream sequencing.
type TransportClient struct {
	// ClientID identifies this Edge client in HandshakeRequest.
	ClientID string
	// BackoffBase is the exponential backoff base delay for reconnects.
	BackoffBase time.Duration
	// OnControl is invoked for each control frame received from the Edge.
	OnControl func(frame *edgev1.PipeControlFrame)
	// OnData is invoked for each data frame received from the Edge.
	OnData func(frame *edgev1.PipeDataFrame)

	tlsConfig *tls.Config
	dialer    func(ctx context.Context) (edgev1.PipeTransportClient, func() error, error)
}

// NewTransportClient builds an mTLS PIPE client for serverAddr, verifying
// the server certificate against caPEM and presenting the leaf certificate
// from certPEM/keyPEM.
func NewTransportClient(serverAddr, serverName string, caPEM, certPEM, keyPEM []byte) (*TransportClient, error) {
	provider, err := NewCertProvider(certPEM, keyPEM)
	if err != nil {
		return nil, err
	}
	tlsCfg, err := NewMTLSConfig(false, caPEM, provider)
	if err != nil {
		return nil, err
	}
	tlsCfg.ServerName = serverName
	c := &TransportClient{
		BackoffBase: time.Second,
		tlsConfig:   tlsCfg,
	}
	c.dialer = func(ctx context.Context) (edgev1.PipeTransportClient, func() error, error) {
		conn, err := grpc.NewClient(serverAddr, grpc.WithTransportCredentials(credentials.NewTLS(tlsCfg)))
		if err != nil {
			return nil, nil, err
		}
		return edgev1.NewPipeTransportClient(conn), conn.Close, nil
	}
	return c, nil
}

// NewTransportClientWithDialer overrides the gRPC dial path (for tests and
// loopback transports such as bufconn).
func NewTransportClientWithDialer(
	dialer func(ctx context.Context) (edgev1.PipeTransportClient, func() error, error),
	tlsConfig *tls.Config,
) *TransportClient {
	return &TransportClient{
		BackoffBase: time.Second,
		tlsConfig:   tlsConfig,
		dialer:      dialer,
	}
}

func newNonce() ([]byte, error) {
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return nil, err
	}
	return buf, nil
}

// RunWithReconnect dials, performs the mTLS handshake committing
// proposed_epoch = current + 1, opens both streams, and invokes run. On any
// error it retries with full-jitter exponential backoff (capped at 60s)
// until ctx is cancelled or run returns nil. Fix C resyncs are bounded: more
// than maxConsecutiveResyncs consecutive rejection-driven resyncs without an
// accepted handshake abort the loop.
func (c *TransportClient) RunWithReconnect(
	ctx context.Context,
	session *ClientSession,
	run func(ctx context.Context, streams *PipeStreams) error,
) error {
	attempt := uint64(0)
	resyncs := 0
	for {
		committed, resynced, err := c.connectAndRun(ctx, session, run)
		if err == nil {
			return nil
		}
		if committed {
			attempt = 0
		}
		if resynced {
			resyncs++
			if resyncs > maxConsecutiveResyncs {
				return fmt.Errorf("pipe: exceeded %d consecutive handshake resyncs without an accepted handshake; last rejection: %v", maxConsecutiveResyncs, err)
			}
		} else {
			resyncs = 0
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		delay, derr := FullJitterDelay(c.BackoffBase, attempt)
		if derr != nil {
			return derr
		}
		attempt++
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(delay):
		}
	}
}

// connectAndRun performs one dial + handshake + stream-open + run cycle.
// resynced reports that the rejection was an epoch regression whose
// committed epoch the session adopted (Fix C); RunWithReconnect bounds
// consecutive resyncs so a pathological server cannot walk the client epoch
// toward exhaustion.
func (c *TransportClient) connectAndRun(
	ctx context.Context,
	session *ClientSession,
	run func(ctx context.Context, streams *PipeStreams) error,
) (committed, resynced bool, err error) {
	client, closeFn, err := c.dialer(ctx)
	if err != nil {
		return false, false, err
	}
	defer closeFn()
	nonce, err := newNonce()
	if err != nil {
		return false, false, err
	}
	resp, err := client.Handshake(ctx, &edgev1.HandshakeRequest{
		ClientId:      c.ClientID,
		ProposedEpoch: session.ProposeEpoch(),
		Nonce:         nonce,
		IssuedAtUnix:  time.Now().Unix(),
	})
	if err != nil {
		return false, false, err
	}
	if !resp.GetAccepted() {
		// Fix C: only an epoch-regression rejection reports the committed
		// epoch worth adopting. Auth/identity/policy rejections must never
		// move the client epoch. A resync failure cannot mask the original
		// rejection.
		if resp.GetRejectReason() == ErrEpochRegression.Error() {
			if committedEpoch := resp.GetActiveEpoch(); committedEpoch != 0 {
				_ = session.ResyncEpoch(committedEpoch)
				return false, true, fmt.Errorf("pipe: handshake rejected: %s", resp.GetRejectReason())
			}
		}
		return false, false, fmt.Errorf("pipe: handshake rejected: %s", resp.GetRejectReason())
	}
	if err := session.CommitEpoch(resp.GetActiveEpoch()); err != nil {
		return false, false, err
	}
	control, err := client.ControlStream(ctx)
	if err != nil {
		return true, false, err
	}
	data, err := client.DataStream(ctx)
	if err != nil {
		return true, false, err
	}
	go c.pumpControl(control)
	go c.pumpData(data)
	return true, false, run(ctx, &PipeStreams{Control: control, Data: data})
}

func (c *TransportClient) pumpControl(stream edgev1.PipeTransport_ControlStreamClient) {
	for {
		in, err := stream.Recv()
		if err != nil {
			return
		}
		if c.OnControl != nil {
			c.OnControl(in)
		}
	}
}

func (c *TransportClient) pumpData(stream edgev1.PipeTransport_DataStreamClient) {
	for {
		in, err := stream.Recv()
		if err != nil {
			return
		}
		if c.OnData != nil {
			c.OnData(in)
		}
	}
}
