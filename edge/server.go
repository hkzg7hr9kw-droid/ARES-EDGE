package edge

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"time"

	"ares/pipe"
	"ares/policy"
	edgev1 "ares/proto/ares/edge/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// Config configures an Edge server.
type Config struct {
	// ServerID identifies this Edge in HandshakeResponse.
	ServerID string
	// CAPEM verifies planners; CertPEM/KeyPEM present this Edge's leaf
	// (rotatable at runtime via ReloadCert).
	CAPEM   []byte
	CertPEM []byte
	KeyPEM  []byte
	// AllowedCaps is the Edge's own capability allow-list; empty fails
	// closed at construction.
	AllowedCaps []edgev1.Capability
	// IssuerKeys maps issuer key IDs to Ed25519 public keys. At least one
	// key is mandatory: the Edge re-evaluates policy itself and never
	// trusts an unverified scope (THREAT_MODEL A1/T9).
	IssuerKeys map[string]ed25519.PublicKey
	// ExecTimeout bounds each execution (<= 0 → 5s).
	ExecTimeout time.Duration
	// Executors overrides the default executor registry (tests inject
	// mocks/spies); missing entries for allowed capabilities fail closed
	// at admission time.
	Executors map[edgev1.Capability]Executor
	// Now overrides the UTC clock (tests); nil uses time.Now.
	Now func() time.Time
	// KillPubKeys pins the Ed25519 operator keys allowed to send
	// EmergencyKill frames, keyed by key ID. When non-empty, every kill
	// must carry a valid, non-replayed signed envelope (edge/kill.go) or
	// it is dropped unverified; when empty, any mTLS-authenticated peer
	// may kill (development mode — production must pin keys).
	KillPubKeys map[string]ed25519.PublicKey
}

// Server implements edgev1.PipeTransportServer by composing the frozen
// pipe primitives: SessionGate for epoch/sequence invariants,
// DefaultClientLeafVerifier for verified-chains identity, and the mTLS
// config/cert provider for TLS 1.3 with RequireAndVerifyClientCert. Unlike
// pipe.TransportServer (which has no reply path), Server sends the
// PolicyDecision response frame back on DataStream.
type Server struct {
	edgev1.UnimplementedPipeTransportServer

	ServerID    string
	state       *EdgeState
	executors   map[edgev1.Capability]Executor
	ring        policy.KeyRing
	allowedCaps map[edgev1.Capability]bool
	now         func() time.Time
	provider    *pipe.CertProvider
	tlsConfig   *tls.Config
	execTimeout time.Duration
	killKeys    map[string]ed25519.PublicKey
	killNonces  *nonceCache

	// OnDroppedFrame observes frames dropped by the epoch/sequence gates.
	OnDroppedFrame func(plane string, epoch, seq uint64, reason error)

	mu       sync.Mutex
	sessions map[string]*pipe.SessionGate
}

// NewServer validates the configuration fail-closed and builds the Edge
// server with its mTLS material.
func NewServer(cfg Config) (*Server, error) {
	if strings.TrimSpace(cfg.ServerID) == "" {
		return nil, errors.New("edge: server id must not be empty")
	}
	if len(cfg.AllowedCaps) == 0 {
		return nil, errors.New("edge: at least one allowed capability is required (fail closed)")
	}
	allowedCaps := make(map[edgev1.Capability]bool, len(cfg.AllowedCaps))
	for _, capability := range cfg.AllowedCaps {
		if capability == edgev1.Capability_CAP_UNSPECIFIED {
			return nil, errors.New("edge: CAP_UNSPECIFIED is not an executable capability")
		}
		allowedCaps[capability] = true
	}
	if len(cfg.IssuerKeys) == 0 {
		return nil, errors.New("edge: at least one issuer public key is required (fail closed)")
	}
	if len(cfg.CAPEM) == 0 || len(cfg.CertPEM) == 0 || len(cfg.KeyPEM) == 0 {
		return nil, errors.New("edge: CA, certificate, and key PEM are required (fail closed)")
	}
	provider, err := pipe.NewCertProvider(cfg.CertPEM, cfg.KeyPEM)
	if err != nil {
		return nil, fmt.Errorf("edge: load edge certificate: %w", err)
	}
	now := cfg.Now
	if now == nil {
		now = time.Now
	}
	execTimeout := cfg.ExecTimeout
	if execTimeout <= 0 {
		execTimeout = 5 * time.Second
	}
	executors := cfg.Executors
	if executors == nil {
		executors = map[edgev1.Capability]Executor{
			edgev1.Capability_CAP_RECON_DNS:      &DNSExecutor{},
			edgev1.Capability_CAP_RECON_HTTP:     &HTTPExecutor{},
			edgev1.Capability_CAP_RECON_PORTSCAN: &PortScanExecutor{},
		}
	}
	tlsConfig, err := pipe.NewMTLSConfig(true, cfg.CAPEM, provider)
	if err != nil {
		return nil, fmt.Errorf("edge: build mTLS config: %w", err)
	}
	return &Server{
		ServerID:    cfg.ServerID,
		state:       NewEdgeState(),
		executors:   executors,
		ring:        policy.NewStaticKeyRing(cfg.IssuerKeys),
		allowedCaps: allowedCaps,
		now:         now,
		provider:    provider,
		tlsConfig:   tlsConfig,
		execTimeout: execTimeout,
		killKeys:    cfg.KillPubKeys,
		killNonces:  newNonceCache(),
		sessions:    make(map[string]*pipe.SessionGate),
	}, nil
}

// TLSConfig returns the server-side mTLS configuration (TLS 1.3,
// RequireAndVerifyClientCert) for the gRPC transport credentials.
func (s *Server) TLSConfig() *tls.Config {
	return s.tlsConfig
}

// ReloadCert rotates the Edge leaf certificate with zero downtime
// (THREAT_MODEL T6). An invalid PEM fails closed and keeps the currently
// loaded certificate.
func (s *Server) ReloadCert(certPEM, keyPEM []byte) error {
	return s.provider.Reload(certPEM, keyPEM)
}

// edgePeerIdentity mirrors the frozen pipe client identity derivation
// (URI SAN, else DNS SAN, else certificate fingerprint): SAN-based identity
// is rotation-stable and the CommonName is never trusted.
func edgePeerIdentity(leaf *x509.Certificate) string {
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

func (s *Server) gateFor(ctx context.Context) (string, *pipe.SessionGate, error) {
	leaf, err := pipe.DefaultClientLeafVerifier(ctx)
	if err != nil {
		return "", nil, status.Error(codes.Unauthenticated, err.Error())
	}
	peerID := edgePeerIdentity(leaf)
	s.mu.Lock()
	defer s.mu.Unlock()
	gate, ok := s.sessions[peerID]
	if !ok {
		return peerID, nil, status.Error(codes.FailedPrecondition, "edge: handshake not committed")
	}
	return peerID, gate, nil
}

// Handshake performs mTLS client identity verification and commits the
// client's monotonic epoch proposal (STATE_MACHINE §2), rejecting
// regressions with the currently committed epoch for client resync.
func (s *Server) Handshake(ctx context.Context, req *edgev1.HandshakeRequest) (*edgev1.HandshakeResponse, error) {
	if _, err := pipe.DefaultClientLeafVerifier(ctx); err != nil {
		return nil, status.Error(codes.Unauthenticated, err.Error())
	}
	if req.GetProposedEpoch() == 0 {
		return &edgev1.HandshakeResponse{
			Accepted:     false,
			ServerId:     s.ServerID,
			RejectReason: "edge: proposed epoch must be > 0",
		}, nil
	}
	leaf, _ := pipe.DefaultClientLeafVerifier(ctx)
	peerID := edgePeerIdentity(leaf)
	s.mu.Lock()
	gate, ok := s.sessions[peerID]
	if !ok {
		gate = pipe.NewSessionGate(0)
		s.sessions[peerID] = gate
	}
	s.mu.Unlock()
	if err := gate.AdvanceEpoch(req.GetProposedEpoch()); err != nil {
		return &edgev1.HandshakeResponse{
			Accepted:     false,
			ServerId:     s.ServerID,
			RejectReason: err.Error(),
			ActiveEpoch:  gate.Epoch(),
		}, nil
	}
	return &edgev1.HandshakeResponse{
		Accepted:    true,
		ActiveEpoch: gate.Epoch(),
		ServerId:    s.ServerID,
	}, nil
}

// ControlStream admits control frames under the same epoch/sequence
// discipline as the frozen transport. A received EmergencyKill latches
// SAFE_STATE: in-flight executions are cancelled immediately and all future
// executions are denied until operator restart.
func (s *Server) ControlStream(srv edgev1.PipeTransport_ControlStreamServer) error {
	_, gate, err := s.gateFor(srv.Context())
	if err != nil {
		return err
	}
	for {
		in, err := srv.Recv()
		if errors.Is(err, context.Canceled) {
			return nil
		}
		if err != nil {
			return err
		}
		if gerr := gate.AcceptControl(in.GetEpoch(), in.GetSequence()); gerr != nil {
			s.drop("control", in.GetEpoch(), in.GetSequence(), gerr)
			if errors.Is(gerr, pipe.ErrSequenceExhaustion) {
				return status.Error(codes.ResourceExhausted, gerr.Error())
			}
			continue
		}
		if kill := in.GetKill(); kill != nil {
			if len(s.killKeys) > 0 {
				if verr := verifySignedKill(kill.GetDetail(), s.ServerID, s.killKeys, s.now(), s.killNonces); verr != nil {
					s.drop("kill", in.GetEpoch(), in.GetSequence(), verr)
					continue
				}
			}
			s.state.Kill(kill.GetReason(), kill.GetDetail())
			continue
		}
	}
}

// DataStream admits data frames under the epoch/sequence gates and answers
// each one with a PolicyDecision response frame on the same stream. Every
// response carries the request's epoch and sequence. Execution runs inline
// with a bounded timeout and is cancellable via SAFE_STATE; Send is guarded
// by a per-stream mutex.
func (s *Server) DataStream(srv edgev1.PipeTransport_DataStreamServer) error {
	_, gate, err := s.gateFor(srv.Context())
	if err != nil {
		return err
	}
	var sendMu sync.Mutex
	for {
		in, err := srv.Recv()
		if errors.Is(err, context.Canceled) || errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		if gerr := gate.AcceptData(in.GetEpoch(), in.GetSequence()); gerr != nil {
			s.drop("data", in.GetEpoch(), in.GetSequence(), gerr)
			if errors.Is(gerr, pipe.ErrSequenceExhaustion) {
				return status.Error(codes.ResourceExhausted, gerr.Error())
			}
			continue
		}
		decision := s.processFrame(srv.Context(), in)
		response := &edgev1.PipeDataFrame{
			Epoch:    in.GetEpoch(),
			Sequence: in.GetSequence(),
			Intent:   in.GetIntent(),
			Decision: decision,
		}
		sendMu.Lock()
		sendErr := srv.Send(response)
		sendMu.Unlock()
		if sendErr != nil {
			return sendErr
		}
	}
}

func (s *Server) drop(plane string, epoch, seq uint64, reason error) {
	if s.OnDroppedFrame != nil {
		s.OnDroppedFrame(plane, epoch, seq, reason)
	}
}

// denyDecision builds the fail-closed DENY response for an admitted frame.
func (s *Server) denyDecision(intent *edgev1.Intent, reason string) *edgev1.PolicyDecision {
	capability := edgev1.Capability_CAP_UNSPECIFIED
	scopeID := ""
	if intent != nil {
		capability = intent.GetCapability()
		scopeID = intent.GetScope().GetScopeId()
	}
	return &edgev1.PolicyDecision{
		ScopeId:    scopeID,
		Capability: capability,
		Status:     edgev1.DecisionStatus_DECISION_DENY,
		Reason:     finalReason("edge: " + reason),
	}
}

// processFrame runs the fail-closed admission pipeline for one admitted
// data frame and never returns a nil decision.
func (s *Server) processFrame(ctx context.Context, frame *edgev1.PipeDataFrame) *edgev1.PolicyDecision {
	intent := frame.GetIntent()
	decision := frame.GetDecision()

	if killed, killReason, _ := s.state.Killed(); killed {
		return s.denyDecision(intent, fmt.Sprintf("safe state: killed (%s); operator restart required", killReason))
	}
	if intent == nil {
		return s.denyDecision(nil, "missing intent")
	}
	if decision == nil {
		return s.denyDecision(intent, "missing decision")
	}
	if decision.GetStatus() != edgev1.DecisionStatus_DECISION_ALLOW {
		return s.denyDecision(intent, fmt.Sprintf("decision %s is not ALLOW", decision.GetStatus()))
	}
	if decision.GetScopeId() != intent.GetScope().GetScopeId() {
		return s.denyDecision(intent, "decision/intent scope_id mismatch")
	}
	if decision.GetCapability() != intent.GetCapability() {
		return s.denyDecision(intent, "decision/intent capability mismatch")
	}
	if !s.allowedCaps[intent.GetCapability()] {
		return s.denyDecision(intent, fmt.Sprintf("capability %s not allowed on this edge", intent.GetCapability()))
	}

	edgeDecision := policy.Evaluate(policy.EvalInput{
		Intent:              intent,
		ExecutionID:         "edge:" + intent.GetIntentId(),
		NowUTCUnix:          uint64(s.now().UTC().Unix()),
		AllowedCapabilities: s.allowedCaps,
		RequireHITLCaps:     nil,
	}, s.ring)
	if edgeDecision.GetStatus() != edgev1.DecisionStatus_DECISION_ALLOW {
		return edgeDecision
	}

	executor, ok := s.executors[intent.GetCapability()]
	if !ok {
		return s.denyDecision(intent, fmt.Sprintf("no executor registered for capability %s", intent.GetCapability()))
	}

	execKey := fmt.Sprintf("%s/%d/%d", edgePeerIdentityFromIntent(intent), frame.GetEpoch(), frame.GetSequence())
	execCtx, cancel := context.WithTimeout(ctx, s.execTimeout)
	s.state.register(execKey, cancel)
	defer s.state.unregister(execKey)

	summary, err := executor.Execute(execCtx, intent)
	if err != nil {
		if killed, killReason, _ := s.state.Killed(); killed {
			return s.denyDecision(intent, fmt.Sprintf("safe state: killed (%s); execution aborted; operator restart required", killReason))
		}
		if execCtx.Err() != nil {
			return s.denyDecision(intent, fmt.Sprintf("execution cancelled or timed out: %v", execCtx.Err()))
		}
		return s.denyDecision(intent, fmt.Sprintf("execution failed: %v", err))
	}
	return &edgev1.PolicyDecision{
		ScopeId:    intent.GetScope().GetScopeId(),
		Capability: intent.GetCapability(),
		Status:     edgev1.DecisionStatus_DECISION_ALLOW,
		Reason:     finalReason(truncateSummary(summary)),
	}
}

// edgePeerIdentityFromIntent keys the execution registry; the intent's
// scope identity is the natural key because the frames themselves are
// already gate-validated.
func edgePeerIdentityFromIntent(intent *edgev1.Intent) string {
	if intent.GetScope() == nil {
		return "unknown"
	}
	scopeID := intent.GetScope().GetScopeId()
	if scopeID == "" {
		return "unknown"
	}
	return scopeID
}
