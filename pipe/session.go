// Package pipe implements the dual-plane PIPE transport between an untrusted
// AI planning layer and the hardened Edge Node: mTLS session primitives,
// full-jitter reconnect backoff, and epoch/sequence admission gates.
package pipe

import (
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"math"
	"sync"
	"sync/atomic"
	"time"
)

// ErrNoCertificateLoaded is returned by CertProvider accessors when no
// certificate has been loaded. Callers must fail closed.
var ErrNoCertificateLoaded = errors.New("pipe: no certificate loaded")

// ErrEpochRegression is returned when a proposed epoch is not strictly
// greater than the active epoch.
var ErrEpochRegression = errors.New("pipe: epoch regression")

// ErrEpochMismatch is returned when a frame's epoch does not equal the
// active epoch. Such frames are stale or from a future epoch and are dropped.
var ErrEpochMismatch = errors.New("pipe: frame epoch does not match active epoch")

// ErrReplay is returned when a frame's sequence is not strictly greater than
// the last accepted sequence on its stream. Such frames are replays and are
// dropped.
var ErrReplay = errors.New("pipe: replayed or non-monotonic frame sequence")

// ErrSequenceExhaustion is returned when the per-stream sequence space at
// ^uint64(0) is exhausted and no further frame can be admitted.
var ErrSequenceExhaustion = errors.New("pipe: stream sequence space exhausted")

// MaxBackoff caps reconnect backoff at 60s.
const MaxBackoff = 60 * time.Second

// maxConsecutiveResyncs bounds Fix C lost-response recovery: consecutive
// handshake rejections that trigger a resync with no accepted handshake in
// between must abort instead of walking the client epoch toward exhaustion.
const maxConsecutiveResyncs = 4

// CertProvider holds a short-lived TLS certificate behind an atomic pointer
// so Edge certificates can rotate with zero downtime and without ever
// serving a nil certificate: unset state fails closed.
type CertProvider struct {
	cert atomic.Pointer[tls.Certificate]
}

// NewCertProvider parses certPEM and keyPEM and installs them atomically.
func NewCertProvider(certPEM, keyPEM []byte) (*CertProvider, error) {
	p := &CertProvider{}
	if err := p.Reload(certPEM, keyPEM); err != nil {
		return nil, err
	}
	return p, nil
}

// Reload atomically replaces the active certificate.
func (p *CertProvider) Reload(certPEM, keyPEM []byte) error {
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return err
	}
	p.cert.Store(&cert)
	return nil
}

// GetCertificate implements tls.Config.GetCertificate for servers.
func (p *CertProvider) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	cert := p.cert.Load()
	if cert == nil {
		return nil, ErrNoCertificateLoaded
	}
	return cert, nil
}

// GetClientCertificate implements tls.Config.GetClientCertificate for clients.
func (p *CertProvider) GetClientCertificate(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
	cert := p.cert.Load()
	if cert == nil {
		return nil, ErrNoCertificateLoaded
	}
	return cert, nil
}

// NewMTLSConfig builds a TLS 1.3-only mTLS configuration. Servers enforce
// RequireAndVerifyClientCert; clients present a certificate via certProvider
// and verify the server against caPEM. Any parse failure is an error.
func NewMTLSConfig(server bool, caPEM []byte, certProvider *CertProvider) (*tls.Config, error) {
	caPool := x509.NewCertPool()
	if ok := caPool.AppendCertsFromPEM(caPEM); !ok {
		return nil, errors.New("pipe: failed to parse CA certificate PEM")
	}
	if certProvider == nil {
		return nil, ErrNoCertificateLoaded
	}
	cfg := &tls.Config{
		MinVersion:   tls.VersionTLS13,
		MaxVersion:   tls.VersionTLS13,
		RootCAs:      caPool,
		ClientCAs:    caPool,
		ClientAuth:   tls.RequireAndVerifyClientCert,
		Certificates: nil,
		GetCertificate: func(hi *tls.ClientHelloInfo) (*tls.Certificate, error) {
			return certProvider.GetCertificate(hi)
		},
		GetClientCertificate: func(cri *tls.CertificateRequestInfo) (*tls.Certificate, error) {
			return certProvider.GetClientCertificate(cri)
		},
	}
	if server {
		cfg.RootCAs = nil
	} else {
		cfg.ClientAuth = tls.NoClientCert
		cfg.ClientCAs = nil
	}
	return cfg, nil
}

// FullJitterDelay returns random_uniform(0s, min(60s, base_delay * 2^attempt))
// drawn from crypto/rand, with overflow-safe exponentiation.
func FullJitterDelay(base time.Duration, attempt uint64) (time.Duration, error) {
	if base < 0 {
		return 0, errors.New("pipe: negative backoff base")
	}
	if base == 0 {
		return 0, nil
	}
	capNanos := uint64(MaxBackoff / time.Nanosecond)
	baseNanos := uint64(base)
	shift := attempt
	if shift > 63 {
		shift = 63
	}
	scaled := baseNanos
	for i := uint64(0); i < shift && scaled < capNanos; i++ {
		scaled <<= 1
		if scaled > capNanos {
			scaled = capNanos
		}
	}
	if scaled > capNanos {
		scaled = capNanos
	}
	var n uint64
	if err := binaryReadUint64(&n); err != nil {
		return 0, err
	}
	return time.Duration(n % (scaled + 1)), nil
}

func binaryReadUint64(out *uint64) error {
	var buf [8]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return err
	}
	var v uint64
	for _, b := range buf {
		v = v<<8 | uint64(b)
	}
	*out = v
	return nil
}

// gateState is an immutable snapshot of a stream gate. Publishing it via a
// single atomic pointer makes epoch validation and sequence update one
// atomic step, so an in-flight admission can never straddle an epoch
// advance and pollute a reset sequence space.
type gateState struct {
	epoch   uint64
	lastSeq uint64
}

// StreamGate enforces, per stream, the replay/epoch invariant:
//
//	frame.epoch == active_epoch AND frame.sequence > last_accepted_sequence.
//
// It is lock-free: admission is an atomic CAS loop over the gate state.
type StreamGate struct {
	state atomic.Pointer[gateState]
}

// NewStreamGate creates a gate whose active epoch starts at epoch.
func NewStreamGate(epoch uint64) *StreamGate {
	g := &StreamGate{}
	g.state.Store(&gateState{epoch: epoch, lastSeq: 0})
	return g
}

// Accept admits a frame if it satisfies the replay/epoch invariant.
func (g *StreamGate) Accept(epoch, seq uint64) error {
	if seq == 0 {
		return ErrReplay
	}
	for {
		st := g.state.Load()
		if epoch != st.epoch {
			return ErrEpochMismatch
		}
		if st.lastSeq == math.MaxUint64 {
			return ErrSequenceExhaustion
		}
		if seq <= st.lastSeq {
			return ErrReplay
		}
		if g.state.CompareAndSwap(st, &gateState{epoch: st.epoch, lastSeq: seq}) {
			return nil
		}
	}
}

// ActiveEpoch returns the currently committed epoch.
func (g *StreamGate) ActiveEpoch() uint64 {
	return g.state.Load().epoch
}

// advanceEpoch moves the gate to newEpoch, which must be strictly greater
// than the active epoch, and resets the sequence space in the same atomic
// step.
func (g *StreamGate) advanceEpoch(newEpoch uint64) error {
	for {
		st := g.state.Load()
		if newEpoch <= st.epoch {
			return ErrEpochRegression
		}
		if g.state.CompareAndSwap(st, &gateState{epoch: newEpoch, lastSeq: 0}) {
			return nil
		}
	}
}

// SessionGate coordinates the independent Control and Data stream sequence
// spaces of one session under a single mutex-protected epoch advancement.
type SessionGate struct {
	mu      sync.Mutex
	control *StreamGate
	data    *StreamGate
}

// NewSessionGate creates a session gate committed to epoch.
func NewSessionGate(epoch uint64) *SessionGate {
	return &SessionGate{
		control: NewStreamGate(epoch),
		data:    NewStreamGate(epoch),
	}
}

// AcceptControl admits a control-plane frame. Admission holds the session
// mutex (Fix B): no frame is admitted while a cross-plane epoch advance is
// in progress, so an in-flight admission can never validate against the old
// epoch on one plane while the other plane has already moved on.
func (s *SessionGate) AcceptControl(epoch, seq uint64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.control.Accept(epoch, seq)
}

// AcceptData admits a data-plane frame under the same coordinated locking as
// AcceptControl (Fix B).
func (s *SessionGate) AcceptData(epoch, seq uint64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.data.Accept(epoch, seq)
}

// Epoch returns the committed active epoch.
func (s *SessionGate) Epoch() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.control.ActiveEpoch()
}

// AdvanceEpoch commits newEpoch across both stream gates atomically with
// respect to other epoch changes and with respect to every frame admission
// (AcceptControl/AcceptData hold the same mutex, Fix B). It rejects
// newEpoch <= current and never leaves the two planes on different epochs
// while any admission can observe them.
func (s *SessionGate) AdvanceEpoch(newEpoch uint64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if newEpoch <= s.control.ActiveEpoch() {
		return ErrEpochRegression
	}
	if err := s.control.advanceEpoch(newEpoch); err != nil {
		return err
	}
	return s.data.advanceEpoch(newEpoch)
}
