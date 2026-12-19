package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"time"

	"ares/pipe"
	edgev1 "ares/proto/ares/edge/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
)

// killDomain must stay byte-identical to edge.KillEnvelopeDomain.
const killDomain = "ares-acc:kill:v1:"

// killEnvelope and signedKillEnvelope are byte-identical mirrors of the
// edge package verifier structs (edge.KillEnvelopeDomain contract): the
// signature covers the exact marshaled payload bytes.
type killEnvelope struct {
	Type          string `json:"type"`
	KeyID         string `json:"key_id"`
	Target        string `json:"target"`
	Reason        string `json:"reason"`
	IssuedAtUnix  int64  `json:"issued_at_unix"`
	ExpiresAtUnix int64  `json:"expires_at_unix"`
	Nonce         string `json:"nonce"`
}

type signedKillEnvelope struct {
	Payload   killEnvelope `json:"payload"`
	Signature []byte       `json:"signature"`
}

// encodeSignedKill builds the Detail-carried envelope: domain prefix +
// base64(payload JSON) + base64(signature over that JSON).
func encodeSignedKill(keyID string, priv ed25519.PrivateKey, target, reason string, now time.Time, ttl time.Duration) (string, error) {
	if keyID == "" {
		return "", errors.New("kill key ID must not be empty")
	}
	if len(priv) != ed25519.PrivateKeySize {
		return "", errors.New("invalid ed25519 kill signing key")
	}
	if strings.TrimSpace(target) == "" || strings.TrimSpace(reason) == "" {
		return "", errors.New("kill target and reason must not be empty")
	}
	if ttl <= 0 || ttl > 2*time.Minute {
		return "", errors.New("kill ttl must be > 0 and at most 2m")
	}
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		return "", fmt.Errorf("generate kill nonce: %w", err)
	}
	payload := killEnvelope{
		Type:          killDomain,
		KeyID:         keyID,
		Target:        target,
		Reason:        reason,
		IssuedAtUnix:  now.UTC().Unix(),
		ExpiresAtUnix: now.UTC().Add(ttl).Unix(),
		Nonce:         hex.EncodeToString(nonce),
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return "", fmt.Errorf("marshal kill payload: %w", err)
	}
	wire, err := json.Marshal(signedKillEnvelope{Payload: payload, Signature: ed25519.Sign(priv, raw)})
	if err != nil {
		return "", fmt.Errorf("marshal signed kill envelope: %w", err)
	}
	return killDomain + base64.StdEncoding.EncodeToString(wire), nil
}

// emergencyKillWithEnvelope mirrors edge's expectation: KILL_HUMAN, the
// envelope in Detail, operator attribution in ScopeId.
func emergencyKillWithEnvelope(envelope string, issuedAtUnix int64) *edgev1.EmergencyKill {
	return &edgev1.EmergencyKill{
		Reason:       edgev1.KillReason_KILL_HUMAN,
		ScopeId:      "operator-kill",
		IssuedAtUnix: issuedAtUnix,
		Detail:       envelope,
	}
}

// pipeClient is a one-shot mTLS pipe session for the kill path: handshake,
// one control kill frame, one data probe for the SAFE_STATE ack.
type pipeClient struct {
	conn   *grpc.ClientConn
	client edgev1.PipeTransportClient
}

func dialEdge(ctx context.Context, cfg *killConfig) (*pipeClient, error) {
	caPEM, err := os.ReadFile(cfg.caFile)
	if err != nil {
		return nil, fmt.Errorf("read -ca-file: %w", err)
	}
	certPEM, err := os.ReadFile(cfg.certFile)
	if err != nil {
		return nil, fmt.Errorf("read -cert-file: %w", err)
	}
	keyPEM, err := os.ReadFile(cfg.keyFile)
	if err != nil {
		return nil, fmt.Errorf("read -key-file: %w", err)
	}
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, fmt.Errorf("invalid operator TLS material: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, errors.New("-ca-file contains no parseable certificates")
	}

	if err := preflightTLS(ctx, cfg, cert, pool); err != nil {
		return nil, err
	}

	provider, err := pipe.NewCertProvider(certPEM, keyPEM)
	if err != nil {
		return nil, fmt.Errorf("build operator cert provider: %w", err)
	}
	tlsCfg, err := pipe.NewMTLSConfig(false, caPEM, provider)
	if err != nil {
		return nil, fmt.Errorf("build mTLS config: %w", err)
	}
	tlsCfg.ServerName = cfg.serverName

	conn, err := grpc.NewClient(
		cfg.edgeAddr,
		grpc.WithTransportCredentials(credentials.NewTLS(tlsCfg)),
	)
	if err != nil {
		return nil, fmt.Errorf("grpc client: %w", err)
	}
	return &pipeClient{conn: conn, client: edgev1.NewPipeTransportClient(conn)}, nil
}

// preflightTLS performs one raw TLS 1.3 handshake against the Edge so
// certificate, SAN, and unreachability problems are reported verbatim
// instead of collapsing into a generic pipe timeout (the frozen pipe
// reconnect loop does not surface them).
func preflightTLS(ctx context.Context, cfg *killConfig, cert tls.Certificate, pool *x509.CertPool) error {
	dialer := &tls.Dialer{
		NetDialer: &net.Dialer{Timeout: 5 * time.Second},
		Config: &tls.Config{
			Certificates: []tls.Certificate{cert},
			RootCAs:      pool,
			ServerName:   cfg.serverName,
			MinVersion:   tls.VersionTLS13,
			MaxVersion:   tls.VersionTLS13,
		},
	}
	conn, err := dialer.DialContext(ctx, "tcp", cfg.edgeAddr)
	if err != nil {
		var netErr net.Error
		if errors.As(err, &netErr) && netErr.Timeout() {
			return fmt.Errorf("edge %s unreachable within deadline", cfg.edgeAddr)
		}
		return fmt.Errorf("edge %s: %w", cfg.edgeAddr, err)
	}
	_ = conn.Close()
	return nil
}

type handshakeResult struct {
	activeEpoch uint64
}

func (p *pipeClient) close() {
	_ = p.conn.Close()
}

func (p *pipeClient) handshake(ctx context.Context, clientID string) (*handshakeResult, error) {
	resp, err := p.client.Handshake(ctx, &edgev1.HandshakeRequest{
		ClientId:      clientID,
		ProposedEpoch: 1,
		Nonce:         makeHandshakeNonce(),
		IssuedAtUnix:  time.Now().Unix(),
	})
	if err != nil {
		return nil, err
	}
	for attempt := 0; !resp.GetAccepted() && resp.GetActiveEpoch() > 0 && attempt < 3; attempt++ {
		resp, err = p.client.Handshake(ctx, &edgev1.HandshakeRequest{
			ClientId:      clientID,
			ProposedEpoch: resp.GetActiveEpoch() + 1,
			Nonce:         makeHandshakeNonce(),
			IssuedAtUnix:  time.Now().Unix(),
		})
		if err != nil {
			return nil, err
		}
	}
	if !resp.GetAccepted() {
		return nil, fmt.Errorf("handshake rejected: %s", resp.GetRejectReason())
	}
	return &handshakeResult{activeEpoch: resp.GetActiveEpoch()}, nil
}

func makeHandshakeNonce() []byte {
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		panic(fmt.Sprintf("ares-kill: generate handshake nonce: %v", err))
	}
	return nonce
}

func (p *pipeClient) sendKill(ctx context.Context, epoch uint64, kill *edgev1.EmergencyKill) error {
	control, err := p.client.ControlStream(ctx)
	if err != nil {
		return fmt.Errorf("open control stream: %w", err)
	}
	if err := control.Send(&edgev1.PipeControlFrame{
		Epoch:    epoch,
		Sequence: 1,
		Payload:  &edgev1.PipeControlFrame_Kill{Kill: kill},
	}); err != nil {
		return fmt.Errorf("send kill frame: %w", err)
	}
	return nil
}

type ackResult struct {
	reason string
	nonce  string
}

// probeSafeState verifies the latch externally: a fresh data-plane frame
// must come back DENY with the safe-state reason. Anything else — an ALLOW,
// a different denial, or silence — fails closed. The kill is latched
// asynchronously by the Edge, so a denial that does not yet mention safe
// state is retried with fresh sequence numbers until the deadline.
func (p *pipeClient) probeSafeState(ctx context.Context, epoch uint64) (*ackResult, error) {
	data, err := p.client.DataStream(ctx)
	if err != nil {
		return nil, fmt.Errorf("open data stream: %w", err)
	}
	for seq := uint64(1); ; seq++ {
		if err := data.Send(&edgev1.PipeDataFrame{Epoch: epoch, Sequence: seq}); err != nil {
			return nil, fmt.Errorf("send ack probe: %w", err)
		}
		recvCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		respCh := make(chan *edgev1.PipeDataFrame, 1)
		errCh := make(chan error, 1)
		go func() {
			frame, rerr := data.Recv()
			if rerr != nil {
				errCh <- rerr
				return
			}
			respCh <- frame
		}()
		var frame *edgev1.PipeDataFrame
		select {
		case frame = <-respCh:
		case err := <-errCh:
			cancel()
			return nil, fmt.Errorf("await ack probe response: %w", err)
		case <-recvCtx.Done():
			cancel()
			return nil, fmt.Errorf("no SAFE_STATE ack within deadline: %w", recvCtx.Err())
		}
		cancel()
		decision := frame.GetDecision()
		if decision.GetStatus() != edgev1.DecisionStatus_DECISION_DENY {
			return nil, fmt.Errorf("edge answered %s after kill; SAFE_STATE not latched", decision.GetStatus())
		}
		if strings.Contains(decision.GetReason(), ackProbeReason) {
			return &ackResult{reason: decision.GetReason()}, nil
		}
		if ctx.Err() != nil {
			return nil, fmt.Errorf("no SAFE_STATE ack within deadline: %w", ctx.Err())
		}
		time.Sleep(200 * time.Millisecond)
	}
}

func loadEd25519PrivateKey(path string) (ed25519.PrivateKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read: %w", err)
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, errors.New("no PEM block found (want PKCS#8 \"PRIVATE KEY\")")
	}
	if block.Type != "PRIVATE KEY" {
		return nil, fmt.Errorf("unsupported PEM block type %q (want PKCS#8 \"PRIVATE KEY\")", block.Type)
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse PKCS#8 private key: %w", err)
	}
	priv, ok := parsed.(ed25519.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("key is %T, want Ed25519 private key", parsed)
	}
	return priv, nil
}
