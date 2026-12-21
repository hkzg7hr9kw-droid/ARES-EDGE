package opcmd

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"
)

// KillEnvelopeDomain delimits operator-signed emergency-kill envelopes
// carried in EmergencyKill.Detail.
const KillEnvelopeDomain = "ares-acc:kill:v1:"

// KillSkew bounds clock skew: an envelope issued more than KillSkew in the
// future, or expired more than KillSkew in the past, is rejected.
const KillSkew = 5 * time.Second

// KillEnvelope is the signed payload an operator kill CLI embeds in
// EmergencyKill.Detail. JSON field order/tags are wire-frozen: moving the
// type here from edge/cmd-ares-kill must stay byte-identical (section 7.3).
type KillEnvelope struct {
	Type          string `json:"type"`
	KeyID         string `json:"key_id"`
	Target        string `json:"target"`
	Reason        string `json:"reason"`
	IssuedAtUnix  int64  `json:"issued_at_unix"`
	ExpiresAtUnix int64  `json:"expires_at_unix"`
	Nonce         string `json:"nonce"`
}

// SignedKillEnvelope is the wire form: payload JSON plus Ed25519 signature
// over those exact bytes.
type SignedKillEnvelope struct {
	Payload   KillEnvelope `json:"payload"`
	Signature []byte       `json:"signature"`
}

// EncodeSignedKill builds the Detail string for an operator kill: domain
// prefix + base64(payload JSON) + base64(signature over that JSON).
func EncodeSignedKill(keyID string, priv ed25519.PrivateKey, target, reason string, now time.Time, ttl time.Duration) (string, error) {
	if keyID == "" {
		return "", errors.New("kill envelope key_id must not be empty")
	}
	if len(priv) != ed25519.PrivateKeySize {
		return "", errors.New("invalid ed25519 kill signing key")
	}
	if strings.TrimSpace(target) == "" || strings.TrimSpace(reason) == "" {
		return "", errors.New("kill envelope target and reason must not be empty")
	}
	if ttl <= 0 || ttl > 2*time.Minute {
		return "", errors.New("kill ttl must be > 0 and at most 2m")
	}
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		return "", fmt.Errorf("generate kill nonce: %w", err)
	}
	payload := KillEnvelope{
		Type:          KillEnvelopeDomain,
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
	wire, err := json.Marshal(SignedKillEnvelope{Payload: payload, Signature: ed25519.Sign(priv, raw)})
	if err != nil {
		return "", fmt.Errorf("marshal signed kill envelope: %w", err)
	}
	return KillEnvelopeDomain + base64.StdEncoding.EncodeToString(wire), nil
}

// VerifySignedKill validates a Detail-carried envelope against pinned kill
// keys: known key_id, valid signature, target match, skew-bounded issuance
// and expiry. It returns nil only for a kill the operator signed. Planner
// relay verification (section 5.4) additionally rejects target "*"
// before calling this; Edge accepts "*" for its own SAFE_STATE latch.
func VerifySignedKill(detail, serverID string, keys map[string]ed25519.PublicKey, now time.Time, nonces *NonceCache) error {
	if !strings.HasPrefix(detail, KillEnvelopeDomain) {
		return errors.New("kill detail does not carry a signed kill envelope")
	}
	wire, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(detail, KillEnvelopeDomain))
	if err != nil {
		return fmt.Errorf("decode kill envelope: %w", err)
	}
	envelope := &SignedKillEnvelope{}
	if err := json.Unmarshal(wire, envelope); err != nil {
		return fmt.Errorf("parse kill envelope: %w", err)
	}
	payload := envelope.Payload
	if payload.Type != KillEnvelopeDomain {
		return fmt.Errorf("kill envelope type %q mismatch", payload.Type)
	}
	pub, ok := keys[payload.KeyID]
	if !ok {
		return fmt.Errorf("kill key_id %q is not pinned on this edge", payload.KeyID)
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("re-marshal kill payload: %w", err)
	}
	if !ed25519.Verify(pub, raw, envelope.Signature) {
		return errors.New("kill envelope signature verification failed")
	}
	if payload.Target != serverID && payload.Target != "*" {
		return fmt.Errorf("kill envelope targets %q, not this edge", payload.Target)
	}
	if now.Unix() > payload.ExpiresAtUnix+int64(KillSkew.Seconds()) {
		return errors.New("kill envelope expired")
	}
	if payload.IssuedAtUnix > now.Unix()+int64(KillSkew.Seconds()) {
		return errors.New("kill envelope issued in the future beyond skew")
	}
	if payload.ExpiresAtUnix <= payload.IssuedAtUnix {
		return errors.New("kill envelope expiry precedes issuance")
	}
	if err := nonces.Claim(payload.Nonce, now, time.Duration(payload.ExpiresAtUnix-payload.IssuedAtUnix)*time.Second+2*KillSkew); err != nil {
		return err
	}
	return nil
}

// NonceCache remembers kill nonces for TTL + skew so a replayed (identical)
// envelope is rejected while retries of a *new* envelope still succeed.
type NonceCache struct {
	mu   sync.Mutex
	seen map[string]time.Time
}

// NewNonceCache returns an empty kill nonce cache.
func NewNonceCache() *NonceCache {
	return &NonceCache{seen: make(map[string]time.Time)}
}

// Claim records nonce until now+ttl, rejecting a live replay.
func (c *NonceCache) Claim(nonce string, now time.Time, ttl time.Duration) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	for k, until := range c.seen {
		if now.After(until) {
			delete(c.seen, k)
		}
	}
	if until, ok := c.seen[nonce]; ok && !now.After(until) {
		return errors.New("kill envelope nonce replayed")
	}
	c.seen[nonce] = now.Add(ttl)
	return nil
}
