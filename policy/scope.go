// Package policy implements Phase 2: signed-scope verification, capability
// resolution, and pre-dispatch TOCTOU re-evaluation. All scope, signature,
// and TOCTOU state lives on the planner side (Parrot OS), never on Edge.
package policy

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"sort"
	"strings"

	edgev1 "ares/proto/ares/edge/v1"
)

const scopeDomainPrefix = "ares-edge:signed-scope:v1:"

var (
	ErrNilScope           = errors.New("policy: signed scope is nil")
	ErrEmptyScopeID       = errors.New("policy: scope_id must not be empty")
	ErrEmptyIssuerKeyID   = errors.New("policy: issuer_key_id must not be empty")
	ErrUnsupportedVersion = errors.New("policy: policy_version must not be empty")
	ErrUnknownIssuerKey   = errors.New("policy: unknown issuer_key_id")
	ErrInvalidSignature   = errors.New("policy: ed25519 signature verification failed")
)

// KeyRing resolves issuer key IDs to Ed25519 public keys. Implementations
// must treat unknown key IDs as verification failures (fail closed) and
// must return a defensive copy: callers may retain or mutate the returned
// slice, and that must never alter the ring's key material.
type KeyRing interface {
	PublicKey(issuerKeyID string) (ed25519.PublicKey, bool)
}

// StaticKeyRing is an immutable in-memory KeyRing.
type StaticKeyRing struct {
	keys map[string]ed25519.PublicKey
}

// NewStaticKeyRing copies the provided keys defensively.
func NewStaticKeyRing(keys map[string]ed25519.PublicKey) *StaticKeyRing {
	copied := make(map[string]ed25519.PublicKey, len(keys))
	for k, v := range keys {
		pub := make(ed25519.PublicKey, len(v))
		copy(pub, v)
		copied[k] = pub
	}
	return &StaticKeyRing{keys: copied}
}

// PublicKey returns a defensive copy of the issuer key for issuerKeyID,
// or false (fail closed). Mutating the returned slice cannot alter the
// ring's key material; together with the constructor's defensive copy,
// neither direction aliases the ring's internal keys.
func (r *StaticKeyRing) PublicKey(issuerKeyID string) (ed25519.PublicKey, bool) {
	if r == nil {
		return nil, false
	}
	pub, ok := r.keys[issuerKeyID]
	if !ok || len(pub) != ed25519.PublicKeySize {
		return nil, false
	}
	return append(ed25519.PublicKey(nil), pub...), true
}

// CanonicalScopeBytes returns the deterministic ScopeData serialization:
// canonical(scope_id, authorized_targets, excluded_targets, allowed_ports,
// max_requests_per_sec, expires_at_unix, issuer_key_id, policy_version).
// Slices are sorted so any permutation of the same scope yields identical
// bytes; fields are length- or fixed-width-prefixed and domain-separated.
func CanonicalScopeBytes(sc *edgev1.SignedScope) ([]byte, error) {
	if sc == nil {
		return nil, ErrNilScope
	}
	if strings.TrimSpace(sc.GetScopeId()) == "" {
		return nil, ErrEmptyScopeID
	}
	if strings.TrimSpace(sc.GetIssuerKeyId()) == "" {
		return nil, ErrEmptyIssuerKeyID
	}
	if strings.TrimSpace(sc.GetPolicyVersion()) == "" {
		return nil, ErrUnsupportedVersion
	}

	authTargets := append([]string(nil), sc.GetAuthorizedTargets()...)
	sort.Strings(authTargets)

	exclTargets := append([]string(nil), sc.GetExcludedTargets()...)
	sort.Strings(exclTargets)

	ports := append([]uint32(nil), sc.GetAllowedPorts()...)
	sort.Slice(ports, func(i, j int) bool { return ports[i] < ports[j] })

	var buf bytes.Buffer
	buf.WriteString(scopeDomainPrefix)
	writeLenString(&buf, sc.GetScopeId())
	writeUint32(&buf, uint32(len(authTargets)))
	for _, t := range authTargets {
		writeLenString(&buf, t)
	}
	writeUint32(&buf, uint32(len(exclTargets)))
	for _, t := range exclTargets {
		writeLenString(&buf, t)
	}
	writeUint32(&buf, uint32(len(ports)))
	for _, p := range ports {
		writeUint32(&buf, p)
	}
	writeUint32(&buf, sc.GetMaxRequestsPerSec())
	writeUint64(&buf, uint64(sc.GetExpiresAtUnix()))
	writeLenString(&buf, sc.GetIssuerKeyId())
	writeLenString(&buf, sc.GetPolicyVersion())

	return buf.Bytes(), nil
}

// ScopeDigest returns SHA-256(ScopeData).
func ScopeDigest(sc *edgev1.SignedScope) ([sha256.Size]byte, error) {
	canonical, err := CanonicalScopeBytes(sc)
	if err != nil {
		return [sha256.Size]byte{}, err
	}
	return sha256.Sum256(canonical), nil
}

// SignScope signs SHA-256(canonical ScopeData) with the human-held Ed25519
// private key and stores the result in scope.signature (field 9).
func SignScope(priv ed25519.PrivateKey, sc *edgev1.SignedScope) ([]byte, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("policy: invalid ed25519 private key length %d", len(priv))
	}
	digest, err := ScopeDigest(sc)
	if err != nil {
		return nil, err
	}
	sig := ed25519.Sign(priv, digest[:])
	sc.Signature = sig
	return sig, nil
}

// VerifyScopeSignature recomputes the canonical digest and verifies the
// scope's Ed25519 signature against the issuer key from the ring. Any
// validation failure is an error (fail closed).
func VerifyScopeSignature(sc *edgev1.SignedScope, ring KeyRing) error {
	digest, err := ScopeDigest(sc)
	if err != nil {
		return err
	}
	if ring == nil {
		return ErrUnknownIssuerKey
	}
	pub, ok := ring.PublicKey(sc.GetIssuerKeyId())
	if !ok {
		return ErrUnknownIssuerKey
	}
	if !ed25519.Verify(pub, digest[:], sc.GetSignature()) {
		return ErrInvalidSignature
	}
	return nil
}

func writeUint32(buf *bytes.Buffer, v uint32) {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], v)
	_, _ = buf.Write(b[:])
}

func writeUint64(buf *bytes.Buffer, v uint64) {
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], v)
	_, _ = buf.Write(b[:])
}

func writeLenString(buf *bytes.Buffer, s string) {
	writeUint32(buf, uint32(len(s)))
	_, _ = buf.WriteString(s)
}
