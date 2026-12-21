// Package opcmd is the shared operator-command envelope package (G1 design
// v8 section 7.3): revocation command encode/strict-decode/verify
// (section 5.2), the emergency-kill envelope (wire-identical to the former
// edge/cmd-ares-kill copies), nonce cache, and pinned-key validation.
// Edge, planner, ares-kill, and ares-revoke consume it; no third copy.
package opcmd

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"fmt"
	"time"
	"unicode/utf8"

	adminv1 "ares/proto/ares/admin/v1"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
)

// RevocationProtocol is the exact RevocationCommand.protocol value and,
// with a trailing colon, the Ed25519 domain prefix (section 5.1).
const RevocationProtocol = "ares-edge:revoke:v1"

// RevocationDomainPrefix is prepended to the exact command bytes before
// signing/verification: signature over prefix || command.
const RevocationDomainPrefix = RevocationProtocol + ":"

const (
	// MaxRevocationCommandBytes caps len(SignedRevocation.command).
	MaxRevocationCommandBytes = 8192
	// MaxRevocationTTL bounds expires_at_unix - issued_at_unix.
	MaxRevocationTTL = 120 * time.Second
	// RevocationClockSkew bounds issued/expiry clock skew.
	RevocationClockSkew = 5 * time.Second
)

// Typed rejection causes. Every Verify failure is one of these (wrapped);
// callers map any failure to an audited REJECTED ack with no state change.
var (
	ErrCommandSize      = errors.New("opcmd: command size out of range")
	ErrSignatureSize    = errors.New("opcmd: signature must be exactly 64 bytes")
	ErrNonCanonical     = errors.New("opcmd: command is not canonical strict protobuf")
	ErrFieldBounds      = errors.New("opcmd: command field out of bounds")
	ErrUnknownKeyID     = errors.New("opcmd: key_id is not pinned")
	ErrBadSignature     = errors.New("opcmd: signature verification failed")
	ErrWrongTarget      = errors.New("opcmd: target planner/instance/scope mismatch")
	ErrCommandTime      = errors.New("opcmd: issued/expiry outside accepted window")
	ErrInvalidPinnedKey = errors.New("opcmd: invalid pinned revocation key set")
)

// ValidatePinnedKeys deep-copies and length-validates a pinned operator
// revocation key set. An empty set is an error here; production startup
// must fail closed on zero pinned keys (section 5.3), and dev mode
// disables the admin listener instead of constructing a verifier.
func ValidatePinnedKeys(keys map[string]ed25519.PublicKey) (map[string]ed25519.PublicKey, error) {
	if len(keys) == 0 {
		return nil, fmt.Errorf("%w: no pinned keys", ErrInvalidPinnedKey)
	}
	out := make(map[string]ed25519.PublicKey, len(keys))
	for id, pub := range keys {
		if len(id) < 1 || len(id) > 64 || !utf8.ValidString(id) {
			return nil, fmt.Errorf("%w: key_id %q out of bounds", ErrInvalidPinnedKey, id)
		}
		if len(pub) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("%w: key %q has %d bytes", ErrInvalidPinnedKey, id, len(pub))
		}
		cp := make(ed25519.PublicKey, len(pub))
		copy(cp, pub)
		out[id] = cp
	}
	return out, nil
}

// RevocationVerifier verifies signed revocation commands against pinned
// operator keys and this planner instance's identity (section 5.2 steps
// 1-5). Sequence exact-next and (key_id, nonce) replay are enforced
// atomically by dispatchstate.Authority.AcceptRevocation (step 6), not
// here, so verification alone never mutates sequence/nonce state.
type RevocationVerifier struct {
	keys      map[string]ed25519.PublicKey
	plannerID string
	instance  string
	scopeID   string
	nowFn     func() time.Time
}

// NewRevocationVerifier constructs a verifier for one planner instance
// and its single registered scope (single-run lifecycle, section 7.1).
func NewRevocationVerifier(keys map[string]ed25519.PublicKey, plannerID, instanceID, scopeID string) (*RevocationVerifier, error) {
	pinned, err := ValidatePinnedKeys(keys)
	if err != nil {
		return nil, err
	}
	for _, f := range []struct{ name, v string }{
		{"planner_id", plannerID}, {"instance_id", instanceID}, {"scope_id", scopeID},
	} {
		if len(f.v) < 1 || len(f.v) > 128 || !utf8.ValidString(f.v) {
			return nil, fmt.Errorf("%w: %s out of bounds", ErrFieldBounds, f.name)
		}
	}
	return &RevocationVerifier{
		keys: pinned, plannerID: plannerID, instance: instanceID,
		scopeID: scopeID, nowFn: time.Now,
	}, nil
}

// SignRevocationCommand deterministically encodes cmd and signs
// prefix || exact bytes. Signers must emit canonical field order, which
// deterministic marshal provides (section 5.2 step 2).
func SignRevocationCommand(cmd *adminv1.RevocationCommand, priv ed25519.PrivateKey) (*adminv1.SignedRevocation, error) {
	if cmd == nil {
		return nil, fmt.Errorf("%w: nil command", ErrFieldBounds)
	}
	if len(priv) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("%w: invalid signing key", ErrInvalidPinnedKey)
	}
	raw, err := proto.MarshalOptions{Deterministic: true}.Marshal(cmd)
	if err != nil {
		return nil, fmt.Errorf("opcmd: marshal command: %w", err)
	}
	msg := make([]byte, 0, len(RevocationDomainPrefix)+len(raw))
	msg = append(msg, RevocationDomainPrefix...)
	msg = append(msg, raw...)
	return &adminv1.SignedRevocation{
		Command:   raw,
		Signature: ed25519.Sign(priv, msg),
	}, nil
}

// wireTypes maps RevocationCommand field numbers to their schema wire type.
var wireTypes = map[protowire.Number]protowire.Type{
	1:  protowire.BytesType,  // protocol
	2:  protowire.VarintType, // action
	3:  protowire.BytesType,  // scope_id
	4:  protowire.BytesType,  // target_planner_id
	5:  protowire.BytesType,  // target_instance_id
	6:  protowire.BytesType,  // key_id
	7:  protowire.VarintType, // issued_at_unix
	8:  protowire.VarintType, // expires_at_unix
	9:  protowire.VarintType, // authority_sequence
	10: protowire.BytesType,  // nonce
	11: protowire.BytesType,  // reason
}

// strictDecodeCommand rejects unknown/duplicate fields, wrong wire types,
// and any noncanonical encoding (byte-identity with deterministic
// re-marshal), per section 5.2 step 2.
func strictDecodeCommand(raw []byte) (*adminv1.RevocationCommand, error) {
	seen := make(map[protowire.Number]bool, len(wireTypes))
	b := raw
	for len(b) > 0 {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			return nil, fmt.Errorf("%w: malformed tag", ErrNonCanonical)
		}
		want, ok := wireTypes[num]
		if !ok {
			return nil, fmt.Errorf("%w: unknown field %d", ErrNonCanonical, num)
		}
		if typ != want {
			return nil, fmt.Errorf("%w: field %d wire type %d, want %d", ErrNonCanonical, num, typ, want)
		}
		if seen[num] {
			return nil, fmt.Errorf("%w: duplicate field %d", ErrNonCanonical, num)
		}
		seen[num] = true
		m := protowire.ConsumeFieldValue(num, typ, b[n:])
		if m < 0 {
			return nil, fmt.Errorf("%w: malformed field %d", ErrNonCanonical, num)
		}
		b = b[n+m:]
	}
	cmd := &adminv1.RevocationCommand{}
	if err := (proto.UnmarshalOptions{DiscardUnknown: false}).Unmarshal(raw, cmd); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrNonCanonical, err)
	}
	if len(cmd.ProtoReflect().GetUnknown()) != 0 {
		return nil, fmt.Errorf("%w: unknown fields retained", ErrNonCanonical)
	}
	remarshal, err := proto.MarshalOptions{Deterministic: true}.Marshal(cmd)
	if err != nil {
		return nil, fmt.Errorf("%w: re-marshal: %v", ErrNonCanonical, err)
	}
	if !bytes.Equal(remarshal, raw) {
		return nil, fmt.Errorf("%w: re-marshal differs from received bytes", ErrNonCanonical)
	}
	return cmd, nil
}

func boundedString(name, v string, min, max int) error {
	if len(v) < min || len(v) > max {
		return fmt.Errorf("%w: %s length %d outside %d..%d", ErrFieldBounds, name, len(v), min, max)
	}
	if !utf8.ValidString(v) {
		return fmt.Errorf("%w: %s is not valid UTF-8", ErrFieldBounds, name)
	}
	return nil
}

// Verify runs the section 5.2 pipeline steps 1-5 in order. On success it
// returns the decoded command; the caller then passes scope/key/sequence/
// nonce to Authority.AcceptRevocation, which atomically enforces
// exact-next sequence (sentinel only when operator-exhausted) and
// (key_id, nonce) replay. No state changes on any failure here.
func (v *RevocationVerifier) Verify(signed *adminv1.SignedRevocation) (*adminv1.RevocationCommand, error) {
	// Step 1: size caps before parsing or verification.
	if signed == nil || len(signed.GetCommand()) < 1 || len(signed.GetCommand()) > MaxRevocationCommandBytes {
		return nil, fmt.Errorf("%w: command length %d outside 1..%d",
			ErrCommandSize, len(signed.GetCommand()), MaxRevocationCommandBytes)
	}
	if len(signed.GetSignature()) != ed25519.SignatureSize {
		return nil, fmt.Errorf("%w: got %d", ErrSignatureSize, len(signed.GetSignature()))
	}
	raw := signed.GetCommand()

	// Step 2: strict canonical decode.
	cmd, err := strictDecodeCommand(raw)
	if err != nil {
		return nil, err
	}

	// Step 3: field bounds, UTF-8, protocol, action.
	if cmd.GetProtocol() != RevocationProtocol {
		return nil, fmt.Errorf("%w: protocol %q", ErrFieldBounds, cmd.GetProtocol())
	}
	if cmd.GetAction() != adminv1.RevocationCommand_REVOKE_SCOPE {
		return nil, fmt.Errorf("%w: action %v", ErrFieldBounds, cmd.GetAction())
	}
	for _, f := range []struct {
		name     string
		v        string
		min, max int
	}{
		{"scope_id", cmd.GetScopeId(), 1, 128},
		{"target_planner_id", cmd.GetTargetPlannerId(), 1, 128},
		{"target_instance_id", cmd.GetTargetInstanceId(), 1, 128},
		{"key_id", cmd.GetKeyId(), 1, 64},
		{"reason", cmd.GetReason(), 1, 512},
	} {
		if err := boundedString(f.name, f.v, f.min, f.max); err != nil {
			return nil, err
		}
	}
	if n := len(cmd.GetNonce()); n < 16 || n > 32 {
		return nil, fmt.Errorf("%w: nonce length %d outside 16..32", ErrFieldBounds, n)
	}
	if cmd.GetIssuedAtUnix() <= 0 || cmd.GetExpiresAtUnix() <= cmd.GetIssuedAtUnix() {
		return nil, fmt.Errorf("%w: issued %d expires %d", ErrFieldBounds,
			cmd.GetIssuedAtUnix(), cmd.GetExpiresAtUnix())
	}
	if ttl := cmd.GetExpiresAtUnix() - cmd.GetIssuedAtUnix(); ttl > int64(MaxRevocationTTL/time.Second) {
		return nil, fmt.Errorf("%w: TTL %ds exceeds %s", ErrFieldBounds, ttl, MaxRevocationTTL)
	}

	// Step 4: pinned key, signature over prefix || exact received bytes.
	pub, ok := v.keys[cmd.GetKeyId()]
	if !ok {
		return nil, fmt.Errorf("%w: %q", ErrUnknownKeyID, cmd.GetKeyId())
	}
	msg := make([]byte, 0, len(RevocationDomainPrefix)+len(raw))
	msg = append(msg, RevocationDomainPrefix...)
	msg = append(msg, raw...)
	if !ed25519.Verify(pub, msg, signed.GetSignature()) {
		return nil, ErrBadSignature
	}

	// Step 5: target identity, registered scope, clock window.
	if cmd.GetTargetPlannerId() != v.plannerID ||
		cmd.GetTargetInstanceId() != v.instance ||
		cmd.GetScopeId() != v.scopeID {
		return nil, fmt.Errorf("%w: planner %q instance %q scope %q",
			ErrWrongTarget, cmd.GetTargetPlannerId(), cmd.GetTargetInstanceId(), cmd.GetScopeId())
	}
	now := v.nowFn().Unix()
	skew := int64(RevocationClockSkew / time.Second)
	if cmd.GetIssuedAtUnix() > now+skew {
		return nil, fmt.Errorf("%w: issued %d beyond skew of %d", ErrCommandTime, cmd.GetIssuedAtUnix(), now)
	}
	if now > cmd.GetExpiresAtUnix()+skew {
		return nil, fmt.Errorf("%w: expired %d, now %d", ErrCommandTime, cmd.GetExpiresAtUnix(), now)
	}
	return cmd, nil
}
