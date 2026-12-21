package opcmd_test

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"math"
	"testing"
	"time"

	"ares/dispatchstate"
	"ares/opcmd"
	adminv1 "ares/proto/ares/admin/v1"
	edgev1 "ares/proto/ares/edge/v1"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
)

var testNow = time.Unix(1_800_000_000, 0).UTC()

type fixture struct {
	priv  ed25519.PrivateKey
	priv2 ed25519.PrivateKey
	ver   *opcmd.RevocationVerifier
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	pub2, priv2, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	ver, err := opcmd.NewRevocationVerifier(
		map[string]ed25519.PublicKey{"op-1": pub, "op-2": pub2},
		"planner-1", "instance-1", "scope-1")
	if err != nil {
		t.Fatal(err)
	}
	return &fixture{priv: priv, priv2: priv2, ver: ver}
}

func (f *fixture) cmd() *adminv1.RevocationCommand {
	return &adminv1.RevocationCommand{
		Protocol:          opcmd.RevocationProtocol,
		Action:            adminv1.RevocationCommand_REVOKE_SCOPE,
		ScopeId:           "scope-1",
		TargetPlannerId:   "planner-1",
		TargetInstanceId:  "instance-1",
		KeyId:             "op-1",
		IssuedAtUnix:      testNow.Unix(),
		ExpiresAtUnix:     testNow.Unix() + 60,
		AuthoritySequence: 1,
		Nonce:             bytes.Repeat([]byte{7}, 16),
		Reason:            "operator drill",
	}
}

func (f *fixture) sign(t *testing.T, cmd *adminv1.RevocationCommand) *adminv1.SignedRevocation {
	t.Helper()
	// Pin verifier clock via issued times around real now in tests that
	// need acceptance: shift command window to real time.
	now := time.Now().UTC()
	delta := now.Unix() - testNow.Unix()
	cmd.IssuedAtUnix += delta
	cmd.ExpiresAtUnix += delta
	signed, err := opcmd.SignRevocationCommand(cmd, f.priv)
	if err != nil {
		t.Fatal(err)
	}
	return signed
}

func signRaw(priv ed25519.PrivateKey, raw []byte) *adminv1.SignedRevocation {
	msg := append([]byte(opcmd.RevocationDomainPrefix), raw...)
	return &adminv1.SignedRevocation{Command: raw, Signature: ed25519.Sign(priv, msg)}
}

// OP-16 happy path + OP-01..OP-11 reject matrix (verifier steps 1-5).
func TestRevocationRejectMatrix(t *testing.T) {
	f := newFixture(t)

	if _, err := f.ver.Verify(f.sign(t, f.cmd())); err != nil {
		t.Fatalf("OP-16 valid command rejected: %v", err)
	}

	cases := []struct {
		name   string
		mutate func(c *adminv1.RevocationCommand) *adminv1.SignedRevocation
		want   error
	}{
		{"OP-01 oversized", func(c *adminv1.RevocationCommand) *adminv1.SignedRevocation {
			return &adminv1.SignedRevocation{
				Command:   bytes.Repeat([]byte{1}, opcmd.MaxRevocationCommandBytes+1),
				Signature: bytes.Repeat([]byte{2}, 64)}
		}, opcmd.ErrCommandSize},
		{"OP-01 empty", func(c *adminv1.RevocationCommand) *adminv1.SignedRevocation {
			return &adminv1.SignedRevocation{Signature: bytes.Repeat([]byte{2}, 64)}
		}, opcmd.ErrCommandSize},
		{"OP-02 sig len 63", func(c *adminv1.RevocationCommand) *adminv1.SignedRevocation {
			s := f.sign(t, c)
			s.Signature = s.Signature[:63]
			return s
		}, opcmd.ErrSignatureSize},
		{"OP-02 sig len 65", func(c *adminv1.RevocationCommand) *adminv1.SignedRevocation {
			s := f.sign(t, c)
			s.Signature = append(s.Signature, 0)
			return s
		}, opcmd.ErrSignatureSize},
		{"OP-03 duplicate field", func(c *adminv1.RevocationCommand) *adminv1.SignedRevocation {
			s := f.sign(t, c)
			raw := protowire.AppendTag(append([]byte{}, s.Command...), 3, protowire.BytesType)
			raw = protowire.AppendString(raw, "scope-1")
			return signRaw(f.priv, raw)
		}, opcmd.ErrNonCanonical},
		{"OP-03 unknown field", func(c *adminv1.RevocationCommand) *adminv1.SignedRevocation {
			s := f.sign(t, c)
			raw := protowire.AppendTag(append([]byte{}, s.Command...), 99, protowire.VarintType)
			raw = protowire.AppendVarint(raw, 1)
			return signRaw(f.priv, raw)
		}, opcmd.ErrNonCanonical},
		{"OP-03 overlong varint", func(c *adminv1.RevocationCommand) *adminv1.SignedRevocation {
			s := f.sign(t, c)
			raw := bytes.Replace(s.Command, []byte{0x10, 0x01}, []byte{0x10, 0x81, 0x00}, 1)
			if bytes.Equal(raw, s.Command) {
				t.Fatal("action field bytes not found")
			}
			return signRaw(f.priv, raw)
		}, opcmd.ErrNonCanonical},
		{"OP-03 wrong wire type", func(c *adminv1.RevocationCommand) *adminv1.SignedRevocation {
			raw := protowire.AppendTag(nil, 3, protowire.VarintType)
			raw = protowire.AppendVarint(raw, 1)
			return signRaw(f.priv, raw)
		}, opcmd.ErrNonCanonical},
		{"OP-04 wrong protocol", func(c *adminv1.RevocationCommand) *adminv1.SignedRevocation {
			c.Protocol = "ares-edge:revoke:v2"
			return f.sign(t, c)
		}, opcmd.ErrFieldBounds},
		{"OP-05 action unspecified", func(c *adminv1.RevocationCommand) *adminv1.SignedRevocation {
			c.Action = adminv1.RevocationCommand_ACTION_UNSPECIFIED
			return f.sign(t, c)
		}, opcmd.ErrFieldBounds},
		{"OP-06 invalid utf8 scope", func(c *adminv1.RevocationCommand) *adminv1.SignedRevocation {
			s := f.sign(t, c)
			raw := bytes.Replace(s.Command, []byte("scope-1"), []byte("\xffcope-1"), 1)
			return signRaw(f.priv, raw)
		}, opcmd.ErrNonCanonical}, // Go proto unmarshal itself rejects invalid UTF-8
		{"OP-06 empty key_id", func(c *adminv1.RevocationCommand) *adminv1.SignedRevocation {
			c.KeyId = ""
			return f.sign(t, c)
		}, opcmd.ErrFieldBounds},
		{"OP-06 oversized reason", func(c *adminv1.RevocationCommand) *adminv1.SignedRevocation {
			c.Reason = string(bytes.Repeat([]byte{'r'}, 513))
			return f.sign(t, c)
		}, opcmd.ErrFieldBounds},
		{"OP-06 unknown key", func(c *adminv1.RevocationCommand) *adminv1.SignedRevocation {
			c.KeyId = "op-unknown"
			return f.sign(t, c)
		}, opcmd.ErrUnknownKeyID},
		{"OP-07 ttl 121", func(c *adminv1.RevocationCommand) *adminv1.SignedRevocation {
			c.ExpiresAtUnix = c.IssuedAtUnix + 121
			return f.sign(t, c)
		}, opcmd.ErrFieldBounds},
		{"OP-07 expires<=issued", func(c *adminv1.RevocationCommand) *adminv1.SignedRevocation {
			c.ExpiresAtUnix = c.IssuedAtUnix
			return f.sign(t, c)
		}, opcmd.ErrFieldBounds},
		{"OP-08 expired", func(c *adminv1.RevocationCommand) *adminv1.SignedRevocation {
			c.IssuedAtUnix -= 3600
			c.ExpiresAtUnix -= 3600
			return f.sign(t, c)
		}, opcmd.ErrCommandTime},
		{"OP-08 future beyond skew", func(c *adminv1.RevocationCommand) *adminv1.SignedRevocation {
			c.IssuedAtUnix += 3600
			c.ExpiresAtUnix += 3600
			return f.sign(t, c)
		}, opcmd.ErrCommandTime},
		{"OP-09 nonce 15", func(c *adminv1.RevocationCommand) *adminv1.SignedRevocation {
			c.Nonce = bytes.Repeat([]byte{7}, 15)
			return f.sign(t, c)
		}, opcmd.ErrFieldBounds},
		{"OP-09 nonce 33", func(c *adminv1.RevocationCommand) *adminv1.SignedRevocation {
			c.Nonce = bytes.Repeat([]byte{7}, 33)
			return f.sign(t, c)
		}, opcmd.ErrFieldBounds},
		{"OP-10 bad signature", func(c *adminv1.RevocationCommand) *adminv1.SignedRevocation {
			s := f.sign(t, c)
			s.Signature[0] ^= 0xff
			return s
		}, opcmd.ErrBadSignature},
		{"OP-10 no domain prefix", func(c *adminv1.RevocationCommand) *adminv1.SignedRevocation {
			now := time.Now().UTC()
			c.IssuedAtUnix, c.ExpiresAtUnix = now.Unix(), now.Unix()+60
			raw, err := proto.MarshalOptions{Deterministic: true}.Marshal(c)
			if err != nil {
				t.Fatal(err)
			}
			return &adminv1.SignedRevocation{Command: raw, Signature: ed25519.Sign(f.priv, raw)}
		}, opcmd.ErrBadSignature},
		{"wrong planner", func(c *adminv1.RevocationCommand) *adminv1.SignedRevocation {
			c.TargetPlannerId = "planner-2"
			return f.sign(t, c)
		}, opcmd.ErrWrongTarget},
		{"wrong instance", func(c *adminv1.RevocationCommand) *adminv1.SignedRevocation {
			c.TargetInstanceId = "instance-2"
			return f.sign(t, c)
		}, opcmd.ErrWrongTarget},
		{"unknown scope", func(c *adminv1.RevocationCommand) *adminv1.SignedRevocation {
			c.ScopeId = "scope-2"
			return f.sign(t, c)
		}, opcmd.ErrWrongTarget},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := f.ver.Verify(tc.mutate(f.cmd())); !errors.Is(err, tc.want) {
				t.Fatalf("err=%v want %v", err, tc.want)
			}
		})
	}
}

// OP-11..OP-15 + OP-16 composition: verifier then Authority exact-next /
// sentinel / (key_id,nonce) replay. Operator-exhausted sentinel
// acceptance itself is seeded internally in dispatchstate T-F13; here
// MaxUint64 against a non-exhausted authority must reject as a gap.
func TestRevocationAuthorityComposition(t *testing.T) {
	f := newFixture(t)
	auth, err := dispatchstate.NewAuthority(
		dispatchstate.Config{Recorder: dispatchstate.NewMemoryRecorder()},
		&edgev1.SignedScope{ScopeId: "scope-1", MaxRequestsPerSec: 100000,
			ExpiresAtUnix: time.Now().Add(time.Hour).Unix(), IssuerKeyId: "k", PolicyVersion: "1"})
	if err != nil {
		t.Fatal(err)
	}
	accept := func(cmd *adminv1.RevocationCommand, priv ed25519.PrivateKey) error {
		now := time.Now().UTC()
		cmd.IssuedAtUnix, cmd.ExpiresAtUnix = now.Unix(), now.Unix()+60
		signed, err := opcmd.SignRevocationCommand(cmd, priv)
		if err != nil {
			t.Fatal(err)
		}
		verified, err := f.ver.Verify(signed)
		if err != nil {
			return err
		}
		_, _, err = auth.AcceptRevocation(verified.GetScopeId(), verified.GetKeyId(),
			verified.GetAuthoritySequence(), string(verified.GetNonce()), time.Hour)
		return err
	}

	// OP-12 gap: seq 2 before seq 1.
	c := f.cmd()
	c.AuthoritySequence = 2
	if err := accept(c, f.priv); !errors.Is(err, dispatchstate.ErrStaleSequence) {
		t.Fatalf("OP-12 gap err=%v", err)
	}
	// OP-11 sequence 0.
	c = f.cmd()
	c.AuthoritySequence = 0
	if err := accept(c, f.priv); !errors.Is(err, dispatchstate.ErrStaleSequence) {
		t.Fatalf("OP-11 seq0 err=%v", err)
	}
	// OP-13 sentinel while not exhausted = gap.
	c = f.cmd()
	c.AuthoritySequence = math.MaxUint64
	if err := accept(c, f.priv); !errors.Is(err, dispatchstate.ErrStaleSequence) {
		t.Fatalf("OP-13 sentinel-not-exhausted err=%v", err)
	}
	// OP-16 exact-next seq 1 applies.
	if err := accept(f.cmd(), f.priv); err != nil {
		t.Fatalf("OP-16 accept: %v", err)
	}
	// OP-12 stale replay of seq 1 (fresh nonce still stale).
	c = f.cmd()
	c.Nonce = bytes.Repeat([]byte{8}, 16)
	if err := accept(c, f.priv); !errors.Is(err, dispatchstate.ErrStaleSequence) {
		t.Fatalf("OP-12 stale err=%v", err)
	}
	// OP-14 nonce replay same (key_id, nonce) at exact-next seq 2.
	c = f.cmd()
	c.AuthoritySequence = 2
	if err := accept(c, f.priv); !errors.Is(err, dispatchstate.ErrNonceReplay) {
		t.Fatalf("OP-14 replay err=%v", err)
	}
	// OP-15/G1-V8-02(c2): same nonce under a different pinned key is a
	// distinct cache entry and applies at exact-next seq 2.
	c = f.cmd()
	c.KeyId = "op-2"
	c.AuthoritySequence = 2
	if err := accept(c, f.priv2); err != nil {
		t.Fatalf("OP-15 cross-key same nonce: %v", err)
	}
}

func TestValidatePinnedKeys(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := opcmd.ValidatePinnedKeys(nil); !errors.Is(err, opcmd.ErrInvalidPinnedKey) {
		t.Fatalf("empty set err=%v", err)
	}
	if _, err := opcmd.ValidatePinnedKeys(map[string]ed25519.PublicKey{"op-1": pub[:16]}); !errors.Is(err, opcmd.ErrInvalidPinnedKey) {
		t.Fatalf("short key err=%v", err)
	}
	pinned, err := opcmd.ValidatePinnedKeys(map[string]ed25519.PublicKey{"op-1": pub})
	if err != nil {
		t.Fatal(err)
	}
	pub[0] ^= 0xff
	if bytes.Equal(pinned["op-1"], pub) {
		t.Fatal("pinned key aliased caller slice")
	}
	if _, err := opcmd.NewRevocationVerifier(
		map[string]ed25519.PublicKey{"op-1": pinned["op-1"]}, "", "instance-1", "scope-1"); err == nil {
		t.Fatal("empty planner_id accepted")
	}
}
