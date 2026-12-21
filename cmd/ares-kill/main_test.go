package main

import (
	"ares/opcmd"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func writeKillKey(t *testing.T) (privPath string, pub ed25519.PublicKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	privPath = filepath.Join(t.TempDir(), "kill.pem")
	if err := os.WriteFile(privPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	return privPath, pub
}

func validKillArgs(privPath string) []string {
	return []string{
		"-edge-addr", "127.0.0.1:1",
		"-server-name", "localhost",
		"-ca-file", "ca.pem",
		"-cert-file", "cert.pem",
		"-key-file", "key.pem",
		"-kill-key", privPath,
		"-kill-key-id", "kill-op-1",
		"-target", "edge-a",
		"-reason", "operator drill",
		"-timeout", "1s",
		"-confirm",
	}
}

func TestRunFailsClosedOnMissingFlags(t *testing.T) {
	privPath, _ := writeKillKey(t)
	flagNames := []string{"edge-addr", "server-name", "ca-file", "cert-file", "key-file", "kill-key", "kill-key-id", "target", "reason"}
	for _, missing := range flagNames {
		t.Run(missing, func(t *testing.T) {
			base := validKillArgs(privPath)
			for i := 0; i < len(base); i++ {
				if base[i] == "-confirm" {
					base = append(base[:i], base[i+1:]...)
					break
				}
			}
			filtered := []string{}
			for i := 0; i < len(base); i += 2 {
				if strings.TrimPrefix(base[i], "-") == missing {
					continue
				}
				filtered = append(filtered, base[i], base[i+1])
			}
			if code := run(filtered, io.Discard, io.Discard, strings.NewReader("")); code != exitFail {
				t.Fatalf("missing -%s must exit %d, got %d", missing, exitFail, code)
			}
		})
	}
}

func TestRunFailsClosedOnBadTTLAndTimeout(t *testing.T) {
	privPath, _ := writeKillKey(t)
	cases := [][]string{
		append(validKillArgs(privPath), "-ttl", "0"),
		append(validKillArgs(privPath), "-ttl", "3m"),
		append(validKillArgs(privPath), "-timeout", "0"),
	}
	for i, args := range cases {
		if code := run(args, io.Discard, io.Discard, strings.NewReader("")); code != exitFail {
			t.Fatalf("case %d must exit %d", i, exitFail)
		}
	}
}

func TestRunFailsClosedWithoutInteractiveConfirm(t *testing.T) {
	privPath, _ := writeKillKey(t)
	args := validKillArgs(privPath)
	for i := 0; i < len(args); i += 2 {
		if args[i] == "-confirm" {
			args = append(args[:i], args[i+1:]...)
			break
		}
	}
	if code := run(args, io.Discard, io.Discard, strings.NewReader("yes\n")); code != exitFail {
		t.Fatalf("anything but KILL must abort, got exit %d", code)
	}
}

func TestRunUnreachableEdgeExitsNonZero(t *testing.T) {
	privPath, _ := writeKillKey(t)
	if code := run(validKillArgs(privPath), io.Discard, io.Discard, strings.NewReader("")); code != exitFail {
		t.Fatalf("unreachable edge must exit %d", exitFail)
	}
}

func TestEncodeSignedKillEnvelopeShape(t *testing.T) {
	privPath, pub := writeKillKey(t)
	privPEM, err := os.ReadFile(privPath)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(privPEM)
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	priv := parsed.(ed25519.PrivateKey)

	now := time.Now().UTC()
	envelope, err := opcmd.EncodeSignedKill("kill-op-1", priv, "edge-a", "drill", now, 30*time.Second)
	if err != nil {
		t.Fatalf("encodeSignedKill: %v", err)
	}
	if !strings.HasPrefix(envelope, opcmd.KillEnvelopeDomain) {
		t.Fatalf("envelope must carry the domain prefix, got %q", envelope)
	}
	wire, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(envelope, opcmd.KillEnvelopeDomain))
	if err != nil {
		t.Fatalf("decode envelope: %v", err)
	}
	parsedEnvelope := &opcmd.SignedKillEnvelope{}
	if err := json.Unmarshal(wire, parsedEnvelope); err != nil {
		t.Fatalf("parse envelope: %v", err)
	}
	payload := parsedEnvelope.Payload
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	if !ed25519.Verify(pub, raw, parsedEnvelope.Signature) {
		t.Fatal("signature must verify over the exact payload bytes")
	}
	if payload.Type != opcmd.KillEnvelopeDomain || payload.Target != "edge-a" || payload.KeyID != "kill-op-1" {
		t.Fatalf("unexpected payload %+v", payload)
	}
	if payload.ExpiresAtUnix <= payload.IssuedAtUnix {
		t.Fatal("expiry must follow issuance")
	}
}
