package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func writeOperatorKeyPair(t *testing.T) (string, ed25519.PrivateKey) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate operator key: %v", err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatalf("marshal operator key: %v", err)
	}
	path := filepath.Join(t.TempDir(), "operator.pem")
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	if err := os.WriteFile(path, pemBytes, 0o600); err != nil {
		t.Fatalf("write operator key: %v", err)
	}
	return path, priv
}

func writeRSAKeyPEM(t *testing.T) string {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate RSA key: %v", err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatalf("marshal RSA key: %v", err)
	}
	path := filepath.Join(t.TempDir(), "rsa-operator.pem")
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	if err := os.WriteFile(path, pemBytes, 0o600); err != nil {
		t.Fatalf("write RSA key: %v", err)
	}
	return path
}

func writeRSAPubKeyPEM(t *testing.T) string {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate RSA key: %v", err)
	}
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatalf("marshal RSA public key: %v", err)
	}
	path := filepath.Join(t.TempDir(), "rsa-approver.pem")
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	if err := os.WriteFile(path, pemBytes, 0o600); err != nil {
		t.Fatalf("write RSA public key: %v", err)
	}
	return path
}

func writeFile(t *testing.T, name, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write %s: %v", name, err)
	}
	return path
}

func TestOperatorScopeKeyAsACCPubKeyRejected(t *testing.T) {
	keyPath, opPriv := writeOperatorKeyPair(t)
	opPub := opPriv.Public().(ed25519.PublicKey)
	profile := writeProfile(t, `{"authorized_targets": ["example.com"], "allowed_capabilities": ["http"], "hitl_capabilities": ["http"]}`)
	args := []string{
		"-key-file", keyPath, "-issuer-key-id", testKeyID,
		"-cap", "http", "-target", "https://" + testDNSHost, "-config", profile,
		"-intent-id", accIntentID, "-scope-id", accScopeID, "-execution-id", accExecutionID,
		"-hitl-approval", approvalFile(t, signedApproval(t, opPriv, nil)),
		"-hitl-pubkey-file", writeACCPubKey(t, opPub),
	}
	res := runCLI(t, args...)
	if res.exitCode != 1 {
		t.Fatalf("operator scope key as ARES-ACC pubkey (key confusion) must exit 1, got %d", res.exitCode)
	}
	if !strings.Contains(res.stderr, "key confusion") {
		t.Fatalf("expected key-confusion error, got: %s", res.stderr)
	}
	if strings.Contains(res.stdout, "HITL approval verified") {
		t.Fatalf("key-confused approval must never be verified, got: %s", res.stdout)
	}
}

func TestBitFlippedApprovalSignatureTrailingByteRejected(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate ACC key: %v", err)
	}
	approval := signedApproval(t, priv, nil)
	approval.Signature[len(approval.Signature)-1] ^= 0x01
	res := runCLI(t, append(accBaseArgs(t),
		"-hitl-approval", approvalFile(t, approval),
		"-hitl-pubkey-file", writeACCPubKey(t, priv.Public().(ed25519.PublicKey)))...)
	if res.exitCode != 1 {
		t.Fatalf("bit-flipped approval signature must exit 1, got %d", res.exitCode)
	}
	if !strings.Contains(res.stderr, "signature verification failed") {
		t.Fatalf("expected signature failure, got: %s", res.stderr)
	}
}

func TestNonEd25519OperatorKeyRejected(t *testing.T) {
	res := runCLI(t, "-key-file", writeRSAKeyPEM(t), "-issuer-key-id", testKeyID, "-cap", "dns", "-target", testDNSHost)
	if res.exitCode == 0 {
		t.Fatalf("non-Ed25519 operator key must fail closed, got exit %d", res.exitCode)
	}
	if !strings.Contains(res.stderr, "does not contain an Ed25519 private key") {
		t.Fatalf("expected non-Ed25519 key error, got: %s", res.stderr)
	}
}

func TestNonEd25519ACCPubKeyRejected(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate ACC key: %v", err)
	}
	res := runCLI(t, append(accBaseArgs(t),
		"-hitl-approval", approvalFile(t, signedApproval(t, priv, nil)),
		"-hitl-pubkey-file", writeRSAPubKeyPEM(t))...)
	if res.exitCode != 1 {
		t.Fatalf("non-Ed25519 ARES-ACC pubkey must exit 1, got %d", res.exitCode)
	}
	if !strings.Contains(res.stderr, "does not contain an Ed25519 public key") {
		t.Fatalf("expected non-Ed25519 pubkey error, got: %s", res.stderr)
	}
}

func TestTruncatedOperatorKeyRejected(t *testing.T) {
	res := runCLI(t, "-key-file", writeFile(t, "truncated.pem", "-----BEGIN PRIVATE KEY-----\nAAA"), "-issuer-key-id", testKeyID, "-cap", "dns", "-target", testDNSHost)
	if res.exitCode == 0 {
		t.Fatalf("truncated key file must fail closed, got exit %d", res.exitCode)
	}
	if !strings.Contains(res.stderr, "key file must be PKCS#8 PEM") {
		t.Fatalf("expected key-format error, got: %s", res.stderr)
	}
}

func TestEmptyOperatorKeyRejected(t *testing.T) {
	res := runCLI(t, "-key-file", writeFile(t, "empty.pem", ""), "-issuer-key-id", testKeyID, "-cap", "dns", "-target", testDNSHost)
	if res.exitCode == 0 {
		t.Fatalf("empty key file must fail closed, got exit %d", res.exitCode)
	}
	if !strings.Contains(res.stderr, "key file must be PKCS#8 PEM") {
		t.Fatalf("expected key-format error, got: %s", res.stderr)
	}
}

func TestTruncatedACCPubKeyRejected(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate ACC key: %v", err)
	}
	res := runCLI(t, append(accBaseArgs(t),
		"-hitl-approval", approvalFile(t, signedApproval(t, priv, nil)),
		"-hitl-pubkey-file", writeFile(t, "truncated-acc.pem", "-----BEGIN PUBLIC KEY-----\nAAA"))...)
	if res.exitCode != 1 {
		t.Fatalf("truncated ACC pubkey must exit 1, got %d", res.exitCode)
	}
	if !strings.Contains(res.stderr, "HITL public key file must be PKIX PEM") {
		t.Fatalf("expected pubkey-format error, got: %s", res.stderr)
	}
}

func TestEmptyACCPubKeyRejected(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate ACC key: %v", err)
	}
	res := runCLI(t, append(accBaseArgs(t),
		"-hitl-approval", approvalFile(t, signedApproval(t, priv, nil)),
		"-hitl-pubkey-file", writeFile(t, "empty-acc.pem", ""))...)
	if res.exitCode != 1 {
		t.Fatalf("empty ACC pubkey must exit 1, got %d", res.exitCode)
	}
	if !strings.Contains(res.stderr, "HITL public key file must be PKIX PEM") {
		t.Fatalf("expected pubkey-format error, got: %s", res.stderr)
	}
}

func TestExcludedTargetCaseAndWhitespaceVariantsDenied(t *testing.T) {
	cases := []struct {
		name    string
		target  string
		allow   string
		exclude string
	}{
		{"padded uppercase exclude", testDNSHost, testDNSHost, " EXAMPLE.COM "},
		{"mixed-case target padded exclude", "Admin.Example.Com", "admin.example.com", "  Admin.Example.Com\t"},
		{"uppercase target lowercase exclude", "EXAMPLE.COM", testDNSHost, "example.com"},
	}
	for _, tc := range cases {
		res := runCLI(t, append(validBaseArgs(t),
			"-cap", "dns", "-target", tc.target, "-allow-targets", tc.allow,
			"-exclude-targets", tc.exclude, "-config", dnsProfile(t))...)
		if res.exitCode != 1 {
			t.Fatalf("excluded target (%s) must be denied regardless of case/whitespace, got exit %d", tc.name, res.exitCode)
		}
		if !strings.Contains(res.stdout, "decision=DECISION_DENY") {
			t.Fatalf("expected DECISION_DENY for %s, got: %s", tc.name, res.stdout)
		}
	}
}

func TestURLUserinfoHostConfusionDenied(t *testing.T) {
	profile := writeProfile(t, `{"authorized_targets": ["api.example.test"], "allowed_capabilities": ["http"]}`)
	res := runCLI(t, append(validBaseArgs(t),
		"-cap", "http", "-target", "https://api.example.test@evil.test",
		"-allow-targets", "api.example.test", "-config", profile)...)
	if res.exitCode != 1 {
		t.Fatalf("userinfo host confusion (evil.test authority) must be denied, got exit %d", res.exitCode)
	}
	if !strings.Contains(res.stdout, "decision=DECISION_DENY") {
		t.Fatalf("expected DECISION_DENY for host confusion, got: %s", res.stdout)
	}
	if strings.Contains(res.stdout, "decision=DECISION_ALLOW") {
		t.Fatalf("userinfo trick must never yield ALLOW, got: %s", res.stdout)
	}
}

func TestBoundaryPortsAccepted(t *testing.T) {
	profile := writeProfile(t, `{
		"authorized_targets": ["10.0.0.1"],
		"allowed_ports": [1, 65535],
		"allowed_capabilities": ["portscan"]
	}`)
	base := append(validBaseArgs(t), "-cap", "portscan", "-target", "10.0.0.1", "-config", profile)
	res := runCLI(t, base...)
	if res.exitCode != 0 {
		t.Fatalf("boundary ports 1 and 65535 from profile must be allowed, got %d: %s", res.exitCode, res.stderr)
	}
	res = runCLI(t, append(base, "-ports", "65535,1")...)
	if res.exitCode != 0 {
		t.Fatalf("boundary ports 1 and 65535 from flag override must be allowed, got %d: %s", res.exitCode, res.stderr)
	}
}

func TestBoundaryPortsRejected(t *testing.T) {
	cases := []struct {
		name    string
		profile string
	}{
		{"port zero in profile", `{"authorized_targets": ["10.0.0.1"], "allowed_ports": [0, 80], "allowed_capabilities": ["portscan"]}`},
		{"port above max in profile", `{"authorized_targets": ["10.0.0.1"], "allowed_ports": [65536], "allowed_capabilities": ["portscan"]}`},
	}
	for _, tc := range cases {
		profile := writeProfile(t, tc.profile)
		res := runCLI(t, append(validBaseArgs(t), "-cap", "portscan", "-target", "10.0.0.1", "-config", profile)...)
		if res.exitCode == 0 {
			t.Fatalf("invalid boundary port (%s) must be rejected, got exit %d", tc.name, res.exitCode)
		}
		if !strings.Contains(res.stderr, "out of range") {
			t.Fatalf("expected out-of-range error for %s, got: %s", tc.name, res.stderr)
		}
	}
}

func TestMixedValidInvalidHitlTokensRejected(t *testing.T) {
	cases := []struct {
		name string
		hitl string
	}{
		{"valid then unknown", "http,shell"},
		{"unknown then valid", "SHELL,http"},
		{"valid then empty", "http,"},
		{"valid then padded empty", "http, "},
	}
	for _, tc := range cases {
		res := runCLI(t, append(accBaseArgs(t), "-hitl", tc.hitl)...)
		if res.exitCode == 0 {
			t.Fatalf("mixed -hitl tokens (%s) must be rejected, got exit %d", tc.name, res.exitCode)
		}
		if !strings.Contains(res.stderr, "unknown capability") && !strings.Contains(res.stderr, "empty entry") {
			t.Fatalf("expected rejection error for %s, got: %s", tc.name, res.stderr)
		}
	}
}

func TestApprovedHITLWithScopeRotationStillDenied(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate ACC key: %v", err)
	}
	res := runCLI(t, append(accBaseArgs(t),
		"-hitl-approval", approvalFile(t, signedApproval(t, priv, nil)),
		"-hitl-pubkey-file", writeACCPubKey(t, priv.Public().(ed25519.PublicKey)),
		"-reverify", "-simulate-scope-rotated")...)
	if res.exitCode != 1 {
		t.Fatalf("valid approval with scope rotation must exit 1, got %d", res.exitCode)
	}
	if !strings.Contains(res.stdout, "pre-dispatch re-verification decision=DECISION_DENY") {
		t.Fatalf("expected re-verification DENY, got: %s", res.stdout)
	}
	if !strings.Contains(res.stdout, "rotated") {
		t.Fatalf("expected rotation reason, got: %s", res.stdout)
	}
}

func TestApprovedHITLWithDispatchDelayPastExpiryStillDenied(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate ACC key: %v", err)
	}
	approval := signedApproval(t, priv, func(a *hitlApproval) {
		a.ExpiresAtUnix = time.Now().Add(24 * time.Hour).Unix()
	})
	res := runCLI(t, append(accBaseArgs(t),
		"-ttl-seconds", "1",
		"-hitl-approval", approvalFile(t, approval),
		"-hitl-pubkey-file", writeACCPubKey(t, priv.Public().(ed25519.PublicKey)),
		"-reverify", "-simulate-dispatch-delay", "2s")...)
	if res.exitCode != 1 {
		t.Fatalf("valid approval with dispatch delay past scope expiry must exit 1, got %d", res.exitCode)
	}
	if !strings.Contains(res.stdout, "pre-dispatch re-verification decision=DECISION_DENY") {
		t.Fatalf("expected re-verification DENY, got: %s", res.stdout)
	}
	if !strings.Contains(res.stdout, "expired") {
		t.Fatalf("expected expiry reason, got: %s", res.stdout)
	}
}

func TestApprovedHITLWithDispatchDelayWithinExpiryAllowed(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate ACC key: %v", err)
	}
	res := runCLI(t, append(accBaseArgs(t),
		"-ttl-seconds", "60",
		"-hitl-approval", approvalFile(t, signedApproval(t, priv, nil)),
		"-hitl-pubkey-file", writeACCPubKey(t, priv.Public().(ed25519.PublicKey)),
		"-reverify", "-simulate-dispatch-delay", "1s")...)
	if res.exitCode != 0 {
		t.Fatalf("valid approval with in-window dispatch delay must pass Reverify, got %d: %s", res.exitCode, res.stderr)
	}
	if !strings.Contains(res.stdout, "pre-dispatch re-verification decision=DECISION_ALLOW") {
		t.Fatalf("expected re-verification ALLOW, got: %s", res.stdout)
	}
}
