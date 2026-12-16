package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const (
	allowLabel  = "Policy evaluation ALLOW (not execution-authorized; pre-dispatch TOCTOU check required)"
	deferLabel  = "HITL approval required by ARES-ACC; execution blocked"
	testKeyID   = "acc-test-key-001"
	testDNSHost = "example.com"
)

type cliResult struct {
	exitCode int
	stdout   string
	stderr   string
}

func writeTestKey(t *testing.T) string {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate test key: %v", err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatalf("marshal test key: %v", err)
	}
	path := filepath.Join(t.TempDir(), "operator.pem")
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	if err := os.WriteFile(path, pemBytes, 0o600); err != nil {
		t.Fatalf("write test key: %v", err)
	}
	return path
}

func runCLI(t *testing.T, args ...string) cliResult {
	t.Helper()
	var stdout, stderr bytes.Buffer
	code := run(args, &stdout, &stderr)
	return cliResult{exitCode: code, stdout: stdout.String(), stderr: stderr.String()}
}

func validBaseArgs(t *testing.T) []string {
	t.Helper()
	return []string{"-key-file", writeTestKey(t), "-issuer-key-id", testKeyID}
}

func TestMissingKeyFileFailsClosed(t *testing.T) {
	res := runCLI(t, "-issuer-key-id", testKeyID, "-cap", "dns", "-target", testDNSHost)
	if res.exitCode == 0 {
		t.Fatalf("missing -key-file without -dev-ephemeral-key must fail closed, got exit %d", res.exitCode)
	}
	if !strings.Contains(res.stderr, "either -key-file or -dev-ephemeral-key is required") {
		t.Fatalf("expected fail-closed key error on stderr, got: %s", res.stderr)
	}
}

func TestKeyFileWithDevEphemeralKeyRejected(t *testing.T) {
	res := runCLI(t, "-key-file", writeTestKey(t), "-dev-ephemeral-key", "-issuer-key-id", testKeyID, "-cap", "dns", "-target", testDNSHost)
	if res.exitCode == 0 {
		t.Fatalf("-key-file combined with -dev-ephemeral-key must be rejected, got exit %d", res.exitCode)
	}
	if !strings.Contains(res.stderr, "mutually exclusive") {
		t.Fatalf("expected mutual-exclusion error on stderr, got: %s", res.stderr)
	}
}

func TestDevEphemeralKeyWarnsOnStderr(t *testing.T) {
	res := runCLI(t, "-dev-ephemeral-key", "-issuer-key-id", testKeyID, "-cap", "dns", "-target", testDNSHost, "-allow-targets", testDNSHost)
	if res.exitCode != 0 {
		t.Fatalf("-dev-ephemeral-key evaluation should succeed, got exit %d: %s", res.exitCode, res.stderr)
	}
	if !strings.Contains(res.stderr, "not for production") {
		t.Fatalf("expected non-production warning on stderr, got: %s", res.stderr)
	}
}

func TestUnknownCapabilityRejected(t *testing.T) {
	for _, name := range []string{"rdns", "CAP_UNSPECIFIED", "shell"} {
		res := runCLI(t, append(validBaseArgs(t), "-cap", name, "-target", testDNSHost)...)
		if res.exitCode == 0 {
			t.Fatalf("unknown -cap %q must be rejected, got exit %d", name, res.exitCode)
		}
		if !strings.Contains(res.stderr, "unknown capability") {
			t.Fatalf("expected unknown-capability error for %q, got: %s", name, res.stderr)
		}
	}
}

func TestEmptyCapabilityRejected(t *testing.T) {
	res := runCLI(t, append(validBaseArgs(t), "-cap", "", "-target", testDNSHost)...)
	if res.exitCode == 0 {
		t.Fatalf("empty -cap must be rejected, got exit %d", res.exitCode)
	}
	if !strings.Contains(res.stderr, "-cap must not be empty") {
		t.Fatalf("expected empty-capability error, got: %s", res.stderr)
	}
}

func TestUnknownHitlCapabilityRejected(t *testing.T) {
	res := runCLI(t, append(validBaseArgs(t), "-cap", "dns", "-target", testDNSHost, "-hitl", "dns,rdns")...)
	if res.exitCode == 0 {
		t.Fatalf("unknown -hitl entry must be rejected, got exit %d", res.exitCode)
	}
	if !strings.Contains(res.stderr, "unknown capability") {
		t.Fatalf("expected unknown-capability error for -hitl, got: %s", res.stderr)
	}
	if strings.Contains(res.stdout, "CAP_RECON_DNS") {
		t.Fatalf("no fallback to dns allowed; unexpected evaluation output: %s", res.stdout)
	}
}

func TestEmptyHitlEntryRejected(t *testing.T) {
	res := runCLI(t, append(validBaseArgs(t), "-cap", "dns", "-target", testDNSHost, "-hitl", "dns,")...)
	if res.exitCode == 0 {
		t.Fatalf("empty -hitl entry must be rejected, got exit %d", res.exitCode)
	}
	if !strings.Contains(res.stderr, "empty entry") {
		t.Fatalf("expected empty-entry error for -hitl, got: %s", res.stderr)
	}
}

func TestInvalidPortsRejected(t *testing.T) {
	cases := []struct {
		name  string
		ports string
	}{
		{"zero", "0"},
		{"above max", "65536"},
		{"negative", "-1"},
		{"non-numeric", "80,abc"},
		{"float", "80.5"},
		{"trailing empty entry", "80,"},
	}
	for _, tc := range cases {
		res := runCLI(t, append(validBaseArgs(t), "-cap", "portscan", "-target", "10.0.0.1", "-ports", tc.ports)...)
		if res.exitCode == 0 {
			t.Fatalf("invalid -ports %q (%s) must be rejected, got exit %d", tc.ports, tc.name, res.exitCode)
		}
		if !strings.Contains(res.stderr, "-ports:") {
			t.Fatalf("expected -ports error for %q, got: %s", tc.ports, res.stderr)
		}
	}
}

func TestEmptyPortsWithPortscanRejected(t *testing.T) {
	res := runCLI(t, append(validBaseArgs(t), "-cap", "portscan", "-target", "10.0.0.1", "-ports", "")...)
	if res.exitCode == 0 {
		t.Fatalf("empty -ports with -cap portscan must be rejected, got exit %d", res.exitCode)
	}
	if !strings.Contains(res.stderr, "-ports is required") {
		t.Fatalf("expected empty-ports error, got: %s", res.stderr)
	}
}

func TestMalformedTargetsRejected(t *testing.T) {
	cases := []struct {
		name string
		cap  string
		tgt  string
	}{
		{"http without scheme", "http", "example.com/path"},
		{"http wrong scheme", "http", "ftp://example.com"},
		{"http without host", "http", "http:///path"},
		{"dns with URL scheme", "dns", "https://example.com"},
		{"dns with port", "dns", "example.com:8080"},
		{"dns with path", "dns", "example.com/lookup"},
		{"portscan with scheme", "portscan", "http://10.0.0.1"},
		{"portscan with port", "portscan", "10.0.0.1:80"},
		{"empty target", "dns", ""},
	}
	for _, tc := range cases {
		args := append(validBaseArgs(t), "-cap", tc.cap, "-target", tc.tgt)
		if tc.cap == "portscan" {
			args = append(args, "-ports", "80")
		}
		res := runCLI(t, args...)
		if res.exitCode == 0 {
			t.Fatalf("malformed target %q (%s) must be rejected, got exit %d", tc.tgt, tc.name, res.exitCode)
		}
		if !strings.Contains(res.stderr, "-target") {
			t.Fatalf("expected -target error for %q, got: %s", tc.tgt, res.stderr)
		}
	}
}

func TestDecisionAllowExitsZero(t *testing.T) {
	res := runCLI(t, append(validBaseArgs(t), "-cap", "dns", "-target", testDNSHost, "-allow-targets", testDNSHost, "-record-type", "A")...)
	if res.exitCode != 0 {
		t.Fatalf("DECISION_ALLOW must exit 0, got %d: %s", res.exitCode, res.stderr)
	}
	if !strings.Contains(res.stdout, "decision=DECISION_ALLOW") {
		t.Fatalf("expected DECISION_ALLOW in output, got: %s", res.stdout)
	}
	if !strings.Contains(res.stdout, allowLabel) {
		t.Fatalf("expected ALLOW non-execution label in output, got: %s", res.stdout)
	}
}

func TestDecisionAllowPortscanExitsZero(t *testing.T) {
	res := runCLI(t, append(validBaseArgs(t), "-cap", "portscan", "-target", "10.0.0.1", "-allow-targets", "10.0.0.1", "-ports", "80,443")...)
	if res.exitCode != 0 {
		t.Fatalf("portscan DECISION_ALLOW must exit 0, got %d: %s", res.exitCode, res.stderr)
	}
	if !strings.Contains(res.stdout, "decision=DECISION_ALLOW") {
		t.Fatalf("expected DECISION_ALLOW in output, got: %s", res.stdout)
	}
}

func TestDecisionDenyExitsOne(t *testing.T) {
	res := runCLI(t, append(validBaseArgs(t), "-cap", "dns", "-target", testDNSHost, "-exclude-targets", testDNSHost)...)
	if res.exitCode != 1 {
		t.Fatalf("DECISION_DENY must exit 1, got %d", res.exitCode)
	}
	if !strings.Contains(res.stdout, "decision=DECISION_DENY") {
		t.Fatalf("expected DECISION_DENY in output, got: %s", res.stdout)
	}
}

func TestTargetNotInAllowTargetsDenies(t *testing.T) {
	res := runCLI(t, append(validBaseArgs(t), "-cap", "dns", "-target", "other.example.net", "-allow-targets", testDNSHost)...)
	if res.exitCode != 1 {
		t.Fatalf("target omitted from -allow-targets must exit 1, got %d", res.exitCode)
	}
	if !strings.Contains(res.stdout, "decision=DECISION_DENY") {
		t.Fatalf("expected DECISION_DENY for unlisted target, got: %s", res.stdout)
	}

	res = runCLI(t, append(validBaseArgs(t), "-cap", "http", "-target", "https://"+testDNSHost)...)
	if res.exitCode != 1 {
		t.Fatalf("http target with no -allow-targets must exit 1, got %d", res.exitCode)
	}
	if !strings.Contains(res.stdout, "decision=DECISION_DENY") {
		t.Fatalf("expected DECISION_DENY with no -allow-targets, got: %s", res.stdout)
	}
}

func TestDecisionDeferExitsTwo(t *testing.T) {
	res := runCLI(t, append(validBaseArgs(t), "-cap", "http", "-target", "https://"+testDNSHost, "-allow-targets", testDNSHost, "-hitl", "http")...)
	if res.exitCode != 2 {
		t.Fatalf("DECISION_DEFER must exit 2, got %d", res.exitCode)
	}
	if !strings.Contains(res.stdout, "decision=DECISION_DEFER") {
		t.Fatalf("expected DECISION_DEFER in output, got: %s", res.stdout)
	}
	if !strings.Contains(res.stdout, deferLabel) {
		t.Fatalf("expected HITL blocked label in output, got: %s", res.stdout)
	}
}

func TestMissingIssuerKeyIDFailsClosed(t *testing.T) {
	res := runCLI(t, "-key-file", writeTestKey(t), "-cap", "dns", "-target", testDNSHost)
	if res.exitCode == 0 {
		t.Fatalf("missing -issuer-key-id must fail closed, got exit %d", res.exitCode)
	}
	if !strings.Contains(res.stderr, "-issuer-key-id must not be empty") {
		t.Fatalf("expected issuer-key-id error, got: %s", res.stderr)
	}
}

func TestMissingKeyFileOnDiskFailsClosed(t *testing.T) {
	res := runCLI(t, "-key-file", filepath.Join(t.TempDir(), "does-not-exist.pem"), "-issuer-key-id", testKeyID, "-cap", "dns", "-target", testDNSHost)
	if res.exitCode == 0 {
		t.Fatalf("unreadable key file must fail closed, got exit %d", res.exitCode)
	}
	if !strings.Contains(res.stderr, "read key file") {
		t.Fatalf("expected key file read error, got: %s", res.stderr)
	}
}

func TestRawSeedKeyFileAccepted(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate seed key: %v", err)
	}
	path := filepath.Join(t.TempDir(), "seed.key")
	if err := os.WriteFile(path, priv.Seed(), 0o600); err != nil {
		t.Fatalf("write seed key: %v", err)
	}
	res := runCLI(t, "-key-file", path, "-issuer-key-id", testKeyID, "-cap", "dns", "-target", testDNSHost, "-allow-targets", testDNSHost)
	if res.exitCode != 0 {
		t.Fatalf("raw 32-byte seed key file must be accepted, got exit %d: %s", res.exitCode, res.stderr)
	}
	if !strings.Contains(res.stdout, "decision=DECISION_ALLOW") {
		t.Fatalf("expected DECISION_ALLOW with seed key, got: %s", res.stdout)
	}
}
