package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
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

func writeProfile(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "profile.json")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write profile: %v", err)
	}
	return path
}

func dnsProfile(t *testing.T) string {
	t.Helper()
	return writeProfile(t, `{
		"authorized_targets": ["example.com"],
		"allowed_capabilities": ["dns"]
	}`)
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
	res := runCLI(t, "-dev-ephemeral-key", "-issuer-key-id", testKeyID, "-cap", "dns", "-target", testDNSHost, "-allow-targets", testDNSHost, "-config", dnsProfile(t))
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
	res := runCLI(t, append(validBaseArgs(t), "-cap", "dns", "-target", testDNSHost, "-allow-targets", testDNSHost, "-record-type", "A", "-config", dnsProfile(t))...)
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
	profile := writeProfile(t, `{
		"authorized_targets": ["10.0.0.1"],
		"allowed_ports": [80, 443],
		"allowed_capabilities": ["portscan"]
	}`)
	res := runCLI(t, append(validBaseArgs(t), "-cap", "portscan", "-target", "10.0.0.1", "-config", profile)...)
	if res.exitCode != 0 {
		t.Fatalf("portscan DECISION_ALLOW must exit 0, got %d: %s", res.exitCode, res.stderr)
	}
	if !strings.Contains(res.stdout, "decision=DECISION_ALLOW") {
		t.Fatalf("expected DECISION_ALLOW in output, got: %s", res.stdout)
	}
}

func TestDecisionDenyExitsOne(t *testing.T) {
	res := runCLI(t, append(validBaseArgs(t), "-cap", "dns", "-target", testDNSHost, "-exclude-targets", testDNSHost, "-config", dnsProfile(t))...)
	if res.exitCode != 1 {
		t.Fatalf("DECISION_DENY must exit 1, got %d", res.exitCode)
	}
	if !strings.Contains(res.stdout, "decision=DECISION_DENY") {
		t.Fatalf("expected DECISION_DENY in output, got: %s", res.stdout)
	}
}

func TestTargetNotInAllowTargetsDenies(t *testing.T) {
	res := runCLI(t, append(validBaseArgs(t), "-cap", "dns", "-target", "other.example.net", "-allow-targets", testDNSHost, "-config", dnsProfile(t))...)
	if res.exitCode != 1 {
		t.Fatalf("target omitted from -allow-targets must exit 1, got %d", res.exitCode)
	}
	if !strings.Contains(res.stdout, "decision=DECISION_DENY") {
		t.Fatalf("expected DECISION_DENY for unlisted target, got: %s", res.stdout)
	}

	profile := writeProfile(t, `{"allowed_capabilities": ["http"]}`)
	res = runCLI(t, append(validBaseArgs(t), "-cap", "http", "-target", "https://"+testDNSHost, "-config", profile)...)
	if res.exitCode != 1 {
		t.Fatalf("http target with empty authorized_targets must exit 1, got %d", res.exitCode)
	}
	if !strings.Contains(res.stdout, "decision=DECISION_DENY") {
		t.Fatalf("expected DECISION_DENY with empty authorized_targets, got: %s", res.stdout)
	}
}

func TestDecisionDeferExitsTwo(t *testing.T) {
	httpProfile := writeProfile(t, `{"authorized_targets": ["example.com"], "allowed_capabilities": ["http"]}`)
	res := runCLI(t, append(validBaseArgs(t), "-cap", "http", "-target", "https://"+testDNSHost, "-hitl", "http", "-config", httpProfile)...)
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
	res := runCLI(t, "-key-file", path, "-issuer-key-id", testKeyID, "-cap", "dns", "-target", testDNSHost, "-allow-targets", testDNSHost, "-config", dnsProfile(t))
	if res.exitCode != 0 {
		t.Fatalf("raw 32-byte seed key file must be accepted, got exit %d: %s", res.exitCode, res.stderr)
	}
	if !strings.Contains(res.stdout, "decision=DECISION_ALLOW") {
		t.Fatalf("expected DECISION_ALLOW with seed key, got: %s", res.stdout)
	}
}

// Binary key files whose first/last bytes happen to be whitespace-valued
// (space, tab, newline, CR, VT, FF) must load byte-for-byte: exact binary
// lengths are checked before any TrimSpace/text treatment. Deterministic
// counterpart to the random-seed TestRawSeedKeyFileAccepted above, which
// failed in CI when a random seed had a whitespace-valued edge byte.
func TestLoadPrivateKeyWhitespaceEdgeBytes(t *testing.T) {
	write := func(t *testing.T, data []byte) string {
		t.Helper()
		path := filepath.Join(t.TempDir(), "key.bin")
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	for _, tc := range []struct {
		name string
		data []byte
	}{
		{"seed space first", append([]byte{' '}, bytes.Repeat([]byte{0x42}, 31)...)},
		{"seed newline last", append(bytes.Repeat([]byte{0x42}, 31), '\n')},
		{"seed tab first CR last", append(append([]byte{'\t'}, bytes.Repeat([]byte{0x42}, 30)...), '\r')},
		{"seed VT first FF last", append(append([]byte{'\v'}, bytes.Repeat([]byte{0x42}, 30)...), '\f')},
	} {
		t.Run(tc.name, func(t *testing.T) {
			want := ed25519.NewKeyFromSeed(tc.data)
			got, err := loadPrivateKey(write(t, tc.data))
			if err != nil {
				t.Fatalf("loadPrivateKey(%d-byte seed): %v", len(tc.data), err)
			}
			if !bytes.Equal(got, want) {
				t.Fatalf("loaded key differs from seed-derived key")
			}
		})
	}
	// 64-byte raw private key with whitespace-valued edge bytes.
	seed := append([]byte{' '}, bytes.Repeat([]byte{0x24}, 31)...)
	priv := ed25519.NewKeyFromSeed(seed)
	rawPriv := append([]byte(nil), priv...)
	rawPriv[0] = '\n'
	rawPriv[len(rawPriv)-1] = ' '
	got, err := loadPrivateKey(write(t, rawPriv))
	if err != nil {
		t.Fatalf("loadPrivateKey(64-byte raw): %v", err)
	}
	if !bytes.Equal(got, rawPriv) {
		t.Fatal("64-byte raw private key not loaded byte-for-byte")
	}
	// Surrounding-whitespace text form still accepted via trimmed fallback
	// (seed without whitespace-valued edge bytes, which would be ambiguous).
	plainSeed := bytes.Repeat([]byte{0x24}, ed25519.SeedSize)
	got, err = loadPrivateKey(write(t, append(append([]byte{'\n'}, plainSeed...), '\n')))
	if err != nil {
		t.Fatalf("loadPrivateKey(seed with surrounding newlines): %v", err)
	}
	if !bytes.Equal(got, ed25519.NewKeyFromSeed(plainSeed)) {
		t.Fatal("trimmed-fallback seed loaded wrong key")
	}
	// Invalid lengths still rejected.
	for _, n := range []int{0, 31, 33, 63, 65} {
		if _, err := loadPrivateKey(write(t, bytes.Repeat([]byte{0x42}, n))); err == nil {
			t.Fatalf("%d-byte key file accepted, want error", n)
		}
	}
	// HITL raw public key shares the defect and the fix.
	pub := append(append([]byte{' '}, bytes.Repeat([]byte{0x42}, 30)...), '\n')
	gotPub, err := loadHITLPublicKey(write(t, pub))
	if err != nil {
		t.Fatalf("loadHITLPublicKey(whitespace edges): %v", err)
	}
	if !bytes.Equal(gotPub, pub) {
		t.Fatal("HITL public key not loaded byte-for-byte")
	}
}

func TestValidProfileAllows(t *testing.T) {
	profile := writeProfile(t, `{
		"authorized_targets": ["example.com"],
		"allowed_capabilities": ["dns"],
		"ttl_seconds": 600,
		"max_requests_per_sec": 10,
		"issuer_key_id": "`+testKeyID+`",
		"policy_version": "v0.1"
	}`)
	res := runCLI(t, "-key-file", writeTestKey(t), "-cap", "dns", "-target", testDNSHost, "-config", profile)
	if res.exitCode != 0 {
		t.Fatalf("valid profile must produce DECISION_ALLOW (exit 0), got %d: %s", res.exitCode, res.stderr)
	}
	if !strings.Contains(res.stdout, "decision=DECISION_ALLOW") {
		t.Fatalf("expected DECISION_ALLOW in output, got: %s", res.stdout)
	}
	if !strings.Contains(res.stdout, allowLabel) {
		t.Fatalf("expected ALLOW non-execution label in output, got: %s", res.stdout)
	}
}

func TestUnknownJSONKeyFailsClosed(t *testing.T) {
	profile := writeProfile(t, `{"authorized_targets": ["example.com"], "unknown_field": true}`)
	res := runCLI(t, append(validBaseArgs(t), "-cap", "dns", "-target", testDNSHost, "-config", profile)...)
	if res.exitCode == 0 {
		t.Fatalf("unknown JSON key must fail closed, got exit %d", res.exitCode)
	}
	if !strings.Contains(res.stderr, "unknown field") {
		t.Fatalf("expected unknown-field error, got: %s", res.stderr)
	}
}

func TestMalformedJSONFailsClosed(t *testing.T) {
	profile := writeProfile(t, `{"authorized_targets": [`)
	res := runCLI(t, append(validBaseArgs(t), "-cap", "dns", "-target", testDNSHost, "-config", profile)...)
	if res.exitCode == 0 {
		t.Fatalf("malformed JSON must fail closed, got exit %d", res.exitCode)
	}
	if !strings.Contains(res.stderr, "parse config") {
		t.Fatalf("expected parse error, got: %s", res.stderr)
	}
}

func TestTrailingDataInConfigFailsClosed(t *testing.T) {
	profile := writeProfile(t, `{"allowed_capabilities": ["dns"]} {"allowed_capabilities": ["http"]}`)
	res := runCLI(t, append(validBaseArgs(t), "-cap", "dns", "-target", testDNSHost, "-config", profile)...)
	if res.exitCode == 0 {
		t.Fatalf("trailing data after JSON object must fail closed, got exit %d", res.exitCode)
	}
	if !strings.Contains(res.stderr, "trailing data") {
		t.Fatalf("expected trailing-data error, got: %s", res.stderr)
	}
}

func TestMissingConfigFileFailsClosed(t *testing.T) {
	res := runCLI(t, append(validBaseArgs(t), "-cap", "dns", "-target", testDNSHost, "-config", filepath.Join(t.TempDir(), "missing.json"))...)
	if res.exitCode == 0 {
		t.Fatalf("missing config file must fail closed, got exit %d", res.exitCode)
	}
	if !strings.Contains(res.stderr, "read config") {
		t.Fatalf("expected config read error, got: %s", res.stderr)
	}
}

func TestEmptyConfigFileFailsClosed(t *testing.T) {
	profile := writeProfile(t, "")
	res := runCLI(t, append(validBaseArgs(t), "-cap", "dns", "-target", testDNSHost, "-config", profile)...)
	if res.exitCode == 0 {
		t.Fatalf("empty config file must fail closed, got exit %d", res.exitCode)
	}
	if !strings.Contains(res.stderr, "parse config") {
		t.Fatalf("expected parse error for empty config, got: %s", res.stderr)
	}
}

func TestFlagOverridesProfile(t *testing.T) {
	profile := writeProfile(t, `{
		"authorized_targets": ["profile.example.net"],
		"allowed_capabilities": ["dns"],
		"hitl_capabilities": ["dns"],
		"issuer_key_id": "`+testKeyID+`"
	}`)
	base := []string{"-key-file", writeTestKey(t), "-cap", "dns", "-config", profile}

	res := runCLI(t, append(base, "-target", "flag.example.org", "-allow-targets", "flag.example.org", "-hitl", "")...)
	if res.exitCode != 0 {
		t.Fatalf("-allow-targets and -hitl flag overrides should yield ALLOW, got %d: %s", res.exitCode, res.stderr)
	}
	if !strings.Contains(res.stdout, "decision=DECISION_ALLOW") {
		t.Fatalf("expected DECISION_ALLOW after flag overrides, got: %s", res.stdout)
	}

	res = runCLI(t, append(base, "-target", testDNSHost, "-allow-targets", testDNSHost, "-exclude-targets", testDNSHost)...)
	if res.exitCode != 1 {
		t.Fatalf("-exclude-targets flag override must yield DENY, got %d", res.exitCode)
	}
	if !strings.Contains(res.stdout, "decision=DECISION_DENY") {
		t.Fatalf("expected DECISION_DENY after exclude override, got: %s", res.stdout)
	}
}

func TestPortsFlagOverridesProfile(t *testing.T) {
	profile := writeProfile(t, `{
		"authorized_targets": ["10.0.0.1"],
		"allowed_ports": [80],
		"allowed_capabilities": ["portscan"]
	}`)
	base := []string{"-key-file", writeTestKey(t), "-issuer-key-id", testKeyID, "-cap", "portscan", "-target", "10.0.0.1", "-config", profile}

	res := runCLI(t, base...)
	if res.exitCode != 0 {
		t.Fatalf("profile ports [80] should allow portscan, got %d: %s", res.exitCode, res.stderr)
	}

	res = runCLI(t, append(base, "-ports", "443")...)
	if res.exitCode != 0 {
		t.Fatalf("-ports flag override to 443 should yield ALLOW, got %d: %s", res.exitCode, res.stderr)
	}
}

func TestProfileIssuerKeyIDUsedWhenFlagAbsent(t *testing.T) {
	profile := writeProfile(t, `{"allowed_capabilities": ["dns"], "issuer_key_id": "`+testKeyID+`"}`)
	res := runCLI(t, "-key-file", writeTestKey(t), "-cap", "dns", "-target", "unauthorized.example.net", "-config", profile)
	if res.exitCode != 1 {
		t.Fatalf("profile issuer_key_id should be accepted and unauthorized target denied, got %d: %s", res.exitCode, res.stderr)
	}
	if !strings.Contains(res.stdout, "decision=DECISION_DENY") {
		t.Fatalf("expected DECISION_DENY for unauthorized target, got: %s", res.stdout)
	}
}

func TestFailClosedDefaults(t *testing.T) {
	profile := writeProfile(t, `{}`)
	res := runCLI(t, append(validBaseArgs(t), "-cap", "dns", "-target", testDNSHost, "-allow-targets", testDNSHost, "-config", profile)...)
	if res.exitCode != 1 {
		t.Fatalf("empty allowed_capabilities must deny, got exit %d", res.exitCode)
	}
	if !strings.Contains(res.stdout, "decision=DECISION_DENY") {
		t.Fatalf("expected DECISION_DENY for empty allowed_capabilities, got: %s", res.stdout)
	}

	profile = writeProfile(t, `{"allowed_capabilities": [], "authorized_targets": []}`)
	res = runCLI(t, append(validBaseArgs(t), "-cap", "dns", "-target", testDNSHost, "-config", profile)...)
	if res.exitCode != 1 {
		t.Fatalf("explicitly empty capability and target lists must deny, got exit %d", res.exitCode)
	}
	if !strings.Contains(res.stdout, "decision=DECISION_DENY") {
		t.Fatalf("expected DECISION_DENY for explicitly empty lists, got: %s", res.stdout)
	}
}

func TestProfileInvalidValuesRejected(t *testing.T) {
	cases := []struct {
		name    string
		profile string
		wantErr string
	}{
		{"unknown capability in allowed_capabilities", `{"allowed_capabilities": ["rdns"]}`, "unknown capability"},
		{"unknown capability in hitl_capabilities", `{"hitl_capabilities": ["shell"]}`, "unknown capability"},
		{"port zero in allowed_ports", `{"allowed_ports": [0]}`, "out of range"},
		{"port above max in allowed_ports", `{"allowed_ports": [65536]}`, "out of range"},
		{"negative ttl_seconds", `{"ttl_seconds": -1}`, "ttl_seconds"},
		{"zero ttl_seconds", `{"ttl_seconds": 0}`, "ttl_seconds"},
		{"negative max_requests_per_sec", `{"max_requests_per_sec": -5}`, "max_requests_per_sec"},
		{"empty policy_version", `{"policy_version": "  "}`, "policy_version"},
		{"empty entry in authorized_targets", `{"authorized_targets": [" "]}`, "empty entry"},
		{"empty entry in excluded_targets", `{"excluded_targets": [""]}`, "empty entry"},
	}
	for _, tc := range cases {
		profile := writeProfile(t, tc.profile)
		res := runCLI(t, append(validBaseArgs(t), "-cap", "dns", "-target", testDNSHost, "-config", profile)...)
		if res.exitCode == 0 {
			t.Fatalf("invalid profile (%s) must be rejected, got exit %d", tc.name, res.exitCode)
		}
		if !strings.Contains(res.stderr, tc.wantErr) {
			t.Fatalf("expected %q error for %s, got: %s", tc.wantErr, tc.name, res.stderr)
		}
	}
}

func TestProfileDeduplicates(t *testing.T) {
	profile := writeProfile(t, `{
		"authorized_targets": ["example.com", "example.com", "EXAMPLE.COM", "Example.COM"],
		"excluded_targets": ["blocked.example.net", "blocked.example.net"],
		"allowed_ports": [80, 80, 443, 443],
		"allowed_capabilities": ["dns", "dns", "portscan"]
	}`)
	res := runCLI(t, append(validBaseArgs(t), "-cap", "dns", "-target", testDNSHost, "-config", profile)...)
	if res.exitCode != 0 {
		t.Fatalf("duplicated profile entries must deduplicate to a valid scope, got %d: %s", res.exitCode, res.stderr)
	}
	if !strings.Contains(res.stdout, "decision=DECISION_ALLOW") {
		t.Fatalf("expected DECISION_ALLOW with deduplicated profile, got: %s", res.stdout)
	}
}

func TestCleanAllowPassesReverify(t *testing.T) {
	res := runCLI(t, append(validBaseArgs(t), "-cap", "dns", "-target", testDNSHost, "-config", dnsProfile(t), "-reverify")...)
	if res.exitCode != 0 {
		t.Fatalf("clean ALLOW must pass Reverify with exit 0, got %d: %s", res.exitCode, res.stderr)
	}
	if !strings.Contains(res.stdout, "decision=DECISION_ALLOW") {
		t.Fatalf("expected initial DECISION_ALLOW in output, got: %s", res.stdout)
	}
	if !strings.Contains(res.stdout, "pre-dispatch re-verification decision=DECISION_ALLOW") {
		t.Fatalf("expected pre-dispatch re-verification ALLOW in output, got: %s", res.stdout)
	}
}

func TestDeferBlockedAtReverify(t *testing.T) {
	httpProfile := writeProfile(t, `{"authorized_targets": ["example.com"], "allowed_capabilities": ["http"]}`)
	res := runCLI(t, append(validBaseArgs(t), "-cap", "http", "-target", "https://"+testDNSHost, "-hitl", "http", "-config", httpProfile, "-reverify")...)
	if res.exitCode != 2 {
		t.Fatalf("initial DEFER must keep exit 2 even with -reverify, got %d", res.exitCode)
	}
	if !strings.Contains(res.stdout, "decision=DECISION_DEFER") {
		t.Fatalf("expected initial DECISION_DEFER in output, got: %s", res.stdout)
	}
	if !strings.Contains(res.stdout, "pre-dispatch re-verification decision=DECISION_DENY") {
		t.Fatalf("expected Reverify to deny the DEFER prior, got: %s", res.stdout)
	}
	if strings.Contains(res.stdout, "pre-dispatch re-verification decision=DECISION_ALLOW") {
		t.Fatalf("DEFER must never pass pre-dispatch, got: %s", res.stdout)
	}
	if !strings.Contains(res.stdout, deferLabel) {
		t.Fatalf("expected HITL blocked label in output, got: %s", res.stdout)
	}
}

func TestReverifyDenyPriorExitsOne(t *testing.T) {
	res := runCLI(t, append(validBaseArgs(t), "-cap", "dns", "-target", testDNSHost, "-exclude-targets", testDNSHost, "-config", dnsProfile(t), "-reverify")...)
	if res.exitCode != 1 {
		t.Fatalf("initial DENY with -reverify must exit 1, got %d", res.exitCode)
	}
	if !strings.Contains(res.stdout, "pre-dispatch re-verification decision=DECISION_DENY") {
		t.Fatalf("expected Reverify denial of non-ALLOW prior, got: %s", res.stdout)
	}
}

func TestSimulateRevokedDenies(t *testing.T) {
	res := runCLI(t, append(validBaseArgs(t), "-cap", "dns", "-target", testDNSHost, "-config", dnsProfile(t), "-reverify", "-simulate-revoked")...)
	if res.exitCode != 1 {
		t.Fatalf("-simulate-revoked must exit 1, got %d", res.exitCode)
	}
	if !strings.Contains(res.stdout, "pre-dispatch re-verification decision=DECISION_DENY") {
		t.Fatalf("expected pre-dispatch DENY, got: %s", res.stdout)
	}
	if !strings.Contains(res.stdout, "revoked") {
		t.Fatalf("expected revocation reason, got: %s", res.stdout)
	}
}

func TestSimulateUnhealthyDenies(t *testing.T) {
	res := runCLI(t, append(validBaseArgs(t), "-cap", "dns", "-target", testDNSHost, "-config", dnsProfile(t), "-reverify", "-simulate-unhealthy")...)
	if res.exitCode != 1 {
		t.Fatalf("-simulate-unhealthy must exit 1, got %d", res.exitCode)
	}
	if !strings.Contains(res.stdout, "pre-dispatch re-verification decision=DECISION_DENY") {
		t.Fatalf("expected pre-dispatch DENY, got: %s", res.stdout)
	}
	if !strings.Contains(res.stdout, "healthy dispatch state") {
		t.Fatalf("expected unhealthy-system reason, got: %s", res.stdout)
	}
}

func TestSimulateDispatchDelayExpiryDenies(t *testing.T) {
	res := runCLI(t, append(validBaseArgs(t), "-cap", "dns", "-target", testDNSHost, "-ttl-seconds", "1", "-config", dnsProfile(t), "-reverify", "-simulate-dispatch-delay", "2s")...)
	if res.exitCode != 1 {
		t.Fatalf("dispatch delay pushing past expiry must exit 1, got %d", res.exitCode)
	}
	if !strings.Contains(res.stdout, "pre-dispatch re-verification decision=DECISION_DENY") {
		t.Fatalf("expected pre-dispatch DENY, got: %s", res.stdout)
	}
	if !strings.Contains(res.stdout, "expired") {
		t.Fatalf("expected expiry reason, got: %s", res.stdout)
	}
}

func TestSimulateScopeRotatedDenies(t *testing.T) {
	res := runCLI(t, append(validBaseArgs(t), "-cap", "dns", "-target", testDNSHost, "-config", dnsProfile(t), "-reverify", "-simulate-scope-rotated")...)
	if res.exitCode != 1 {
		t.Fatalf("-simulate-scope-rotated must exit 1, got %d", res.exitCode)
	}
	if !strings.Contains(res.stdout, "pre-dispatch re-verification decision=DECISION_DENY") {
		t.Fatalf("expected pre-dispatch DENY, got: %s", res.stdout)
	}
	if !strings.Contains(res.stdout, "rotated") {
		t.Fatalf("expected rotation reason, got: %s", res.stdout)
	}
}

func TestSimulationFlagsRequireReverify(t *testing.T) {
	cases := [][]string{
		{"-simulate-revoked"},
		{"-simulate-unhealthy"},
		{"-simulate-dispatch-delay", "1s"},
		{"-simulate-scope-rotated"},
	}
	for _, sim := range cases {
		args := append([]string{}, sim...)
		args = append(args, append(validBaseArgs(t), "-cap", "dns", "-target", testDNSHost, "-config", dnsProfile(t))...)
		res := runCLI(t, args...)
		if res.exitCode == 0 {
			t.Fatalf("simulation flags %v without -reverify must be rejected, got exit %d", sim, res.exitCode)
		}
		if !strings.Contains(res.stderr, "require -reverify") {
			t.Fatalf("expected require-reverify error for %v, got: %s", sim, res.stderr)
		}
	}
}

func TestNegativeDispatchDelayRejected(t *testing.T) {
	res := runCLI(t, append(validBaseArgs(t), "-cap", "dns", "-target", testDNSHost, "-config", dnsProfile(t), "-reverify", "-simulate-dispatch-delay", "-1s")...)
	if res.exitCode == 0 {
		t.Fatalf("negative -simulate-dispatch-delay must be rejected, got exit %d", res.exitCode)
	}
	if !strings.Contains(res.stderr, "-simulate-dispatch-delay must be >= 0") {
		t.Fatalf("expected negative-delay error, got: %s", res.stderr)
	}
}

const (
	accIntentID    = "intent-fixed-001"
	accScopeID     = "scope-fixed-001"
	accExecutionID = "exec-fixed-001"
	accApproverID  = "acc-approver-001"
)

func httpHITLProfile(t *testing.T) string {
	t.Helper()
	return writeProfile(t, `{"authorized_targets": ["example.com"], "allowed_capabilities": ["http"], "hitl_capabilities": ["http"]}`)
}

func writeACCPubKey(t *testing.T, pub ed25519.PublicKey) string {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatalf("marshal ACC public key: %v", err)
	}
	path := filepath.Join(t.TempDir(), "acc-approver.pem")
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	if err := os.WriteFile(path, pemBytes, 0o600); err != nil {
		t.Fatalf("write ACC public key: %v", err)
	}
	return path
}

func signedApproval(t *testing.T, priv ed25519.PrivateKey, mutate func(*hitlApproval)) *hitlApproval {
	t.Helper()
	approval := &hitlApproval{
		ApprovalID:    "approval-001",
		IntentID:      accIntentID,
		ScopeID:       accScopeID,
		Capability:    "http",
		ExecutionID:   accExecutionID,
		ApproverKeyID: accApproverID,
		Approved:      true,
		ExpiresAtUnix: time.Now().Add(time.Hour).Unix(),
	}
	if mutate != nil {
		mutate(approval)
	}
	if err := signHITLApproval(priv, approval); err != nil {
		t.Fatalf("sign approval: %v", err)
	}
	return approval
}

func approvalFile(t *testing.T, approval *hitlApproval) string {
	t.Helper()
	data, err := json.Marshal(approval)
	if err != nil {
		t.Fatalf("marshal approval: %v", err)
	}
	path := filepath.Join(t.TempDir(), "approval.json")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("write approval: %v", err)
	}
	return path
}

func accBaseArgs(t *testing.T) []string {
	t.Helper()
	return append(validBaseArgs(t),
		"-cap", "http", "-target", "https://"+testDNSHost, "-config", httpHITLProfile(t),
		"-intent-id", accIntentID, "-scope-id", accScopeID, "-execution-id", accExecutionID)
}

func TestDeferWithoutApprovalExitsTwo(t *testing.T) {
	res := runCLI(t, accBaseArgs(t)...)
	if res.exitCode != 2 {
		t.Fatalf("DEFER without -hitl-approval must stay exit 2, got %d", res.exitCode)
	}
	if !strings.Contains(res.stdout, "decision=DECISION_DEFER") {
		t.Fatalf("expected DECISION_DEFER, got: %s", res.stdout)
	}
	if strings.Contains(res.stdout, "HITL approval verified") {
		t.Fatalf("no approval should be verified, got: %s", res.stdout)
	}
}

func TestDeferWithValidApprovalExitsZero(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate ACC key: %v", err)
	}
	args := append(accBaseArgs(t),
		"-hitl-approval", approvalFile(t, signedApproval(t, priv, nil)),
		"-hitl-pubkey-file", writeACCPubKey(t, priv.Public().(ed25519.PublicKey)))

	res := runCLI(t, args...)
	if res.exitCode != 0 {
		t.Fatalf("valid ARES-ACC approval must satisfy HITL (exit 0), got %d: %s", res.exitCode, res.stderr)
	}
	if !strings.Contains(res.stdout, "HITL approval verified") {
		t.Fatalf("expected approval verification line, got: %s", res.stdout)
	}
	if !strings.Contains(res.stdout, "post-approval decision=DECISION_ALLOW") {
		t.Fatalf("expected post-approval ALLOW, got: %s", res.stdout)
	}

	res = runCLI(t, append(args, "-reverify")...)
	if res.exitCode != 0 {
		t.Fatalf("approved DEFER must pass Reverify (exit 0), got %d: %s", res.exitCode, res.stderr)
	}
	if !strings.Contains(res.stdout, "pre-dispatch re-verification decision=DECISION_ALLOW") {
		t.Fatalf("expected re-verification ALLOW, got: %s", res.stdout)
	}
}

func TestApprovedDeferStillBlockedBySimulations(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate ACC key: %v", err)
	}
	base := append(accBaseArgs(t),
		"-hitl-approval", approvalFile(t, signedApproval(t, priv, nil)),
		"-hitl-pubkey-file", writeACCPubKey(t, priv.Public().(ed25519.PublicKey)),
		"-reverify")

	res := runCLI(t, append(append([]string{}, base...), "-simulate-revoked")...)
	if res.exitCode != 1 {
		t.Fatalf("approved DEFER with -simulate-revoked must exit 1, got %d", res.exitCode)
	}
	if !strings.Contains(res.stdout, "revoked") {
		t.Fatalf("expected revocation reason, got: %s", res.stdout)
	}

	res = runCLI(t, append(append([]string{}, base...), "-simulate-unhealthy")...)
	if res.exitCode != 1 {
		t.Fatalf("approved DEFER with -simulate-unhealthy must exit 1, got %d", res.exitCode)
	}
	if !strings.Contains(res.stdout, "healthy dispatch state") {
		t.Fatalf("expected unhealthy reason, got: %s", res.stdout)
	}
}

func TestTamperedApprovalSignatureExitsOne(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate ACC key: %v", err)
	}
	approval := signedApproval(t, priv, nil)
	approval.Signature[1] ^= 0xFF
	res := runCLI(t, append(accBaseArgs(t),
		"-hitl-approval", approvalFile(t, approval),
		"-hitl-pubkey-file", writeACCPubKey(t, priv.Public().(ed25519.PublicKey)))...)
	if res.exitCode != 1 {
		t.Fatalf("tampered approval signature must exit 1, got %d", res.exitCode)
	}
	if !strings.Contains(res.stderr, "signature verification failed") {
		t.Fatalf("expected signature failure, got: %s", res.stderr)
	}
}

func TestWrongApproverKeyExitsOne(t *testing.T) {
	_, signerPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate signer key: %v", err)
	}
	_, otherPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate other key: %v", err)
	}
	res := runCLI(t, append(accBaseArgs(t),
		"-hitl-approval", approvalFile(t, signedApproval(t, signerPriv, nil)),
		"-hitl-pubkey-file", writeACCPubKey(t, otherPriv.Public().(ed25519.PublicKey)))...)
	if res.exitCode != 1 {
		t.Fatalf("approval signed by an unknown key must exit 1, got %d", res.exitCode)
	}
	if !strings.Contains(res.stderr, "signature verification failed") {
		t.Fatalf("expected signature failure, got: %s", res.stderr)
	}
}

func TestExpiredApprovalExitsOne(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate ACC key: %v", err)
	}
	approval := signedApproval(t, priv, func(a *hitlApproval) {
		a.ExpiresAtUnix = time.Now().Add(-time.Minute).Unix()
	})
	res := runCLI(t, append(accBaseArgs(t),
		"-hitl-approval", approvalFile(t, approval),
		"-hitl-pubkey-file", writeACCPubKey(t, priv.Public().(ed25519.PublicKey)))...)
	if res.exitCode != 1 {
		t.Fatalf("expired approval must exit 1, got %d", res.exitCode)
	}
	if !strings.Contains(res.stderr, "expired") {
		t.Fatalf("expected expiry error, got: %s", res.stderr)
	}
}

func TestUnapprovedApprovalExitsOne(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate ACC key: %v", err)
	}
	approval := signedApproval(t, priv, func(a *hitlApproval) {
		a.Approved = false
	})
	res := runCLI(t, append(accBaseArgs(t),
		"-hitl-approval", approvalFile(t, approval),
		"-hitl-pubkey-file", writeACCPubKey(t, priv.Public().(ed25519.PublicKey)))...)
	if res.exitCode != 1 {
		t.Fatalf("approved=false must exit 1, got %d", res.exitCode)
	}
	if !strings.Contains(res.stderr, "not approved") {
		t.Fatalf("expected not-approved error, got: %s", res.stderr)
	}
}

func TestMismatchedApprovalBindingExitsOne(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate ACC key: %v", err)
	}
	pubPath := writeACCPubKey(t, priv.Public().(ed25519.PublicKey))
	cases := []struct {
		name   string
		mutate func(*hitlApproval)
	}{
		{"wrong intent_id", func(a *hitlApproval) { a.IntentID = "intent-other" }},
		{"wrong scope_id", func(a *hitlApproval) { a.ScopeID = "scope-other" }},
		{"wrong capability", func(a *hitlApproval) { a.Capability = "dns" }},
		{"wrong execution_id", func(a *hitlApproval) { a.ExecutionID = "exec-other" }},
		{"unknown capability", func(a *hitlApproval) { a.Capability = "shell" }},
	}
	for _, tc := range cases {
		res := runCLI(t, append(accBaseArgs(t),
			"-hitl-approval", approvalFile(t, signedApproval(t, priv, tc.mutate)),
			"-hitl-pubkey-file", pubPath)...)
		if res.exitCode != 1 {
			t.Fatalf("mismatched approval (%s) must exit 1, got %d", tc.name, res.exitCode)
		}
		if !strings.Contains(res.stderr, "HITL approval verification failed") {
			t.Fatalf("expected verification failure for %s, got: %s", tc.name, res.stderr)
		}
	}
}

func TestMalformedApprovalJSONFailsClosed(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate ACC key: %v", err)
	}
	pubPath := writeACCPubKey(t, priv.Public().(ed25519.PublicKey))
	cases := []struct {
		name    string
		content string
		wantErr string
	}{
		{"malformed JSON", `{"approval_id": `, "parse HITL approval"},
		{"unknown field", `{"approval_id": "a", "unknown_field": 1}`, "unknown field"},
		{"trailing data", `{"approval_id": "a"} {"approval_id": "b"}`, "trailing data"},
	}
	for _, tc := range cases {
		path := filepath.Join(t.TempDir(), "approval.json")
		if err := os.WriteFile(path, []byte(tc.content), 0o600); err != nil {
			t.Fatalf("write approval: %v", err)
		}
		res := runCLI(t, append(accBaseArgs(t), "-hitl-approval", path, "-hitl-pubkey-file", pubPath)...)
		if res.exitCode != 1 {
			t.Fatalf("malformed approval (%s) must exit 1, got %d", tc.name, res.exitCode)
		}
		if !strings.Contains(res.stderr, tc.wantErr) {
			t.Fatalf("expected %q error for %s, got: %s", tc.wantErr, tc.name, res.stderr)
		}
	}
}

func TestApprovalWithoutPubkeyFailsClosed(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate ACC key: %v", err)
	}
	res := runCLI(t, append(accBaseArgs(t), "-hitl-approval", approvalFile(t, signedApproval(t, priv, nil)))...)
	if res.exitCode == 0 {
		t.Fatalf("-hitl-approval without -hitl-pubkey-file must fail closed, got exit %d", res.exitCode)
	}
	if !strings.Contains(res.stderr, "requires -hitl-pubkey-file") {
		t.Fatalf("expected missing-pubkey error, got: %s", res.stderr)
	}
}

func TestDevHitlEphemeralApprovalSatisfiesHITL(t *testing.T) {
	res := runCLI(t, append(accBaseArgs(t), "-dev-hitl-ephemeral-key", "-reverify")...)
	if res.exitCode != 0 {
		t.Fatalf("dev ephemeral ACC approval must satisfy HITL (exit 0), got %d: %s", res.exitCode, res.stderr)
	}
	if !strings.Contains(res.stderr, "not for production") {
		t.Fatalf("expected non-production warning on stderr, got: %s", res.stderr)
	}
	if !strings.Contains(res.stdout, "pre-dispatch re-verification decision=DECISION_ALLOW") {
		t.Fatalf("expected re-verification ALLOW, got: %s", res.stdout)
	}
}

func TestDevHitlEphemeralCombinationsRejected(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate ACC key: %v", err)
	}
	res := runCLI(t, append(accBaseArgs(t),
		"-dev-hitl-ephemeral-key", "-hitl-pubkey-file", writeACCPubKey(t, priv.Public().(ed25519.PublicKey)))...)
	if res.exitCode == 0 {
		t.Fatalf("-dev-hitl-ephemeral-key with -hitl-pubkey-file must be rejected, got exit %d", res.exitCode)
	}
	if !strings.Contains(res.stderr, "mutually exclusive") {
		t.Fatalf("expected mutual-exclusion error, got: %s", res.stderr)
	}

	res = runCLI(t, append(accBaseArgs(t),
		"-dev-hitl-ephemeral-key", "-hitl-approval", approvalFile(t, signedApproval(t, priv, nil)))...)
	if res.exitCode == 0 {
		t.Fatalf("-dev-hitl-ephemeral-key with -hitl-approval must be rejected, got exit %d", res.exitCode)
	}
	if !strings.Contains(res.stderr, "must not be combined") {
		t.Fatalf("expected combination error, got: %s", res.stderr)
	}
}

// F8: a non-default URL port must never be silently signed scope-wide.
func TestHTTPNonDefaultPortRequiresExplicitPorts(t *testing.T) {
	profile := writeProfile(t, `{
		"authorized_targets": ["example.com", "other.example.com"],
		"allowed_capabilities": ["http"]
	}`)
	// Non-default port without -ports: rejected with actionable error,
	// even though the profile has multiple targets it would widen to.
	res := runCLI(t, append(validBaseArgs(t), "-cap", "http", "-target", "https://example.com:2375/version", "-config", profile)...)
	if res.exitCode == 0 {
		t.Fatalf("non-default URL port without -ports must be rejected, stdout=%s", res.stdout)
	}
	if !strings.Contains(res.stderr, "-ports 2375") {
		t.Fatalf("error must tell operator to pass -ports 2375, got: %s", res.stderr)
	}
	if strings.Contains(res.stdout, "signing scope") {
		t.Fatal("nothing may be signed when the port is not explicitly authorized")
	}
	// Explicit -ports authorizes it, and the effective signed scope
	// (targets + scope-global ports) is disclosed in output.
	res = runCLI(t, append(validBaseArgs(t), "-cap", "http", "-target", "https://example.com:2375/version", "-ports", "2375", "-config", profile)...)
	if res.exitCode != 0 {
		t.Fatalf("explicit -ports must allow, exit=%d stderr=%s", res.exitCode, res.stderr)
	}
	if !strings.Contains(res.stdout, "signing scope:") || !strings.Contains(res.stdout, "allowed_ports=[2375]") ||
		!strings.Contains(res.stdout, "other.example.com") {
		t.Fatalf("effective signed scope must be disclosed, got: %s", res.stdout)
	}
	// Default port (implicit or explicit) needs no -ports and is disclosed.
	for _, target := range []string{"https://example.com/version", "https://example.com:443/version", "http://example.com/version"} {
		res = runCLI(t, append(validBaseArgs(t), "-cap", "http", "-target", target, "-config", profile)...)
		if res.exitCode != 0 {
			t.Fatalf("default-port target %q must allow, exit=%d stderr=%s", target, res.exitCode, res.stderr)
		}
		if !strings.Contains(res.stdout, "signing scope:") {
			t.Fatalf("signed scope must be disclosed for %q, got: %s", target, res.stdout)
		}
	}
	// Out-of-range URL port is rejected, never signed.
	res = runCLI(t, append(validBaseArgs(t), "-cap", "http", "-target", "https://example.com:99999/version", "-config", profile)...)
	if res.exitCode == 0 || !strings.Contains(res.stderr, "invalid port") {
		t.Fatalf("out-of-range URL port must be rejected, exit=%d stderr=%s", res.exitCode, res.stderr)
	}
}
