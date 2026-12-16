package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// refCanonical is an independent reimplementation of the frozen ares-cli
// canonical format (domain + u32-length-prefixed strings + approved byte +
// u64 expires), written from the spec rather than the ares-cli source.
func refCanonical(a *hitlApproval) []byte {
	var buf bytes.Buffer
	buf.WriteString("ares-acc:hitl-approval:v1:")
	for _, s := range []string{a.ApprovalID, a.IntentID, a.ScopeID, a.Capability, a.ExecutionID, a.ApproverKeyID} {
		var l [4]byte
		binary.BigEndian.PutUint32(l[:], uint32(len(s)))
		buf.Write(l[:])
		buf.WriteString(s)
	}
	if a.Approved {
		buf.WriteByte(1)
	} else {
		buf.WriteByte(0)
	}
	var e [8]byte
	binary.BigEndian.PutUint64(e[:], uint64(a.ExpiresAtUnix))
	buf.Write(e[:])
	return buf.Bytes()
}

func generateTestKeypair(t *testing.T) (ed25519.PrivateKey, ed25519.PublicKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	return priv, pub
}

func writeKeyFiles(t *testing.T, priv ed25519.PrivateKey, pub ed25519.PublicKey) (privPath, pubPath string) {
	t.Helper()
	privDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	privPath = tempPath(t, "approver.pem")
	if err := os.WriteFile(privPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	pubDER, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	pubPath = tempPath(t, "approver.pub")
	if err := os.WriteFile(pubPath, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER}), 0o644); err != nil {
		t.Fatal(err)
	}
	return privPath, pubPath
}

func baseApproveArgs(privPath, outPath string) []string {
	return []string{
		"-key-file", privPath,
		"-approver-key-id", "acc-approver-1",
		"-approval-id", "appr-001",
		"-intent-id", "intent-run-1",
		"-scope-id", "scope-run-1",
		"-cap", "dns",
		"-execution-id", "exec-run-1",
		"-ttl-seconds", "600",
		"-out", outPath,
	}
}

func TestApproveArtifactVerifiesAgainstReferenceFormat(t *testing.T) {
	priv, pub := generateTestKeypair(t)
	privPath, _ := writeKeyFiles(t, priv, pub)
	outPath := tempPath(t, "appr.json")

	before := time.Now().UTC().Unix()
	if err := runApprove(baseApproveArgs(privPath, outPath), os.Stderr); err != nil {
		t.Fatalf("runApprove: %v", err)
	}

	data, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("read artifact: %v", err)
	}
	artifact := &hitlApproval{}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(artifact); err != nil {
		t.Fatalf("strict decode: %v", err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		t.Fatal("artifact must not contain trailing data")
	}

	if fi, err := os.Stat(outPath); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("artifact perm = %v, want 0600", fi.Mode().Perm())
	}
	if artifact.Capability != "dns" || !artifact.Approved {
		t.Fatalf("unexpected artifact %+v", artifact)
	}
	if artifact.ExpiresAtUnix <= before {
		t.Fatalf("expires_at_unix %d must be in the future (now was %d)", artifact.ExpiresAtUnix, before)
	}
	if !ed25519.Verify(pub, refCanonical(artifact), artifact.Signature) {
		t.Fatal("signature must verify against the independent reference canonicalization")
	}
	canonical, err := canonicalHITLApprovalBytes(artifact)
	if err != nil {
		t.Fatalf("canonicalHITLApprovalBytes: %v", err)
	}
	if !bytes.Equal(canonical, refCanonical(artifact)) {
		t.Fatal("local canonicalization must equal the reference")
	}
}

func TestApproveApprovedFalseArtifact(t *testing.T) {
	priv, pub := generateTestKeypair(t)
	privPath, _ := writeKeyFiles(t, priv, pub)
	outPath := tempPath(t, "appr.json")
	args := append(baseApproveArgs(privPath, outPath), "-approved=false")
	if err := runApprove(args, os.Stderr); err != nil {
		t.Fatalf("runApprove: %v", err)
	}
	data, _ := os.ReadFile(outPath)
	artifact := &hitlApproval{}
	if err := json.Unmarshal(data, artifact); err != nil {
		t.Fatal(err)
	}
	if artifact.Approved {
		t.Fatal("-approved=false must produce approved:false")
	}
	if !ed25519.Verify(pub, refCanonical(artifact), artifact.Signature) {
		t.Fatal("approved:false signature must verify (the artifact is well-formed; ares-cli rejects it on policy)")
	}
}

func TestApproveFailClosed(t *testing.T) {
	priv, pub := generateTestKeypair(t)
	privPath, _ := writeKeyFiles(t, priv, pub)
	outPath := tempPath(t, "appr.json")

	cases := []struct {
		name string
		args []string
	}{
		{"empty approval-id", replace(baseApproveArgs(privPath, outPath), "-approval-id", "  ")},
		{"empty execution-id", replace(baseApproveArgs(privPath, outPath), "-execution-id", "")},
		{"unknown cap", replace(baseApproveArgs(privPath, outPath), "-cap", "ssh")},
		{"zero ttl", replace(baseApproveArgs(privPath, outPath), "-ttl-seconds", "0")},
		{"negative ttl", replace(baseApproveArgs(privPath, outPath), "-ttl-seconds", "-5")},
		{"missing key file", replace(baseApproveArgs(privPath, outPath), "-key-file", filepath.Join(t.TempDir(), "missing.pem"))},
		{"missing out", replace(baseApproveArgs(privPath, ""), "-out", "")},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := runApprove(tc.args, os.Stderr); err == nil {
				t.Fatalf("expected failure for %s", tc.name)
			}
		})
	}
}

func TestApproveNoClobber(t *testing.T) {
	priv, pub := generateTestKeypair(t)
	privPath, _ := writeKeyFiles(t, priv, pub)
	outPath := tempPath(t, "appr.json")
	if err := runApprove(baseApproveArgs(privPath, outPath), os.Stderr); err != nil {
		t.Fatalf("first approve: %v", err)
	}
	before, _ := os.ReadFile(outPath)
	if err := runApprove(baseApproveArgs(privPath, outPath), os.Stderr); err == nil {
		t.Fatal("second approve must refuse to overwrite")
	}
	after, _ := os.ReadFile(outPath)
	if string(before) != string(after) {
		t.Fatal("no-clobber must leave the artifact byte-identical")
	}
}

func TestRunUnknownSubcommand(t *testing.T) {
	if code := run([]string{"nope"}, os.Stdout, os.Stderr); code != exitFail {
		t.Fatalf("unknown subcommand must exit %d, got %d", exitFail, code)
	}
	if code := run([]string{}, os.Stdout, os.Stderr); code != exitFail {
		t.Fatal("no subcommand must fail")
	}
	if code := run([]string{"help"}, os.Stdout, os.Stderr); code != exitOK {
		t.Fatal("help must succeed")
	}
	if strings.TrimSpace(usage) == "" {
		t.Fatal("usage must not be empty")
	}
}

func replace(args []string, flag, value string) []string {
	out := make([]string, 0, len(args)+2)
	for i := 0; i < len(args); i++ {
		if args[i] == flag {
			if value == "" {
				continue
			}
			out = append(out, flag, value)
			continue
		}
		out = append(out, args[i])
	}
	return out
}
