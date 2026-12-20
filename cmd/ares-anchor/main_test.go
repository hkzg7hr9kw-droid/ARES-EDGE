package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"ares/anchor"
	"ares/evidence"
	edgev1 "ares/proto/ares/edge/v1"
)

const testExportSha = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

func writeAnchorKeyPair(t *testing.T, dir string) (privPath, pubPath string) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	privDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	pubDER, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	privPath = filepath.Join(dir, "anchor.pem")
	pubPath = filepath.Join(dir, "anchor.pub")
	if err := os.WriteFile(privPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pubPath, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER}), 0o644); err != nil {
		t.Fatal(err)
	}
	return privPath, pubPath
}

func writeEvidenceLog(t *testing.T, path string, n int) {
	t.Helper()
	var lines []string
	previous := evidence.GenesisPreviousRecordHash
	for i := 0; i < n; i++ {
		rec := &edgev1.EvidenceRecord{
			RecordId:           fmt.Sprintf("rec-%d", i+1),
			RecordedAtUnix:     int64(1700000000 + i),
			ContentSha256:      evidence.HashContent([]byte(fmt.Sprintf("artifact-%d", i+1))),
			ScopeId:            "chain-1",
			Capability:         edgev1.Capability_CAP_RECON_DNS,
			PreviousRecordHash: previous,
		}
		hash, err := evidence.HashRecord(rec)
		if err != nil {
			t.Fatal(err)
		}
		rec.RecordHash = hash
		raw, err := json.Marshal(rec)
		if err != nil {
			t.Fatal(err)
		}
		lines = append(lines, string(raw))
		previous = hash
	}
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
}

func writeKillAuditLog(t *testing.T, path string, n int) {
	t.Helper()
	writeKillAuditLogTarget(t, path, n, "edge")
}

// writeKillAuditLogTarget writes a valid n-entry kill-audit log whose
// content digests/hashes are derived from targetLabel, so two logs of the
// same height with different labels diverge (fork fixture).
func writeKillAuditLogTarget(t *testing.T, path string, n int, targetLabel string) {
	t.Helper()
	var lines []string
	previous := killAuditGenesis
	for i := 0; i < n; i++ {
		content := fmt.Sprintf(`{"event":"operator_emergency_kill","target":"%s-%d"}`, targetLabel, i+1)
		sum := sha256.Sum256([]byte(content))
		entry := killAuditEntry{
			RecordID:          fmt.Sprintf("kill-%d", i+1),
			RecordedAtUnix:    int64(1700000000 + i),
			ScopeID:           "operator-kill",
			Content:           content,
			ContentSha256:     hex.EncodeToString(sum[:]),
			PreviousEntryHash: previous,
		}
		hash, err := killAuditEntryHash(killAuditHashInput{
			RecordID:          entry.RecordID,
			RecordedAtUnix:    entry.RecordedAtUnix,
			ScopeID:           entry.ScopeID,
			Content:           entry.Content,
			ContentSha256:     entry.ContentSha256,
			PreviousEntryHash: entry.PreviousEntryHash,
		})
		if err != nil {
			t.Fatal(err)
		}
		entry.EntryHash = hash
		raw, err := json.Marshal(entry)
		if err != nil {
			t.Fatal(err)
		}
		lines = append(lines, string(raw))
		previous = hash
	}
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
}

func expectExit(t *testing.T, name string, got int, want int) {
	t.Helper()
	if got != want {
		t.Fatalf("%s exit = %d, want %d", name, got, want)
	}
}

func pushArgs(dir, chainType, chainFile string, extra ...string) []string {
	args := []string{
		"-push",
		"-chain-type", chainType,
		"-chain-file", chainFile,
		"-chain-id", "chain-1",
		"-export-sha256", testExportSha,
		"-sink", "file",
		"-sink-root", filepath.Join(dir, "witness"),
		"-key-file", filepath.Join(dir, "anchor.pem"),
		"-key-id", "anchor-op-1",
		"-out", filepath.Join(dir, "bundle.json"),
	}
	return append(args, extra...)
}

func setOut(args []string, out string) []string {
	for i := 0; i < len(args)-1; i++ {
		if args[i] == "-out" {
			args[i+1] = out
			return args
		}
	}
	panic("-out flag not found in args")
}

func verifyArgs(dir, chainType, chainFile string, extra ...string) []string {
	args := []string{
		"-verify",
		"-chain-type", chainType,
		"-chain-file", chainFile,
		"-chain-id", "chain-1",
		"-export-sha256", testExportSha,
		"-sink", "file",
		"-sink-root", filepath.Join(dir, "witness"),
		"-pubkey-file", filepath.Join(dir, "anchor.pub"),
		"-bundle", filepath.Join(dir, "bundle.json"),
	}
	return append(args, extra...)
}

func TestPushAndVerifyFileSinkEvidence(t *testing.T) {
	dir := t.TempDir()
	writeAnchorKeyPair(t, dir)
	chainFile := filepath.Join(dir, "evidence.log")
	writeEvidenceLog(t, chainFile, 3)

	if code := run(pushArgs(dir, "evidence", chainFile), os.Stdout, os.Stderr); code != exitOK {
		t.Fatalf("push evidence exit = %d, want 0", code)
	}
	if _, err := os.Stat(filepath.Join(dir, "bundle.json")); err != nil {
		t.Fatalf("bundle must exist after push: %v", err)
	}
	if code := run(verifyArgs(dir, "evidence", chainFile), os.Stdout, os.Stderr); code != exitOK {
		t.Fatalf("verify evidence exit = %d, want 0", code)
	}

	if _, err := os.Stat(filepath.Join(dir, "witness")); err != nil {
		t.Fatalf("file sink root must exist after push: %v", err)
	}
}

func TestPushAndVerifyFileSinkKill(t *testing.T) {
	dir := t.TempDir()
	writeAnchorKeyPair(t, dir)
	chainFile := filepath.Join(dir, "kill-audit.log")
	writeKillAuditLog(t, chainFile, 2)

	if code := run(pushArgs(dir, "kill", chainFile), os.Stdout, os.Stderr); code != exitOK {
		t.Fatalf("push kill exit = %d, want 0", code)
	}
	if code := run(verifyArgs(dir, "kill", chainFile), os.Stdout, os.Stderr); code != exitOK {
		t.Fatalf("verify kill exit = %d, want 0", code)
	}
}

func TestVerifyFailsOnTamperedAndTruncatedChain(t *testing.T) {
	dir := t.TempDir()
	writeAnchorKeyPair(t, dir)
	chainFile := filepath.Join(dir, "evidence.log")
	writeEvidenceLog(t, chainFile, 3)
	if code := run(pushArgs(dir, "evidence", chainFile), os.Stdout, os.Stderr); code != exitOK {
		t.Fatalf("push exit = %d, want 0", code)
	}

	tampered, err := os.ReadFile(chainFile)
	if err != nil {
		t.Fatal(err)
	}
	tampered = []byte(strings.Replace(string(tampered), `"content_sha256":"`+evidence.HashContent([]byte("artifact-2"))+`"`, `"content_sha256":"`+strings.Repeat("0", 64)+`"`, 1))
	if string(tampered) == mustRead(t, chainFile) {
		t.Fatal("tamper must change the file")
	}
	if err := os.WriteFile(chainFile, tampered, 0o600); err != nil {
		t.Fatal(err)
	}
	expectExit(t, "verify tampered evidence chain", run(verifyArgs(dir, "evidence", chainFile), os.Stdout, os.Stderr), exitFail)

	writeEvidenceLog(t, chainFile, 3)
	truncated := mustRead(t, chainFile)
	truncated = truncated[:strings.LastIndex(strings.TrimSpace(truncated), "\n")+1]
	if err := os.WriteFile(chainFile, []byte(truncated), 0o600); err != nil {
		t.Fatal(err)
	}
	expectExit(t, "verify truncated evidence chain", run(verifyArgs(dir, "evidence", chainFile), os.Stdout, os.Stderr), exitFail)

	writeEvidenceLog(t, chainFile, 3)
	if code := run(verifyArgs(dir, "evidence", chainFile), os.Stdout, os.Stderr); code != exitOK {
		t.Fatalf("verify restored chain exit = %d, want 0", code)
	}

	killFile := filepath.Join(dir, "kill-audit.log")
	writeKillAuditLog(t, killFile, 2)
	killPush := setOut(pushArgs(dir, "kill", killFile), filepath.Join(dir, "bundle-kill.json"))
	if code := run(killPush, os.Stdout, os.Stderr); code != exitOK {
		t.Fatalf("push kill exit = %d, want 0", code)
	}

	writeKillAuditLog(t, killFile, 1)
	setBundle := func(args []string, bundle string) []string {
		for i := 0; i < len(args)-1; i++ {
			if args[i] == "-bundle" {
				args[i+1] = bundle
				return args
			}
		}
		panic("-bundle flag not found in args")
	}
	killVerify := setBundle(verifyArgs(dir, "kill", killFile), filepath.Join(dir, "bundle-kill.json"))
	var errBuf strings.Builder
	if code := run(killVerify, os.Stdout, &errBuf); code != exitFail {
		t.Fatalf("verify shrunken kill chain exit = %d, want 1", code)
	}
	if !strings.Contains(errBuf.String(), "rollback detected") {
		t.Fatalf("shrunken kill chain must hit ErrRollbackDetected, stderr: %s", errBuf.String())
	}
	if !strings.Contains(errBuf.String(), "checkpoint height 2 exceeds live kill audit height 1") {
		t.Fatalf("kill rollback must compare kill bundle against kill chain, stderr: %s", errBuf.String())
	}

	writeKillAuditLogTarget(t, killFile, 2, "forked")
	errBuf.Reset()
	if code := run(killVerify, os.Stdout, &errBuf); code != exitFail {
		t.Fatalf("verify forked kill chain exit = %d, want 1", code)
	}
	if !strings.Contains(errBuf.String(), "fork detected") {
		t.Fatalf("divergent same-height kill chain must hit ErrForkDetected, stderr: %s", errBuf.String())
	}

	writeKillAuditLog(t, killFile, 2)
	if code := run(killVerify, os.Stdout, os.Stderr); code != exitOK {
		t.Fatalf("verify restored kill chain exit = %d, want 0", code)
	}
}

func TestPushFailsClosedOnSinkError(t *testing.T) {
	dir := t.TempDir()
	writeAnchorKeyPair(t, dir)
	chainFile := filepath.Join(dir, "evidence.log")
	writeEvidenceLog(t, chainFile, 2)

	t.Run("s3worm default adapter fails closed", func(t *testing.T) {
		out := filepath.Join(dir, "bundle-no-adapter.json")
		args := setOut(pushArgs(dir, "evidence", chainFile,
			"-sink", "s3worm", "-sink-bucket", "worm-bucket", "-retention", "24h"), out)
		expectExit(t, "push with unconfigured s3worm adapter", run(args, os.Stdout, os.Stderr), exitFail)
		if _, err := os.Stat(out); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("no bundle may be written on sink refusal, got %v", err)
		}
	})

	t.Run("put error", func(t *testing.T) {
		newObjectLockClient = func(cfg *anchorConfig) (anchor.ObjectLockClient, error) {
			return &failingWormClient{}, nil
		}
		t.Cleanup(func() { newObjectLockClient = defaultObjectLockClient })
		out := filepath.Join(dir, "bundle-put-error.json")
		args := pushArgs(dir, "evidence", chainFile,
			"-sink", "s3worm", "-sink-bucket", "worm-bucket", "-retention", "24h")
		args = setOut(args, out)
		expectExit(t, "push with failing sink", run(args, os.Stdout, os.Stderr), exitFail)
		if _, err := os.Stat(out); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("no bundle may be written on sink refusal, got %v", err)
		}
	})
}

func TestPushAndVerifyS3WormWithInjectedClient(t *testing.T) {
	dir := t.TempDir()
	writeAnchorKeyPair(t, dir)
	chainFile := filepath.Join(dir, "evidence.log")
	writeEvidenceLog(t, chainFile, 2)

	fake := newFakeWormForAnchor()
	newObjectLockClient = func(cfg *anchorConfig) (anchor.ObjectLockClient, error) {
		return fake, nil
	}
	t.Cleanup(func() { newObjectLockClient = defaultObjectLockClient })

	out := filepath.Join(dir, "bundle-s3.json")
	args := pushArgs(dir, "evidence", chainFile,
		"-sink", "s3worm", "-sink-bucket", "worm-bucket", "-retention", "24h")
	args = setOut(args, out)
	if code := run(args, os.Stdout, os.Stderr); code != exitOK {
		t.Fatalf("push s3worm exit = %d, want 0", code)
	}
	vArgs := verifyArgs(dir, "evidence", chainFile,
		"-sink", "s3worm", "-sink-bucket", "worm-bucket", "-bundle", out)
	if code := run(vArgs, os.Stdout, os.Stderr); code != exitOK {
		t.Fatalf("verify s3worm exit = %d, want 0", code)
	}
}

func TestBadFlagsExitNonZero(t *testing.T) {
	dir := t.TempDir()
	writeAnchorKeyPair(t, dir)
	chainFile := filepath.Join(dir, "evidence.log")
	writeEvidenceLog(t, chainFile, 2)

	cases := []struct {
		name string
		args []string
	}{
		{"neither push nor verify", []string{"-chain-type", "evidence", "-chain-file", chainFile}},
		{"both push and verify", append(pushArgs(dir, "evidence", chainFile), "-verify", "-pubkey-file", filepath.Join(dir, "anchor.pub"), "-bundle", filepath.Join(dir, "bundle.json"))},
		{"unknown chain type", []string{"-push", "-chain-type", "bogus", "-chain-file", chainFile, "-chain-id", "c", "-export-sha256", testExportSha, "-sink", "file", "-sink-root", filepath.Join(dir, "w"), "-key-file", filepath.Join(dir, "anchor.pem"), "-key-id", "k", "-out", filepath.Join(dir, "b.json")}},
		{"unknown sink", []string{"-push", "-chain-type", "evidence", "-chain-file", chainFile, "-chain-id", "c", "-export-sha256", testExportSha, "-sink", "rekor", "-key-file", filepath.Join(dir, "anchor.pem"), "-key-id", "k", "-out", filepath.Join(dir, "b.json")}},
		{"bad export sha", []string{"-push", "-chain-type", "evidence", "-chain-file", chainFile, "-chain-id", "c", "-export-sha256", "nothex", "-sink", "file", "-sink-root", filepath.Join(dir, "w"), "-key-file", filepath.Join(dir, "anchor.pem"), "-key-id", "k", "-out", filepath.Join(dir, "b.json")}},
		{"file sink without root", []string{"-push", "-chain-type", "evidence", "-chain-file", chainFile, "-chain-id", "c", "-export-sha256", testExportSha, "-sink", "file", "-key-file", filepath.Join(dir, "anchor.pem"), "-key-id", "k", "-out", filepath.Join(dir, "b.json")}},
		{"push without key", []string{"-push", "-chain-type", "evidence", "-chain-file", chainFile, "-chain-id", "c", "-export-sha256", testExportSha, "-sink", "file", "-sink-root", filepath.Join(dir, "w"), "-key-id", "k", "-out", filepath.Join(dir, "b.json")}},
		{"verify without bundle", []string{"-verify", "-chain-type", "evidence", "-chain-file", chainFile, "-chain-id", "c", "-export-sha256", testExportSha, "-sink", "file", "-sink-root", filepath.Join(dir, "w"), "-pubkey-file", filepath.Join(dir, "anchor.pub")}},
		{"missing bundle file", func() []string {
			args := verifyArgs(dir, "evidence", chainFile)
			args[len(args)-1] = filepath.Join(dir, "does-not-exist.json")
			return args
		}()},
		{"unknown flag", []string{"-bogus"}},
	}
	for _, tc := range cases {
		expectExit(t, "bad flags: "+tc.name, run(tc.args, os.Stdout, os.Stderr), exitFail)
	}

	if code := run(verifyArgs(dir, "evidence", chainFile), os.Stdout, os.Stderr); code != exitFail {
		t.Fatalf("verify before any push must fail, got exit %d", code)
	}
}

func mustRead(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

type failingWormClient struct{}

func (f *failingWormClient) PutObject(ctx context.Context, in *anchor.PutObjectInput) (*anchor.PutObjectOutput, error) {
	return nil, errors.New("fake: sink unavailable")
}

func (f *failingWormClient) HeadObject(ctx context.Context, bucket, key, versionID string) (*anchor.HeadObjectOutput, error) {
	return nil, errors.New("fake: sink unavailable")
}

type fakeAnchorWorm struct {
	mu         sync.Mutex
	objects    map[string]*anchor.HeadObjectOutput
	versionSeq int
}

func newFakeWormForAnchor() *fakeAnchorWorm {
	return &fakeAnchorWorm{objects: make(map[string]*anchor.HeadObjectOutput)}
}

func (f *fakeAnchorWorm) PutObject(ctx context.Context, in *anchor.PutObjectInput) (*anchor.PutObjectOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if in.Mode != anchor.ObjectLockCompliance {
		return nil, errors.New("fake: bucket requires COMPLIANCE mode")
	}
	f.versionSeq++
	version := fmt.Sprintf("v-%d", f.versionSeq)
	sum := sha256.Sum256(in.Body)
	f.objects[in.Bucket+"/"+in.Key] = &anchor.HeadObjectOutput{
		Mode:            in.Mode,
		RetainUntilUnix: in.RetainUntilUnix,
		VersionID:       version,
		ContentSha256:   hex.EncodeToString(sum[:]),
	}
	return &anchor.PutObjectOutput{Bucket: in.Bucket, Key: in.Key, VersionID: version}, nil
}

func (f *fakeAnchorWorm) HeadObject(ctx context.Context, bucket, key, versionID string) (*anchor.HeadObjectOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	obj, ok := f.objects[bucket+"/"+key]
	if !ok || obj.VersionID != versionID {
		return nil, errors.New("fake: object not found")
	}
	return obj, nil
}

// Raw public key files with whitespace-valued edge bytes must load
// byte-for-byte (exact length checked before TrimSpace), matching the
// ares-cli private/HITL key loaders.
func TestLoadEd25519PublicKeyWhitespaceEdgeBytes(t *testing.T) {
	pub := make([]byte, ed25519.PublicKeySize)
	for i := range pub {
		pub[i] = 0x42
	}
	pub[0] = ' '
	pub[len(pub)-1] = '\n'
	path := filepath.Join(t.TempDir(), "pub.bin")
	if err := os.WriteFile(path, pub, 0o644); err != nil {
		t.Fatal(err)
	}
	got, err := loadEd25519PublicKey(path)
	if err != nil {
		t.Fatalf("loadEd25519PublicKey(whitespace edges): %v", err)
	}
	if string(got) != string(pub) {
		t.Fatal("public key not loaded byte-for-byte")
	}
}
