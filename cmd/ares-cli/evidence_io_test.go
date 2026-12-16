package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"ares/evidence"
	edgev1 "ares/proto/ares/edge/v1"
)

// buildEvidenceDir persists a 3-record chain into a directory laid out like
// the -evidence-dir dispatch mode. timestamps override the default
// ascending UTC stamps (for the regression test).
func buildEvidenceDir(t *testing.T, timestamps ...int64) string {
	t.Helper()
	dir := t.TempDir()
	store, err := evidence.NewFileArtifactStore(filepath.Join(dir, "artifacts"))
	if err != nil {
		t.Fatalf("vault: %v", err)
	}
	log, err := evidence.OpenJSONLLog(filepath.Join(dir, "evidence.log"))
	if err != nil {
		t.Fatalf("log: %v", err)
	}
	chain := evidence.NewWithLog(store, nil, log)
	stamps := []int64{1700000003, 1700000004, 1700000005}
	if len(timestamps) > 0 {
		stamps = timestamps
	}
	for i, stamp := range stamps {
		rec := &edgev1.EvidenceRecord{
			RecordId:       fmt.Sprintf("rec-%c", 'a'+i),
			RecordedAtUnix: stamp,
			ScopeId:        "scope-offline-e2e",
			Capability:     edgev1.Capability_CAP_RECON_DNS,
		}
		if _, err := chain.Ingest(context.Background(), rec, []byte(fmt.Sprintf("artifact-%c", 'a'+i))); err != nil {
			t.Fatalf("Ingest %d: %v", i, err)
		}
	}
	if err := log.Close(); err != nil {
		t.Fatalf("Close log: %v", err)
	}
	return dir
}

func TestVerifyEvidenceDirClean(t *testing.T) {
	dir := buildEvidenceDir(t)
	res := runCLI(t, "-verify-evidence-dir", dir)
	if res.exitCode != 0 {
		t.Fatalf("clean evidence dir must verify, exit %d, stderr: %s", res.exitCode, res.stderr)
	}
	if !strings.Contains(res.stdout, "evidence-verify: records=3 chain_valid=true broken_at=-1 content_ok=3/3 timestamp_ok=3/3") {
		t.Fatalf("expected clean summary, got: %s", res.stdout)
	}
	if !strings.Contains(res.stdout, "[2] rec=rec-c hash=true link=true content=true ts=true trusted=true") {
		t.Fatalf("expected per-entry lines, got: %s", res.stdout)
	}
}

func TestVerifyEvidenceDirTamperedRecord(t *testing.T) {
	dir := buildEvidenceDir(t)
	logPath := filepath.Join(dir, "evidence.log")
	blob, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("read log: %v", err)
	}
	lines := strings.SplitAfter(string(blob), "\n")
	lines[1] = strings.Replace(lines[1], "scope-offline-e2e", "scope-tampered", 1)
	if err := os.WriteFile(logPath, []byte(strings.Join(lines, "")), 0o600); err != nil {
		t.Fatalf("write tampered log: %v", err)
	}

	res := runCLI(t, "-verify-evidence-dir", dir)
	if res.exitCode != 1 {
		t.Fatalf("tampered record must exit 1, got %d", res.exitCode)
	}
	if !strings.Contains(res.stdout, "UNTRUSTED FROM RECORD 1") {
		t.Fatalf("expected untrusted banner at record 1, got: %s", res.stdout)
	}
	if !strings.Contains(res.stdout, "[1] rec=rec-b hash=false") {
		t.Fatalf("expected hash failure on record 1, got: %s", res.stdout)
	}
}

func TestVerifyEvidenceDirTamperedVault(t *testing.T) {
	dir := buildEvidenceDir(t)
	if err := os.WriteFile(filepath.Join(dir, "artifacts", "rec-a.bin"), []byte("tampered"), 0o600); err != nil {
		t.Fatalf("tamper vault: %v", err)
	}
	res := runCLI(t, "-verify-evidence-dir", dir)
	if res.exitCode != 1 {
		t.Fatalf("tampered vault artifact must exit 1, got %d", res.exitCode)
	}
	if !strings.Contains(res.stdout, "content_ok=2/3") {
		t.Fatalf("expected content failure, got: %s", res.stdout)
	}
	if !strings.Contains(res.stdout, "[0] rec=rec-a hash=true link=true content=false") {
		t.Fatalf("expected per-entry content failure, got: %s", res.stdout)
	}
}

func TestVerifyEvidenceDirMalformedLog(t *testing.T) {
	dir := buildEvidenceDir(t)
	logPath := filepath.Join(dir, "evidence.log")
	f, err := os.OpenFile(logPath, os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatalf("open log: %v", err)
	}
	if _, err := f.WriteString("{not json}\n"); err != nil {
		t.Fatalf("append garbage: %v", err)
	}
	f.Close()

	res := runCLI(t, "-verify-evidence-dir", dir)
	if res.exitCode != 1 {
		t.Fatalf("malformed log must exit 1, got %d", res.exitCode)
	}
	if !strings.Contains(res.stderr, "evidence load failed") {
		t.Fatalf("expected load failure, got: %s", res.stderr)
	}
}

func TestVerifyEvidenceDirTimestampRegressionWarns(t *testing.T) {
	dir := buildEvidenceDir(t, 1700000005, 1700000003, 1700000004)
	res := runCLI(t, "-verify-evidence-dir", dir)
	if res.exitCode != 0 {
		t.Fatalf("timestamp regression is advisory; expected exit 0, got %d: %s", res.exitCode, res.stderr)
	}
	if !strings.Contains(res.stdout, "WARNING: TIMESTAMP REGRESSION AT RECORD 1 (advisory)") {
		t.Fatalf("expected regression warning, got: %s", res.stdout)
	}
	if !strings.Contains(res.stdout, "timestamp_ok=2/3") {
		t.Fatalf("expected timestamp summary, got: %s", res.stdout)
	}
}

func readManifest(t *testing.T, path string) exportManifest {
	t.Helper()
	blob, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read manifest: %v", err)
	}
	var manifest exportManifest
	if err := json.Unmarshal(blob, &manifest); err != nil {
		t.Fatalf("decode manifest: %v", err)
	}
	return manifest
}

func TestExportTarGzRoundTrip(t *testing.T) {
	dir := buildEvidenceDir(t)
	out := filepath.Join(t.TempDir(), "bundle.tar.gz")
	res := runCLI(t, "-verify-evidence-dir", dir, "-export-evidence", out)
	if res.exitCode != 0 {
		t.Fatalf("export must succeed, exit %d, stderr: %s", res.exitCode, res.stderr)
	}
	if _, err := os.Stat(out); err != nil {
		t.Fatalf("archive must exist: %v", err)
	}
	if !strings.Contains(res.stdout, "read-back verification passed") {
		t.Fatalf("expected read-back self-check, got: %s", res.stdout)
	}

	extracted := filepath.Join(t.TempDir(), "extracted")
	if err := extractArchive(out, extracted); err != nil {
		t.Fatalf("extract: %v", err)
	}
	manifest := readManifest(t, filepath.Join(extracted, "manifest.json"))
	if manifest.FormatVersion != 1 || manifest.RecordCount != 3 ||
		manifest.ExportedAtUnix != 1700000005 || manifest.ChainHead == "" ||
		manifest.EvidenceLogSHA256 == "" || len(manifest.Artifacts) != 3 {
		t.Fatalf("unexpected manifest: %+v", manifest)
	}
	if !manifest.Verification.ChainValid || manifest.Verification.ContentOK != 3 {
		t.Fatalf("manifest verification block wrong: %+v", manifest.Verification)
	}

	reverify := runCLI(t, "-verify-evidence-dir", extracted)
	if reverify.exitCode != 0 {
		t.Fatalf("extracted bundle must verify standalone, exit %d, stderr: %s", reverify.exitCode, reverify.stderr)
	}
}

func TestExportDirectoryBundle(t *testing.T) {
	dir := buildEvidenceDir(t)
	out := filepath.Join(t.TempDir(), "bundle")
	res := runCLI(t, "-verify-evidence-dir", dir, "-export-evidence", out)
	if res.exitCode != 0 {
		t.Fatalf("directory export must succeed, exit %d, stderr: %s", res.exitCode, res.stderr)
	}
	if _, err := os.Stat(filepath.Join(out, "manifest.json")); err != nil {
		t.Fatalf("bundle manifest must exist: %v", err)
	}
	if _, err := os.Stat(filepath.Join(out, "artifacts", "rec-b.bin")); err != nil {
		t.Fatalf("bundle artifact must exist: %v", err)
	}
	reverify := runCLI(t, "-verify-evidence-dir", out)
	if reverify.exitCode != 0 {
		t.Fatalf("bundle must verify standalone, exit %d, stderr: %s", reverify.exitCode, reverify.stderr)
	}
}

func TestExportRefusesBrokenChain(t *testing.T) {
	dir := buildEvidenceDir(t)
	logPath := filepath.Join(dir, "evidence.log")
	blob, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("read log: %v", err)
	}
	lines := strings.SplitAfter(string(blob), "\n")
	lines[1] = strings.Replace(lines[1], "scope-offline-e2e", "scope-tampered", 1)
	if err := os.WriteFile(logPath, []byte(strings.Join(lines, "")), 0o600); err != nil {
		t.Fatalf("write tampered log: %v", err)
	}

	out := filepath.Join(t.TempDir(), "broken.tar.gz")
	res := runCLI(t, "-verify-evidence-dir", dir, "-export-evidence", out)
	if res.exitCode != 1 {
		t.Fatalf("export of broken chain must exit 1, got %d", res.exitCode)
	}
	if _, err := os.Stat(out); !os.IsNotExist(err) {
		t.Fatal("no output may be created for a broken chain")
	}
}

func TestExportDeterministic(t *testing.T) {
	dir := buildEvidenceDir(t)
	first := filepath.Join(t.TempDir(), "a.tar.gz")
	second := filepath.Join(t.TempDir(), "b.tar.gz")
	if res := runCLI(t, "-verify-evidence-dir", dir, "-export-evidence", first); res.exitCode != 0 {
		t.Fatalf("first export failed: %s", res.stderr)
	}
	if res := runCLI(t, "-verify-evidence-dir", dir, "-export-evidence", second); res.exitCode != 0 {
		t.Fatalf("second export failed: %s", res.stderr)
	}
	sum := func(path string) string {
		blob, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read export: %v", err)
		}
		digest := sha256.Sum256(blob)
		return hex.EncodeToString(digest[:])
	}
	if sum(first) != sum(second) {
		t.Fatal("two exports of the same evidence must be byte-identical")
	}
}

func TestExportRefusesExistingTarget(t *testing.T) {
	dir := buildEvidenceDir(t)
	out := filepath.Join(t.TempDir(), "bundle.tar.gz")
	if res := runCLI(t, "-verify-evidence-dir", dir, "-export-evidence", out); res.exitCode != 0 {
		t.Fatalf("first export must succeed: %s", res.stderr)
	}
	res := runCLI(t, "-verify-evidence-dir", dir, "-export-evidence", out)
	if res.exitCode != 1 {
		t.Fatalf("second export onto existing target must exit 1, got %d", res.exitCode)
	}
	if !strings.Contains(res.stderr, "refusing to overwrite") {
		t.Fatalf("expected no-clobber error, got: %s", res.stderr)
	}

	nonEmpty := filepath.Join(t.TempDir(), "dirbundle")
	if err := os.MkdirAll(filepath.Join(nonEmpty, "junk"), 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	res = runCLI(t, "-verify-evidence-dir", dir, "-export-evidence", nonEmpty)
	if res.exitCode != 1 || !strings.Contains(res.stderr, "not empty; refusing to overwrite") {
		t.Fatalf("non-empty target dir must be refused, got exit %d: %s", res.exitCode, res.stderr)
	}
}

func TestOfflineModeFlagConflicts(t *testing.T) {
	dir := buildEvidenceDir(t)
	res := runCLI(t, "-verify-evidence-dir", dir, "-dispatch")
	if res.exitCode != 1 {
		t.Fatalf("offline mode must reject -dispatch, got %d", res.exitCode)
	}
	if !strings.Contains(res.stderr, "cannot be combined with -dispatch") {
		t.Fatalf("expected conflict error, got: %s", res.stderr)
	}

	res = runCLI(t, "-verify-evidence-dir", dir, "-key-file", "whatever.pem")
	if res.exitCode != 1 || !strings.Contains(res.stderr, "cannot be combined with -key-file") {
		t.Fatalf("offline mode must reject -key-file, got exit %d: %s", res.exitCode, res.stderr)
	}

	res = runCLI(t, "-export-evidence", "out.tar.gz")
	if res.exitCode != 1 || !strings.Contains(res.stderr, "-export-evidence requires -verify-evidence-dir") {
		t.Fatalf("export without verify dir must exit 1, got exit %d: %s", res.exitCode, res.stderr)
	}
}

func TestVerifyAndExportEmptyDir(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "evidence.log"), nil, 0o600); err != nil {
		t.Fatalf("write empty log: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "artifacts"), 0o700); err != nil {
		t.Fatalf("mkdir artifacts: %v", err)
	}

	res := runCLI(t, "-verify-evidence-dir", dir)
	if res.exitCode != 0 {
		t.Fatalf("empty evidence dir must verify, exit %d, stderr: %s", res.exitCode, res.stderr)
	}
	if !strings.Contains(res.stdout, "evidence-verify: records=0 chain_valid=true broken_at=-1 content_ok=0/0") {
		t.Fatalf("expected empty summary, got: %s", res.stdout)
	}

	out := filepath.Join(t.TempDir(), "empty.tar.gz")
	if res := runCLI(t, "-verify-evidence-dir", dir, "-export-evidence", out); res.exitCode != 0 {
		t.Fatalf("empty export must succeed: %s", res.stderr)
	}
	extracted := filepath.Join(t.TempDir(), "extracted")
	if err := extractArchive(out, extracted); err != nil {
		t.Fatalf("extract: %v", err)
	}
	manifest := readManifest(t, filepath.Join(extracted, "manifest.json"))
	if manifest.ExportedAtUnix != 0 || manifest.RecordCount != 0 ||
		manifest.ChainHead != evidence.GenesisPreviousRecordHash {
		t.Fatalf("empty-chain manifest must use genesis head and zero stamp: %+v", manifest)
	}
}
