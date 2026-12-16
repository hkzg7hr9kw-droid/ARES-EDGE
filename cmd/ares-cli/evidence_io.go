package main

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"ares/evidence"
	edgev1 "ares/proto/ares/edge/v1"
)

// offlineModeConflicts lists flags that carry keys, policy, or dispatch
// state; none of them may be combined with -verify-evidence-dir, so an
// auditor machine needs nothing but the evidence bundle.
var offlineModeConflicts = []string{
	"config", "key-file", "dev-ephemeral-key", "issuer-key-id",
	"cap", "hitl", "ports", "target", "allow-targets", "exclude-targets",
	"record-type", "ttl-seconds", "reverify",
	"simulate-revoked", "simulate-unhealthy", "simulate-dispatch-delay", "simulate-scope-rotated",
	"hitl-approval", "hitl-pubkey-file", "dev-hitl-ephemeral-key",
	"scope-id", "intent-id", "execution-id",
	"dispatch", "pipe-addr", "pipe-server-name", "pipe-ca-file",
	"pipe-cert-file", "pipe-key-file", "pipe-client-id", "dispatch-ttl",
	"verify-evidence", "evidence-dir",
}

func firstOfflineConflict(visited map[string]bool) string {
	for _, name := range offlineModeConflicts {
		if visited[name] {
			return name
		}
	}
	return ""
}

// runVerifyEvidenceDir is the standalone offline auditor mode: verify the
// evidence directory (LoadRecords + VerifyChain, no keys) and optionally
// export it to a deterministic .tar.gz archive or directory bundle.
func runVerifyEvidenceDir(cfg *config, stdout, stderr io.Writer) int {
	report, records, ok := verifyEvidenceDirTree(cfg.verifyEvidenceDir, stdout, stderr)
	if !ok {
		return exitDeny
	}
	if cfg.exportEvidence != "" {
		if err := exportEvidenceBundle(cfg.exportEvidence, cfg.verifyEvidenceDir, records, report); err != nil {
			fmt.Fprintf(stderr, "ares-cli: evidence export failed: %v\n", err)
			return exitDeny
		}
		fmt.Fprintf(stdout, "evidence-export: wrote %s (read-back verification passed)\n", cfg.exportEvidence)
	}
	return exitAllow
}

func loadEvidenceDirTree(dir string) ([]*edgev1.EvidenceRecord, *evidence.FileArtifactStore, error) {
	records, err := evidence.LoadRecords(filepath.Join(dir, "evidence.log"))
	if err != nil {
		return nil, nil, err
	}
	store, err := evidence.NewFileArtifactStore(filepath.Join(dir, "artifacts"))
	if err != nil {
		return nil, nil, err
	}
	return records, store, nil
}

// verifyEvidenceDirTree verifies one evidence directory and prints the
// per-record audit report. It fails closed on load errors, a broken
// hash/link chain, or any content mismatch; timestamp regressions are
// advisory warnings (chain integrity and content are what make evidence
// untrustworthy).
func verifyEvidenceDirTree(dir string, stdout, stderr io.Writer) (*evidence.Report, []*edgev1.EvidenceRecord, bool) {
	records, store, err := loadEvidenceDirTree(dir)
	if err != nil {
		fmt.Fprintf(stderr, "ares-cli: evidence load failed: %v\n", err)
		return nil, nil, false
	}
	report := evidence.VerifyChain(context.Background(), records, store)
	contentOK, timestampOK := 0, 0
	for _, entry := range report.Entries {
		if entry.ContentOK {
			contentOK++
		}
		if entry.TimestampOK {
			timestampOK++
		}
	}
	fmt.Fprintf(stdout, "evidence-verify: records=%d chain_valid=%t broken_at=%d content_ok=%d/%d timestamp_ok=%d/%d\n",
		len(report.Entries), report.ChainValid, report.BrokenAt, contentOK, len(report.Entries), timestampOK, len(report.Entries))
	for _, entry := range report.Entries {
		fmt.Fprintf(stdout, "evidence-verify: [%d] rec=%s hash=%t link=%t content=%t ts=%t trusted=%t\n",
			entry.Index, entry.Record.GetRecordId(), entry.HashOK, entry.LinkOK, entry.ContentOK, entry.TimestampOK, entry.Trusted)
	}
	if report.BrokenAt >= 0 {
		fmt.Fprintf(stdout, "evidence-verify: UNTRUSTED FROM RECORD %d\n", report.BrokenAt)
	}
	for _, entry := range report.Entries {
		if !entry.TimestampOK {
			fmt.Fprintf(stdout, "evidence-verify: WARNING: TIMESTAMP REGRESSION AT RECORD %d (advisory)\n", entry.Index)
		}
	}
	if !report.ChainValid || contentOK != len(report.Entries) {
		fmt.Fprintln(stderr, "ares-cli: evidence verification failed")
		return nil, nil, false
	}
	return report, records, true
}

type exportVerification struct {
	ChainValid           bool `json:"chain_valid"`
	ContentOK            int  `json:"content_ok"`
	TimestampRegressions int  `json:"timestamp_regressions"`
}

type exportManifest struct {
	FormatVersion     int                `json:"format_version"`
	ExportedAtUnix    int64              `json:"exported_at_unix"`
	RecordCount       int                `json:"record_count"`
	ChainHead         string             `json:"chain_head"`
	EvidenceLogSHA256 string             `json:"evidence_log_sha256"`
	Artifacts         map[string]string  `json:"artifacts"`
	Verification      exportVerification `json:"verification"`
}

// exportEvidenceBundle writes the verified evidence as a deterministic
// .tar.gz archive (path ending in .tar.gz/.tgz) or a directory bundle.
// exported_at_unix is derived from the log head's recorded_at_unix (0 when
// empty) so two exports of the same evidence are byte-identical. Existing
// targets are never clobbered.
func exportEvidenceBundle(target string, dir string, records []*edgev1.EvidenceRecord, report *evidence.Report) error {
	if err := checkExportTarget(target); err != nil {
		return err
	}
	logBytes, err := os.ReadFile(filepath.Join(dir, "evidence.log"))
	if err != nil {
		return fmt.Errorf("read evidence.log: %w", err)
	}

	store, err := evidence.NewFileArtifactStore(filepath.Join(dir, "artifacts"))
	if err != nil {
		return err
	}
	artifacts := make(map[string]string, len(records))
	for _, rec := range records {
		blob, ok, err := store.Get(context.Background(), rec.GetRecordId())
		if err != nil {
			return fmt.Errorf("read artifact %q: %w", rec.GetRecordId(), err)
		}
		if !ok {
			return fmt.Errorf("artifact %q missing", rec.GetRecordId())
		}
		artifacts[rec.GetRecordId()] = sha256Hex(blob)
	}

	contentOK, timestampRegressions := 0, 0
	for _, entry := range report.Entries {
		if entry.ContentOK {
			contentOK++
		}
		if !entry.TimestampOK {
			timestampRegressions++
		}
	}
	chainHead := evidence.GenesisPreviousRecordHash
	exportedAt := int64(0)
	if len(records) > 0 {
		chainHead = records[len(records)-1].GetRecordHash()
		exportedAt = records[len(records)-1].GetRecordedAtUnix()
	}
	manifest := exportManifest{
		FormatVersion:     1,
		ExportedAtUnix:    exportedAt,
		RecordCount:       len(records),
		ChainHead:         chainHead,
		EvidenceLogSHA256: sha256Hex(logBytes),
		Artifacts:         artifacts,
		Verification: exportVerification{
			ChainValid:           report.ChainValid,
			ContentOK:            contentOK,
			TimestampRegressions: timestampRegressions,
		},
	}
	manifestBytes, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return fmt.Errorf("encode manifest: %w", err)
	}
	manifestBytes = append(manifestBytes, '\n')

	if strings.HasSuffix(target, ".tar.gz") || strings.HasSuffix(target, ".tgz") {
		if err := writeArchiveBundle(target, logBytes, store, records, manifestBytes); err != nil {
			return err
		}
		return selfCheckArchive(target, manifestBytes)
	}
	if err := writeDirectoryBundle(target, logBytes, store, records, manifestBytes); err != nil {
		return err
	}
	return selfCheckDirectory(target, manifestBytes)
}

// checkExportTarget refuses to clobber: an existing file, or an existing
// non-empty directory, is rejected. An existing empty directory is reused.
func checkExportTarget(target string) error {
	info, err := os.Lstat(target)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("stat export target: %w", err)
	}
	if !info.IsDir() {
		return fmt.Errorf("export target %q already exists; refusing to overwrite", target)
	}
	entries, err := os.ReadDir(target)
	if err != nil {
		return fmt.Errorf("read export target dir: %w", err)
	}
	if len(entries) > 0 {
		return fmt.Errorf("export target dir %q is not empty; refusing to overwrite", target)
	}
	return nil
}

func bundleEntryOrder(records []*edgev1.EvidenceRecord) []string {
	ids := make([]string, 0, len(records))
	for _, rec := range records {
		ids = append(ids, rec.GetRecordId())
	}
	sort.Strings(ids)
	return ids
}

func writeArchiveBundle(target string, logBytes []byte, store *evidence.FileArtifactStore, records []*edgev1.EvidenceRecord, manifestBytes []byte) error {
	f, err := os.Create(target)
	if err != nil {
		return fmt.Errorf("create archive: %w", err)
	}
	gz := gzip.NewWriter(f)
	tw := tar.NewWriter(gz)
	writeFile := func(name string, content []byte) error {
		header := &tar.Header{
			Typeflag: tar.TypeReg,
			Name:     name,
			Mode:     0o600,
			Size:     int64(len(content)),
			ModTime:  time.Time{},
		}
		if err := tw.WriteHeader(header); err != nil {
			return err
		}
		_, err := tw.Write(content)
		return err
	}
	if err := writeFile("evidence.log", logBytes); err != nil {
		return fmt.Errorf("tar evidence.log: %w", err)
	}
	for _, id := range bundleEntryOrder(records) {
		blob, ok, err := store.Get(context.Background(), id)
		if err != nil || !ok {
			return fmt.Errorf("read artifact %q for archive: ok=%v err=%v", id, ok, err)
		}
		if err := writeFile("artifacts/"+id+".bin", blob); err != nil {
			return fmt.Errorf("tar artifact %q: %w", id, err)
		}
	}
	if err := writeFile("manifest.json", manifestBytes); err != nil {
		return fmt.Errorf("tar manifest: %w", err)
	}
	if err := tw.Close(); err != nil {
		return fmt.Errorf("close tar: %w", err)
	}
	if err := gz.Close(); err != nil {
		return fmt.Errorf("close gzip: %w", err)
	}
	if err := f.Sync(); err != nil {
		return fmt.Errorf("sync archive: %w", err)
	}
	return f.Close()
}

func writeDirectoryBundle(target string, logBytes []byte, store *evidence.FileArtifactStore, records []*edgev1.EvidenceRecord, manifestBytes []byte) error {
	if err := os.MkdirAll(filepath.Join(target, "artifacts"), 0o700); err != nil {
		return fmt.Errorf("create bundle dirs: %w", err)
	}
	if err := os.WriteFile(filepath.Join(target, "evidence.log"), logBytes, 0o600); err != nil {
		return fmt.Errorf("write evidence.log: %w", err)
	}
	for _, id := range bundleEntryOrder(records) {
		blob, ok, err := store.Get(context.Background(), id)
		if err != nil || !ok {
			return fmt.Errorf("read artifact %q for bundle: ok=%v err=%v", id, ok, err)
		}
		if err := os.WriteFile(filepath.Join(target, "artifacts", id+".bin"), blob, 0o600); err != nil {
			return fmt.Errorf("write artifact %q: %w", id, err)
		}
	}
	if err := os.WriteFile(filepath.Join(target, "manifest.json"), manifestBytes, 0o600); err != nil {
		return fmt.Errorf("write manifest: %w", err)
	}
	return nil
}

// selfCheckArchive extracts the freshly written archive to a temp dir and
// re-verifies it end-to-end, so a successful exit means the exported bytes
// themselves verify as evidence.
func selfCheckArchive(target string, manifestBytes []byte) error {
	extracted, err := os.MkdirTemp("", "evidence-export-check-")
	if err != nil {
		return fmt.Errorf("self-check temp dir: %w", err)
	}
	defer os.RemoveAll(extracted)
	if err := extractArchive(target, extracted); err != nil {
		return fmt.Errorf("self-check extract: %w", err)
	}
	return compareExtracted(extracted, manifestBytes)
}

func selfCheckDirectory(target string, manifestBytes []byte) error {
	return compareExtracted(target, manifestBytes)
}

func compareExtracted(dir string, manifestBytes []byte) error {
	written, err := os.ReadFile(filepath.Join(dir, "manifest.json"))
	if err != nil {
		return fmt.Errorf("self-check manifest: %w", err)
	}
	if string(written) != string(manifestBytes) {
		return fmt.Errorf("self-check manifest mismatch")
	}
	sink := &strings.Builder{}
	if _, _, ok := verifyEvidenceDirTree(dir, sink, sink); !ok {
		return fmt.Errorf("self-check verification failed: %s", strings.TrimSpace(sink.String()))
	}
	return nil
}

func extractArchive(archivePath, destDir string) error {
	f, err := os.Open(archivePath)
	if err != nil {
		return err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return err
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	for {
		header, err := tr.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		name := header.Name
		if strings.Contains(name, "..") || strings.HasPrefix(name, "/") {
			return fmt.Errorf("unsafe archive entry %q", name)
		}
		dest := filepath.Join(destDir, name)
		if header.Typeflag == tar.TypeDir {
			if err := os.MkdirAll(dest, 0o700); err != nil {
				return err
			}
			continue
		}
		if err := os.MkdirAll(filepath.Dir(dest), 0o700); err != nil {
			return err
		}
		out, err := os.OpenFile(dest, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return err
		}
		if _, err := io.Copy(out, tr); err != nil {
			out.Close()
			return err
		}
		if err := out.Close(); err != nil {
			return err
		}
	}
}

func sha256Hex(blob []byte) string {
	sum := sha256.Sum256(blob)
	return hex.EncodeToString(sum[:])
}
