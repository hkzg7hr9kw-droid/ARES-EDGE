package evidence

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	edgev1 "ares/proto/ares/edge/v1"
)

type failingLog struct {
	err error
}

func (f failingLog) Append(rec *edgev1.EvidenceRecord) error {
	return f.err
}

func diskRecord(id string, recordedAt int64, capability edgev1.Capability) *edgev1.EvidenceRecord {
	return &edgev1.EvidenceRecord{
		RecordId:       id,
		RecordedAtUnix: recordedAt,
		ScopeId:        "scope-disk-e2e",
		Capability:     capability,
	}
}

func TestFileArtifactStoreWriteOnceAndRoundtrip(t *testing.T) {
	dir := t.TempDir()
	store, err := NewFileArtifactStore(dir)
	if err != nil {
		t.Fatalf("NewFileArtifactStore: %v", err)
	}
	ctx := context.Background()
	if err := store.Put(ctx, "rec-1", []byte("artifact bytes")); err != nil {
		t.Fatalf("Put: %v", err)
	}
	if err := store.Put(ctx, "rec-1", []byte("other bytes")); err == nil {
		t.Fatal("second Put must fail write-once")
	}

	reopened, err := NewFileArtifactStore(dir)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	blob, ok, err := reopened.Get(ctx, "rec-1")
	if err != nil || !ok {
		t.Fatalf("Get after reopen: ok=%v err=%v", ok, err)
	}
	if string(blob) != "artifact bytes" {
		t.Fatalf("original artifact must survive reopen, got %q", blob)
	}
	if _, ok, _ := reopened.Get(ctx, "rec-missing"); ok {
		t.Fatal("missing artifact must report found=false")
	}
}

func TestFileArtifactStoreRejectsUnsafeRecordIDs(t *testing.T) {
	store, err := NewFileArtifactStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewFileArtifactStore: %v", err)
	}
	for _, id := range []string{"", "../evil", "sub/dir", ".hidden", "a..b", strings.Repeat("x", 200)} {
		if err := store.Put(context.Background(), id, []byte("x")); err == nil {
			t.Fatalf("record_id %q must be rejected", id)
		}
		if _, _, err := store.Get(context.Background(), id); err == nil {
			t.Fatalf("Get with unsafe record_id %q must fail closed", id)
		}
	}
}

func TestJSONLAppendLoadRoundtrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "evidence.log")
	log, err := OpenJSONLLog(path)
	if err != nil {
		t.Fatalf("OpenJSONLLog: %v", err)
	}
	first := diskRecord("rec-1", 1700000001, edgev1.Capability_CAP_RECON_DNS)
	first.PreviousRecordHash = GenesisPreviousRecordHash
	first.RecordHash = "aaaa"
	second := diskRecord("rec-2", 1700000002, edgev1.Capability_CAP_RECON_HTTP)
	second.PreviousRecordHash = "aaaa"
	second.RecordHash = "bbbb"
	if err := log.Append(first); err != nil {
		t.Fatalf("Append first: %v", err)
	}
	if err := log.Append(second); err != nil {
		t.Fatalf("Append second: %v", err)
	}
	if err := log.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	records, err := LoadRecords(path)
	if err != nil {
		t.Fatalf("LoadRecords: %v", err)
	}
	if len(records) != 2 {
		t.Fatalf("expected 2 records, got %d", len(records))
	}
	if records[0].GetRecordId() != "rec-1" || records[0].GetRecordHash() != "aaaa" ||
		records[1].GetPreviousRecordHash() != "aaaa" {
		t.Fatalf("roundtrip mismatch: %+v", records)
	}

	if missing, err := LoadRecords(filepath.Join(t.TempDir(), "absent.log")); err != nil || missing != nil {
		t.Fatalf("absent log must load as empty, got %v err=%v", missing, err)
	}
}

func TestLoadRecordsStrictDecoding(t *testing.T) {
	valid := `{"record_id":"rec-1","recorded_at_unix":1700000001,"scope_id":"s","capability":1}`
	cases := []struct {
		name    string
		content string
		wantErr bool
		wantLen int
	}{
		{"valid line", valid + "\n", false, 1},
		{"blank lines tolerated", "\n\n" + valid + "\n\n", false, 1},
		{"malformed JSON", "{not json}\n", true, 0},
		{"unknown field", `{"record_id":"rec-1","bogus_field":1}` + "\n", true, 0},
		{"trailing data on line", valid + ` {"record_id":"rec-2"}` + "\n", true, 0},
		{"truncated JSON", valid[:len(valid)-1] + "\n", true, 0},
	}
	for _, tc := range cases {
		path := filepath.Join(t.TempDir(), "evidence.log")
		if err := os.WriteFile(path, []byte(tc.content), 0o600); err != nil {
			t.Fatalf("write log: %v", err)
		}
		records, err := LoadRecords(path)
		if tc.wantErr {
			if err == nil {
				t.Fatalf("%s: expected strict-decode failure", tc.name)
			}
			continue
		}
		if err != nil {
			t.Fatalf("%s: unexpected error: %v", tc.name, err)
		}
		if len(records) != tc.wantLen {
			t.Fatalf("%s: expected %d records, got %d", tc.name, tc.wantLen, len(records))
		}
	}
}

func TestChainWithJSONLPersistsAndResumes(t *testing.T) {
	dir := t.TempDir()
	store, err := NewFileArtifactStore(filepath.Join(dir, "artifacts"))
	if err != nil {
		t.Fatalf("vault: %v", err)
	}
	logPath := filepath.Join(dir, "evidence.log")
	log, err := OpenJSONLLog(logPath)
	if err != nil {
		t.Fatalf("log: %v", err)
	}
	chain := NewWithLog(store, nil, log)
	ctx := context.Background()
	for i := 0; i < 3; i++ {
		rec := diskRecord(fmt.Sprintf("rec-%d", i), int64(1700000001+i), edgev1.Capability_CAP_RECON_DNS)
		if _, err := chain.Ingest(ctx, rec, []byte(fmt.Sprintf("artifact-%d", i))); err != nil {
			t.Fatalf("Ingest %d: %v", i, err)
		}
	}
	if err := log.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	records, err := LoadRecords(logPath)
	if err != nil {
		t.Fatalf("LoadRecords: %v", err)
	}
	if len(records) != 3 {
		t.Fatalf("expected 3 persisted records, got %d", len(records))
	}

	resumedLog, err := OpenJSONLLog(logPath)
	if err != nil {
		t.Fatalf("reopen log: %v", err)
	}
	resumed, err := LoadChain(store, nil, resumedLog, records)
	if err != nil {
		t.Fatalf("LoadChain: %v", err)
	}
	if got := len(resumed.Records()); got != 3 {
		t.Fatalf("resumed chain must hold 3 records, got %d", got)
	}

	fourth := diskRecord("rec-3", 1700000004, edgev1.Capability_CAP_RECON_HTTP)
	stored, err := resumed.Ingest(ctx, fourth, []byte("artifact-3"))
	if err != nil {
		t.Fatalf("resume Ingest: %v", err)
	}
	if stored.GetPreviousRecordHash() != records[2].GetRecordHash() {
		t.Fatal("resumed ingest must link to the persisted head")
	}
	report := resumed.Verify(ctx)
	if !report.ChainValid || len(report.Entries) != 4 {
		t.Fatalf("resumed chain must verify across the restart boundary, got %+v", report)
	}
	for _, entry := range report.Entries {
		if !entry.ContentOK {
			t.Fatalf("record %d artifact must verify from disk vault", entry.Index)
		}
	}
}

func TestLogAppendFailureFailsClosed(t *testing.T) {
	store, err := NewFileArtifactStore(t.TempDir())
	if err != nil {
		t.Fatalf("vault: %v", err)
	}
	chain := NewWithLog(store, nil, failingLog{err: errors.New("disk full")})
	ctx := context.Background()
	stored, err := chain.Ingest(ctx, diskRecord("rec-1", 1700000001, edgev1.Capability_CAP_RECON_DNS), []byte("a"))
	if err == nil {
		t.Fatal("log append failure must fail the ingest closed")
	}
	if !strings.Contains(err.Error(), "log append failed") {
		t.Fatalf("expected log append cause, got: %v", err)
	}
	if stored != nil || len(chain.Records()) != 0 {
		t.Fatal("chain must be untouched after log append failure")
	}
	if _, ok, err := store.Get(ctx, "rec-1"); err != nil || !ok {
		t.Fatalf("vault artifact from the failed ingest may remain (orphan), Get: ok=%v err=%v", ok, err)
	}
}

func TestLoadChainFailsClosedOnTamperedLog(t *testing.T) {
	dir := t.TempDir()
	store, err := NewFileArtifactStore(filepath.Join(dir, "artifacts"))
	if err != nil {
		t.Fatalf("vault: %v", err)
	}
	logPath := filepath.Join(dir, "evidence.log")
	log, _ := OpenJSONLLog(logPath)
	chain := NewWithLog(store, nil, log)
	ctx := context.Background()
	for i := 0; i < 2; i++ {
		if _, err := chain.Ingest(ctx, diskRecord(fmt.Sprintf("rec-%d", i), int64(1700000001+i), edgev1.Capability_CAP_RECON_DNS), []byte("a")); err != nil {
			t.Fatalf("Ingest %d: %v", i, err)
		}
	}
	log.Close()

	tampered := append([]*edgev1.EvidenceRecord(nil), mustRecords(t, logPath)...)
	tampered[1].ScopeId = "scope-tampered"
	if _, err := LoadChain(store, nil, nil, tampered); err == nil {
		t.Fatal("tampered log record must fail closed at load")
	}

	tamperedVault := append([]*edgev1.EvidenceRecord(nil), mustRecords(t, logPath)...)
	if err := os.WriteFile(filepath.Join(dir, "artifacts", tamperedVault[0].GetRecordId()+".bin"), []byte("tampered"), 0o600); err != nil {
		t.Fatalf("tamper vault: %v", err)
	}
	if _, err := LoadChain(store, nil, nil, tamperedVault); err == nil {
		t.Fatal("tampered vault artifact must fail closed at load")
	}
}

func TestLoadChainFailsClosedOnBrokenLinkageAndDuplicates(t *testing.T) {
	dir := t.TempDir()
	store, err := NewFileArtifactStore(filepath.Join(dir, "artifacts"))
	if err != nil {
		t.Fatalf("vault: %v", err)
	}
	logPath := filepath.Join(dir, "evidence.log")
	log, _ := OpenJSONLLog(logPath)
	chain := NewWithLog(store, nil, log)
	ctx := context.Background()
	for i := 0; i < 3; i++ {
		if _, err := chain.Ingest(ctx, diskRecord(fmt.Sprintf("rec-%d", i), int64(1700000001+i), edgev1.Capability_CAP_RECON_DNS), []byte("a")); err != nil {
			t.Fatalf("Ingest %d: %v", i, err)
		}
	}
	log.Close()

	records := mustRecords(t, logPath)
	if _, err := LoadChain(store, nil, nil, records[1:]); err == nil {
		t.Fatal("log missing its genesis link must fail closed at load")
	}

	duplicated := []*edgev1.EvidenceRecord{records[0], records[0]}
	if _, err := LoadChain(store, nil, nil, duplicated); err == nil {
		t.Fatal("duplicate record_id in log must fail closed at load")
	}

	empty, err := LoadChain(store, nil, nil, nil)
	if err != nil {
		t.Fatalf("empty log must start a fresh chain: %v", err)
	}
	if len(empty.Records()) != 0 {
		t.Fatal("fresh chain must be empty")
	}
}

func mustRecords(t *testing.T, path string) []*edgev1.EvidenceRecord {
	t.Helper()
	records, err := LoadRecords(path)
	if err != nil {
		t.Fatalf("LoadRecords: %v", err)
	}
	return records
}
