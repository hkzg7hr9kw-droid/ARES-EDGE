package evidence

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"testing"

	"google.golang.org/protobuf/proto"

	edgev1 "ares/proto/ares/edge/v1"
)

const testScopeID = "scope-evidence-e2e"

func newTestChain(t *testing.T) (*Chain, *MemoryArtifactStore) {
	t.Helper()
	store := NewMemoryArtifactStore()
	return New(store, nil), store
}

func validRecord(id string, recordedAt int64, capability edgev1.Capability) *edgev1.EvidenceRecord {
	return &edgev1.EvidenceRecord{
		RecordId:       id,
		RecordedAtUnix: recordedAt,
		ScopeId:        testScopeID,
		Capability:     capability,
	}
}

func TestCanonicalizationDeterministicAndExcludesRecordHash(t *testing.T) {
	rec := validRecord("rec-det", 1700000000, edgev1.Capability_CAP_RECON_DNS)
	first, err := CanonicalRecordBytes(rec)
	if err != nil {
		t.Fatalf("CanonicalRecordBytes: %v", err)
	}
	second, err := CanonicalRecordBytes(rec)
	if err != nil {
		t.Fatalf("CanonicalRecordBytes: %v", err)
	}
	if string(first) != string(second) {
		t.Fatal("canonical bytes must be deterministic across marshals")
	}

	withHash := proto.Clone(rec).(*edgev1.EvidenceRecord)
	withHash.RecordHash = "deadbeef"
	withHashBytes, err := CanonicalRecordBytes(withHash)
	if err != nil {
		t.Fatalf("CanonicalRecordBytes: %v", err)
	}
	if string(withHashBytes) != string(first) {
		t.Fatal("record_hash must be excluded from canonical bytes")
	}

	hash, err := HashRecord(rec)
	if err != nil {
		t.Fatalf("HashRecord: %v", err)
	}
	if len(hash) != 64 || strings.ToLower(hash) != hash {
		t.Fatalf("record_hash must be 64 lowercase hex chars, got %q", hash)
	}
	recomputed, _ := HashRecord(rec)
	if recomputed != hash {
		t.Fatal("HashRecord must be deterministic")
	}
}

func TestGenesisLinkage(t *testing.T) {
	chain, store := newTestChain(t)
	ctx := context.Background()

	stored, err := chain.Ingest(ctx, validRecord("rec-genesis", 1700000001, edgev1.Capability_CAP_RECON_DNS), []byte("genesis artifact"))
	if err != nil {
		t.Fatalf("Ingest: %v", err)
	}
	if stored.GetPreviousRecordHash() != GenesisPreviousRecordHash {
		t.Fatalf("first record must link to 64-zero genesis, got %q", stored.GetPreviousRecordHash())
	}

	report := chain.Verify(ctx)
	if !report.ChainValid || report.BrokenAt != -1 {
		t.Fatalf("single-record chain must be valid, got %+v", report)
	}
	if !report.Entries[0].LinkOK || !report.Entries[0].Trusted {
		t.Fatalf("genesis entry must be linked and trusted, got %+v", report.Entries[0])
	}

	foreign := validRecord("rec-foreign", 1700000002, edgev1.Capability_CAP_RECON_DNS)
	foreign.PreviousRecordHash = "ffffffff"
	records := chain.Records()
	replaced, err := chain.Ingest(ctx, foreign, []byte("x"))
	if err != nil {
		t.Fatalf("caller-supplied previous_record_hash must be overwritten, not rejected: %v", err)
	}
	if replaced.GetPreviousRecordHash() != records[0].GetRecordHash() {
		t.Fatalf("broker must recompute previous_record_hash from the head, got %q", replaced.GetPreviousRecordHash())
	}
	_ = store
}

func TestAppendAndVerifyHappyPath(t *testing.T) {
	chain, _ := newTestChain(t)
	ctx := context.Background()

	for i := 0; i < 5; i++ {
		rec := validRecord(fmt.Sprintf("rec-%d", i), int64(1700000000+i), edgev1.Capability_CAP_RECON_DNS)
		stored, err := chain.Ingest(ctx, rec, []byte(fmt.Sprintf("artifact-%d", i)))
		if err != nil {
			t.Fatalf("Ingest %d: %v", i, err)
		}
		recomputed, err := HashRecord(stored)
		if err != nil || recomputed != stored.GetRecordHash() {
			t.Fatalf("stored record_hash must equal recomputed hash at %d", i)
		}
		if i > 0 {
			records := chain.Records()
			if stored.GetPreviousRecordHash() != records[i-1].GetRecordHash() {
				t.Fatalf("linkage broken at %d", i)
			}
		}
	}

	report := chain.Verify(ctx)
	if !report.ChainValid || report.BrokenAt != -1 {
		t.Fatalf("happy chain must verify clean, got %+v", report)
	}
	if len(report.Entries) != 5 {
		t.Fatalf("expected 5 entries, got %d", len(report.Entries))
	}
	for _, entry := range report.Entries {
		if !entry.Trusted || !entry.HashOK || !entry.LinkOK || !entry.ContentOK || !entry.TimestampOK {
			t.Fatalf("all entries must be fully clean, got %+v", entry)
		}
	}
}

func TestIngestRejectsInvalidRecords(t *testing.T) {
	cases := []struct {
		name string
		rec  *edgev1.EvidenceRecord
	}{
		{"nil record", nil},
		{"missing record_id", &edgev1.EvidenceRecord{RecordedAtUnix: 1700000000, ScopeId: testScopeID, Capability: edgev1.Capability_CAP_RECON_DNS}},
		{"missing scope_id", &edgev1.EvidenceRecord{RecordId: "rec-x", RecordedAtUnix: 1700000000, Capability: edgev1.Capability_CAP_RECON_DNS}},
		{"unspecified capability", &edgev1.EvidenceRecord{RecordId: "rec-x", RecordedAtUnix: 1700000000, ScopeId: testScopeID}},
		{"zero recorded_at", &edgev1.EvidenceRecord{RecordId: "rec-x", ScopeId: testScopeID, Capability: edgev1.Capability_CAP_RECON_DNS}},
		{"negative recorded_at", &edgev1.EvidenceRecord{RecordId: "rec-x", RecordedAtUnix: -5, ScopeId: testScopeID, Capability: edgev1.Capability_CAP_RECON_DNS}},
	}
	for _, tc := range cases {
		chain, _ := newTestChain(t)
		stored, err := chain.Ingest(context.Background(), tc.rec, []byte("content"))
		if err == nil {
			t.Fatalf("invalid record (%s) must be rejected", tc.name)
		}
		if !strings.Contains(err.Error(), "ingest rejected") {
			t.Fatalf("expected ingest rejection for %s, got: %v", tc.name, err)
		}
		if stored != nil {
			t.Fatalf("no record may be returned for %s", tc.name)
		}
		if got := len(chain.Records()); got != 0 {
			t.Fatalf("rejected record (%s) must not be logged, got %d records", tc.name, got)
		}
	}
}

func TestCallerSuppliedHashesIgnored(t *testing.T) {
	chain, store := newTestChain(t)
	ctx := context.Background()

	attacker := validRecord("rec-attacker", 1700000001, edgev1.Capability_CAP_RECON_HTTP)
	attacker.RecordHash = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	attacker.PreviousRecordHash = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	attacker.ContentSha256 = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"

	stored, err := chain.Ingest(ctx, attacker, []byte("real artifact bytes"))
	if err != nil {
		t.Fatalf("Ingest: %v", err)
	}
	if stored.GetRecordHash() == attacker.GetRecordHash() {
		t.Fatal("broker must compute record_hash, not trust caller")
	}
	if stored.GetPreviousRecordHash() != GenesisPreviousRecordHash {
		t.Fatal("broker must compute previous_record_hash from the head")
	}
	blob, ok, err := store.Get(ctx, "rec-attacker")
	if err != nil || !ok {
		t.Fatalf("artifact must be stored: ok=%v err=%v", ok, err)
	}
	if HashContent(blob) != stored.GetContentSha256() {
		t.Fatal("content_sha256 must be computed from actual artifact bytes")
	}
	if !chain.Verify(ctx).ChainValid {
		t.Fatal("chain must verify after attacker-supplied hashes were replaced")
	}
}

func TestTamperedRecordBreaksChainFromI(t *testing.T) {
	chain, _ := newTestChain(t)
	ctx := context.Background()
	for i := 0; i < 3; i++ {
		if _, err := chain.Ingest(ctx, validRecord(fmt.Sprintf("rec-%d", i), int64(1700000000+i), edgev1.Capability_CAP_RECON_DNS), []byte("content")); err != nil {
			t.Fatalf("Ingest %d: %v", i, err)
		}
	}

	records := chain.Records()
	records[1].ScopeId = "scope-tampered"

	report := VerifyChain(ctx, records, chain.Store())
	if report.ChainValid {
		t.Fatal("tampered record must invalidate the chain")
	}
	if report.BrokenAt != 1 {
		t.Fatalf("expected BrokenAt=1, got %d", report.BrokenAt)
	}
	if !report.Entries[0].Trusted {
		t.Fatal("records before the break stay trusted")
	}
	for _, entry := range report.Entries[1:] {
		if entry.Trusted {
			t.Fatalf("record %d and everything after must be untrusted", entry.Index)
		}
	}
}

func TestBrokenLinkageDetected(t *testing.T) {
	chain, store := newTestChain(t)
	ctx := context.Background()
	for i := 0; i < 3; i++ {
		if _, err := chain.Ingest(ctx, validRecord(fmt.Sprintf("rec-%d", i), int64(1700000000+i), edgev1.Capability_CAP_RECON_DNS), []byte("content")); err != nil {
			t.Fatalf("Ingest %d: %v", i, err)
		}
	}

	records := chain.Records()
	reordered := []*edgev1.EvidenceRecord{records[0], records[2], records[1]}

	report := VerifyChain(ctx, reordered, store)
	if report.ChainValid {
		t.Fatal("reordered records must break linkage")
	}
	if report.BrokenAt != 1 {
		t.Fatalf("expected BrokenAt=1 for reordered chain, got %d", report.BrokenAt)
	}
	for _, entry := range report.Entries[1:] {
		if entry.Trusted {
			t.Fatalf("entry %d must be untrusted after linkage break", entry.Index)
		}
	}
}

func TestTamperedVaultArtifactFlagsContent(t *testing.T) {
	chain, store := newTestChain(t)
	ctx := context.Background()
	for i := 0; i < 2; i++ {
		if _, err := chain.Ingest(ctx, validRecord(fmt.Sprintf("rec-%d", i), int64(1700000000+i), edgev1.Capability_CAP_RECON_DNS), []byte("original content")); err != nil {
			t.Fatalf("Ingest %d: %v", i, err)
		}
	}

	store.overwrite("rec-0", []byte("tampered content"))

	report := chain.Verify(ctx)
	if report.BrokenAt != -1 {
		t.Fatalf("content tamper must not break hash/linkage, got BrokenAt=%d", report.BrokenAt)
	}
	if report.Entries[0].ContentOK {
		t.Fatal("tampered artifact must fail content verification")
	}
	if !report.Entries[0].HashOK || !report.Entries[0].LinkOK {
		t.Fatal("linkage may remain intact when only content was tampered")
	}
	if !report.Entries[1].ContentOK {
		t.Fatal("untampered artifact must still verify")
	}
}

func TestRegressingTimestampFlagged(t *testing.T) {
	chain, _ := newTestChain(t)
	ctx := context.Background()
	if _, err := chain.Ingest(ctx, validRecord("rec-later", 1700002000, edgev1.Capability_CAP_RECON_DNS), []byte("a")); err != nil {
		t.Fatalf("Ingest: %v", err)
	}
	if _, err := chain.Ingest(ctx, validRecord("rec-earlier", 1700001000, edgev1.Capability_CAP_RECON_DNS), []byte("b")); err != nil {
		t.Fatalf("Ingest: %v", err)
	}

	report := chain.Verify(ctx)
	if !report.ChainValid || report.BrokenAt != -1 {
		t.Fatalf("timestamp regression flags but must not break hash/linkage, got %+v", report)
	}
	if report.Entries[1].TimestampOK {
		t.Fatal("regressing recorded_at_unix must be flagged")
	}
	if !report.Entries[0].TimestampOK {
		t.Fatal("first entry timestamp must be OK")
	}
}

func TestArtifactStoreWriteOnce(t *testing.T) {
	store := NewMemoryArtifactStore()
	ctx := context.Background()
	if err := store.Put(ctx, "rec-1", []byte("first")); err != nil {
		t.Fatalf("first Put: %v", err)
	}
	if err := store.Put(ctx, "rec-1", []byte("second")); err == nil {
		t.Fatal("second Put with same recordID must fail (write-once)")
	}
	blob, ok, err := store.Get(ctx, "rec-1")
	if err != nil || !ok || string(blob) != "first" {
		t.Fatalf("original artifact must be preserved, got ok=%v blob=%q err=%v", ok, blob, err)
	}
}

func TestConcurrentAppendSingleWriter(t *testing.T) {
	chain, _ := newTestChain(t)
	ctx := context.Background()
	const writers = 20

	var wg sync.WaitGroup
	errs := make(chan error, writers)
	for i := 0; i < writers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			rec := validRecord(fmt.Sprintf("rec-conc-%02d", i), 1700000000, edgev1.Capability_CAP_RECON_PORTSCAN)
			if _, err := chain.Ingest(ctx, rec, []byte(fmt.Sprintf("artifact-%02d", i))); err != nil {
				errs <- err
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent ingest failed: %v", err)
	}

	records := chain.Records()
	if len(records) != writers {
		t.Fatalf("exactly %d records must be appended, got %d", writers, len(records))
	}
	seen := make(map[string]bool)
	for i, rec := range records {
		if seen[rec.GetRecordId()] {
			t.Fatalf("duplicate record_id %q in concurrent chain", rec.GetRecordId())
		}
		seen[rec.GetRecordId()] = true
		if i == 0 {
			if rec.GetPreviousRecordHash() != GenesisPreviousRecordHash {
				t.Fatal("first concurrent record must link to genesis")
			}
		} else if rec.GetPreviousRecordHash() != records[i-1].GetRecordHash() {
			t.Fatalf("concurrent chain linkage broken at %d", i)
		}
	}
	if report := chain.Verify(ctx); !report.ChainValid {
		t.Fatalf("concurrently built chain must verify clean, got BrokenAt=%d", report.BrokenAt)
	}
}

func TestKillEventIngestionShape(t *testing.T) {
	chain, store := newTestChain(t)
	ctx := context.Background()

	killDetail := `{"kill_reason":"KILL_WATCHDOG","scope_id":"scope-evidence-e2e","detail":"lease deadline exceeded","issued_at_unix":1700000000}`
	rec := &edgev1.EvidenceRecord{
		RecordId:       "rec-kill-1",
		RecordedAtUnix: 1700000000,
		ScopeId:        testScopeID,
		Capability:     edgev1.Capability_CAP_RECON_PORTSCAN,
	}
	stored, err := chain.Ingest(ctx, rec, []byte(killDetail))
	if err != nil {
		t.Fatalf("Ingest kill event: %v", err)
	}
	if stored.GetCapability() != edgev1.Capability_CAP_RECON_PORTSCAN {
		t.Fatalf("kill record must carry the lease capability, got %s", stored.GetCapability())
	}

	blob, ok, err := store.Get(ctx, "rec-kill-1")
	if err != nil || !ok || !strings.Contains(string(blob), "KILL_WATCHDOG") {
		t.Fatalf("kill detail must be reconstructable from the vault, ok=%v err=%v", ok, err)
	}
	report := chain.Verify(ctx)
	if !report.ChainValid || !report.Entries[0].ContentOK {
		t.Fatalf("kill evidence chain must verify, got %+v", report)
	}
}

func TestStandaloneVerifyChainMatchesChainVerify(t *testing.T) {
	chain, store := newTestChain(t)
	ctx := context.Background()
	for i := 0; i < 3; i++ {
		if _, err := chain.Ingest(ctx, validRecord(fmt.Sprintf("rec-%d", i), int64(1700000000+i), edgev1.Capability_CAP_RECON_HTTP), []byte("content")); err != nil {
			t.Fatalf("Ingest %d: %v", i, err)
		}
	}

	viaChain := chain.Verify(ctx)
	standalone := VerifyChain(ctx, chain.Records(), store)
	if viaChain.ChainValid != standalone.ChainValid || viaChain.BrokenAt != standalone.BrokenAt {
		t.Fatalf("Chain.Verify and VerifyChain must agree: %+v vs %+v", viaChain, standalone)
	}
	if len(viaChain.Entries) != len(standalone.Entries) {
		t.Fatalf("entry count mismatch: %d vs %d", len(viaChain.Entries), len(standalone.Entries))
	}
	for i := range viaChain.Entries {
		if viaChain.Entries[i] != standalone.Entries[i] {
			t.Fatalf("verdict mismatch at %d: %+v vs %+v", i, viaChain.Entries[i], standalone.Entries[i])
		}
	}
}
