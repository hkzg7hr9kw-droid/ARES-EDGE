package anchor

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func newTestFileSink(t *testing.T) *FileSink {
	t.Helper()
	sink, err := NewFileSink(filepath.Join(t.TempDir(), "witness"))
	if err != nil {
		t.Fatal(err)
	}
	sink.now = func() time.Time { return time.Unix(1700000000, 0).UTC() }
	return sink
}

func signReaderCheckpoint(t *testing.T, reader *stubReader) (*SignedCheckpoint, ed25519.PublicKey) {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cp := &Checkpoint{
		ChainID:        reader.ChainID(),
		Height:         uint64(len(reader.Records())),
		HeadRecordHash: reader.records[len(reader.records)-1].GetRecordHash(),
		ExportSha256:   "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		TimestampUnix:  time.Unix(1700000000, 0).UTC().Unix(),
	}
	sc, err := SignCheckpoint(key, "anchor-op-1", cp)
	if err != nil {
		t.Fatal(err)
	}
	return sc, pub
}

func fileSinkVerifyOptions(chainID string, sink *FileSink) VerifyOptions {
	return VerifyOptions{ChainID: chainID, Inclusion: sink}
}

func TestFileSinkPutAndVerifyInclusion(t *testing.T) {
	sink := newTestFileSink(t)
	sc, _ := signReaderCheckpoint(t, buildTestChain(t, "chain-1", 2))
	payload := []byte(`{"bundle":"export-1","records":2}`)
	ctx := context.Background()

	receipt, err := sink.Put(ctx, sc, payload)
	if err != nil {
		t.Fatalf("Put: %v", err)
	}
	if receipt.ReceiptURI == "" || receipt.CheckpointID == "" || receipt.ReceivedAtUnix == 0 {
		t.Fatalf("receipt must be complete, got %+v", receipt)
	}
	if err := sink.VerifyInclusion(ctx, receipt, sc); err != nil {
		t.Fatalf("VerifyInclusion on freshly anchored checkpoint: %v", err)
	}

	reader := buildTestChain(t, "chain-1", 2)
	sc2, pub2 := signReaderCheckpoint(t, reader)
	receipt2, err := sink.Put(ctx, sc2, []byte(`{"bundle":"export-2"}`))
	if err != nil {
		t.Fatalf("Put for chain reader checkpoint: %v", err)
	}
	if err := VerifyAgainstChain(ctx, sc2, pub2, reader, receipt2, fileSinkVerifyOptions("chain-1", sink)); err != nil {
		t.Fatalf("VerifyAgainstChain with FileSink inclusion: %v", err)
	}
}

func TestFileSinkDuplicatePutIdempotentConflictRejected(t *testing.T) {
	sink := newTestFileSink(t)
	sc, _ := signReaderCheckpoint(t, buildTestChain(t, "chain-1", 2))
	payload := []byte(`{"bundle":"export-1"}`)
	ctx := context.Background()

	first, err := sink.Put(ctx, sc, payload)
	if err != nil {
		t.Fatal(err)
	}
	second, err := sink.Put(ctx, sc, payload)
	if err != nil {
		t.Fatalf("identical duplicate Put must be idempotent, got %v", err)
	}
	if first.ReceiptURI != second.ReceiptURI || first.CheckpointID != second.CheckpointID {
		t.Fatalf("idempotent Put must return the same receipt, got %+v vs %+v", first, second)
	}

	if _, err := sink.Put(ctx, sc, []byte(`{"bundle":"conflicting"}`)); !errors.Is(err, ErrRecordConflict) {
		t.Fatalf("conflicting payload for anchored key must be rejected, got %v", err)
	}
	otherSC := newTestSignedCheckpoint(t)
	if _, err := sink.Put(ctx, otherSC, payload); err != nil {
		t.Fatalf("different checkpoint under its own key must anchor fine, got %v", err)
	}

	id, err := checkpointID(otherSC)
	if err != nil {
		t.Fatal(err)
	}
	preExisting := filepath.Join(sink.root, id+".json")
	if err := os.WriteFile(preExisting, []byte(`{"different":"content"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := sink.Put(ctx, otherSC, payload); !errors.Is(err, ErrRecordConflict) {
		t.Fatalf("Put over a pre-existing different record must be rejected, got %v", err)
	}
}

func TestFileSinkTamperedOrDeletedRecordFails(t *testing.T) {
	sink := newTestFileSink(t)
	sc, _ := signReaderCheckpoint(t, buildTestChain(t, "chain-1", 2))
	ctx := context.Background()

	receipt, err := sink.Put(ctx, sc, []byte(`{"bundle":"export-1"}`))
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(sink.root, receipt.CheckpointID+".json")

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var record fileSinkRecord
	if err := json.Unmarshal(raw, &record); err != nil {
		t.Fatal(err)
	}
	record.Payload = []byte(`{"bundle":"tampered"}`)
	tampered, err := json.Marshal(record)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, tampered, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := sink.VerifyInclusion(ctx, receipt, sc); !errors.Is(err, ErrDigestMismatch) {
		t.Fatalf("tampered payload must fail closed, got %v", err)
	}
	if err := os.WriteFile(path, []byte("not json at all"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := sink.VerifyInclusion(ctx, receipt, sc); !errors.Is(err, ErrRecordInvalid) {
		t.Fatalf("corrupt record must fail closed, got %v", err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := sink.VerifyInclusion(ctx, receipt, sc); !errors.Is(err, ErrRecordMissing) {
		t.Fatalf("deleted record must fail closed, got %v", err)
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := sink.VerifyInclusion(ctx, receipt, sc); err != nil {
		t.Fatalf("restored record must verify again, got %v", err)
	}
}

func TestFileSinkCheckpointIDMismatchFails(t *testing.T) {
	sink := newTestFileSink(t)
	sc := newTestSignedCheckpoint(t)
	other := newTestSignedCheckpoint(t)
	ctx := context.Background()

	receipt, err := sink.Put(ctx, other, []byte(`{"bundle":"other"}`))
	if err != nil {
		t.Fatal(err)
	}
	if err := sink.VerifyInclusion(ctx, receipt, sc); !errors.Is(err, ErrDigestMismatch) {
		t.Fatalf("receipt covering another checkpoint must fail closed, got %v", err)
	}
	if err := sink.VerifyInclusion(ctx, nil, sc); !errors.Is(err, ErrMissingReceipt) {
		t.Fatalf("nil receipt must fail closed, got %v", err)
	}
	emptyURI := *receipt
	emptyURI.ReceiptURI = ""
	if err := sink.VerifyInclusion(ctx, &emptyURI, sc); !errors.Is(err, ErrMissingReceipt) {
		t.Fatalf("empty receipt_uri must fail closed, got %v", err)
	}
	wrongURI := *receipt
	wrongURI.ReceiptURI = "https://elsewhere/anchor.json"
	if err := sink.VerifyInclusion(ctx, &wrongURI, other); !errors.Is(err, ErrInvalidReceiptURI) {
		t.Fatalf("foreign receipt uri must fail closed, got %v", err)
	}
	traversal := *receipt
	traversal.ReceiptURI = "file://" + filepath.Join(sink.root, "..", "escape.json")
	if err := sink.VerifyInclusion(ctx, &traversal, other); !errors.Is(err, ErrInvalidReceiptURI) {
		t.Fatalf("path-traversal receipt uri must fail closed, got %v", err)
	}

	if _, err := NewFileSink("   "); err == nil {
		t.Fatal("empty root must fail constructor")
	}
	if _, err := sink.Put(ctx, sc, nil); err == nil {
		t.Fatal("empty payload must fail Put")
	}
}

func TestFileSinkConcurrentRaceSafe(t *testing.T) {
	sink := newTestFileSink(t)
	sc, _ := signReaderCheckpoint(t, buildTestChain(t, "chain-1", 2))
	payload := []byte(`{"bundle":"shared-export"}`)
	ctx := context.Background()

	var wg sync.WaitGroup
	receipts := make([]*Receipt, 16)
	errs := make([]error, 16)
	for i := range receipts {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			receipts[i], errs[i] = sink.Put(ctx, sc, payload)
		}(i)
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("concurrent identical Put %d must succeed (idempotent), got %v", i, err)
		}
	}
	first := receipts[0].ReceiptURI
	for i, receipt := range receipts {
		if receipt.ReceiptURI != first {
			t.Fatalf("concurrent identical Put %d returned divergent receipt %q, want %q", i, receipt.ReceiptURI, first)
		}
	}

	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := sink.VerifyInclusion(ctx, receipts[0], sc); err != nil {
				t.Errorf("concurrent VerifyInclusion: %v", err)
			}
		}()
	}
	wg.Wait()
}

func TestFileSinkContextCancelledFailsClosed(t *testing.T) {
	sink := newTestFileSink(t)
	sc, _ := signReaderCheckpoint(t, buildTestChain(t, "chain-1", 2))
	payload := []byte(`{"bundle":"export-ctx","records":2}`)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	if _, err := sink.Put(ctx, sc, payload); err == nil {
		t.Fatal("Put with a cancelled context must fail closed")
	}
	if _, err := sink.Put(context.Background(), sc, payload); err != nil {
		t.Fatalf("Put with a live context must still succeed: %v", err)
	}
	receipt, err := sink.Put(context.Background(), sc, payload)
	if err != nil {
		t.Fatalf("idempotent Put: %v", err)
	}
	if err := sink.VerifyInclusion(ctx, receipt, sc); err == nil {
		t.Fatal("VerifyInclusion with a cancelled context must fail closed")
	}
	if err := sink.VerifyInclusion(context.Background(), receipt, sc); err != nil {
		t.Fatalf("VerifyInclusion with a live context must succeed: %v", err)
	}
}
