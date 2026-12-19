package anchor

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"fmt"
	"testing"
	"time"

	"ares/evidence"
	edgev1 "ares/proto/ares/edge/v1"
)

type stubReader struct {
	chainID string
	records []*edgev1.EvidenceRecord
}

func (r *stubReader) ChainID() string                   { return r.chainID }
func (r *stubReader) Records() []*edgev1.EvidenceRecord { return r.records }

type stubInclusion struct {
	err    error
	called bool
}

func (s *stubInclusion) VerifyInclusion(ctx context.Context, receipt *Receipt, sc *SignedCheckpoint) error {
	s.called = true
	return s.err
}

func buildTestChain(t *testing.T, chainID string, n int) *stubReader {
	t.Helper()
	r := &stubReader{chainID: chainID}
	previous := evidence.GenesisPreviousRecordHash
	for i := 0; i < n; i++ {
		rec := &edgev1.EvidenceRecord{
			RecordId:           fmt.Sprintf("rec-%d", i+1),
			RecordedAtUnix:     int64(1700000000 + i),
			ContentSha256:      evidence.HashContent([]byte(fmt.Sprintf("artifact-%d", i+1))),
			ScopeId:            chainID,
			Capability:         edgev1.Capability_CAP_RECON_DNS,
			PreviousRecordHash: previous,
		}
		hash, err := evidence.HashRecord(rec)
		if err != nil {
			t.Fatal(err)
		}
		rec.RecordHash = hash
		r.records = append(r.records, rec)
		previous = hash
	}
	return r
}

func signTestCheckpoint(t *testing.T, reader *stubReader, key ed25519.PrivateKey, keyID string) (*SignedCheckpoint, *Receipt) {
	t.Helper()
	cp := &Checkpoint{
		ChainID:        reader.ChainID(),
		Height:         uint64(len(reader.Records())),
		HeadRecordHash: reader.records[len(reader.records)-1].GetRecordHash(),
		ExportSha256:   "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		TimestampUnix:  time.Now().UTC().Unix(),
	}
	sc, err := SignCheckpoint(key, keyID, cp)
	if err != nil {
		t.Fatal(err)
	}
	id, err := checkpointID(sc)
	if err != nil {
		t.Fatal(err)
	}
	receipt := &Receipt{
		CheckpointID:   id,
		SinkID:         "local-test-sink",
		ReceiptURI:     "local://sink/checkpoint-1",
		ReceivedAtUnix: time.Now().UTC().Unix(),
	}
	return sc, receipt
}

func verifyOptions(chainID string) VerifyOptions {
	return VerifyOptions{ChainID: chainID, ExportSha256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}
}

func TestVerifyAgainstChainValidCheckpointAndReceipt(t *testing.T) {
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	reader := buildTestChain(t, "chain-1", 3)
	sc, receipt := signTestCheckpoint(t, reader, key, "anchor-op-1")
	inclusion := &stubInclusion{}

	if err := VerifyAgainstChain(context.Background(), sc, pub, reader, receipt, verifyOptions("chain-1")); err != nil {
		t.Fatalf("valid checkpoint must verify: %v", err)
	}
	if err := VerifyAgainstChain(context.Background(), sc, pub, reader, receipt, VerifyOptions{ChainID: "chain-1", Inclusion: inclusion}); err != nil {
		t.Fatalf("valid checkpoint with inclusion verifier must verify: %v", err)
	}
	if !inclusion.called {
		t.Fatal("inclusion verifier was never called")
	}
	if err := VerifyCheckpoint(sc, pub); err != nil {
		t.Fatalf("VerifyCheckpoint standalone: %v", err)
	}
	if err := sc.Checkpoint.Validate(); err != nil {
		t.Fatalf("Checkpoint.Validate: %v", err)
	}
	if err := sc.Validate(); err != nil {
		t.Fatalf("SignedCheckpoint.Validate: %v", err)
	}
}

func TestVerifyAgainstChainForgedKey(t *testing.T) {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	otherPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	reader := buildTestChain(t, "chain-1", 2)
	sc, receipt := signTestCheckpoint(t, reader, key, "anchor-op-1")
	err = VerifyAgainstChain(context.Background(), sc, otherPub, reader, receipt, verifyOptions("chain-1"))
	if !errors.Is(err, ErrBadSignature) {
		t.Fatalf("forged key must yield ErrBadSignature, got %v", err)
	}
}

func TestSignCheckpointKeyConfusion(t *testing.T) {
	ecdsaPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cp := &Checkpoint{
		ChainID:        "chain-1",
		Height:         1,
		HeadRecordHash: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
		ExportSha256:   "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
		TimestampUnix:  time.Now().UTC().Unix(),
	}
	if _, err := SignCheckpoint(ecdsaPriv, "k", cp); !errors.Is(err, ErrKeyConfusion) {
		t.Fatalf("ECDSA private key must be ErrKeyConfusion, got %v", err)
	}
	if _, err := SignCheckpoint(nil, "k", cp); !errors.Is(err, ErrKeyConfusion) {
		t.Fatalf("nil private key must be ErrKeyConfusion, got %v", err)
	}

	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sc, err := SignCheckpoint(key, "k", cp)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyCheckpoint(sc, ecdsaPriv.Public()); !errors.Is(err, ErrKeyConfusion) {
		t.Fatalf("ECDSA public key must be ErrKeyConfusion, got %v", err)
	}
	if err := VerifyCheckpoint(sc, nil); !errors.Is(err, ErrKeyConfusion) {
		t.Fatalf("nil public key must be ErrKeyConfusion, got %v", err)
	}
}

func TestVerifyAgainstChainMutatedPayload(t *testing.T) {
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	reader := buildTestChain(t, "chain-1", 2)
	sc, receipt := signTestCheckpoint(t, reader, key, "anchor-op-1")

	mutated := *sc
	mutated.Checkpoint = sc.Checkpoint
	mutated.Checkpoint.ChainID = "chain-2"
	err = VerifyAgainstChain(context.Background(), &mutated, pub, reader, receipt, verifyOptions("chain-1"))
	if !errors.Is(err, ErrBadSignature) {
		t.Fatalf("mutated payload must yield ErrBadSignature, got %v", err)
	}

	flipped := *sc
	flipped.Domain = "ares-acc:anchor:v2:"
	if err := VerifyCheckpoint(&flipped, pub); !errors.Is(err, ErrInvalidDomain) {
		t.Fatalf("wrong domain must yield ErrInvalidDomain, got %v", err)
	}

	short := *sc
	short.Signature = sc.Signature[:len(sc.Signature)-1]
	if err := VerifyCheckpoint(&short, pub); !errors.Is(err, ErrMissingFields) {
		t.Fatalf("truncated signature must fail closed, got %v", err)
	}
}

func TestVerifyAgainstChainRollbackTruncation(t *testing.T) {
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	full := buildTestChain(t, "chain-1", 4)
	sc, receipt := signTestCheckpoint(t, full, key, "anchor-op-1")

	truncated := buildTestChain(t, "chain-1", 2)
	err = VerifyAgainstChain(context.Background(), sc, pub, truncated, receipt, verifyOptions("chain-1"))
	if !errors.Is(err, ErrRollbackDetected) {
		t.Fatalf("truncated chain must yield ErrRollbackDetected, got %v", err)
	}
}

func TestVerifyAgainstChainForkDivergentEntryHash(t *testing.T) {
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	honest := buildTestChain(t, "chain-1", 3)
	sc, receipt := signTestCheckpoint(t, honest, key, "anchor-op-1")

	forked := buildTestChain(t, "chain-1", 3)
	divergent := &edgev1.EvidenceRecord{
		RecordId:           forked.records[2].GetRecordId(),
		RecordedAtUnix:     forked.records[2].GetRecordedAtUnix(),
		ContentSha256:      evidence.HashContent([]byte("divergent-artifact")),
		ScopeId:            "chain-1",
		Capability:         edgev1.Capability_CAP_RECON_DNS,
		PreviousRecordHash: forked.records[1].GetRecordHash(),
	}
	hash, err := evidence.HashRecord(divergent)
	if err != nil {
		t.Fatal(err)
	}
	divergent.RecordHash = hash
	forked.records[2] = divergent

	err = VerifyAgainstChain(context.Background(), sc, pub, forked, receipt, verifyOptions("chain-1"))
	if !errors.Is(err, ErrForkDetected) {
		t.Fatalf("divergent entry hash must yield ErrForkDetected, got %v", err)
	}
}

func TestVerifyAgainstChainExportMismatch(t *testing.T) {
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	reader := buildTestChain(t, "chain-1", 2)
	sc, receipt := signTestCheckpoint(t, reader, key, "anchor-op-1")
	opts := verifyOptions("chain-1")
	opts.ExportSha256 = "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"
	err = VerifyAgainstChain(context.Background(), sc, pub, reader, receipt, opts)
	if !errors.Is(err, ErrExportMismatch) {
		t.Fatalf("export digest mismatch must yield ErrExportMismatch, got %v", err)
	}
}

func TestVerifyAgainstChainMissingReceipt(t *testing.T) {
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	reader := buildTestChain(t, "chain-1", 2)
	sc, receipt := signTestCheckpoint(t, reader, key, "anchor-op-1")

	if err := VerifyAgainstChain(context.Background(), sc, pub, reader, nil, verifyOptions("chain-1")); !errors.Is(err, ErrMissingReceipt) {
		t.Fatalf("nil receipt must yield ErrMissingReceipt, got %v", err)
	}
	noURI := *receipt
	noURI.ReceiptURI = ""
	if err := VerifyAgainstChain(context.Background(), sc, pub, reader, &noURI, verifyOptions("chain-1")); !errors.Is(err, ErrMissingReceipt) {
		t.Fatalf("empty receipt_uri must yield ErrMissingReceipt, got %v", err)
	}
	wrongID := *receipt
	wrongID.CheckpointID = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"
	if err := VerifyAgainstChain(context.Background(), sc, pub, reader, &wrongID, verifyOptions("chain-1")); !errors.Is(err, ErrDigestMismatch) {
		t.Fatalf("receipt covering another checkpoint must yield ErrDigestMismatch, got %v", err)
	}
}

func TestVerifyAgainstChainFailingInclusionVerifier(t *testing.T) {
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	reader := buildTestChain(t, "chain-1", 2)
	sc, receipt := signTestCheckpoint(t, reader, key, "anchor-op-1")
	denied := errors.New("anchor test: not included in sink")
	inclusion := &stubInclusion{err: denied}
	opts := VerifyOptions{ChainID: "chain-1", Inclusion: inclusion}
	if err := VerifyAgainstChain(context.Background(), sc, pub, reader, receipt, opts); !errors.Is(err, denied) {
		t.Fatalf("failing inclusion verifier must fail closed, got %v", err)
	}
}

func TestVerifyAgainstChainChainIDMismatchAndInvalidChain(t *testing.T) {
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	reader := buildTestChain(t, "chain-1", 2)
	sc, receipt := signTestCheckpoint(t, reader, key, "anchor-op-1")

	if err := VerifyAgainstChain(context.Background(), sc, pub, reader, receipt, verifyOptions("chain-9")); !errors.Is(err, ErrChainIDMismatch) {
		t.Fatalf("wrong expected chain id must yield ErrChainIDMismatch, got %v", err)
	}

	broken := buildTestChain(t, "chain-1", 3)
	broken.records[1].PreviousRecordHash = evidence.GenesisPreviousRecordHash
	if err := VerifyAgainstChain(context.Background(), sc, pub, broken, receipt, verifyOptions("chain-1")); !errors.Is(err, ErrChainInvalid) {
		t.Fatalf("broken link must yield ErrChainInvalid, got %v", err)
	}

	rehashed := buildTestChain(t, "chain-1", 2)
	rehashed.records[1].RecordHash = evidence.GenesisPreviousRecordHash
	if err := VerifyAgainstChain(context.Background(), sc, pub, rehashed, receipt, verifyOptions("chain-1")); !errors.Is(err, ErrChainInvalid) {
		t.Fatalf("recomputed-hash mismatch must yield ErrChainInvalid, got %v", err)
	}
}

func TestCheckpointValidateAndSigningBytesDomain(t *testing.T) {
	preimage, err := (&Checkpoint{
		ChainID:        "chain-1",
		Height:         1,
		HeadRecordHash: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
		ExportSha256:   "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
		TimestampUnix:  1700000000,
	}).SigningBytes()
	if err != nil {
		t.Fatal(err)
	}
	if want := CheckpointDomain; string(preimage[:len(want)]) != want {
		t.Fatalf("canonical preimage must start with %q, got %q", want, preimage[:len(want)])
	}

	cp := &Checkpoint{ChainID: "chain-1", Height: 1, HeadRecordHash: "nothex", ExportSha256: "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc", TimestampUnix: 1}
	if err := cp.Validate(); !errors.Is(err, ErrMissingFields) {
		t.Fatalf("malformed digest must yield ErrMissingFields, got %v", err)
	}
	empty := &Checkpoint{}
	if err := empty.Validate(); !errors.Is(err, ErrMissingFields) {
		t.Fatalf("empty checkpoint must yield ErrMissingFields, got %v", err)
	}
}

func TestCheckpointIDBindsSignatureAndKeyID(t *testing.T) {
	reader := buildTestChain(t, "chain-1", 2)
	cp := &Checkpoint{
		ChainID:        reader.ChainID(),
		Height:         uint64(len(reader.Records())),
		HeadRecordHash: reader.records[len(reader.records)-1].GetRecordHash(),
		ExportSha256:   "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		TimestampUnix:  time.Unix(1700000000, 0).UTC().Unix(),
	}
	_, keyA, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, keyB, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	scA, err := SignCheckpoint(keyA, "anchor-op-1", cp)
	if err != nil {
		t.Fatal(err)
	}
	scA2, err := SignCheckpoint(keyA, "anchor-op-1", cp)
	if err != nil {
		t.Fatal(err)
	}
	scB, err := SignCheckpoint(keyB, "anchor-op-1", cp)
	if err != nil {
		t.Fatal(err)
	}
	scOtherID, err := SignCheckpoint(keyA, "anchor-op-2", cp)
	if err != nil {
		t.Fatal(err)
	}

	idA, err := checkpointID(scA)
	if err != nil {
		t.Fatal(err)
	}
	idA2, err := checkpointID(scA2)
	if err != nil {
		t.Fatal(err)
	}
	idB, err := checkpointID(scB)
	if err != nil {
		t.Fatal(err)
	}
	idOtherID, err := checkpointID(scOtherID)
	if err != nil {
		t.Fatal(err)
	}

	if idA != idA2 {
		t.Fatal("identical checkpoint, key, and signature must produce a stable checkpoint ID (Ed25519 is deterministic)")
	}
	if idA == idB {
		t.Fatal("two different signatures over the same checkpoint must not collide on one checkpoint ID")
	}
	if idA == idOtherID {
		t.Fatal("changing the signer key ID must change the checkpoint ID")
	}
}
