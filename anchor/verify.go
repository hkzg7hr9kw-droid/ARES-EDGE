package anchor

import (
	"bytes"
	"context"
	"crypto"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"ares/evidence"
	edgev1 "ares/proto/ares/edge/v1"
)

var (
	ErrChainInvalid     = errors.New("anchor: evidence chain invalid")
	ErrChainIDMismatch  = errors.New("anchor: chain id mismatch")
	ErrRollbackDetected = errors.New("anchor: chain rollback detected")
	ErrForkDetected     = errors.New("anchor: chain fork detected")
	ErrExportMismatch   = errors.New("anchor: export digest mismatch")
	ErrMissingReceipt   = errors.New("anchor: missing anchor receipt")
)

// ChainReader is the read-only view of a live evidence chain the verifier
// checks a checkpoint against. It is intentionally minimal so any store
// exposing the frozen evidence package's record format can be verified.
type ChainReader interface {
	// ChainID returns the stable identity of the evidence chain.
	ChainID() string
	// Records returns the chain's records oldest first, in chain order.
	Records() []*edgev1.EvidenceRecord
}

// InclusionVerifier confirms, fail-closed, that a receipt really anchors a
// SignedCheckpoint in a sink (transparency log, append-only store, ...).
type InclusionVerifier interface {
	VerifyInclusion(ctx context.Context, receipt *Receipt, sc *SignedCheckpoint) error
}

// VerifyOptions carries the verifier's pinned expectations. Every field the
// verifier compares is compared in constant time.
type VerifyOptions struct {
	// ChainID is the chain identity the checkpoint must claim and the
	// live ChainReader must report.
	ChainID string
	// ExportSha256, when non-empty, is the expected export bundle digest.
	ExportSha256 string
	// Inclusion, when non-nil, must accept the receipt and checkpoint.
	Inclusion InclusionVerifier
}

// VerifyAgainstChain fail-closes a SignedCheckpoint end to end: signature
// against the pinned key, receipt presence and binding, chain id agreement,
// full re-verification of the live chain's hash links, rollback and fork
// detection at the checkpointed height, export digest agreement, and
// inclusion in the anchoring sink.
func VerifyAgainstChain(ctx context.Context, sc *SignedCheckpoint, pub crypto.PublicKey, reader ChainReader, receipt *Receipt, opts VerifyOptions) error {
	if err := VerifyCheckpoint(sc, pub); err != nil {
		return err
	}
	if receipt == nil || strings.TrimSpace(receipt.ReceiptURI) == "" {
		return fmt.Errorf("%w: receipt with a non-empty receipt_uri is required", ErrMissingReceipt)
	}
	id, err := checkpointID(sc)
	if err != nil {
		return err
	}
	if !ctEqual(receipt.CheckpointID, id) {
		return fmt.Errorf("%w: receipt checkpoint_id does not cover this signed checkpoint", ErrDigestMismatch)
	}
	if opts.ChainID == "" {
		return fmt.Errorf("%w: VerifyOptions.ChainID must not be empty", ErrMissingFields)
	}
	if !ctEqual(sc.Checkpoint.ChainID, opts.ChainID) {
		return fmt.Errorf("%w: checkpoint claims chain %q, want %q", ErrChainIDMismatch, sc.Checkpoint.ChainID, opts.ChainID)
	}
	if reader == nil {
		return fmt.Errorf("%w: chain reader is nil", ErrChainInvalid)
	}
	if !ctEqual(reader.ChainID(), opts.ChainID) {
		return fmt.Errorf("%w: live chain is %q, want %q", ErrChainIDMismatch, reader.ChainID(), opts.ChainID)
	}
	if err := verifyChainLinks(reader.Records()); err != nil {
		return err
	}
	height := sc.Checkpoint.Height
	records := reader.Records()
	if uint64(len(records)) < height {
		return fmt.Errorf("%w: checkpoint height %d exceeds live chain height %d", ErrRollbackDetected, height, len(records))
	}
	head := records[height-1]
	if !ctEqual(head.GetRecordHash(), sc.Checkpoint.HeadRecordHash) {
		return fmt.Errorf("%w: live chain diverges at height %d: head %q, checkpoint head %q", ErrForkDetected, height, head.GetRecordHash(), sc.Checkpoint.HeadRecordHash)
	}
	if opts.ExportSha256 != "" && !ctEqual(sc.Checkpoint.ExportSha256, opts.ExportSha256) {
		return fmt.Errorf("%w: checkpoint export %q, want %q", ErrExportMismatch, sc.Checkpoint.ExportSha256, opts.ExportSha256)
	}
	if opts.Inclusion != nil {
		return opts.Inclusion.VerifyInclusion(ctx, receipt, sc)
	}
	return nil
}

// verifyChainLinks recomputes every record hash and checks every
// previous-record link from genesis, so a truncated, reordered, or rehashed
// chain can never pass.
func verifyChainLinks(records []*edgev1.EvidenceRecord) error {
	previous := evidence.GenesisPreviousRecordHash
	for i, rec := range records {
		if rec == nil {
			return fmt.Errorf("%w: record %d is nil", ErrChainInvalid, i)
		}
		if !ctEqual(rec.GetPreviousRecordHash(), previous) {
			return fmt.Errorf("%w: record %d previous_record_hash %q does not link to %q", ErrChainInvalid, i, rec.GetPreviousRecordHash(), previous)
		}
		hash, err := evidence.HashRecord(rec)
		if err != nil {
			return fmt.Errorf("%w: record %d hash: %v", ErrChainInvalid, i, err)
		}
		if !ctEqual(rec.GetRecordHash(), hash) {
			return fmt.Errorf("%w: record %d record_hash %q does not match recomputed %q", ErrChainInvalid, i, rec.GetRecordHash(), hash)
		}
		previous = rec.GetRecordHash()
	}
	return nil
}

// checkpointID is the SHA-256 over the one canonical preimage: the signed
// checkpoint's SigningBytes (domain-prefixed, length-prefixed fields)
// followed by length-prefixed SignerKeyID and Signature. Binding the
// signature bytes means two different signatures over the same checkpoint
// can never collide on one receipt identity; the identifier is stable
// across JSON encodings and processes.
func checkpointID(sc *SignedCheckpoint) (string, error) {
	if sc == nil {
		return "", fmt.Errorf("anchor: signed checkpoint is nil")
	}
	pre, err := sc.Checkpoint.SigningBytes()
	if err != nil {
		return "", err
	}
	var buf bytes.Buffer
	writeLenBytes(&buf, pre)
	writeLenBytes(&buf, []byte(sc.SignerKeyID))
	writeLenBytes(&buf, sc.Signature)
	sum := sha256.Sum256(buf.Bytes())
	return hex.EncodeToString(sum[:]), nil
}

func writeLenBytes(buf *bytes.Buffer, b []byte) {
	var l [4]byte
	binary.BigEndian.PutUint32(l[:], uint32(len(b)))
	buf.Write(l[:])
	buf.Write(b)
}

func ctEqual(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}
