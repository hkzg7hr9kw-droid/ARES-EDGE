package anchor

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

var (
	// ErrRecordMissing reports that the sink root has no record for the
	// receipt's checkpoint.
	ErrRecordMissing = errors.New("anchor: anchored record missing")
	// ErrRecordConflict reports an attempt to anchor a different payload
	// or checkpoint under an already-anchored key; existing records are
	// never overwritten.
	ErrRecordConflict = errors.New("anchor: anchored record conflict")
	// ErrRecordInvalid reports a stored record that is unreadable,
	// malformed, or internally inconsistent.
	ErrRecordInvalid = errors.New("anchor: anchored record invalid")
)

// fileSinkRecord is the deterministic record stored on disk. It carries no
// wall-clock field so two identical Puts produce byte-identical records and
// are therefore idempotent; recency is only in the returned Receipt.
type fileSinkRecord struct {
	CheckpointID     string            `json:"checkpoint_id"`
	PayloadSha256    string            `json:"payload_sha256"`
	Payload          []byte            `json:"payload"`
	SignedCheckpoint *SignedCheckpoint `json:"signed_checkpoint"`
}

// FileSink is the local file witness sink: an InclusionVerifier that stores
// each anchored checkpoint, its payload, and their digests as one immutable
// -by-convention JSON record under the sink root, keyed by checkpoint ID.
// Records are created atomically (temp file + hard link) and never
// overwritten or mutated; a conflicting Put for an anchored key fails
// closed. FileSink is safe for concurrent use.
type FileSink struct {
	root string
	now  func() time.Time
	mu   sync.Mutex
}

// NewFileSink fail-closes on an empty root and creates it with 0700 if
// missing.
func NewFileSink(root string) (*FileSink, error) {
	if strings.TrimSpace(root) == "" {
		return nil, fmt.Errorf("anchor: file sink root must not be empty")
	}
	if err := os.MkdirAll(root, 0o700); err != nil {
		return nil, fmt.Errorf("anchor: create file sink root: %w", err)
	}
	return &FileSink{root: root, now: time.Now}, nil
}

// Put validates sc and payload, then anchors them under the deterministic
// checkpoint key. An identical Put is idempotent and returns the same
// receipt; a conflicting Put — same key, different payload or checkpoint —
// fails closed. Implements the AnchorSink write half of the file witness.
func (s *FileSink) Put(ctx context.Context, sc *SignedCheckpoint, payload []byte) (*Receipt, error) {
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("anchor: put cancelled: %w", err)
	}
	if err := sc.Validate(); err != nil {
		return nil, err
	}
	if len(payload) == 0 {
		return nil, fmt.Errorf("anchor: payload must not be empty")
	}
	id, err := checkpointID(sc)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(payload)
	record := &fileSinkRecord{
		CheckpointID:     id,
		PayloadSha256:    hex.EncodeToString(sum[:]),
		Payload:          payload,
		SignedCheckpoint: sc,
	}
	data, err := json.Marshal(record)
	if err != nil {
		return nil, fmt.Errorf("anchor: marshal file sink record: %w", err)
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("anchor: put cancelled: %w", err)
	}
	final := s.recordPath(id)
	if existing, rerr := os.ReadFile(final); rerr == nil {
		if subtle.ConstantTimeCompare(existing, data) == 1 {
			return s.receipt(sc, id), nil
		}
		return nil, fmt.Errorf("%w: checkpoint %s is already anchored with different content", ErrRecordConflict, id)
	} else if !errors.Is(rerr, fs.ErrNotExist) {
		return nil, fmt.Errorf("%w: read existing record: %v", ErrRecordInvalid, rerr)
	}

	tmp, err := os.CreateTemp(s.root, ".anchor-tmp-*")
	if err != nil {
		return nil, fmt.Errorf("anchor: create temp record: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := func() { _ = os.Remove(tmpName) }
	if _, err := tmp.Write(data); err != nil {
		cleanup()
		_ = tmp.Close()
		return nil, fmt.Errorf("anchor: write temp record: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		_ = tmp.Close()
		return nil, fmt.Errorf("anchor: sync temp record: %w", err)
	}
	if err := tmp.Close(); err != nil {
		cleanup()
		return nil, fmt.Errorf("anchor: close temp record: %w", err)
	}
	if err := os.Link(tmpName, final); err != nil {
		cleanup()
		if errors.Is(err, fs.ErrExist) {
			existing, rerr := os.ReadFile(final)
			if rerr == nil && subtle.ConstantTimeCompare(existing, data) == 1 {
				return s.receipt(sc, id), nil
			}
			return nil, fmt.Errorf("%w: checkpoint %s is already anchored with different content", ErrRecordConflict, id)
		}
		return nil, fmt.Errorf("anchor: link anchored record: %w", err)
	}
	cleanup()
	return s.receipt(sc, id), nil
}

// VerifyInclusion fail-closes a receipt against the sink root: checkpoint
// binding, receipt URI structure, existence of the record, internal
// record integrity, payload digest, and binding of the stored checkpoint to
// the passed SignedCheckpoint. Implements the frozen anchor.InclusionVerifier
// contract exactly.
func (s *FileSink) VerifyInclusion(ctx context.Context, receipt *Receipt, sc *SignedCheckpoint) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("anchor: verification cancelled: %w", err)
	}
	if err := sc.Validate(); err != nil {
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
	if !ctEqual(receipt.ReceiptURI, s.receiptURI(id)) {
		return fmt.Errorf("%w: receipt uri %q, want %q", ErrInvalidReceiptURI, receipt.ReceiptURI, s.receiptURI(id))
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("anchor: verification cancelled: %w", err)
	}
	raw, err := os.ReadFile(s.recordPath(id))
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("%w: no record for checkpoint %s", ErrRecordMissing, id)
		}
		return fmt.Errorf("%w: read record: %v", ErrRecordInvalid, err)
	}
	var record fileSinkRecord
	if err := json.Unmarshal(raw, &record); err != nil {
		return fmt.Errorf("%w: decode record: %v", ErrRecordInvalid, err)
	}
	if !ctEqual(record.CheckpointID, id) || record.SignedCheckpoint == nil || len(record.Payload) == 0 {
		return fmt.Errorf("%w: record does not bind checkpoint %s", ErrRecordInvalid, id)
	}
	sum := sha256.Sum256(record.Payload)
	if !ctEqual(record.PayloadSha256, hex.EncodeToString(sum[:])) {
		return fmt.Errorf("%w: stored payload digest does not match the stored payload", ErrDigestMismatch)
	}
	current, err := json.Marshal(sc)
	if err != nil {
		return fmt.Errorf("anchor: marshal signed checkpoint: %w", err)
	}
	stored, err := json.Marshal(record.SignedCheckpoint)
	if err != nil {
		return fmt.Errorf("%w: re-encode stored checkpoint: %v", ErrRecordInvalid, err)
	}
	if !ctEqual(string(current), string(stored)) {
		return fmt.Errorf("%w: stored checkpoint does not match the verified signed checkpoint", ErrDigestMismatch)
	}
	return nil
}

func (s *FileSink) recordName(checkpointIDHex string) string {
	return checkpointIDHex + ".json"
}

func (s *FileSink) recordPath(checkpointIDHex string) string {
	return filepath.Join(s.root, s.recordName(checkpointIDHex))
}

func (s *FileSink) receiptURI(checkpointIDHex string) string {
	return "file://" + s.recordPath(checkpointIDHex)
}

func (s *FileSink) receipt(sc *SignedCheckpoint, id string) *Receipt {
	return &Receipt{
		CheckpointID:   id,
		SinkID:         "file-witness://" + s.root,
		ReceiptURI:     s.receiptURI(id),
		ReceivedAtUnix: s.now().UTC().Unix(),
	}
}
