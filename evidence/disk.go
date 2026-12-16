package evidence

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	edgev1 "ares/proto/ares/edge/v1"
)

// recordIDPattern constrains record IDs used as artifact file names: no
// path separators, no leading dots, bounded length. Fail closed on
// anything that could escape the vault directory.
var recordIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

func validateRecordID(recordID string) error {
	if !recordIDPattern.MatchString(recordID) || strings.Contains(recordID, "..") {
		return fmt.Errorf("evidence: record_id %q is not a safe artifact name", recordID)
	}
	return nil
}

// FileArtifactStore is the on-disk ArtifactStore: content bytes live in
// <dir>/<record_id>.bin, written once with O_EXCL and fsynced, so a failed
// or repeated write can never silently replace an artifact. Get always
// returns a copy.
type FileArtifactStore struct {
	dir string
}

// NewFileArtifactStore creates dir if needed and returns the store rooted
// there.
func NewFileArtifactStore(dir string) (*FileArtifactStore, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("evidence: create vault dir: %w", err)
	}
	return &FileArtifactStore{dir: dir}, nil
}

func (s *FileArtifactStore) path(recordID string) (string, error) {
	if err := validateRecordID(recordID); err != nil {
		return "", err
	}
	return filepath.Join(s.dir, recordID+".bin"), nil
}

// Put stores content write-once. A second Put for the same recordID fails
// closed; the original artifact is never replaced.
func (s *FileArtifactStore) Put(ctx context.Context, recordID string, content []byte) error {
	path, err := s.path(recordID)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		if os.IsExist(err) {
			return fmt.Errorf("evidence: artifact %q already stored (write-once)", recordID)
		}
		return fmt.Errorf("evidence: create artifact %q: %w", recordID, err)
	}
	if _, err := f.Write(content); err != nil {
		f.Close()
		return fmt.Errorf("evidence: write artifact %q: %w", recordID, err)
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return fmt.Errorf("evidence: sync artifact %q: %w", recordID, err)
	}
	return f.Close()
}

// Get returns a copy of the stored artifact bytes, or (nil, false, nil)
// when absent.
func (s *FileArtifactStore) Get(ctx context.Context, recordID string) ([]byte, bool, error) {
	path, err := s.path(recordID)
	if err != nil {
		return nil, false, err
	}
	blob, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, false, nil
		}
		return nil, false, fmt.Errorf("evidence: read artifact %q: %w", recordID, err)
	}
	out := make([]byte, len(blob))
	copy(out, blob)
	return out, true, nil
}

// RecordLog persists stored records in ingestion order. Chain calls Append
// only after the vault Put succeeded; a failing Append fails the ingest
// closed without mutating the chain.
type RecordLog interface {
	Append(rec *edgev1.EvidenceRecord) error
}

// JSONLLog is the append-only disk log: one JSON EvidenceRecord object per
// line, fsynced on every append, guarded by a mutex so at most one writer
// extends the file.
type JSONLLog struct {
	mu   sync.Mutex
	file *os.File
	enc  *json.Encoder
}

// OpenJSONLLog opens (or creates) path for appending.
func OpenJSONLLog(path string) (*JSONLLog, error) {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return nil, fmt.Errorf("evidence: open jsonl log: %w", err)
	}
	enc := json.NewEncoder(f)
	return &JSONLLog{file: f, enc: enc}, nil
}

// Append writes one record as a single JSON line and fsyncs.
func (l *JSONLLog) Append(rec *edgev1.EvidenceRecord) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if err := l.enc.Encode(rec); err != nil {
		return fmt.Errorf("evidence: append jsonl record: %w", err)
	}
	if err := l.file.Sync(); err != nil {
		return fmt.Errorf("evidence: sync jsonl log: %w", err)
	}
	return nil
}

// Close flushes and closes the underlying file.
func (l *JSONLLog) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.file.Close()
}

// LoadRecords reads a JSONL log strictly: every non-empty line must be a
// complete EvidenceRecord JSON object; unknown fields, malformed JSON, or
// trailing garbage fail closed.
func LoadRecords(path string) ([]*edgev1.EvidenceRecord, error) {
	blob, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("evidence: read jsonl log: %w", err)
	}
	records := []*edgev1.EvidenceRecord{}
	lineNo := 0
	for offset := 0; offset <= len(blob); {
		var line []byte
		if idx := bytes.IndexByte(blob[offset:], '\n'); idx >= 0 {
			line = blob[offset : offset+idx]
			offset += idx + 1
		} else {
			line = blob[offset:]
			offset = len(blob) + 1
		}
		lineNo++
		trimmed := bytes.TrimSpace(line)
		if len(trimmed) == 0 {
			continue
		}
		rec, err := decodeRecordLine(trimmed)
		if err != nil {
			return nil, fmt.Errorf("evidence: jsonl line %d: %w", lineNo, err)
		}
		records = append(records, rec)
	}
	return records, nil
}

func decodeRecordLine(line []byte) (*edgev1.EvidenceRecord, error) {
	dec := json.NewDecoder(bytes.NewReader(line))
	dec.DisallowUnknownFields()
	rec := &edgev1.EvidenceRecord{}
	if err := dec.Decode(rec); err != nil {
		return nil, fmt.Errorf("malformed record JSON: %w", err)
	}
	var trailing json.RawMessage
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("trailing data after record JSON")
	}
	return rec, nil
}

// LoadChain rebuilds a Chain from an exported record slice, failing closed
// unless the log is internally intact: hashes and linkage must verify, and
// every record's artifact must match its content_sha256 in store. A
// non-empty log continues the existing chain head; an empty slice starts a
// fresh chain.
func LoadChain(store ArtifactStore, now func() time.Time, log RecordLog, records []*edgev1.EvidenceRecord) (*Chain, error) {
	if store == nil {
		return nil, fmt.Errorf("evidence: load chain requires a vault")
	}
	if len(records) > 0 {
		report := VerifyChain(context.Background(), records, store)
		if !report.ChainValid {
			if report.BrokenAt >= 0 {
				return nil, fmt.Errorf("evidence: log fails verification at record %d", report.BrokenAt)
			}
			return nil, fmt.Errorf("evidence: log fails verification")
		}
		for _, entry := range report.Entries {
			if !entry.ContentOK {
				return nil, fmt.Errorf("evidence: artifact for record %q missing or tampered", entry.Record.GetRecordId())
			}
		}
	}
	chain := NewWithLog(store, now, log)
	seen := make(map[string]struct{}, len(records))
	for _, rec := range records {
		if rec == nil {
			return nil, fmt.Errorf("evidence: log contains a nil record")
		}
		if _, dup := seen[rec.GetRecordId()]; dup {
			return nil, fmt.Errorf("evidence: duplicate record_id %q in log", rec.GetRecordId())
		}
		seen[rec.GetRecordId()] = struct{}{}
	}
	chain.records = records
	chain.byID = seen
	return chain, nil
}
