package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// killAuditGenesis is the previous_entry_hash of the first audit entry,
// mirroring the frozen evidence package's genesis convention.
const killAuditGenesis = "0000000000000000000000000000000000000000000000000000000000000000"

// killAuditEntry is one hash-chained record in the operator kill audit log.
// Content is kept inline as its exact JSON bytes so content_sha256 and
// entry_hash are always independently recomputable by an offline verifier.
type killAuditEntry struct {
	RecordID          string `json:"record_id"`
	RecordedAtUnix    int64  `json:"recorded_at_unix"`
	ScopeID           string `json:"scope_id"`
	Content           string `json:"content"`
	ContentSha256     string `json:"content_sha256"`
	PreviousEntryHash string `json:"previous_entry_hash"`
	EntryHash         string `json:"entry_hash"`
}

// killAuditHashInput is the deterministic preimage of entry_hash.
type killAuditHashInput struct {
	RecordID          string `json:"record_id"`
	RecordedAtUnix    int64  `json:"recorded_at_unix"`
	ScopeID           string `json:"scope_id"`
	Content           string `json:"content"`
	ContentSha256     string `json:"content_sha256"`
	PreviousEntryHash string `json:"previous_entry_hash"`
}

func killAuditEntryHash(in killAuditHashInput) (string, error) {
	raw, err := json.Marshal(in)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

func killAuditContentHash(content string) string {
	sum := sha256.Sum256([]byte(content))
	return hex.EncodeToString(sum[:])
}

// appendKillAudit appends one hash-chained entry to path. It verifies the
// existing log first and fails closed on any corruption, so a tampered
// audit file can never be silently extended.
func appendKillAudit(path, recordID, scopeID, content string, now time.Time) (*killAuditEntry, error) {
	lastHash, count, err := verifyKillAuditLog(path)
	if err != nil {
		return nil, fmt.Errorf("existing kill audit log failed verification, refusing to append: %w", err)
	}
	if count == 0 {
		lastHash = killAuditGenesis
	}
	entry := &killAuditEntry{
		RecordID:          recordID,
		RecordedAtUnix:    now.Unix(),
		ScopeID:           scopeID,
		Content:           content,
		ContentSha256:     killAuditContentHash(content),
		PreviousEntryHash: lastHash,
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
		return nil, fmt.Errorf("hash kill audit entry: %w", err)
	}
	entry.EntryHash = hash

	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("create kill audit directory: %w", err)
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open kill audit log: %w", err)
	}
	defer f.Close()
	line, err := json.Marshal(entry)
	if err != nil {
		return nil, fmt.Errorf("encode kill audit entry: %w", err)
	}
	if _, err := f.Write(append(line, '\n')); err != nil {
		return nil, fmt.Errorf("append kill audit entry: %w", err)
	}
	return entry, nil
}

// verifyKillAuditLog recomputes every content hash, entry hash, and chain
// link in the log. It returns the last entry hash and entry count; an empty
// or missing log is valid with count 0.
func verifyKillAuditLog(path string) (lastHash string, count int, err error) {
	f, err := os.Open(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", 0, nil
		}
		return "", 0, fmt.Errorf("open kill audit log: %w", err)
	}
	defer f.Close()

	previous := killAuditGenesis
	sc := bufio.NewScanner(f)
	lineNo := 0
	for sc.Scan() {
		lineNo++
		if sc.Text() == "" {
			continue
		}
		var entry killAuditEntry
		if err := json.Unmarshal(sc.Bytes(), &entry); err != nil {
			return "", 0, fmt.Errorf("entry %d: decode: %w", lineNo, err)
		}
		if entry.RecordID == "" || entry.ScopeID == "" || entry.Content == "" {
			return "", 0, fmt.Errorf("entry %d: record_id, scope_id and content must not be empty", lineNo)
		}
		if entry.RecordedAtUnix <= 0 {
			return "", 0, fmt.Errorf("entry %d: recorded_at_unix must be positive", lineNo)
		}
		if want := killAuditContentHash(entry.Content); want != entry.ContentSha256 {
			return "", 0, fmt.Errorf("entry %d: content_sha256 mismatch (content tampered)", lineNo)
		}
		if entry.PreviousEntryHash != previous {
			return "", 0, fmt.Errorf("entry %d: previous_entry_hash mismatch (chain broken)", lineNo)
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
			return "", 0, fmt.Errorf("entry %d: recompute entry hash: %w", lineNo, err)
		}
		if hash != entry.EntryHash {
			return "", 0, fmt.Errorf("entry %d: entry_hash mismatch (record tampered)", lineNo)
		}
		previous = entry.EntryHash
		count++
	}
	if err := sc.Err(); err != nil {
		return "", 0, fmt.Errorf("read kill audit log: %w", err)
	}
	return previous, count, nil
}
