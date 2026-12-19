package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func appendTestAuditEntry(t *testing.T, path, id string, now time.Time) {
	t.Helper()
	if _, err := appendKillAudit(path, id, "operator-kill", `{"event":"operator_emergency_kill","target":"edge-1"}`, now); err != nil {
		t.Fatalf("appendKillAudit(%s): %v", id, err)
	}
}

func TestKillAuditAppendAndVerify(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit", "kill-audit.log")
	now := time.Unix(1700000000, 0).UTC()
	appendTestAuditEntry(t, path, "kill-1", now)
	appendTestAuditEntry(t, path, "kill-2", now.Add(time.Second))

	lastHash, count, err := verifyKillAuditLog(path)
	if err != nil {
		t.Fatalf("verifyKillAuditLog: %v", err)
	}
	if count != 2 {
		t.Fatalf("count = %d, want 2", count)
	}
	if len(lastHash) != 64 {
		t.Fatalf("lastEntryHash length = %d, want 64 hex chars", len(lastHash))
	}
}

func TestKillAuditEmptyAndMissingLogVerify(t *testing.T) {
	dir := t.TempDir()
	lastHash, count, err := verifyKillAuditLog(filepath.Join(dir, "missing.log"))
	if err != nil || count != 0 || lastHash != "" {
		t.Fatalf("missing log: count=%d lastHash=%q err=%v, want clean empty result", count, lastHash, err)
	}
	empty := filepath.Join(dir, "empty.log")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, count, err := verifyKillAuditLog(empty); err != nil || count != 0 {
		t.Fatalf("empty log: count=%d err=%v, want 0/nil", count, err)
	}
}

func TestKillAuditDetectsTampering(t *testing.T) {
	now := time.Unix(1700000000, 0).UTC()
	setup := func(t *testing.T) string {
		path := filepath.Join(t.TempDir(), "kill-audit.log")
		appendTestAuditEntry(t, path, "kill-1", now)
		appendTestAuditEntry(t, path, "kill-2", now.Add(time.Second))
		return path
	}

	t.Run("ContentTampered", func(t *testing.T) {
		path := setup(t)
		lines := readAuditLines(t, path)
		var entry killAuditEntry
		if err := json.Unmarshal([]byte(lines[0]), &entry); err != nil {
			t.Fatal(err)
		}
		entry.Content = `{"event":"operator_emergency_kill","target":"edge-9"}`
		lines[0] = mustMarshal(t, entry)
		writeAuditLines(t, path, lines)
		if _, _, err := verifyKillAuditLog(path); err == nil || !strings.Contains(err.Error(), "content_sha256 mismatch") {
			t.Fatalf("content tampering must be detected, got err=%v", err)
		}
	})

	t.Run("EntryHashTampered", func(t *testing.T) {
		path := setup(t)
		lines := readAuditLines(t, path)
		var entry killAuditEntry
		if err := json.Unmarshal([]byte(lines[1]), &entry); err != nil {
			t.Fatal(err)
		}
		entry.EntryHash = strings.Repeat("f", 64)
		lines[1] = mustMarshal(t, entry)
		writeAuditLines(t, path, lines)
		if _, _, err := verifyKillAuditLog(path); err == nil || !strings.Contains(err.Error(), "entry_hash mismatch") {
			t.Fatalf("entry_hash tampering must be detected, got err=%v", err)
		}
	})

	t.Run("ChainLinkBroken", func(t *testing.T) {
		path := setup(t)
		lines := readAuditLines(t, path)
		var entry killAuditEntry
		if err := json.Unmarshal([]byte(lines[1]), &entry); err != nil {
			t.Fatal(err)
		}
		entry.PreviousEntryHash = killAuditGenesis
		lines[1] = mustMarshal(t, entry)
		writeAuditLines(t, path, lines)
		if _, _, err := verifyKillAuditLog(path); err == nil || !strings.Contains(err.Error(), "previous_entry_hash mismatch") {
			t.Fatalf("broken chain link must be detected, got err=%v", err)
		}
	})

	t.Run("GarbageLine", func(t *testing.T) {
		path := setup(t)
		if err := os.WriteFile(path, []byte("not json\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, _, err := verifyKillAuditLog(path); err == nil {
			t.Fatal("garbage line must fail verification")
		}
	})
}

func TestKillAuditRefusesAppendOverCorruptLog(t *testing.T) {
	path := filepath.Join(t.TempDir(), "kill-audit.log")
	now := time.Unix(1700000000, 0).UTC()
	appendTestAuditEntry(t, path, "kill-1", now)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var entry killAuditEntry
	if err := json.Unmarshal(raw, &entry); err != nil {
		t.Fatal(err)
	}
	entry.Content = `{"tampered":true}`
	if err := os.WriteFile(path, []byte(mustMarshal(t, entry)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := appendKillAudit(path, "kill-2", "operator-kill", `{"event":"x"}`, now); err == nil {
		t.Fatal("append over a corrupt audit log must fail closed")
	}
}

func readAuditLines(t *testing.T, path string) []string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return strings.Split(strings.TrimRight(string(raw), "\n"), "\n")
}

func writeAuditLines(t *testing.T, path string, lines []string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
}

func mustMarshal(t *testing.T, v any) string {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}
