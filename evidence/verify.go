package evidence

import (
	"context"

	edgev1 "ares/proto/ares/edge/v1"
)

// EntryVerdict is the per-record verification outcome.
type EntryVerdict struct {
	Index       int
	Record      *edgev1.EvidenceRecord
	HashOK      bool
	LinkOK      bool
	ContentOK   bool
	TimestampOK bool
	// Trusted is false for the first broken record and everything after it
	// (fail-closed per docs/EVIDENCE_MODEL.md §5 step 5).
	Trusted bool
}

// Report is the outcome of a full chain verification. Verification needs
// only the log and (for content checks) the vault artifacts; no secret keys
// are involved, so any auditor with read access can run it.
type Report struct {
	// ChainValid reports that hash and linkage hold for every record.
	ChainValid bool
	// BrokenAt is the index of the first hash/linkage break, or -1.
	BrokenAt int
	Entries  []EntryVerdict
}

// VerifyChain verifies an exported log against the vault without requiring
// a Chain instance: recomputes each record_hash from canonical bytes,
// checks previous_record_hash linkage (genesis rule at i=0), recomputes
// content_sha256 against the vault, and flags non-monotonic UTC
// recorded_at_unix regressions. Any hash or linkage break at i marks i and
// all subsequent records untrusted.
func VerifyChain(ctx context.Context, records []*edgev1.EvidenceRecord, store ArtifactStore) *Report {
	report := &Report{BrokenAt: -1}
	prevHash := GenesisPreviousRecordHash
	var prevTimestamp int64
	for i, rec := range records {
		verdict := EntryVerdict{Index: i, Record: rec}

		if rec == nil {
			verdict.HashOK = false
			verdict.LinkOK = false
			verdict.ContentOK = false
			verdict.TimestampOK = false
			if report.BrokenAt == -1 {
				report.BrokenAt = i
			}
			report.Entries = append(report.Entries, verdict)
			continue
		}

		expected, err := HashRecord(rec)
		verdict.HashOK = err == nil && rec.GetRecordHash() == expected

		verdict.LinkOK = rec.GetPreviousRecordHash() == prevHash

		content, found, err := store.Get(ctx, rec.GetRecordId())
		verdict.ContentOK = err == nil && found && HashContent(content) == rec.GetContentSha256()

		verdict.TimestampOK = rec.GetRecordedAtUnix() > 0 && (i == 0 || rec.GetRecordedAtUnix() >= prevTimestamp)

		if !verdict.HashOK || !verdict.LinkOK {
			if report.BrokenAt == -1 {
				report.BrokenAt = i
			}
		}
		verdict.Trusted = report.BrokenAt == -1 || i < report.BrokenAt

		report.Entries = append(report.Entries, verdict)
		prevHash = rec.GetRecordHash()
		prevTimestamp = rec.GetRecordedAtUnix()
	}
	report.ChainValid = report.BrokenAt == -1
	return report
}
