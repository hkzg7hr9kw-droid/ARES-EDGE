package evidence

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	edgev1 "ares/proto/ares/edge/v1"
)

// ErrIngestRejected reports a fail-closed ingestion refusal: the record was
// not logged in any form and the chain head is untouched.
var ErrIngestRejected = errors.New("evidence: ingest rejected")

// Chain is the single-writer append-only evidence log. Exactly one Chain
// instance exists per vault; its mutex serializes read-head → hash →
// vault-Put → append so concurrent writers can never link to the same head.
type Chain struct {
	mu      sync.Mutex
	store   ArtifactStore
	now     func() time.Time
	log     RecordLog
	records []*edgev1.EvidenceRecord
	byID    map[string]struct{}
}

// New builds an Evidence Broker chain over store. now may be nil for the
// UTC wall clock.
func New(store ArtifactStore, now func() time.Time) *Chain {
	return NewWithLog(store, now, nil)
}

// NewWithLog builds a chain that additionally persists every ingested
// record to log after the vault Put succeeds. A failing Append fails the
// ingest closed without mutating the chain.
func NewWithLog(store ArtifactStore, now func() time.Time, log RecordLog) *Chain {
	if now == nil {
		now = time.Now
	}
	return &Chain{store: store, now: now, log: log, byID: make(map[string]struct{})}
}

// Ingest validates, hashes, links, stores the artifact bytes in the vault,
// optionally appends the stored record to the disk log, and only then
// appends the record and advances the chain head. A failed vault write or
// log append leaves the chain untouched (fail closed); caller-supplied
// record_hash, previous_record_hash, and content_sha256 are never trusted.
func (c *Chain) Ingest(ctx context.Context, rec *edgev1.EvidenceRecord, content []byte) (*edgev1.EvidenceRecord, error) {
	if rec == nil {
		return nil, fmt.Errorf("%w: record is nil", ErrIngestRejected)
	}
	if rec.GetRecordId() == "" {
		return nil, fmt.Errorf("%w: record_id must not be empty", ErrIngestRejected)
	}
	if rec.GetScopeId() == "" {
		return nil, fmt.Errorf("%w: scope_id must not be empty", ErrIngestRejected)
	}
	if rec.GetCapability() == edgev1.Capability_CAP_UNSPECIFIED {
		return nil, fmt.Errorf("%w: capability must not be CAP_UNSPECIFIED", ErrIngestRejected)
	}
	if rec.GetRecordedAtUnix() <= 0 {
		return nil, fmt.Errorf("%w: recorded_at_unix must be a positive UTC unix timestamp", ErrIngestRejected)
	}

	stored := &edgev1.EvidenceRecord{
		RecordId:       rec.GetRecordId(),
		RecordedAtUnix: rec.GetRecordedAtUnix(),
		ContentSha256:  HashContent(content),
		ScopeId:        rec.GetScopeId(),
		Capability:     rec.GetCapability(),
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	if _, exists := c.byID[stored.GetRecordId()]; exists {
		return nil, fmt.Errorf("%w: record_id %q already ingested", ErrIngestRejected, stored.GetRecordId())
	}

	if len(c.records) == 0 {
		stored.PreviousRecordHash = GenesisPreviousRecordHash
	} else {
		stored.PreviousRecordHash = c.records[len(c.records)-1].GetRecordHash()
	}
	hash, err := HashRecord(stored)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrIngestRejected, err)
	}
	stored.RecordHash = hash

	if err := c.store.Put(ctx, stored.GetRecordId(), content); err != nil {
		return nil, fmt.Errorf("%w: vault write failed, chain head untouched: %w", ErrIngestRejected, err)
	}

	if c.log != nil {
		if err := c.log.Append(stored); err != nil {
			return nil, fmt.Errorf("%w: log append failed, chain head untouched: %w", ErrIngestRejected, err)
		}
	}

	c.records = append(c.records, stored)
	c.byID[stored.GetRecordId()] = struct{}{}
	return stored, nil
}

// Records returns a snapshot of the log for export and independent audit.
func (c *Chain) Records() []*edgev1.EvidenceRecord {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]*edgev1.EvidenceRecord, len(c.records))
	copy(out, c.records)
	return out
}

// Store exposes the vault for export and independent audit.
func (c *Chain) Store() ArtifactStore {
	return c.store
}

// Verify delegates to the package-level VerifyChain on a snapshot of the
// log, so broker-side and auditor-side verification share one codepath.
func (c *Chain) Verify(ctx context.Context) *Report {
	return VerifyChain(ctx, c.Records(), c.store)
}
