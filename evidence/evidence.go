// Package evidence implements Phase 5: the Evidence Broker and hash-linked
// vault. The log is append-only and single-writer (only this broker
// appends; the AI planner and the Edge never hold append rights), artifact
// bytes live in the ArtifactStore outside the records and outside Edge
// tmpfs, and every failure path is fail-closed per docs/EVIDENCE_MODEL.md.
package evidence

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"

	"google.golang.org/protobuf/proto"

	edgev1 "ares/proto/ares/edge/v1"
)

// GenesisPreviousRecordHash is the previous_record_hash of the first record
// in a chain: 64 ASCII zeros per docs/EVIDENCE_MODEL.md §4.
const GenesisPreviousRecordHash = "0000000000000000000000000000000000000000000000000000000000000000"

// CanonicalRecordBytes returns the deterministic protobuf serialization of
// rec with record_hash unset (RecordData): every frozen field except the
// record's own hash, with no language- or map-dependent encoding.
func CanonicalRecordBytes(rec *edgev1.EvidenceRecord) ([]byte, error) {
	if rec == nil {
		return nil, fmt.Errorf("evidence: record is nil")
	}
	clone, ok := proto.Clone(rec).(*edgev1.EvidenceRecord)
	if !ok {
		return nil, fmt.Errorf("evidence: proto.Clone returned unexpected type")
	}
	clone.RecordHash = ""
	canonical, err := proto.MarshalOptions{Deterministic: true}.Marshal(clone)
	if err != nil {
		return nil, fmt.Errorf("evidence: canonical marshal: %w", err)
	}
	return canonical, nil
}

// HashRecord computes record_hash = SHA-256(canonical RecordData) as
// lowercase hex. It ignores any record_hash value already set on rec.
func HashRecord(rec *edgev1.EvidenceRecord) (string, error) {
	canonical, err := CanonicalRecordBytes(rec)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(canonical)
	return hex.EncodeToString(sum[:]), nil
}

// HashContent returns the lowercase-hex SHA-256 of artifact content bytes.
func HashContent(content []byte) string {
	sum := sha256.Sum256(content)
	return hex.EncodeToString(sum[:])
}
