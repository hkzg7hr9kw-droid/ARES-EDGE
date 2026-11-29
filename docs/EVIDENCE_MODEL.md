# ARES-EDGE Evidence Model v0.1

**Status:** Phase 0 Contract Specification
**Scope:** Ingestion, hashing, hash-linkage, storage, and verification of forensic evidence produced by ARES-EDGE executions. Aligned with `proto/ares_edge_v1.proto` (`EvidenceRecord`, `Capability`, `KillReason`) and `docs/THREAT_MODEL.md` (T11).

---

## 1. Design Rules

- **Append-only:** The evidence log is an append-only, hash-linked sequence of `EvidenceRecord` entries. No update, rewrite, reorder, or deletion path exists.
- **Zero sensitive state on Edge:** Raw artifacts and scan evidence never reside on the Edge beyond transient handoff. Artifacts enter via the **Evidence Broker** and are persisted in the evidence vault (Phase 5+); the Edge `tmpfs` retains nothing.
- **UTC only:** `recorded_at_unix` is a UTC wall-clock timestamp. Monotonic clocks are never serialized into evidence records.
- **Fail-closed:** Any hash mismatch, broken linkage, or unparseable record marks the chain (and everything after the break) unverified; verification errors are deny/signaled, never silently repaired.

## 2. EvidenceRecord Schema (frozen field numbers)

```text
message EvidenceRecord {
  string   record_id            = 1;  // unique record identifier
  int64    recorded_at_unix     = 2;  // UTC wall clock at record creation
  string   content_sha256       = 3;  // SHA-256 hex of the artifact content
  string   previous_record_hash = 4;  // record_hash of the prior entry
  string   record_hash          = 5;  // hash of this record (see §4)
  string   scope_id             = 6;  // SignedScope under which content was produced
  Capability capability         = 7;  // CAP_RECON_DNS / CAP_RECON_HTTP / CAP_RECON_PORTSCAN
}
```

- `content` bytes are deliberately **not** part of the record: the vault stores artifacts separately, and the record carries only the digest. This keeps records small, prevents unbounded message growth, and means possession of the log does not confer possession of evidence content.
- `scope_id` binds every artifact to the human-signed `SignedScope` that authorized its production; `capability` binds it to the strictly typed capability used.

## 3. Ingestion Path

```text
Sandbox/Broker output (untrusted)
      │
      ▼
Evidence Broker (Phase 5+)
      │  computes content_sha256, assigns record_id,
      │  reads chain head (previous_record_hash)
      ▼
append-only EvidenceRecord log (vault)
```

- Only the Evidence Broker appends. No other component, including the AI layer and the Edge runtime, holds append rights.
- Ingestion is fail-closed: a record that cannot be hashed, linked, or attributed to a valid `scope_id` + `capability` pair is rejected, not logged in degraded form.

## 4. Hash Chain

Canonicalization is deterministic and covers every frozen field except `record_hash` itself:

```text
ScopeData analogue:
RecordData = canonical(
    record_id,
    recorded_at_unix,
    content_sha256,
    previous_record_hash,
    scope_id,
    capability,
)
record_hash          = SHA-256(RecordData)
previous_record_hash = record_hash of the immediately preceding record
```

- **Genesis record:** the first record uses `previous_record_hash = 0000000000000000000000000000000000000000000000000000000000000000` (64 ASCII zeros).
- `canonical(...)` is the deterministic protobuf serialization of an `EvidenceRecord` message with `record_hash` unset — no language-specific encodings, no map iteration order dependence (the frozen schema has no map fields in `EvidenceRecord`).
- `content_sha256` is the lowercase hex-encoded SHA-256 of the artifact bytes, ensuring any single-bit artifact change breaks verification even if the vault copy is later replaced.

## 5. Verification Procedure

For each record `R[i]` in sequence:

1. Recompute `record_hash` from the canonical fields; a mismatch → chain invalid at `i`.
2. Check `R[i].previous_record_hash == R[i-1].record_hash` (genesis rule for `i = 0`); a mismatch → chain invalid at `i`.
3. Recompute `content_sha256` against the vault artifact; a mismatch → record `i` unverified (content tampered or replaced), chain linkage may still be intact.
4. Confirm `recorded_at_unix` is UTC-consistent and non-decreasing across the chain (advisory: strictly monotonic timestamps are not required, but regressing timestamps flag operator interference).
5. Any failure at step 1–2 → everything at or after `i` is treated as untrusted: fail-closed for downstream forensic reliance, alert for operator investigation.

Verification requires only the log and (for step 3) the artifact blobs; no secret keys are involved, so verification is possible by any auditor with read access.

## 6. Interaction with Kill and Audit Semantics

- Kill actions (`KILL_HUMAN`, `KILL_WATCHDOG`, `KILL_SCOPE_REVOKED`, `KILL_POLICY_VIOLATION`, `KILL_PIPE_FAILURE`) are recorded as evidence at the same ingestion path so every transition into `SAFE_STATE` is forensically reconstructable.
- Evidence preservation on kill is policy-driven; wiping `tmpfs` is a `KillReason`-driven behavior, never a caller-supplied boolean, and it never touches the vault log (append-only by construction).
- Human authorization events (`SignedScope` issuance, revocation) are hashed into the same chain discipline in the audit domain; scope artifacts are never stored raw on the Edge.

## 7. Non-Goals at v0.1

- No distributed consensus or multi-writer merge: exactly one writer (the Evidence Broker) per chain.
- No confidentiality guarantees for artifact blobs beyond the vault's own access controls; the log provides integrity and tamper evidence, not encryption.
- No implementation in this phase: `evidence/` and `audit/` land in Phase 5; until then, `EvidenceRecord` is a frozen wire schema only.
