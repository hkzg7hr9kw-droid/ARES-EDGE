# ARES-EDGE Audit & Compliance Check (`ACC`) Register

Canonical tracking ledger for findings `ACC-001` through `ACC-017`.

---

## Baseline & Governance

- **Baseline Commit (merged `main`):** `9edd6bf48be52e783ceff82226ce35b3138ce814` (short `9edd6bf`) — merge of PR #3 (`vibe/phase0-2-corrective-7d03c4`, head `29031efb3a9f65b270c71bec331255f1070d930b`) into `main`, recorded via `git rev-parse HEAD` after `git pull origin main`.
- **PR #3 merge reference:** `Merge pull request #3 from hkzg7hr9kw-droid/vibe/phase0-2-corrective-7d03c4` (commit `9edd6bf`, parent `9066d80` + `29031ef`).
- **Zero-Sensitive-State Invariant:** Hardened Edge components must never persist policy documents, signed scopes, or private/signing keys to disk. At baseline `9edd6bf` no file-write or persistence API exists in `pipe/`, `policy/`, or `broker/`; all dispatch/scope/session state is in-memory (maps, atomics, mutex-protected structs).
- **Evidence Gate for `VERIFIED`:** An item may be marked `VERIFIED` only when backed by (1) exact repository file path(s) and symbol(s) at the recorded baseline commit, **and** (2) a passing uncached race test (`go test -race -count=1 ./...`) that directly exercises the requirement.
- **No Silent Rewrites:** Historical notes are never erased. Status changes append dated rows to the Verification Log.

### Allowed Status Values

| Status | Meaning |
|---|---|
| `UNVERIFIED` | Initial/open state; no canonical source + race-test proof recorded at current baseline. |
| `VERIFIED` | Confirmed in code at the recorded commit and proven by passing `go test -race -count=1` test(s). |
| `DEFERRED_PHASE_3` | Valid requirement scoped to Phase 3 (`broker/`, sandbox, watchdog, typed execution handlers); gated until Phase 0–2 invariants pass. |
| `DEFERRED_PHASE_4` | Valid requirement scoped to Phase 4 (evidence vault, audit chain, reporting, recovery). |
| `OPEN_DEFECT` | Known bug, race, or security/policy gap requiring a code fix and regression test before closing. |
| `SPEC_AMBIGUITY` | Requirement wording or wire/state behavior is underspecified in `docs/` or `.proto` and needs explicit design sign-off. |

---

## Verified Fixes Summary (`FIX-A` – `FIX-F`)

All six corrective fixes landed via PR #3 and are verified at baseline `9edd6bf` by the uncached race suite below.

| Fix | Requirement (as implemented) | Exact File(s) & Symbol(s) | Passing Test(s) |
|---|---|---|---|
| `FIX-A` | `ClientSession.CommitEpoch` resets both per-plane sequence counters to 0 in the same critical section, so each new epoch starts sequences cleanly at 1 with no stale carryover. | `pipe/transport.go` — `ClientSession.CommitEpoch` (resets `controlSeq`, `dataSeq`) | `TestClientSessionCommitEpochResetsSequences`, `TestClientSessionSequenceAllocationFailsClosed` |
| `FIX-B` | Frame admission holds the session mutex, so no `AcceptControl`/`AcceptData` call can straddle a cross-plane epoch advance; Control and Data planes advance atomically under coordinated locking. | `pipe/session.go` — `SessionGate.AcceptControl`, `SessionGate.AcceptData`, `SessionGate.AdvanceEpoch` | `TestSessionGateAdmissionAtomicWithEpochAdvance`, `TestSessionGateAdvanceEpochCoversBothPlanes`, `TestSessionGateConcurrentAdmission`, `TestStreamGateAcceptDuringEpochAdvance` |
| `FIX-C` | A rejected epoch proposal reports the peer's committed epoch in the frozen `HandshakeResponse.active_epoch` field; the client adopts it (`ResyncEpoch`) only on epoch-regression rejections, bounded to `maxConsecutiveResyncs = 4` consecutive resyncs, and proposes `CommittedEpoch + 1` instead of spinning on a dead epoch. | `pipe/transport.go` — `TransportServer.Handshake` (rejection sets `rej.ActiveEpoch`), `ClientSession.ResyncEpoch`, `TransportClient.connectAndRun` (reason-filtered resync), `TransportClient.RunWithReconnect` (resync bound); `pipe/session.go` — `maxConsecutiveResyncs`; frozen field: `HandshakeResponse.active_epoch = 2` (no `.proto` change) | `TestTransportClientResyncsAfterLostHandshakeResponse`, `TestClientSessionResyncEpoch`, `TestRunWithReconnectBoundsConsecutiveResyncs`, `TestResyncNeverFiresOnNonEpochRejections`, `TestTransportServerHandshakeCommitsEpochAndRejectsRegression` |
| `FIX-D` | Transport identity derives from explicit SANs only (URI SAN, then DNS SAN, then SHA-256 fingerprint); CommonName is never trusted; identity is rotation-stable and keys transport state only — authorization remains exclusively with the signed-scope policy engine. | `pipe/transport.go` — `clientIdentity` (URI SAN → DNS SAN → fingerprint), `DefaultClientLeafVerifier` | `TestClientIdentityPrefersExplicitSANs`, `TestTransportServerRejectsUnauthenticatedClient` |
| `FIX-E` | Dispatch admission is one mutex-guarded atomic step (revocation, UTC expiry, scope rotation, health, policy generation, per-scope `max_requests_per_sec` fixed window) minting a single-use lease bound to policy generation and intent TTL; a watchdog kills leases on TTL expiry or dispatch-context cancellation, and `AuthorizeExecution` re-verifies revocation/health/generation pre-execution. | `broker/broker.go` — `Broker.Dispatch`, `Broker.admitRate`, `Broker.watchdog`, `Broker.killLease`, `Broker.AuthorizeExecution`, `Lease.Consume`, `Lease.Release`, `Broker.SetPolicyGeneration` | `TestDispatchIssuesSingleUseLease`, `TestDispatchDeniesRevokedUnhealthyAndRotated`, `TestDispatchDeniesExpiredScope`, `TestDispatchEnforcesMaxRequestsPerSec`, `TestAuthorizeExecutionRejectsStaleGeneration`, `TestAuthorizeExecutionRechecksRevocationAndHealth`, `TestLeaseWatchdogKillsOnTTLExpiry`, `TestLeaseWatchdogKillsOnContextCancellation`, `TestLeaseReleaseStopsWatchdogWithoutKill` |
| `FIX-F` | Strict `CAP_RECON_HTTP` egress validation before any outbound connection: `http`/`https` schemes only, no userinfo, explicit-or-default (80/443) port in `allowed_ports`, host authorized by scope, IPv6 zone identifiers rejected, DNS pre-resolution with forbidden-IP-class rejection (loopback/private/link-local/multicast/unspecified/metadata), connect-time control-hook re-check of the dialed IP, every redirect hop re-validated with credential headers stripped on host change and a 10-hop cap, and response bodies capped at 1 MiB. | `broker/http.go` — `ValidateHTTPTarget`, `forbiddenIP`, `validateResolvedIPs`, `HTTPExecutor.controlConn`, `HTTPExecutor.redirectPolicy`, `HTTPExecutor.Execute`, `limitBody`, `DrainAndClose`, `maxRedirectHops`, `maxResponseBodyBytes`, `sensitiveRedirectHeaders`; `policy/engine.go` — exported `TargetAuthorized`, `PortAllowed` (behavior-neutral) | `TestValidateHTTPTarget`, `TestValidateHTTPTargetRejectsIPv6ZoneIDs`, `TestForbiddenIPClasses`, `TestControlConnBlocksForbiddenAddresses`, `TestRedirectPolicyRevalidatesEveryHop`, `TestRedirectPolicyStripsSensitiveHeadersOnHostChange`, `TestExecuteHTTPEndToEnd`, `TestExecuteBlocksPrivateResolution`, `TestExecuteBlocksOffScopeRedirect`, `TestExecuteRequiresLiveLease`, `TestExecuteCapsResponseBodyReads` |

### Uncached verification at baseline `9edd6bf` (recorded 2026-12-15 05:12 UTC)

```
$ go build ./...      → exit 0
$ go vet ./...        → exit 0
$ go test -race -count=1 ./...
ok   ares/broker  1.139s
ok   ares/pipe    2.443s
ok   ares/policy  1.047s
?    ares/proto/ares/edge/v1  [no test files]
```

Targeted FIX-A–F race runs (all `-count=1`, uncached): 7/7 pipe FIX tests PASS (`ok ares/pipe 2.020s`), 20/20 broker FIX/egress tests PASS, `ok ares/policy 1.046s`.

---

## Canonical `ACC-001` – `ACC-017` Table

> **Scaffold notice:** The canonical requirement descriptions for `ACC-001`–`ACC-017` were **not supplied** at reconciliation time (the reconciliation prompt contained an unfilled placeholder). Per governance Rule 1 (never invent or back-fill claims), every ID below is recorded as `UNVERIFIED` with `awaiting canonical claim text`. No claim text, domain, file mapping, or status upgrade may be entered until the canonical descriptions are pasted and dated in the Verification Log.

| ACC-ID | Domain | Claimed Requirement | Canonical File(s) & Symbol(s) | Verification Test(s) | Status | Notes / Evidence |
|---|---|---|---|---|---|---|
| `ACC-001` | — | *(awaiting canonical claim text)* | — | — | `UNVERIFIED` | Requirement description omitted from reconciliation prompt; not back-filled. |
| `ACC-002` | — | *(awaiting canonical claim text)* | — | — | `UNVERIFIED` | Requirement description omitted from reconciliation prompt; not back-filled. |
| `ACC-003` | — | *(awaiting canonical claim text)* | — | — | `UNVERIFIED` | Requirement description omitted from reconciliation prompt; not back-filled. |
| `ACC-004` | — | *(awaiting canonical claim text)* | — | — | `UNVERIFIED` | Requirement description omitted from reconciliation prompt; not back-filled. |
| `ACC-005` | — | *(awaiting canonical claim text)* | — | — | `UNVERIFIED` | Requirement description omitted from reconciliation prompt; not back-filled. |
| `ACC-006` | — | *(awaiting canonical claim text)* | — | — | `UNVERIFIED` | Requirement description omitted from reconciliation prompt; not back-filled. |
| `ACC-007` | — | *(awaiting canonical claim text)* | — | — | `UNVERIFIED` | Requirement description omitted from reconciliation prompt; not back-filled. |
| `ACC-008` | — | *(awaiting canonical claim text)* | — | — | `UNVERIFIED` | Requirement description omitted from reconciliation prompt; not back-filled. |
| `ACC-009` | — | *(awaiting canonical claim text)* | — | — | `UNVERIFIED` | Requirement description omitted from reconciliation prompt; not back-filled. |
| `ACC-010` | — | *(awaiting canonical claim text)* | — | — | `UNVERIFIED` | Requirement description omitted from reconciliation prompt; not back-filled. |
| `ACC-011` | — | *(awaiting canonical claim text)* | — | — | `UNVERIFIED` | Requirement description omitted from reconciliation prompt; not back-filled. |
| `ACC-012` | — | *(awaiting canonical claim text)* | — | — | `UNVERIFIED` | Requirement description omitted from reconciliation prompt; not back-filled. |
| `ACC-013` | — | *(awaiting canonical claim text)* | — | — | `UNVERIFIED` | Requirement description omitted from reconciliation prompt; not back-filled. |
| `ACC-014` | — | *(awaiting canonical claim text)* | — | — | `UNVERIFIED` | Requirement description omitted from reconciliation prompt; not back-filled. |
| `ACC-015` | — | *(awaiting canonical claim text)* | — | — | `UNVERIFIED` | Requirement description omitted from reconciliation prompt; not back-filled. |
| `ACC-016` | — | *(awaiting canonical claim text)* | — | — | `UNVERIFIED` | Requirement description omitted from reconciliation prompt; not back-filled. |
| `ACC-017` | — | *(awaiting canonical claim text)* | — | — | `UNVERIFIED` | Requirement description omitted from reconciliation prompt; not back-filled. |

---

## Verification Log

| Date (UTC) | Commit SHA | Item(s) | Command Run & Result | Reviewer / Agent | Notes |
|---|---|---|---|---|---|
| 2026-12-15 05:12 UTC | `9edd6bf48be52e783ceff82226ce35b3138ce814` | Baseline | `git pull origin main` → `git rev-parse HEAD` = `9edd6bf48be52e783ceff82226ce35b3138ce814` (PR #3 merge commit; parents `9066d80`, `29031efb3a9f65b270c71bec331255f1070d930b`) | Vibe Code agent (Mistral) | Merged `main` recorded as register baseline. |
| 2026-12-15 05:12 UTC | `9edd6bf` | Full suite | `go build ./...` → exit 0; `go vet ./...` → exit 0; `go test -race -count=1 ./...` → `ok ares/broker 1.139s`, `ok ares/pipe 2.443s`, `ok ares/policy 1.047s` | Vibe Code agent (Mistral) | Uncached race suite green on merged `main`. |
| 2026-12-15 05:12 UTC | `9edd6bf` | `FIX-A`–`FIX-F` | Targeted `-race -count=1` runs: pipe FIX tests 7/7 PASS (`ok ares/pipe 2.020s`); broker FIX/egress tests 20/20 PASS; `ok ares/policy 1.046s` | Vibe Code agent (Mistral) | Evidence for the Verified Fixes Summary above. |
| 2026-12-15 05:12 UTC | `9edd6bf` | `ACC-001`–`ACC-017` | No claim-specific commands run — canonical requirement descriptions not provided | Vibe Code agent (Mistral) | All 17 scaffolded `UNVERIFIED` (`awaiting canonical claim text`); no statuses upgraded. |
