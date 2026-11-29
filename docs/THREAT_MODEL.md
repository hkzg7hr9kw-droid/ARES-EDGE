# ARES-EDGE Threat Model v0.1

**Status:** Phase 0 Contract Specification
**Scope:** Assets, trust boundaries, adversarial capabilities, and mandated mitigations for the ARES-EDGE architecture at the v0.1 frozen contract. Aligned with `PROTOCOL_SPEC_v0.1.md`, `STATE_MACHINE.md`, and `EVIDENCE_MODEL.md`.

---

## 1. Architecture Under Consideration

- **Untrusted planning layer (Parrot OS host):** The AI planner emits strictly typed `Intent` messages. It is treated as fully adversarial: its output is never executed directly, never parsed as policy, and never trusted for identity or authorization.
- **Edge Node:** Hardened, minimal-state executor on `tmpfs`. Enforces mTLS, the PIPE handshake/epoch state machine, frame gates, and (in later phases) policy, sandboxing, and evidence capture.
- **PIPE transport:** Dual-plane gRPC over TLS 1.3 mTLS with a dedicated Handshake phase and independent Control/Data sequence spaces per epoch.

## 2. Protected Assets

| Asset | Location | Sensitivity |
|---|---|---|
| `SignedScope` private keys (Ed25519) | Human/operator side, never on Edge | Crown jewel |
| Policy definitions and policy version | Policy engine (Phase 2+), never AI-side | High |
| Edge node identity / short-lived cert | Edge `tmpfs` only | High, short TTL |
| Revocation state | Edge `tmpfs` only | High |
| Scan evidence and raw artifacts | Evidence vault (Phase 5+), never Edge-resident | High |
| Execution results | Broker/sandbox (Phase 3+), Edge `tmpfs` transiently | Medium |
| Session metadata (epoch, sequence counters) | Edge `tmpfs` | Low |

## 3. Trust Boundaries

1. **Human → Policy:** Human authorization must be expressed as signed artifacts (`SignedScope`, Ed25519 over canonical ScopeData). Automation never self-authorizes.
2. **Policy → AI:** The AI planner receives constraints and emits `Intent`; it can never read, mutate, or bypass policy.
3. **AI/Network → Edge:** Everything crossing the PIPE from the planning side (intents, frames, telemetry) is untrusted input subject to full gate validation.
4. **Edge → Sandbox/Broker:** The broker only accepts strictly typed capability requests (`CAP_RECON_DNS`, `CAP_RECON_HTTP`, `CAP_RECON_PORTSCAN`); raw shell strings are not representable at this boundary.
5. **Edge → Evidence vault:** Artifacts enter through the Evidence Broker into an append-only hash-linked log; the Edge never needs to retain them.

Trust hierarchy (top to bottom): `HUMAN -> SIGNED AUTHORIZATION -> POLICY ENGINE -> CAPABILITY MODEL -> EXECUTION BROKER -> SANDBOX -> AI`. No layer may be skipped, reordered, or consulted in reverse.

## 4. Adversaries

- **A1 — Compromised AI planner:** Full control of intent content, framing attempts, replay attempts, and epoch manipulation. Cannot hold valid Edge credentials or sign scopes.
- **A2 — Network attacker (MITM):** Active on the wire between Parrot host and Edge. Can capture, replay, reorder, drop, or inject frames; cannot break TLS 1.3 mTLS or hold a CA-signed client key.
- **A3 — Malicious or negligent operator:** Subject to dual control: kills and scope issuance require signed authorization; all authorization events are audit-logged.
- **A4 — Compromised Edge process:** Limited blast radius by design: `tmpfs`-only minimal state, no long-lived secrets, no scan evidence at rest, cert rotation and revocation short-lived. Does not extend to the vault or the human layer.
- **A5 — Sandbox escapee (later phases):** Container output is untrusted; evidence chain and kill semantics assume sandbox compromise.

## 5. Threats and Mandated Mitigations

| ID | Threat | Mitigation (spec section) |
|---|---|---|
| T1 | MITM / spoofed Edge or client | TLS 1.3-only mTLS, `RequireAndVerifyClientCert`, CA-pinned pools, verified-chains client identity extraction (`STATE_MACHINE` §2) |
| T2 | Frame replay / reordering | Per-stream monotonic sequence gates: `frame.epoch == active_epoch AND frame.sequence > last_accepted_sequence`, else DROP (`STATE_MACHINE` §3) |
| T3 | Epoch rollback / replay across reconnects | Handshake-gated monotonic epoch commitment; `proposed_epoch <= committed_epoch` rejected; both sequence spaces reset atomically on commit |
| T4 | Unauthenticated stream open before handshake | Server rejects ControlStream/DataStream with `codes.FailedPrecondition` until `EPOCH_COMMITTED` |
| T5 | Sequence-space exhaustion abuse | Stream torn down with `codes.ResourceExhausted`; recovery requires a strictly newer epoch handshake |
| T6 | Long-lived credential theft | Short-lived Edge certificates with atomic zero-downtime rotation; unset certificate state fails closed (`ErrNoCertificateLoaded`) |
| T7 | AI-authored command injection | No shell execution path exists; only strictly typed capability requests reach the broker (Phase 3) |
| T8 | TOCTOU between authorization and execution | Mandatory pre-dispatch policy re-evaluation immediately before execution (Phase 2) |
| T9 | Scope forgery / tampering | Ed25519 signature over SHA-256(canonical ScopeData); verification at policy layer (Phase 2); UTC `expires_at_unix` expiration |
| T10 | Clock-manipulation attacks | Monotonic clocks for timeouts/heartbeats/watchdog; UTC only for audit/evidence timestamps and scope expiry; no cross-domain comparisons |
| T11 | Evidence tampering / deletion | Append-only hash-linked `EvidenceRecord` chain (`content_sha256`, `previous_record_hash`, `record_hash`) with fail-closed verification (`EVIDENCE_MODEL`) |
| T12 | Runaway or malicious execution | Watchdog outside AI control; policy-driven `KillReason` kill semantics; `SAFE_STATE` until operator intervention |
| T13 | Edge state exfiltration after compromise | Prohibited state classes (scan evidence, raw artifacts, long-lived secrets, AI planning state) never touch Edge; `tmpfs` volatility |
| T14 | Reconnect flood / backoff abuse | Exponential backoff with full jitter (`crypto/rand`), capped at 60s; jitter prevents synchronized reconnect storms |
| T15 | Denial of edge via malformed frames | Fail-closed validation: unknown fields, zero sequences, epoch mismatches, and unparseable inputs are dropped, never processed |

## 6. Residual Risks (Accepted at v0.1)

- A compromised Edge process can observe and drop in-flight traffic for its own sessions (A4); containment, not prevention, is the control.
- Epoch skew across the Control and Data gates is bounded to the instant of epoch advance; per-plane invariants still hold at every atomic step.
- Availability against volumetric network denial is out of scope; PIPE mitigations (T5, T14) limit amplification only.
- Physical compromise of the Parrot host is out of scope for Edge guarantees; the trust boundary holds because the Edge validates everything itself.

## 7. Non-Goals

- No confidentiality of AI planning state (the planner is untrusted and expendable).
- No anonymous operation: every PIPE session is bound to a verified client certificate identity.
- No runtime features beyond the currently active phase; mitigations above are enforced only when their phase lands, and fail-closed until then.
