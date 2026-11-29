# ARES-EDGE State Machine Specification v0.1

**Status:** Phase 0 Contract Specification
**Scope:** mTLS/handshake state transitions, active epoch lifecycle, independent Control and Data stream sequence gates, reconnect backoff behavior, and Watchdog/safe-state transitions.

---

## 1. Core State Rules

- **Fail-closed default:** Invalid transitions, unverified identities, mismatched epochs, and replayed/out-of-order sequences fail closed (reject connection, drop frame, or transition to `SAFE_STATE`).
- **Monotonic vs. UTC time:** Monotonic timers govern handshakes, heartbeats, stream timeouts, TTLs, and watchdog health checks; UTC timestamps govern audit records and `SignedScope` expiration (`expires_at_unix`).
- **Edge `tmpfs` rule:** Edge nodes hold only volatile operational state in `tmpfs` (node identity/short-lived cert, revocation state, minimal connection/session metadata, config version, health state)—never scan evidence, raw artifacts, long-lived secrets, or AI planning state.

---

## 2. Connection & Handshake State Machine

Before active Control or Data frames are accepted, a connection progresses through a strict handshake state machine:

```text
[DISCONNECTED]
      │
      ▼ (TCP/gRPC dial + TLS 1.3 mTLS verify)
[MTLS_VERIFIED] ──(cert/SAN/revocation invalid)──► [REJECTED / CLOSED]
      │
      ▼ (HandshakeRequest with proposed_epoch)
[EPOCH_PROPOSED] ──(proposed_epoch <= active_epoch or peer mismatch)──► [REJECTED]
      │
      ▼ (Edge advances SessionGate & binds session_id)
[EPOCH_COMMITTED]
      │
      ▼ (ControlStream & DataStream opened)
[STREAM_ACTIVE] ──(transport drop / error / kill)──► [DISCONNECTED]
```

### State Definitions & Transition Guards

- `DISCONNECTED`: No active authenticated PIPE session. Control and Data stream handlers reject frame processing (`codes.FailedPrecondition` / closed stream).
- `MTLS_VERIFIED`: TLS 1.3 mutual TLS handshake succeeded and the peer certificate chain/identity is verified against the trusted CA.
- `EPOCH_PROPOSED`: Client submits `HandshakeRequest` (`client_id`, `proposed_epoch`, `nonce`, `issued_at_unix`).
- `EPOCH_COMMITTED`: Edge server verifies `proposed_epoch > 0` and `proposed_epoch > committed_epoch`, resets Control and Data sequence counters to 0, records `committed_epoch` and session identity, and returns `accepted = true` with `active_epoch`. A subsequent valid `Handshake` from the same verified peer with a strictly higher epoch (`> committed_epoch`) supersedes a prior uncommitted or stalled session — for example, when the client committed the epoch but disconnected before opening ControlStream/DataStream.
- `STREAM_ACTIVE`: Both ControlStream and DataStream operate under `committed_epoch`. Opening or sending on Control/Data streams prior to `EPOCH_COMMITTED` is forbidden.

---

## 3. Epoch & Independent Stream Sequence Gates

Within a committed epoch `E`, Control and Data streams maintain independent sequence counters:

- Control gate: `frame.epoch == E`, control sequence strictly increasing (1, 2, 3, ...)
- Data gate: `frame.epoch == E`, data sequence strictly increasing (1, 2, 3, ...)

### Per-Frame Validation Rules

On every incoming frame on a stream:

1. Check `frame.epoch == active_epoch`. If not equal → **DROP** frame (`ErrEpochMismatch`).
2. Check whether the stream counter is exhausted (`last_accepted_sequence == ^uint64(0)`). If exhausted → **terminate/reject the stream** (`ErrSequenceExhaustion`, surfaced as `codes.ResourceExhausted`); this is a stream teardown, not a single-frame drop, and forces a new epoch handshake.
3. Check `frame.sequence > last_accepted_sequence`. If `<=` → **DROP** frame (`ErrReplay`) as a replay or out-of-order frame.
4. Atomically update `last_accepted_sequence = frame.sequence` and dispatch the frame.

Advancing to a new epoch (`new_epoch > committed_epoch`) invalidates prior-epoch frames and resets both stream sequence counters to 0.

---

## 4. Reconnect & Backoff State Machine

When an active session drops unexpectedly on the client side:

```text
[STREAM_ACTIVE]
      │
      ▼ (transport drop / stream error)
[BACKOFF_WAIT] ──(context cancelled)──► [STOPPED]
      │
      ▼ (timer expires; attempt++)
[RECONNECTING] ──(handshake + streams succeed; attempt = 0)──► [STREAM_ACTIVE]
      │
      └──(dial or handshake fails)──► [BACKOFF_WAIT]
```

- Backoff formula: `sleep = random_uniform(0s, min(60s, base_delay * 2^attempt))` (full jitter, `crypto/rand`).
- Maximum delay is strictly capped at 60s.

---

## 5. Execution, Watchdog, and SAFE_STATE Transitions

Authorization and execution follow:

```text
AI -> Intent -> Policy -> Capability -> Sandbox -> Result
```

- **Pre-dispatch re-check:** Policy/scope validity, expiration, revocation, capability allow-list, and health are re-evaluated immediately before execution starts to close TOCTOU windows.
- **Watchdog & SAFE_STATE:** ARES Watchdog operates outside AI control. When triggered by a policy-defined `KillReason` (`KILL_HUMAN`, `KILL_WATCHDOG`, `KILL_SCOPE_REVOKED`, `KILL_POLICY_VIOLATION`, `KILL_PIPE_FAILURE`), the controller executes the kill actions defined by policy for that reason (such as terminating execution, stopping containers, closing PIPE streams, quarantining state, preserving evidence, or blocking restarts) and transitions into `SAFE_STATE`, halting new automated execution until explicit operator intervention.
