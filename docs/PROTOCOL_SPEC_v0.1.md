# ARES-EDGE Protocol Specification v0.1

**Status:** Phase 0 Contract Specification (frozen)
**Scope:** Wire protocol of the dual-plane PIPE transport: gRPC service surface, mTLS requirements, handshake and epoch lifecycle, frame formats and validation, reconnect backoff, and error semantics. Field numbers in `proto/ares_edge_v1.proto` are frozen; this document may not introduce new fields, endpoints, or capabilities. Companion documents: `THREAT_MODEL.md`, `STATE_MACHINE.md`, `EVIDENCE_MODEL.md`.

---

## 1. Service Surface

Package `ares.edge.v1`. Exactly one service exists:

```proto
service PipeTransport {
  rpc Handshake(HandshakeRequest) returns (HandshakeResponse);
  rpc ControlStream(stream PipeControlFrame) returns (stream PipeControlFrame);
  rpc DataStream(stream PipeDataFrame) returns (stream PipeDataFrame);
}
```

- `Handshake` is the only unary RPC and the only entry point. It must succeed before any ControlStream or DataStream frame is processed.
- `ControlStream` and `DataStream` are independent bidirectional streams. They are separate sequence spaces and separate failure domains; a violation on one never validates or resets the other.
- No additional RPCs, fields, or capabilities may be added without a frozen-spec revision.

## 2. Transport Security (mTLS)

- TLS **1.3 only** (`MinVersion = MaxVersion = tls.VersionTLS13`).
- Servers require and verify client certificates (`RequireAndVerifyClientCert`); clients pin the Edge CA and present a short-lived client certificate.
- Server and client certificates rotate atomically with zero downtime; a not-yet-loaded certificate fails closed (`ErrNoCertificateLoaded`), never a nil certificate.
- Client identity is extracted from the verified leaf certificate (`DefaultClientLeafVerifier`) and bound to the session on Handshake. Connections whose peer does not present a verified chain are rejected with `codes.Unauthenticated`.
- No TLS version negotiation, no cipher downgrades, no anonymous suites.

## 3. Handshake and Epoch Lifecycle

Full state machine: `STATE_MACHINE.md` §2.

```text
mTLS verify -> client identity verified -> epoch proposal ->
Edge validates client & monotonic epoch -> epoch committed -> streams opened
```

### 3.1 HandshakeRequest / HandshakeResponse

```text
HandshakeRequest {
  string client_id      = 1;
  uint64 proposed_epoch = 2;
  bytes  nonce          = 3;
  int64  issued_at_unix = 4;   // UTC
}

HandshakeResponse {
  bool   accepted       = 1;
  uint64 active_epoch   = 2;
  string server_id      = 3;
  string reject_reason  = 4;
  int64  expires_at_unix = 5;  // UTC
}
```

### 3.2 Validation Rules (fail-closed)

1. Peer must present a verified client certificate chain; otherwise `codes.Unauthenticated`.
2. `proposed_epoch` must be non-zero; otherwise rejected (`accepted = false`).
3. `proposed_epoch` must be strictly greater than the peer's committed epoch; otherwise rejected (`ErrEpochRegression` semantics). Rejected handshakes never commit an epoch and never reset sequence counters.
4. On success the Edge commits `active_epoch = proposed_epoch`, resets both stream sequence counters to 0, and returns `accepted = true` with `active_epoch` set.
5. A later valid Handshake from the same verified peer with a strictly higher epoch supersedes a stalled or partially opened session.

The client proposes `current + 1` on every (re)connect. Epochs are 64-bit; exhaustion at `^uint64(0)` is a permanent session failure requiring re-keying.

## 4. Framing and Sequence Spaces

```text
PipeControlFrame {
  uint64 epoch    = 1;
  uint64 sequence = 2;
  oneof payload {          // control plane only
    EmergencyKill kill      = 3;
    Heartbeat     heartbeat = 4;
  }
}

PipeDataFrame {
  uint64 epoch          = 1;
  uint64 sequence       = 2;
  Intent        intent  = 3;   // planner -> edge, strictly typed capability request
  PolicyDecision decision = 4; // edge -> planner
}
```

### 4.1 Replay / Epoch Invariant (frozen)

Every frame on either plane must satisfy:

```text
frame.epoch == active_epoch AND frame.sequence > last_accepted_sequence_for_stream
```

Per-frame validation order (fail-closed):

1. `frame.epoch != active_epoch` → **DROP** (`ErrEpochMismatch`).
2. Stream counter exhausted (`last_accepted_sequence == ^uint64(0)`) → **stream teardown** with `codes.ResourceExhausted` (`ErrSequenceExhaustion`); recovery requires a strictly newer epoch handshake.
3. `frame.sequence <= last_accepted_sequence`, including `sequence == 0` → **DROP** (`ErrReplay`).
4. Otherwise atomically admit: `last_accepted_sequence = frame.sequence`, dispatch to the plane callback.

Dropped frames never invoke frame callbacks. Sequence counters start at 1 and increment by exactly 1 per frame per plane. Control and Data counters are independent: admission on one plane imposes no constraint on the other.

### 4.2 Control Plane Payloads

- `Heartbeat` carries `sent_at_unix` (UTC) and `uptime_ns` (monotonic uptime). Heartbeat intervals and stream timeouts are governed by monotonic timers; received `sent_at_unix` is advisory and never gates admission.
- `EmergencyKill` carries a policy-driven `KillReason` (`KILL_HUMAN`, `KILL_WATCHDOG`, `KILL_SCOPE_REVOKED`, `KILL_POLICY_VIOLATION`, `KILL_PIPE_FAILURE`). Kill behavior is selected by policy for the reason; it is never parameterized by caller-supplied booleans.

### 4.3 Data Plane Payloads

- Planner → Edge: `Intent` with a strictly typed `oneof request` (`DNSRequest`, `HTTPRequest`, `PortScanRequest`) and a `Capability` discriminator. Raw AI-authored shell strings are not representable at any layer.
- Edge → Planner: `PolicyDecision` (`DECISION_ALLOW`, `DECISION_DENY`, `DECISION_DEFER`) with scope, capability, reason, and policy version. Missing/invalid decisions fail closed as deny.

## 5. Pre-Handshake Enforcement

Opening ControlStream or DataStream, or sending any frame, before `EPOCH_COMMITTED` is rejected with `codes.FailedPrecondition`. Frames arriving on any stream from an unbound peer identity are dropped and the stream is rejected.

## 6. Reconnect and Backoff

On any transport failure the client reconnects per `STATE_MACHINE.md` §4:

```text
delay = random_uniform(0s, min(60s, base_delay * 2^attempt))
```

- Full jitter drawn from `crypto/rand`; the 60s cap is strict.
- `attempt` resets to 0 after any session that reached a committed handshake.
- Each reconnect performs a full Handshake proposing `current + 1`; stale-epoch frames from the prior session are dropped by the invariant above.
- Context cancellation stops reconnection (`STOPPED`); no retry is attempted afterward.

## 7. Clock Domain Rules

| Domain | Clock | Used for |
|---|---|---|
| Monotonic | `uptime_ns`, process timers | Heartbeat intervals, stream timeouts, TTLs, watchdog timers, backoff scheduling |
| UTC | `sent_at_unix`, `issued_at_unix`, `expires_at_unix`, `recorded_at_unix` | Audit, artifact timestamps, `SignedScope` expiry |

Cross-domain comparison (e.g., comparing `uptime_ns` to a wall clock) is a protocol violation.

## 8. Error Semantics Summary (fail-closed)

| Condition | Result |
|---|---|
| No verified client certificate | `codes.Unauthenticated`, connection rejected |
| Stream open/send before handshake | `codes.FailedPrecondition` |
| `proposed_epoch == 0` or `<= committed_epoch` | `accepted = false` (no commit) |
| `frame.epoch != active_epoch` | DROP frame, no callback |
| `frame.sequence <= last_accepted_sequence` or `== 0` | DROP frame, no callback |
| Sequence space exhausted | `codes.ResourceExhausted`, stream torn down |
| Any parse/integrity failure | Deny/drop/safe-state; never best-effort processing |

## 9. Versioning and Extensibility

- `v1` field numbers and enum values are frozen; `Capability` reserves 4–31 for future recon capabilities only.
- Unknown proto fields are ignored by parsers but frames carrying them still obey the full invariant set.
- Any protocol extension requires a new frozen specification revision; no runtime feature negotiation exists in v0.1.
