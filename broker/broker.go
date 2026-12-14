// Package broker implements Phase 3 dispatch contracts: atomic admission of
// approved intents (Fix E) and strictly typed capability execution with
// egress validation (Fix F, CAP_RECON_HTTP).
//
// All broker state is planner-side and volatile, mirroring the Phase 2
// policy package: no scope, policy, or key material handled here is ever
// persisted on the Edge (zero-sensitive-state invariant). The broker never
// trusts the caller: every admission re-verifies revocation, expiration,
// policy generation, health, and the signed scope's rate limit under a
// single lock, and execution requires a live single-use lease.
package broker

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"google.golang.org/protobuf/proto"

	"ares/policy"
	edgev1 "ares/proto/ares/edge/v1"
)

// Stable dispatch-denial reason prefixes carried in PolicyDecision.reason,
// machine-auditable without schema changes (frozen DecisionStatus enum).
const (
	reasonDenyDispatchCancelled   = "deny_dispatch_cancelled"
	reasonDenyDispatchPriorDenial = "deny_dispatch_prior_denial"
	reasonDenyDispatchUnhealthy   = "deny_dispatch_unhealthy"
	reasonDenyDispatchRevoked     = "deny_dispatch_scope_revoked"
	reasonDenyDispatchRotated     = "deny_dispatch_scope_rotated"
	reasonDenyDispatchExpired     = "deny_dispatch_expired"
	reasonDenyDispatchRateLimit   = "deny_dispatch_rate_limit"
	reasonDenyDispatchTTL         = "deny_dispatch_no_ttl"
	reasonDenyLeaseInvalid        = "deny_execution_lease_invalid"
)

var (
	// ErrDispatchDenied reports an atomic admission refusal; the paired
	// PolicyDecision carries the stable reason prefix.
	ErrDispatchDenied = errors.New("broker: dispatch denied")
	// ErrLeaseInvalid reports a lease that cannot authorize execution:
	// expired, cancelled, already used, or bound to a stale policy
	// generation.
	ErrLeaseInvalid = errors.New("broker: lease not valid for execution")
)

// rateWindow is a fixed one-second admission window for one scope's
// max_requests_per_sec budget. Monotonic clock only.
type rateWindow struct {
	start time.Time
	count uint64
}

// Lease is a single-use dispatch authorization bound to the policy
// generation and intent TTL in force at admission time.
type Lease struct {
	IntentID   string
	ScopeID    string
	Capability edgev1.Capability
	Generation uint64
	// Deadline is the monotonic instant at which the watchdog kills the
	// lease: min(requested TTL, signed-scope UTC expiry).
	Deadline time.Time

	consumed   atomic.Bool
	killed     atomic.Bool
	killReason atomic.Pointer[string]
	released   chan struct{}
	releaseOne sync.Once
}

// KillReason returns why the watchdog killed the lease, if it did.
func (l *Lease) KillReason() string {
	if p := l.killReason.Load(); p != nil {
		return *p
	}
	return ""
}

// Consume marks the lease used. It succeeds exactly once and only if the
// watchdog has not killed the lease; single-use, fail-closed.
func (l *Lease) Consume() bool {
	if l.killed.Load() {
		return false
	}
	return l.consumed.CompareAndSwap(false, true)
}

// Release ends watchdog enforcement after successful completion. It does not
// resurrect a consumed or killed lease for execution.
func (l *Lease) Release() {
	l.releaseOne.Do(func() { close(l.released) })
}

// Broker admits approved intents for execution. All admission decisions run
// under one mutex: revocation, expiration, scope rotation, policy
// generation, health, and the per-scope rate limit are checked and the lease
// minted in one atomic step, so no detached pre-check boolean can go stale
// between check and use (Fix E).
type Broker struct {
	mu         sync.Mutex
	provider   policy.StateProvider
	generation uint64
	windows    map[string]*rateWindow

	// OnLeaseExpired is invoked by the watchdog when a lease is killed by
	// TTL expiry or dispatch-context cancellation. It runs outside the
	// broker lock and must be safe for concurrent use.
	OnLeaseExpired func(lease *Lease)
}

// New creates a Broker reading dispatch state from provider. A nil provider
// fails closed at dispatch time.
func New(provider policy.StateProvider) *Broker {
	return &Broker{
		provider: provider,
		windows:  make(map[string]*rateWindow),
	}
}

// SetPolicyGeneration publishes a new policy generation. Leases minted under
// an older generation stop authorizing execution immediately.
func (b *Broker) SetPolicyGeneration(gen uint64) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.generation = gen
}

// PolicyGeneration returns the current policy generation.
func (b *Broker) PolicyGeneration() uint64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.generation
}

func dispatchDeny(intent *edgev1.Intent, prefix, detail string) (*edgev1.PolicyDecision, error) {
	scopeID := ""
	if intent != nil {
		scopeID = intent.GetScope().GetScopeId()
	}
	dec := &edgev1.PolicyDecision{
		ScopeId:       scopeID,
		Capability:    intent.GetCapability(),
		Status:        edgev1.DecisionStatus_DECISION_DENY,
		Reason:        fmt.Sprintf("%s: %s (intent_id=%q)", prefix, detail, intent.GetIntentId()),
		PolicyVersion: intent.GetScope().GetPolicyVersion(),
	}
	return dec, fmt.Errorf("%w: %s", ErrDispatchDenied, dec.GetReason())
}

// denyDispatch returns the dispatch failure triple with a nil lease.
func denyDispatch(intent *edgev1.Intent, prefix, detail string) (*Lease, *edgev1.PolicyDecision, error) {
	dec, err := dispatchDeny(intent, prefix, detail)
	return nil, dec, err
}

// Dispatch atomically admits one approved intent and mints a single-use
// lease bound to the current policy generation and an intent TTL bounded by
// the signed scope's UTC expiry. prior must be an active ALLOW from the
// Phase 2 engine; Dispatch re-verifies everything itself and denies closed
// on any change since evaluation.
func (b *Broker) Dispatch(
	ctx context.Context,
	intent *edgev1.Intent,
	prior *edgev1.PolicyDecision,
	ttl time.Duration,
) (*Lease, *edgev1.PolicyDecision, error) {
	if ctx.Err() != nil {
		return denyDispatch(intent, reasonDenyDispatchCancelled, "execution context cancelled prior to dispatch")
	}
	if intent == nil || prior == nil || prior.GetStatus() != edgev1.DecisionStatus_DECISION_ALLOW {
		return denyDispatch(intent, reasonDenyDispatchPriorDenial, "prior decision not an active ALLOW")
	}
	if b.provider == nil {
		return denyDispatch(intent, reasonDenyDispatchUnhealthy, "dispatch state provider unconfigured")
	}
	if !b.provider.SystemHealthy() {
		return denyDispatch(intent, reasonDenyDispatchUnhealthy, "system not in healthy dispatch state")
	}

	scope := intent.GetScope()
	scopeID := scope.GetScopeId()
	if b.provider.IsRevoked(scopeID) {
		return denyDispatch(intent, reasonDenyDispatchRevoked, "scope revoked prior to dispatch")
	}
	current, ok := b.provider.CurrentScope(scopeID)
	if !ok || current == nil || !proto.Equal(current, scope) {
		return denyDispatch(intent, reasonDenyDispatchRotated, "scope rotated or amended since policy evaluation")
	}
	nowUTC := b.provider.NowUTCUnix()
	if scope.GetExpiresAtUnix() <= 0 || nowUTC >= uint64(scope.GetExpiresAtUnix()) {
		return denyDispatch(intent, reasonDenyDispatchExpired, "signed scope expired in UTC time")
	}

	b.mu.Lock()
	var lease *Lease
	var dec *edgev1.PolicyDecision
	var err error
	if maxPerSec := scope.GetMaxRequestsPerSec(); !b.admitRate(scopeID, maxPerSec) {
		dec, err = dispatchDeny(intent, reasonDenyDispatchRateLimit,
			fmt.Sprintf("scope max_requests_per_sec budget exhausted (%d)", maxPerSec))
	} else if ttl <= 0 {
		dec, err = dispatchDeny(intent, reasonDenyDispatchTTL, "non-positive intent TTL")
	} else {
		deadline := time.Now().Add(ttl)
		if utcRemaining := time.Until(time.Unix(scope.GetExpiresAtUnix(), 0)); utcRemaining < deadline.Sub(time.Now()) {
			deadline = time.Now().Add(utcRemaining)
		}
		if !deadline.After(time.Now()) {
			dec, err = dispatchDeny(intent, reasonDenyDispatchExpired, "intent TTL extends past scope UTC expiry")
		} else {
			lease = &Lease{
				IntentID:   intent.GetIntentId(),
				ScopeID:    scopeID,
				Capability: intent.GetCapability(),
				Generation: b.generation,
				Deadline:   deadline,
				released:   make(chan struct{}),
			}
			go b.watchdog(lease, ctx)
		}
	}
	b.mu.Unlock()

	if err != nil {
		return nil, dec, err
	}
	return lease, nil, nil
}

// admitRate consumes one slot of the scope's fixed one-second window. It
// must be called with b.mu held; a zero max_requests_per_sec admits nothing
// (fail closed).
func (b *Broker) admitRate(scopeID string, maxPerSec uint32) bool {
	if maxPerSec == 0 {
		return false
	}
	now := time.Now()
	w, ok := b.windows[scopeID]
	if !ok || now.Sub(w.start) >= time.Second {
		w = &rateWindow{start: now}
		b.windows[scopeID] = w
	}
	if w.count >= uint64(maxPerSec) {
		return false
	}
	w.count++
	return true
}

// watchdog enforces the lease deadline and dispatch-context cancellation
// outside the broker lock (Fix E): a lease that outlives its TTL, or whose
// dispatch context is cancelled, is killed and OnLeaseExpired fires. A
// released lease stops enforcement without a kill.
func (b *Broker) watchdog(lease *Lease, dispatchCtx context.Context) {
	timer := time.NewTimer(time.Until(lease.Deadline))
	defer timer.Stop()
	select {
	case <-timer.C:
		b.killLease(lease, "intent ttl expired")
	case <-dispatchCtx.Done():
		b.killLease(lease, "dispatch context cancelled")
	case <-lease.released:
	}
}

func (b *Broker) killLease(lease *Lease, reason string) {
	if lease.killed.CompareAndSwap(false, true) {
		lease.killReason.Store(&reason)
		if b.OnLeaseExpired != nil {
			b.OnLeaseExpired(lease)
		}
	}
}

// AuthorizeExecution is the pre-execution gate: it re-checks revocation,
// health, lease kill/cancellation state, single use, and policy generation
// under one lock immediately before any capability executes. It does not
// consume the lease; the executor consumes it via Lease.Consume only after
// every other validation passes.
func (b *Broker) AuthorizeExecution(lease *Lease) error {
	if lease == nil {
		return fmt.Errorf("%w: nil lease", ErrLeaseInvalid)
	}
	if lease.killed.Load() {
		return fmt.Errorf("%w: lease killed by watchdog: %s", ErrLeaseInvalid, lease.KillReason())
	}
	if lease.consumed.Load() {
		return fmt.Errorf("%w: lease already consumed", ErrLeaseInvalid)
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if lease.Generation != b.generation {
		return fmt.Errorf("%w: lease bound to policy generation %d, current is %d", ErrLeaseInvalid, lease.Generation, b.generation)
	}
	if b.provider == nil {
		return fmt.Errorf("%w: dispatch state provider unconfigured", ErrLeaseInvalid)
	}
	if !b.provider.SystemHealthy() {
		return fmt.Errorf("%w: system not in healthy dispatch state", ErrLeaseInvalid)
	}
	if b.provider.IsRevoked(lease.ScopeID) {
		return fmt.Errorf("%w: scope %q revoked since dispatch", ErrLeaseInvalid, lease.ScopeID)
	}
	return nil
}
