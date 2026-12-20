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
	"crypto/sha256"
	"crypto/subtle"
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

// leaseState is the shared internal state of a Lease. It is held by
// pointer so copying a Lease value shares consumption/kill state: a copy
// can never execute independently of the original (F7).
type leaseState struct {
	intentID   string
	scopeID    string
	capability edgev1.Capability
	generation uint64
	// deadline is the monotonic instant at which the watchdog kills the
	// lease: min(requested TTL, signed-scope UTC expiry). Unexported so
	// callers cannot extend a lease by rewriting the field.
	deadline time.Time

	// Immutable authorization binding minted at Dispatch: canonical digest
	// of the complete intent (contents, not just ID), digest of the signed
	// scope including its signature, and the authorized target/method.
	intentDigest [sha256.Size]byte
	scopeDigest  [sha256.Size]byte
	target       string
	method       string

	// lifecycle is the single atomic lease state (R2). Exactly one terminal
	// transition out of leaseActive can win: consumption, watchdog kill, and
	// release arbitrate through one CAS, so a kill racing a consume cannot
	// lose to a stale check-then-act sequence.
	lifecycle  atomic.Uint32
	killReason atomic.Pointer[string]
	// watchdogStop is closed by Release to stop watchdog enforcement; it is
	// separate from lifecycle so releasing a consumed/killed lease still
	// stops the watchdog without changing the terminal state.
	// watchdogDone is closed when the watchdog goroutine returns, so tests
	// can prove enforcement has actually stopped (a closed stop channel
	// alone does not: a watchdog that has not run yet could still select
	// the timer case once both are ready).
	watchdogStop chan struct{}
	watchdogDone chan struct{}
	stopOnce     sync.Once
}

// Lease lifecycle states. leaseActive is the only non-terminal state.
const (
	leaseActive uint32 = iota
	leaseConsumed
	leaseKilled
	leaseReleased
)

// transition attempts the single terminal transition out of leaseActive.
// It reports whether this call won; terminal leases never transition again.
func (s *leaseState) transition(to uint32) bool {
	return s.lifecycle.CompareAndSwap(leaseActive, to)
}

// Lease is a single-use dispatch authorization bound to the policy
// generation and intent TTL in force at admission time. All state lives
// behind a shared pointer: copies of a Lease share consumption state, and
// no field is writable by callers (F7 API change: former exported fields
// IntentID/ScopeID/Capability/Generation/Deadline are now getter methods).
type Lease struct {
	state *leaseState
}

// IntentID returns the intent this lease was minted for.
func (l *Lease) IntentID() string { return l.state.intentID }

// ScopeID returns the scope this lease was minted under.
func (l *Lease) ScopeID() string { return l.state.scopeID }

// Capability returns the capability this lease authorizes.
func (l *Lease) Capability() edgev1.Capability { return l.state.capability }

// Generation returns the policy generation at minting time.
func (l *Lease) Generation() uint64 { return l.state.generation }

// Deadline returns the lease expiry instant (read-only).
func (l *Lease) Deadline() time.Time { return l.state.deadline }

// KillReason returns why the watchdog killed the lease, if it did.
func (l *Lease) KillReason() string {
	if p := l.state.killReason.Load(); p != nil {
		return *p
	}
	return ""
}

// Consume marks the lease used. It succeeds only on the atomic
// Active→Consumed transition, exactly once across the lease and all copies
// of it; a watchdog kill or release that wins the transition first makes
// consumption fail. Single-use, fail-closed.
//
// Expiry is enforced synchronously here, not delegated to watchdog
// scheduling: a lease whose deadline has passed transitions Active→Killed
// and consumption fails even if the watchdog goroutine has not run yet.
func (l *Lease) Consume() bool {
	if l == nil || l.state == nil {
		return false
	}
	if !l.state.deadline.After(time.Now()) {
		if l.state.transition(leaseKilled) {
			reason := "lease deadline passed before consumption"
			l.state.killReason.Store(&reason)
		}
		return false
	}
	return l.state.transition(leaseConsumed)
}

// Release ends watchdog enforcement after successful completion and, on an
// active lease, wins the Active→Released terminal transition. It never
// resurrects a consumed or killed lease for execution.
func (l *Lease) Release() {
	if l == nil || l.state == nil {
		return
	}
	l.state.transition(leaseReleased)
	l.state.stopWatchdog()
}

// stopWatchdog ends watchdog enforcement without changing the lifecycle
// state. Release uses it after its terminal transition; tests use it to
// isolate synchronous deadline enforcement from the watchdog.
func (s *leaseState) stopWatchdog() {
	s.stopOnce.Do(func() { close(s.watchdogStop) })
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

	// Test seams for deterministic commit/generation interleavings. Nil in
	// production; set only by broker package tests before use.
	// commitBeforeLockHook runs in CommitExecution after digest
	// computation and before b.mu acquisition. commitLockedHook runs
	// inside the commit critical section (b.mu held) after authorization
	// and the ctx check, before the final synchronous deadline check that
	// immediately precedes the Active→Consumed CAS; it must never call
	// broker methods.
	commitBeforeLockHook func()
	commitLockedHook     func()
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

// IntentDigest returns a domain-separated SHA-256 over the deterministic
// protobuf encoding of the complete intent. Altering any field — target,
// method, headers, body, scope, justification — changes the digest even if
// intent_id is retained. This is the single canonical intent digest: lease
// binding and planner evidence attribution both use it, so an evidence
// record's intent_digest proves exactly which intent the lease authorized.
func IntentDigest(intent *edgev1.Intent) ([sha256.Size]byte, error) {
	if intent == nil {
		return [sha256.Size]byte{}, fmt.Errorf("%w: nil intent", ErrLeaseInvalid)
	}
	raw, err := proto.MarshalOptions{Deterministic: true}.Marshal(intent)
	if err != nil {
		return [sha256.Size]byte{}, err
	}
	h := sha256.New()
	h.Write([]byte("ares-edge:lease-intent:v1:"))
	h.Write(raw)
	var out [sha256.Size]byte
	copy(out[:], h.Sum(nil))
	return out, nil
}

func scopeDigestOf(sc *edgev1.SignedScope) ([sha256.Size]byte, error) {
	digest, err := policy.ScopeDigest(sc)
	if err != nil {
		return [sha256.Size]byte{}, err
	}
	h := sha256.New()
	h.Write([]byte("ares-edge:lease-scope:v1:"))
	h.Write(digest[:])
	h.Write(sc.GetSignature())
	var out [sha256.Size]byte
	copy(out[:], h.Sum(nil))
	return out, nil
}

// operationTargetMethod extracts the authorized target and (for HTTP) method
// bound into the lease for audit and mismatch checks.
func operationTargetMethod(intent *edgev1.Intent) (target, method string) {
	switch intent.GetCapability() {
	case edgev1.Capability_CAP_RECON_HTTP:
		method = intent.GetHttp().GetMethod()
		if method == "" {
			method = "GET"
		}
		return intent.GetHttp().GetUrl(), method
	case edgev1.Capability_CAP_RECON_DNS:
		return intent.GetDns().GetHostname(), ""
	case edgev1.Capability_CAP_RECON_PORTSCAN:
		return intent.GetPortscan().GetTarget(), ""
	default:
		return "", ""
	}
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
	// F5: snapshot the intent before any authorization work so later
	// caller mutation cannot change what is admitted or bound to the lease.
	if intent != nil {
		intent = proto.Clone(intent).(*edgev1.Intent)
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

	intentDigest, digestErr := IntentDigest(intent)
	scopeDigest, scopeDigestErr := scopeDigestOf(scope)
	if digestErr != nil || scopeDigestErr != nil {
		return denyDispatch(intent, reasonDenyLeaseInvalid, "could not bind lease to intent/scope digest")
	}
	target, method := operationTargetMethod(intent)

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
			lease = &Lease{state: &leaseState{
				intentID:     intent.GetIntentId(),
				scopeID:      scopeID,
				capability:   intent.GetCapability(),
				generation:   b.generation,
				deadline:     deadline,
				intentDigest: intentDigest,
				scopeDigest:  scopeDigest,
				target:       target,
				method:       method,
				watchdogStop: make(chan struct{}),
				watchdogDone: make(chan struct{}),
			}}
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
	if lease.state.watchdogDone != nil {
		defer close(lease.state.watchdogDone)
	}
	timer := time.NewTimer(time.Until(lease.state.deadline))
	defer timer.Stop()
	select {
	case <-timer.C:
		b.killLease(lease, "intent ttl expired")
	case <-dispatchCtx.Done():
		b.killLease(lease, "dispatch context cancelled")
	case <-lease.state.watchdogStop:
	}
}

func (b *Broker) killLease(lease *Lease, reason string) {
	if lease.state.transition(leaseKilled) {
		lease.state.killReason.Store(&reason)
		if b.OnLeaseExpired != nil {
			b.OnLeaseExpired(lease)
		}
	}
}

// prepareAuthorization performs the pure, lock-free part of execution
// authorization: nil checks and canonical digest computation over the
// presented intent. It reads no broker state, so callers run it before
// acquiring b.mu and keep the critical section short.
func prepareAuthorization(lease *Lease, intent *edgev1.Intent) (intentDigest, scopeDigest [sha256.Size]byte, err error) {
	if lease == nil || lease.state == nil {
		return intentDigest, scopeDigest, fmt.Errorf("%w: nil lease", ErrLeaseInvalid)
	}
	if intent == nil {
		return intentDigest, scopeDigest, fmt.Errorf("%w: nil intent presented for lease", ErrLeaseInvalid)
	}
	intentDigest, err = IntentDigest(intent)
	if err != nil {
		return intentDigest, scopeDigest, err
	}
	scopeDigest, err = scopeDigestOf(intent.GetScope())
	if err != nil {
		return intentDigest, scopeDigest, fmt.Errorf("%w: lease is not bound to the presented intent (scope cannot be digested: %v)", ErrLeaseInvalid, err)
	}
	return intentDigest, scopeDigest, nil
}

// authorizeLocked validates a lease for execution: binding digest/target/
// capability/method/scope, lifecycle state, policy generation against the
// current b.generation, provider health/revocation/current-scope/scope
// expiry, and lease deadline.
//
// It REQUIRES b.mu held and must never acquire b.mu, call public broker
// methods, or invoke callbacks (OnLeaseExpired included) — public wrappers
// lock, this helper assumes the lock. Provider reads under b.mu preserve
// the existing lock order b.mu → provider; the provider never calls back
// into the broker, and the watchdog kill path is lock-free, so no lock
// ordering inversion is introduced.
//
// Revocation boundary (explicit limitation): provider revocation state is
// mutated outside b.mu (e.g. DispatchState.Revoke/Kill take the provider's
// own lock), so the revocation read here is NOT linearized against the
// commit CAS the way the policy generation is. A revocation landing after
// this check but before emission does not retroactively un-commit a lease.
// Whether revocation needs the same linearization is an integration-review
// question; this code does not claim revocation atomicity.
func (b *Broker) authorizeLocked(lease *Lease, intent *edgev1.Intent, intentDigest, scopeDigest [sha256.Size]byte) error {
	target, method := operationTargetMethod(intent)
	if subtle.ConstantTimeCompare(intentDigest[:], lease.state.intentDigest[:]) != 1 ||
		subtle.ConstantTimeCompare(scopeDigest[:], lease.state.scopeDigest[:]) != 1 ||
		intent.GetIntentId() != lease.state.intentID ||
		intent.GetScope().GetScopeId() != lease.state.scopeID ||
		intent.GetCapability() != lease.state.capability ||
		target != lease.state.target || method != lease.state.method {
		return fmt.Errorf("%w: lease is not bound to the presented intent (digest/target/capability/method/scope mismatch)", ErrLeaseInvalid)
	}
	switch lease.state.lifecycle.Load() {
	case leaseActive:
	case leaseKilled:
		return fmt.Errorf("%w: lease killed by watchdog: %s", ErrLeaseInvalid, lease.KillReason())
	case leaseConsumed:
		return fmt.Errorf("%w: lease already consumed", ErrLeaseInvalid)
	default:
		return fmt.Errorf("%w: lease released", ErrLeaseInvalid)
	}
	if lease.state.generation != b.generation {
		return fmt.Errorf("%w: lease bound to policy generation %d, current is %d", ErrLeaseInvalid, lease.state.generation, b.generation)
	}
	if b.provider == nil {
		return fmt.Errorf("%w: dispatch state provider unconfigured", ErrLeaseInvalid)
	}
	if !b.provider.SystemHealthy() {
		return fmt.Errorf("%w: system not in healthy dispatch state", ErrLeaseInvalid)
	}
	if b.provider.IsRevoked(lease.state.scopeID) {
		return fmt.Errorf("%w: scope %q revoked since dispatch", ErrLeaseInvalid, lease.state.scopeID)
	}
	current, ok := b.provider.CurrentScope(lease.state.scopeID)
	if !ok || current == nil || !proto.Equal(current, intent.GetScope()) {
		return fmt.Errorf("%w: scope %q rotated or amended since dispatch", ErrLeaseInvalid, lease.state.scopeID)
	}
	if exp := intent.GetScope().GetExpiresAtUnix(); exp <= 0 || b.provider.NowUTCUnix() >= uint64(exp) {
		return fmt.Errorf("%w: signed scope expired since dispatch", ErrLeaseInvalid)
	}
	if !lease.state.deadline.After(time.Now()) {
		return fmt.Errorf("%w: lease deadline passed", ErrLeaseInvalid)
	}
	return nil
}

// AuthorizeExecution is the pre-execution gate: it re-checks revocation,
// health, lease kill/cancellation state, single use, and policy generation
// under one lock immediately before any capability executes, and verifies
// the presented intent is exactly the operation the lease was minted for
// (canonical intent digest, signed-scope digest, capability, target,
// method, and scope expiry/current-scope equality). A lease minted for one
// intent cannot authorize a different or altered intent, even one retaining
// the original intent_id. It does not consume the lease; authorization
// alone never permits emission/execution — CommitExecution revalidates
// and consumes atomically at the commit point.
func (b *Broker) AuthorizeExecution(lease *Lease, intent *edgev1.Intent) error {
	intentDigest, scopeDigest, err := prepareAuthorization(lease, intent)
	if err != nil {
		return err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.authorizeLocked(lease, intent, intentDigest, scopeDigest)
}

// expireLease synchronously transitions an active lease Active→Killed when
// its deadline has passed, recording the kill reason via the atomic
// pointer. It reports whether the lease is expired. Lock-free (single CAS,
// arbitrating against the watchdog kill and the commit CAS) and callback-
// free, so it is safe inside the commit critical section; OnLeaseExpired
// is not fired here, matching Lease.Consume's synchronous-expiry path.
func expireLease(lease *Lease) bool {
	if lease.state.deadline.After(time.Now()) {
		return false
	}
	if lease.state.transition(leaseKilled) {
		reason := "lease deadline passed before consumption"
		lease.state.killReason.Store(&reason)
	}
	return true
}

// CommitExecution is the atomic commit gate immediately before execution
// or frame emission. Final validation and consumption happen in ONE
// critical section under b.mu, in order: authorizeLocked (binding digest,
// policy generation validated against the current b.generation, lifecycle,
// provider revocation/health/current scope/scope expiry), then — after
// the test hook — the final synchronous deadline enforcement (expired ⇒
// CAS Active→Killed, fail, watchdog-independent) and final ctx.Err()
// check, both immediately before CAS Active→Consumed as the linearization
// point, with no callback or avoidable operation between the final checks
// and the CAS. SetPolicyGeneration takes b.mu, so exactly one ordering occurs:
// a generation update published first makes authorizeLocked reject the
// stale lease; a commit first consumes the lease under the old generation
// before the update can proceed. There is no interleaving where validation
// reads generation G and consumption lands after G+1 is published.
// Callers must not execute or emit unless CommitExecution returns nil.
//
// The watchdog kill remains lock-free and arbitrates against the commit
// CAS: a kill winning the terminal transition makes the commit CAS fail.
//
// Cancellation-versus-commit race semantics: cancellation observed at
// the final ctx.Err() check immediately before the CAS wins — commitment
// fails, the lease is never Consumed, and no execution may follow. (The
// lease remains Active, consistent with cancellation observed at the
// earlier pre-commit checks; the caller decides whether to Release it —
// planner dispatch does — and the watchdog still bounds its lifetime.
// Deadline expiry at the same boundary is different: it kills the lease
// synchronously, as above.) Cancellation after a successful CAS does not
// un-commit: the lease is Consumed (terminal), the caller may proceed to
// emit/execute exactly once, and downstream waits observe ctx normally.
// There is no retry under a committed lease; an emit/execute failure
// after commitment leaves the lease Consumed, never resurrected.
//
// Revocation boundary (explicit limitation): as documented on
// authorizeLocked, provider revocation is mutated outside b.mu and is NOT
// linearized against this commit; only the policy generation (and the
// lease lifecycle/deadline) is atomic with consumption. A revocation
// landing after authorizeLocked reads provider state but before emission
// does not un-commit. Closing that gap, if required, is an
// integration-review decision, not claimed here.
func (b *Broker) CommitExecution(ctx context.Context, lease *Lease, intent *edgev1.Intent) error {
	if ctx.Err() != nil {
		return fmt.Errorf("%w: execution context cancelled before commit: %v", ErrLeaseInvalid, ctx.Err())
	}
	intentDigest, scopeDigest, err := prepareAuthorization(lease, intent)
	if err != nil {
		return err
	}
	if b.commitBeforeLockHook != nil {
		b.commitBeforeLockHook()
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if err := b.authorizeLocked(lease, intent, intentDigest, scopeDigest); err != nil {
		// Deadline expiry caught by validation still kills the lease
		// synchronously rather than leaving it Active for the watchdog.
		expireLease(lease)
		return err
	}
	if ctx.Err() != nil {
		return fmt.Errorf("%w: execution context cancelled before commit: %v", ErrLeaseInvalid, ctx.Err())
	}
	if b.commitLockedHook != nil {
		b.commitLockedHook()
	}
	// Final synchronous deadline and cancellation checks immediately
	// before the CAS, with no callback or avoidable operation between
	// them and the CAS: a deadline passing or a cancellation landing
	// while the hook above was blocked still prevents consumption here
	// rather than letting the CAS consume an expired or cancelled lease.
	if expireLease(lease) {
		return fmt.Errorf("%w: lease deadline passed before commit", ErrLeaseInvalid)
	}
	if ctx.Err() != nil {
		return fmt.Errorf("%w: execution context cancelled before commit: %v", ErrLeaseInvalid, ctx.Err())
	}
	if !lease.state.transition(leaseConsumed) {
		// Lost the terminal transition to the lock-free watchdog kill, a
		// release, or a prior consumption.
		switch lease.state.lifecycle.Load() {
		case leaseKilled:
			return fmt.Errorf("%w: lease killed before commit: %s", ErrLeaseInvalid, lease.KillReason())
		case leaseConsumed:
			return fmt.Errorf("%w: lease already consumed", ErrLeaseInvalid)
		default:
			return fmt.Errorf("%w: lease released before commit", ErrLeaseInvalid)
		}
	}
	return nil
}
