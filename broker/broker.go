// Package broker implements Phase 3 dispatch contracts: admission of
// approved intents and strictly typed capability execution with egress
// validation (CAP_RECON_HTTP).
//
// G1: all mutable dispatch state (scope, revocation, kill, generation,
// lease registry, rate window, audit sequencing) lives in
// dispatchstate.Authority behind one boundary. The broker is a thin
// layer: intent digest, binding checks, preflight, emission. Mint and
// commit delegate to typed Authority operations, so revocation
// linearizes against commit/mint. Audit-before-emission: commit's
// audit event appends before CommitExecution returns success.
package broker

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"

	"ares/dispatchstate"
	"ares/policy"
	edgev1 "ares/proto/ares/edge/v1"
)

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
	ErrDispatchDenied = errors.New("broker: dispatch denied")
	ErrLeaseInvalid   = errors.New("broker: lease not valid for execution")
)

type leaseState struct {
	handle     dispatchstate.LeaseHandle
	intentID   string
	scopeID    string
	capability edgev1.Capability
	generation uint64
	deadline   time.Time

	intentDigest [sha256.Size]byte
	scopeDigest  [sha256.Size]byte
	target       string
	method       string

	watchdogStop chan struct{}
	watchdogDone chan struct{}
	stopOnce     sync.Once
}

// Lease is a single-use dispatch authorization. Lifecycle state lives
// in the Authority lease registry; copies share the handle and cannot
// execute independently. There is no Consume bypass: consumption only
// via Broker.CommitExecution -> Authority.CommitLease.
type Lease struct {
	state *leaseState
	auth  *dispatchstate.Authority
}

func (l *Lease) IntentID() string              { return l.state.intentID }
func (l *Lease) ScopeID() string               { return l.state.scopeID }
func (l *Lease) Capability() edgev1.Capability { return l.state.capability }
func (l *Lease) Generation() uint64            { return l.state.generation }
func (l *Lease) Deadline() time.Time           { return l.state.deadline }
func (l *Lease) KillReason() string {
	if l.auth != nil {
		if info, ok := l.auth.LeaseInfo(l.state.handle); ok {
			return info.KillReason
		}
	}
	return ""
}

// Release stops watchdog enforcement and, on an active lease, wins
// Active->Released in the Authority. Never resurrects.
func (l *Lease) Release() {
	if l == nil || l.state == nil {
		return
	}
	l.state.stopWatchdog()
	if l.auth != nil {
		ticket, err := l.auth.ReleaseLease(l.state.handle)
		if err == nil {
			_ = l.auth.DeliverAndWait(ticket, []byte("lease-release intent="+l.state.intentID))
		}
	}
}

func (s *leaseState) stopWatchdog() {
	s.stopOnce.Do(func() { close(s.watchdogStop) })
}

type Broker struct {
	auth *dispatchstate.Authority

	// OnLeaseExpired fires when the watchdog kills a lease (TTL or
	// dispatch-context cancellation), outside all locks.
	OnLeaseExpired func(lease *Lease)

	// commitBeforeLockHook: test seam before Authority.CommitLease.
	commitBeforeLockHook func()
}

// New creates a Broker delegating to auth. Nil auth fails closed.
func New(auth *dispatchstate.Authority) *Broker { return &Broker{auth: auth} }

// Authority exposes the shared Authority (composition/tests).
func (b *Broker) Authority() *dispatchstate.Authority { return b.auth }

func (b *Broker) SetPolicyGeneration(gen uint64) {
	if b.auth == nil {
		return
	}
	ticket, err := b.auth.SetGeneration(gen)
	if err == nil {
		_ = b.auth.DeliverAndWait(ticket, []byte(fmt.Sprintf("generation=%d", gen)))
	}
}

func (b *Broker) PolicyGeneration() uint64 {
	if b.auth == nil {
		return 0
	}
	return b.auth.Generation()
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

// Dispatch admits one approved intent: advisory checks, then
// Authority.AdmitMint (revocation/health/rate linearize there), then
// mint audit append before the lease is exposed (§8.2).
func (b *Broker) Dispatch(ctx context.Context, intent *edgev1.Intent, prior *edgev1.PolicyDecision, ttl time.Duration) (*Lease, *edgev1.PolicyDecision, error) {
	if ctx.Err() != nil {
		return denyDispatch(intent, reasonDenyDispatchCancelled, "execution context cancelled prior to dispatch")
	}
	if intent != nil {
		intent = proto.Clone(intent).(*edgev1.Intent)
	}
	if intent == nil || prior == nil || prior.GetStatus() != edgev1.DecisionStatus_DECISION_ALLOW {
		return denyDispatch(intent, reasonDenyDispatchPriorDenial, "prior decision not an active ALLOW")
	}
	if b.auth == nil {
		return denyDispatch(intent, reasonDenyDispatchUnhealthy, "dispatch authority unconfigured")
	}
	scope := intent.GetScope()
	scopeID := scope.GetScopeId()
	if !b.auth.Healthy() {
		return denyDispatch(intent, reasonDenyDispatchUnhealthy, "system not in healthy dispatch state")
	}
	if b.auth.Revoked(scopeID) {
		return denyDispatch(intent, reasonDenyDispatchRevoked, "scope revoked prior to dispatch")
	}
	current, ok := b.auth.CurrentScope(scopeID)
	if !ok || current == nil || !proto.Equal(current, scope) {
		return denyDispatch(intent, reasonDenyDispatchRotated, "scope rotated or amended since policy evaluation")
	}
	if scope.GetExpiresAtUnix() <= 0 || time.Now().Unix() >= scope.GetExpiresAtUnix() {
		return denyDispatch(intent, reasonDenyDispatchExpired, "signed scope expired in UTC time")
	}
	if ttl <= 0 {
		return denyDispatch(intent, reasonDenyDispatchTTL, "non-positive intent TTL")
	}
	intentDigest, digestErr := IntentDigest(intent)
	scopeDigest, scopeDigestErr := scopeDigestOf(scope)
	if digestErr != nil || scopeDigestErr != nil {
		return denyDispatch(intent, reasonDenyLeaseInvalid, "could not bind lease to intent/scope digest")
	}
	target, method := operationTargetMethod(intent)
	deadline := time.Now().Add(ttl)
	if exp := time.Unix(scope.GetExpiresAtUnix(), 0); exp.Before(deadline) {
		deadline = exp
	}
	if !deadline.After(time.Now()) {
		return denyDispatch(intent, reasonDenyDispatchExpired, "intent TTL extends past scope UTC expiry")
	}
	handle, ticket, err := b.auth.AdmitMint(dispatchstate.MintRequest{ScopeID: scopeID, Digest: intentDigest, Deadline: deadline})
	if err != nil {
		_ = b.auth.DeliverAndWait(ticket, []byte("mint-denied intent="+intent.GetIntentId()))
		switch {
		case errors.Is(err, dispatchstate.ErrRateLimited):
			return denyDispatch(intent, reasonDenyDispatchRateLimit,
				fmt.Sprintf("scope max_requests_per_sec budget exhausted (%d)", scope.GetMaxRequestsPerSec()))
		case errors.Is(err, dispatchstate.ErrRevoked):
			return denyDispatch(intent, reasonDenyDispatchRevoked, "scope revoked prior to dispatch")
		case errors.Is(err, dispatchstate.ErrUnhealthy):
			return denyDispatch(intent, reasonDenyDispatchUnhealthy, "system not in healthy dispatch state")
		case errors.Is(err, dispatchstate.ErrScopeExpired), errors.Is(err, dispatchstate.ErrDeadlinePassed):
			return denyDispatch(intent, reasonDenyDispatchExpired, "signed scope expired in UTC time")
		case errors.Is(err, dispatchstate.ErrScopeMismatch):
			return denyDispatch(intent, reasonDenyDispatchRotated, "scope rotated or amended since policy evaluation")
		default:
			return denyDispatch(intent, reasonDenyLeaseInvalid, err.Error())
		}
	}
	lease := &Lease{auth: b.auth, state: &leaseState{
		handle: handle, intentID: intent.GetIntentId(), scopeID: scopeID,
		capability: intent.GetCapability(), generation: b.auth.Generation(),
		deadline: deadline, intentDigest: intentDigest, scopeDigest: scopeDigest,
		target: target, method: method,
		watchdogStop: make(chan struct{}), watchdogDone: make(chan struct{}),
	}}
	if err := b.auth.DeliverAndWait(ticket, []byte("mint intent="+intent.GetIntentId())); err != nil {
		kt, _ := b.auth.KillLease(handle, "mint-audit-failure")
		_ = b.auth.DeliverAndWait(kt, []byte("lease-kill mint-audit-failure"))
		return denyDispatch(intent, reasonDenyLeaseInvalid, "mint audit append failed; lease killed")
	}
	go b.watchdog(lease, ctx)
	return lease, nil, nil
}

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
	ticket, err := b.auth.KillLease(lease.state.handle, reason)
	if err == nil || errors.Is(err, dispatchstate.ErrAppliedNotRecorded) {
		_ = b.auth.DeliverAndWait(ticket, []byte("lease-kill "+reason))
		if b.OnLeaseExpired != nil {
			b.OnLeaseExpired(lease)
		}
	}
}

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

func (b *Broker) checkBinding(lease *Lease, intent *edgev1.Intent, intentDigest, scopeDigest [sha256.Size]byte) error {
	target, method := operationTargetMethod(intent)
	if subtle.ConstantTimeCompare(intentDigest[:], lease.state.intentDigest[:]) != 1 ||
		subtle.ConstantTimeCompare(scopeDigest[:], lease.state.scopeDigest[:]) != 1 ||
		intent.GetIntentId() != lease.state.intentID ||
		intent.GetScope().GetScopeId() != lease.state.scopeID ||
		intent.GetCapability() != lease.state.capability ||
		target != lease.state.target || method != lease.state.method {
		return fmt.Errorf("%w: lease is not bound to the presented intent (digest/target/capability/method/scope mismatch)", ErrLeaseInvalid)
	}
	return nil
}

// AuthorizeExecution is the advisory pre-execution gate. It does not
// consume; CommitExecution revalidates inside the Authority boundary.
func (b *Broker) AuthorizeExecution(lease *Lease, intent *edgev1.Intent) error {
	intentDigest, scopeDigest, err := prepareAuthorization(lease, intent)
	if err != nil {
		return err
	}
	if err := b.checkBinding(lease, intent, intentDigest, scopeDigest); err != nil {
		return err
	}
	if b.auth == nil {
		return fmt.Errorf("%w: dispatch authority unconfigured", ErrLeaseInvalid)
	}
	info, ok := b.auth.LeaseInfo(lease.state.handle)
	if !ok || info.Terminal {
		return fmt.Errorf("%w: lease not active: %s", ErrLeaseInvalid, lease.KillReason())
	}
	if lease.state.generation != b.auth.Generation() {
		return fmt.Errorf("%w: lease bound to policy generation %d, current is %d", ErrLeaseInvalid, lease.state.generation, b.auth.Generation())
	}
	if !b.auth.Healthy() {
		return fmt.Errorf("%w: system not in healthy dispatch state", ErrLeaseInvalid)
	}
	if b.auth.Revoked(lease.state.scopeID) {
		return fmt.Errorf("%w: scope %q revoked since dispatch", ErrLeaseInvalid, lease.state.scopeID)
	}
	current, ok := b.auth.CurrentScope(lease.state.scopeID)
	if !ok || current == nil || !proto.Equal(current, intent.GetScope()) {
		return fmt.Errorf("%w: scope %q rotated or amended since dispatch", ErrLeaseInvalid, lease.state.scopeID)
	}
	if exp := intent.GetScope().GetExpiresAtUnix(); exp <= 0 || time.Now().Unix() >= exp {
		return fmt.Errorf("%w: signed scope expired since dispatch", ErrLeaseInvalid)
	}
	if !lease.state.deadline.After(time.Now()) {
		return fmt.Errorf("%w: lease deadline passed", ErrLeaseInvalid)
	}
	return nil
}

// CommitExecution is the atomic commit gate. Binding is checked
// broker-side (immutable), then Authority.CommitLease revalidates
// revocation/generation/health/deadline/cancellation and consumes
// inside the one boundary — revocation linearizes against commit.
// The commit audit event is delivered and appended before success
// returns (audit-before-emission); append failure suppresses the
// attempt, lease stays Consumed.
func (b *Broker) CommitExecution(ctx context.Context, lease *Lease, intent *edgev1.Intent) error {
	if ctx.Err() != nil {
		return fmt.Errorf("%w: execution context cancelled before commit: %v", ErrLeaseInvalid, ctx.Err())
	}
	intentDigest, scopeDigest, err := prepareAuthorization(lease, intent)
	if err != nil {
		return err
	}
	if err := b.checkBinding(lease, intent, intentDigest, scopeDigest); err != nil {
		return err
	}
	if b.auth == nil {
		return fmt.Errorf("%w: dispatch authority unconfigured", ErrLeaseInvalid)
	}
	if b.commitBeforeLockHook != nil {
		b.commitBeforeLockHook()
	}
	// Explicit opt-in: a background-like context (nil Done) is an
	// uncancellable attempt, stated here in composition code rather
	// than silently assumed inside the boundary (§3.5).
	cancel := dispatchstate.CancellationFromContext(ctx)
	if !cancel.Valid() {
		cancel = dispatchstate.NeverCancelled()
	}
	ticket, err := b.auth.CommitLease(lease.state.handle, intentDigest, cancel)
	if err != nil {
		_ = b.auth.DeliverAndWait(ticket, []byte("commit-denied intent="+intent.GetIntentId()))
		return fmt.Errorf("%w: %v", ErrLeaseInvalid, err)
	}
	if err := b.auth.DeliverAndWait(ticket, []byte("commit intent="+intent.GetIntentId())); err != nil {
		return fmt.Errorf("%w: commit audit append failed, emission suppressed: %v", ErrLeaseInvalid, err)
	}
	return nil
}
