package policy

import (
	"context"
	"fmt"
	"sync"

	"google.golang.org/protobuf/proto"

	edgev1 "ares/proto/ares/edge/v1"
)

// StateProvider supplies the mutable dispatch-state the pre-dispatch check
// must re-evaluate. All of it lives on the planner side; Edge holds none of
// it (zero sensitive state).
type StateProvider interface {
	CurrentScope(scopeID string) (*edgev1.SignedScope, bool)
	IsRevoked(scopeID string) bool
	NowUTCUnix() uint64
	SystemHealthy() bool
	AllowedCapabilities() map[edgev1.Capability]bool
	HITLCapabilities() map[edgev1.Capability]bool
}

// PreDispatchChecker re-evaluates revocation, UTC expiration, scope
// integrity, and health immediately before broker dispatch, closing the
// TOCTOU window between policy evaluation and execution.
type PreDispatchChecker struct {
	mu       sync.RWMutex
	provider StateProvider
	ring     KeyRing
}

// NewPreDispatchChecker builds a checker. provider and ring may be swapped
// at runtime; nil values fail closed at verification time.
func NewPreDispatchChecker(provider StateProvider, ring KeyRing) *PreDispatchChecker {
	return &PreDispatchChecker{
		provider: provider,
		ring:     ring,
	}
}

func denyDecision(scope *edgev1.SignedScope, intent *edgev1.Intent, executionID, prefix, detail string) *edgev1.PolicyDecision {
	intentID := ""
	if intent != nil {
		intentID = intent.GetIntentId()
	}
	return makeDecision(edgev1.DecisionStatus_DECISION_DENY, scope, intent.GetCapability(), intentID, executionID, prefix, detail)
}

// Reverify re-runs full policy evaluation against the live dispatch state.
// It denies unless the prior decision is an active ALLOW, the system is
// healthy, the scope is neither revoked nor rotated, and a fresh evaluation
// still yields ALLOW.
func (c *PreDispatchChecker) Reverify(ctx context.Context, intent *edgev1.Intent, priorDecision *edgev1.PolicyDecision, executionID string) *edgev1.PolicyDecision {
	if ctx.Err() != nil {
		return denyDecision(nil, intent, executionID, reasonDenyScopeViolation, "execution context cancelled prior to dispatch")
	}
	if intent == nil || priorDecision == nil || priorDecision.GetStatus() != edgev1.DecisionStatus_DECISION_ALLOW {
		return denyDecision(intent.GetScope(), intent, executionID, reasonDenyScopeViolation, "prior decision not an active ALLOW")
	}

	c.mu.RLock()
	provider := c.provider
	ring := c.ring
	c.mu.RUnlock()

	if provider == nil || ring == nil {
		return denyDecision(intent.GetScope(), intent, executionID, reasonDenyScopeViolation, "policy state provider unconfigured")
	}
	if !provider.SystemHealthy() {
		return denyDecision(intent.GetScope(), intent, executionID, reasonDenyScopeViolation, fmt.Sprintf("system not in healthy dispatch state: %t", provider.SystemHealthy()))
	}
	if provider.IsRevoked(intent.GetScope().GetScopeId()) {
		return denyDecision(intent.GetScope(), intent, executionID, reasonDenyScopeViolation, "scope revoked prior to dispatch")
	}

	currentScope, ok := provider.CurrentScope(intent.GetScope().GetScopeId())
	if !ok || currentScope == nil {
		return denyDecision(intent.GetScope(), intent, executionID, reasonDenyScopeViolation, "scope no longer active prior to dispatch")
	}
	if !proto.Equal(currentScope, intent.GetScope()) {
		return denyDecision(currentScope, intent, executionID, reasonDenyScopeViolation, "scope rotated or amended since intent issuance")
	}

	return Evaluate(EvalInput{
		Intent:              intent,
		ExecutionID:         executionID,
		NowUTCUnix:          provider.NowUTCUnix(),
		AllowedCapabilities: provider.AllowedCapabilities(),
		RequireHITLCaps:     provider.HITLCapabilities(),
	}, ring)
}
