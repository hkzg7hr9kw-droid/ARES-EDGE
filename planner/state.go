// Package planner wires the ARES-EDGE planner-side dispatch stack onto the
// frozen pipe.TransportClient mTLS 1.3 transport. It hosts the
// policy.StateProvider adapter shared by the pre-dispatch checker and the
// broker, the frame dispatcher that emits intents only under a live
// broker lease, and the control-plane handling for Heartbeat and
// EmergencyKill frames. No scope, key, or policy state ever persists on
// the Edge.
package planner

import (
	"sync"
	"time"

	"google.golang.org/protobuf/proto"

	"ares/policy"
	edgev1 "ares/proto/ares/edge/v1"
)

// DispatchState is the planner-side live dispatch state. One instance
// backs both the policy pre-dispatch checker and the broker, so a
// control-plane EmergencyKill revokes both paths atomically.
type DispatchState struct {
	mu           sync.RWMutex
	scope        *edgev1.SignedScope
	revoked      bool
	healthy      bool
	killReceived bool
	killDetail   string
	allowed      map[edgev1.Capability]bool
	hitl         map[edgev1.Capability]bool
	now          func() time.Time
}

// NewDispatchState builds the live state for one signed scope. now may be
// nil for the UTC wall clock.
func NewDispatchState(scope *edgev1.SignedScope, allowed, hitl map[edgev1.Capability]bool, now func() time.Time) *DispatchState {
	if now == nil {
		now = time.Now
	}
	return &DispatchState{
		scope:   cloneScope(scope), // defensive copy: caller aliasing must not mutate registered scope (F6)
		healthy: true,
		allowed: allowed,
		hitl:    hitl,
		now:     now,
	}
}

// CurrentScope returns the registered scope for scopeID, failing closed on
// any mismatch.
func (s *DispatchState) CurrentScope(scopeID string) (*edgev1.SignedScope, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.scope == nil || s.scope.GetScopeId() != scopeID {
		return nil, false
	}
	return cloneScope(s.scope), true // callers cannot mutate registered scope
}

// IsRevoked reports whether the scope was revoked or an EmergencyKill was
// received.
func (s *DispatchState) IsRevoked(scopeID string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.revoked || s.killReceived
}

// NowUTCUnix returns the current UTC time as unix seconds.
func (s *DispatchState) NowUTCUnix() uint64 {
	return uint64(s.now().UTC().Unix())
}

// SystemHealthy reports the live health, which an EmergencyKill clears.
func (s *DispatchState) SystemHealthy() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.healthy && !s.killReceived
}

// AllowedCapabilities returns the policy-allowed capability set.
func (s *DispatchState) AllowedCapabilities() map[edgev1.Capability]bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.allowed
}

// HITLCapabilities returns the capabilities still requiring HITL approval.
func (s *DispatchState) HITLCapabilities() map[edgev1.Capability]bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.hitl
}

// Revoke revokes the scope (ARES-ACC revocation path).
func (s *DispatchState) Revoke() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.revoked = true
}

// Rotate replaces the registered scope so CurrentScope differs from the
// scope embedded in in-flight intents (scope rotation path).
func (s *DispatchState) Rotate(scope *edgev1.SignedScope) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.scope = cloneScope(scope)
}

func cloneScope(sc *edgev1.SignedScope) *edgev1.SignedScope {
	if sc == nil {
		return nil
	}
	return proto.Clone(sc).(*edgev1.SignedScope)
}

// Kill handles a control-plane EmergencyKill: the system is unhealthy and
// every scope is treated as revoked. detail is retained for audit output.
func (s *DispatchState) Kill(detail string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.killReceived = true
	s.healthy = false
	s.revoked = true
	s.killDetail = detail
}

// KillDetail returns the detail of the last EmergencyKill, if any.
func (s *DispatchState) KillDetail() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.killDetail
}

// RegisteredScopeID returns the ID of the registered scope without the
// match check, for evidence attribution of kill frames that omit scope_id.
func (s *DispatchState) RegisteredScopeID() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.scope == nil {
		return ""
	}
	return s.scope.GetScopeId()
}

var _ policy.StateProvider = (*DispatchState)(nil)
