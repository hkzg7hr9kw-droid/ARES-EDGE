// Package planner wires the ARES-EDGE planner-side dispatch stack onto the
// frozen pipe.TransportClient mTLS 1.3 transport.
package planner

import (
	"time"

	"ares/dispatchstate"
	"ares/policy"
	edgev1 "ares/proto/ares/edge/v1"
)

// DispatchState is a thin adapter over dispatchstate.Authority (G1):
// scope/revocation/kill/generation/lease state lives in the Authority
// behind one boundary. Exported mutation methods are deleted; every
// mutation goes through typed Authority operations. Capability maps
// are untouched (separate workstream, aliasing unchanged).
type DispatchState struct {
	auth    *dispatchstate.Authority
	allowed map[edgev1.Capability]bool
	hitl    map[edgev1.Capability]bool
	now     func() time.Time
}

// NewDispatchState builds the adapter + Authority for one signed
// scope, with the commit-1 trivial in-order audit sink. now may be
// nil for the UTC wall clock.
func NewDispatchState(scope *edgev1.SignedScope, allowed, hitl map[edgev1.Capability]bool, now func() time.Time) *DispatchState {
	if now == nil {
		now = time.Now
	}
	auth, err := dispatchstate.NewAuthority(dispatchstate.Config{
		Recorder: dispatchstate.NewMemoryRecorder(),
	}, scope)
	if err != nil {
		// Composition error: fail closed via nil authority checks in
		// broker/dispatcher rather than panicking here; tests always
		// pass a valid scope.
		auth = nil
	}
	return &DispatchState{auth: auth, allowed: allowed, hitl: hitl, now: now}
}

// NewDispatchStateWithAuthority shares an existing Authority (same
// pointer to broker and dispatcher; divergence unrepresentable).
func NewDispatchStateWithAuthority(auth *dispatchstate.Authority, allowed, hitl map[edgev1.Capability]bool) *DispatchState {
	return &DispatchState{auth: auth, allowed: allowed, hitl: hitl, now: time.Now}
}

func (s *DispatchState) Authority() *dispatchstate.Authority { return s.auth }

func (s *DispatchState) CurrentScope(scopeID string) (*edgev1.SignedScope, bool) {
	if s.auth == nil {
		return nil, false
	}
	return s.auth.CurrentScope(scopeID)
}

func (s *DispatchState) IsRevoked(scopeID string) bool {
	return s.auth == nil || s.auth.Revoked(scopeID)
}

func (s *DispatchState) NowUTCUnix() uint64 { return uint64(s.now().UTC().Unix()) }

func (s *DispatchState) SystemHealthy() bool {
	return s.auth != nil && s.auth.Healthy()
}

func (s *DispatchState) AllowedCapabilities() map[edgev1.Capability]bool { return s.allowed }
func (s *DispatchState) HITLCapabilities() map[edgev1.Capability]bool    { return s.hitl }

func (s *DispatchState) KillDetail() string {
	if s.auth == nil {
		return ""
	}
	return s.auth.KillDetail()
}

func (s *DispatchState) RegisteredScopeID() string {
	if s.auth == nil {
		return ""
	}
	return s.auth.RegisteredScopeID()
}

var _ policy.StateProvider = (*DispatchState)(nil)
