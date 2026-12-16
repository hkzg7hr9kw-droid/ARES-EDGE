// Package edge implements the ARES-EDGE worker: the hardened, minimal-state
// executor half of the PIPE. It composes the frozen transport primitives
// (pipe.SessionGate, pipe.DefaultClientLeafVerifier, pipe.NewMTLSConfig,
// pipe.NewCertProvider) into a server that admits only authorized,
// policy-validated intents and executes them through strictly typed
// capability executors — no shell path, no persistent Edge state, and a
// latched SAFE_STATE on EmergencyKill until operator restart.
package edge

import (
	"context"
	"sync"

	edgev1 "ares/proto/ares/edge/v1"
)

// EdgeState is the Edge's volatile runtime state (tmpfs-class only): the
// latched SAFE_STATE flag and the registry of in-flight executions. No scan
// evidence, artifacts, or long-lived secrets ever pass through here.
type EdgeState struct {
	mu         sync.Mutex
	killed     bool
	killReason edgev1.KillReason
	killDetail string
	active     map[string]context.CancelFunc
}

// NewEdgeState builds an empty, healthy Edge state.
func NewEdgeState() *EdgeState {
	return &EdgeState{active: make(map[string]context.CancelFunc)}
}

// Kill latches SAFE_STATE (STATE_MACHINE §5): in-flight executions are
// cancelled immediately and every future execution attempt is denied until
// the operator restarts the process. Idempotent; the first kill reason
// wins.
func (s *EdgeState) Kill(reason edgev1.KillReason, detail string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.killed {
		return
	}
	s.killed = true
	s.killReason = reason
	s.killDetail = detail
	for _, cancel := range s.active {
		cancel()
	}
}

// Killed reports the latched SAFE_STATE, if any.
func (s *EdgeState) Killed() (bool, edgev1.KillReason, string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.killed, s.killReason, s.killDetail
}

// register tracks an in-flight execution so a concurrent Kill cancels it.
func (s *EdgeState) register(key string, cancel context.CancelFunc) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.killed {
		cancel()
		return
	}
	s.active[key] = cancel
}

// unregister removes a finished execution.
func (s *EdgeState) unregister(key string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.active, key)
}
