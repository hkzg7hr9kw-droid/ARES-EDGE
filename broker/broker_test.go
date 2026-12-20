package broker

import (
	"context"
	"crypto/ed25519"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"ares/policy"
	edgev1 "ares/proto/ares/edge/v1"
)

type mockState struct {
	mu      sync.Mutex
	scopes  map[string]*edgev1.SignedScope
	revoked map[string]bool
	nowUTC  uint64
	healthy bool
}

func (m *mockState) CurrentScope(scopeID string) (*edgev1.SignedScope, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	sc, ok := m.scopes[scopeID]
	return sc, ok
}
func (m *mockState) IsRevoked(scopeID string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.revoked[scopeID]
}
func (m *mockState) NowUTCUnix() uint64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.nowUTC
}
func (m *mockState) SystemHealthy() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.healthy
}
func (m *mockState) AllowedCapabilities() map[edgev1.Capability]bool {
	return map[edgev1.Capability]bool{edgev1.Capability_CAP_RECON_HTTP: true}
}
func (m *mockState) HITLCapabilities() map[edgev1.Capability]bool {
	return map[edgev1.Capability]bool{}
}

// Fixed test signing key so tests exercise the real F6 verifier.
var testPriv = ed25519.NewKeyFromSeed([]byte("ares-broker-test-seed-32-bytes!!"))

func testVerifier() ScopeVerifier {
	pub := testPriv.Public().(ed25519.PublicKey)
	return NewPolicyScopeVerifier(policy.NewStaticKeyRing(map[string]ed25519.PublicKey{"human-key-1": pub}))
}

func signedScopeWithTargets(t *testing.T, scopeID string, maxPerSec uint32, targets ...string) *edgev1.SignedScope {
	t.Helper()
	priv := testPriv
	sc := &edgev1.SignedScope{
		ScopeId:           scopeID,
		AuthorizedTargets: targets,
		AllowedPorts:      []uint32{80, 443},
		MaxRequestsPerSec: maxPerSec,
		ExpiresAtUnix:     2000000000,
		IssuerKeyId:       "human-key-1",
		PolicyVersion:     "1",
	}
	if _, err := policy.SignScope(priv, sc); err != nil {
		t.Fatalf("SignScope: %v", err)
	}
	return sc
}

func signedScope(t *testing.T, scopeID string, maxPerSec uint32) *edgev1.SignedScope {
	t.Helper()
	return signedScopeWithTargets(t, scopeID, maxPerSec, "api.example.test")
}

func httpIntent(scope *edgev1.SignedScope) *edgev1.Intent {
	return &edgev1.Intent{
		IntentId:   "int-broker-1",
		Capability: edgev1.Capability_CAP_RECON_HTTP,
		Request: &edgev1.Intent_Http{
			Http: &edgev1.HTTPRequest{Url: "http://api.example.test/health", Method: "GET"},
		},
		Scope: scope,
	}
}

func allowDecision() *edgev1.PolicyDecision {
	return &edgev1.PolicyDecision{Status: edgev1.DecisionStatus_DECISION_ALLOW, Reason: "allow: test"}
}

func newTestBroker(t *testing.T, maxPerSec uint32) (*Broker, *mockState, *edgev1.SignedScope) {
	t.Helper()
	sc := signedScope(t, "scope-broker-1", maxPerSec)
	state := &mockState{
		scopes:  map[string]*edgev1.SignedScope{"scope-broker-1": sc},
		revoked: map[string]bool{},
		nowUTC:  1800000000,
		healthy: true,
	}
	return New(state), state, sc
}

func TestDispatchIssuesSingleUseLease(t *testing.T) {
	b, _, sc := newTestBroker(t, 25)
	intent := httpIntent(sc)
	lease, dec, err := b.Dispatch(context.Background(), intent, allowDecision(), time.Minute)
	if err != nil || dec != nil {
		t.Fatalf("Dispatch: lease=%v dec=%+v err=%v", lease, dec, err)
	}
	if lease.IntentID() != "int-broker-1" || lease.ScopeID() != "scope-broker-1" {
		t.Fatalf("lease binding incorrect: %+v", lease)
	}
	if lease.Generation() != b.PolicyGeneration() {
		t.Fatalf("lease generation %d must match broker generation %d", lease.Generation(), b.PolicyGeneration())
	}
	if !lease.Deadline().After(time.Now()) {
		t.Fatalf("lease deadline must be in the future: %v", lease.Deadline())
	}
	if !lease.Consume() {
		t.Fatal("first Consume must succeed")
	}
	if lease.Consume() {
		t.Fatal("second Consume must fail: lease is single-use")
	}
	lease.Release()
}

func TestDispatchDeniesRevokedUnhealthyAndRotated(t *testing.T) {
	b, state, sc := newTestBroker(t, 25)
	intent := httpIntent(sc)
	ctx := context.Background()

	state.healthy = false
	if _, dec, err := b.Dispatch(ctx, intent, allowDecision(), time.Minute); err == nil || !strings.Contains(dec.GetReason(), reasonDenyDispatchUnhealthy) {
		t.Fatalf("unhealthy system must deny, got dec=%+v err=%v", dec, err)
	}
	state.healthy = true

	state.revoked["scope-broker-1"] = true
	if _, dec, err := b.Dispatch(ctx, intent, allowDecision(), time.Minute); err == nil || !strings.Contains(dec.GetReason(), reasonDenyDispatchRevoked) {
		t.Fatalf("revoked scope must deny, got dec=%+v err=%v", dec, err)
	}
	state.revoked["scope-broker-1"] = false

	rotated := &edgev1.SignedScope{
		ScopeId:           sc.GetScopeId(),
		AuthorizedTargets: []string{"other.example.test"},
		AllowedPorts:      sc.GetAllowedPorts(),
		MaxRequestsPerSec: sc.GetMaxRequestsPerSec(),
		ExpiresAtUnix:     sc.GetExpiresAtUnix(),
		IssuerKeyId:       sc.GetIssuerKeyId(),
		PolicyVersion:     "2",
	}
	state.scopes["scope-broker-1"] = rotated
	if _, dec, err := b.Dispatch(ctx, intent, allowDecision(), time.Minute); err == nil || !strings.Contains(dec.GetReason(), reasonDenyDispatchRotated) {
		t.Fatalf("rotated scope must deny, got dec=%+v err=%v", dec, err)
	}
	state.scopes["scope-broker-1"] = sc

	if _, dec, err := b.Dispatch(ctx, intent, &edgev1.PolicyDecision{Status: edgev1.DecisionStatus_DECISION_DENY}, time.Minute); err == nil || !strings.Contains(dec.GetReason(), reasonDenyDispatchPriorDenial) {
		t.Fatalf("non-ALLOW prior decision must deny, got dec=%+v err=%v", dec, err)
	}

	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if _, dec, err := b.Dispatch(cancelled, intent, allowDecision(), time.Minute); err == nil || !strings.Contains(dec.GetReason(), reasonDenyDispatchCancelled) {
		t.Fatalf("cancelled context must deny, got dec=%+v err=%v", dec, err)
	}

	if _, dec, err := b.Dispatch(ctx, intent, allowDecision(), 0); err == nil || !strings.Contains(dec.GetReason(), reasonDenyDispatchTTL) {
		t.Fatalf("non-positive TTL must deny, got dec=%+v err=%v", dec, err)
	}
}

func TestDispatchDeniesExpiredScope(t *testing.T) {
	b, state, sc := newTestBroker(t, 25)
	state.nowUTC = 2000000000
	_, dec, err := b.Dispatch(context.Background(), httpIntent(sc), allowDecision(), time.Minute)
	if err == nil || !strings.Contains(dec.GetReason(), reasonDenyDispatchExpired) {
		t.Fatalf("expired scope must deny, got dec=%+v err=%v", dec, err)
	}
}

func TestDispatchEnforcesMaxRequestsPerSec(t *testing.T) {
	b, _, sc := newTestBroker(t, 2)
	intent := httpIntent(sc)
	ctx := context.Background()
	for i := 0; i < 2; i++ {
		lease, _, err := b.Dispatch(ctx, intent, allowDecision(), time.Minute)
		if err != nil {
			t.Fatalf("dispatch %d: %v", i, err)
		}
		lease.Release()
	}
	_, dec, err := b.Dispatch(ctx, intent, allowDecision(), time.Minute)
	if err == nil || !strings.Contains(dec.GetReason(), reasonDenyDispatchRateLimit) {
		t.Fatalf("third dispatch within the window must deny on max_requests_per_sec, got dec=%+v err=%v", dec, err)
	}
	zero := signedScope(t, "scope-zero", 0)
	state := b.provider.(*mockState)
	state.scopes["scope-zero"] = zero
	if _, dec, err := b.Dispatch(ctx, httpIntent(zero), allowDecision(), time.Minute); err == nil || !strings.Contains(dec.GetReason(), reasonDenyDispatchRateLimit) {
		t.Fatalf("max_requests_per_sec=0 must fail closed, got dec=%+v err=%v", dec, err)
	}
}

func TestAuthorizeExecutionRejectsStaleGeneration(t *testing.T) {
	b, _, sc := newTestBroker(t, 25)
	intent := httpIntent(sc)
	lease, _, err := b.Dispatch(context.Background(), intent, allowDecision(), time.Minute)
	if err != nil {
		t.Fatalf("Dispatch: %v", err)
	}
	defer lease.Release()
	b.SetPolicyGeneration(b.PolicyGeneration() + 1)
	err = b.AuthorizeExecution(lease, intent)
	if err == nil || !strings.Contains(err.Error(), "policy generation") {
		t.Fatalf("lease bound to stale policy generation must not authorize execution: %v", err)
	}
}

func TestAuthorizeExecutionRechecksRevocationAndHealth(t *testing.T) {
	b, state, sc := newTestBroker(t, 25)
	intent := httpIntent(sc)
	lease, _, err := b.Dispatch(context.Background(), intent, allowDecision(), time.Minute)
	if err != nil {
		t.Fatalf("Dispatch: %v", err)
	}
	defer lease.Release()

	state.revoked["scope-broker-1"] = true
	if err := b.AuthorizeExecution(lease, intent); err == nil || !strings.Contains(err.Error(), "revoked") {
		t.Fatalf("revocation between dispatch and execution must fail closed: %v", err)
	}
	state.revoked["scope-broker-1"] = false

	state.healthy = false
	if err := b.AuthorizeExecution(lease, intent); err == nil || !strings.Contains(err.Error(), "healthy") {
		t.Fatalf("unhealthy system at execution time must fail closed: %v", err)
	}
	state.healthy = true

	if err := b.AuthorizeExecution(lease, intent); err != nil {
		t.Fatalf("AuthorizeExecution on a live lease: %v", err)
	}
}

func TestLeaseWatchdogKillsOnTTLExpiry(t *testing.T) {
	b, _, sc := newTestBroker(t, 25)
	killed := make(chan *Lease, 1)
	b.OnLeaseExpired = func(l *Lease) { killed <- l }
	intent := httpIntent(sc)
	lease, _, err := b.Dispatch(context.Background(), intent, allowDecision(), 40*time.Millisecond)
	if err != nil {
		t.Fatalf("Dispatch: %v", err)
	}
	select {
	case l := <-killed:
		if l != lease {
			t.Fatal("watchdog killed a different lease")
		}
		if lease.KillReason() != "intent ttl expired" {
			t.Fatalf("kill reason = %q, want intent ttl expired", lease.KillReason())
		}
	case <-time.After(2 * time.Second):
		t.Fatal("watchdog did not fire on TTL expiry")
	}
	if err := b.AuthorizeExecution(lease, intent); err == nil || !strings.Contains(err.Error(), "watchdog") {
		t.Fatalf("killed lease must not authorize execution: %v", err)
	}
	if lease.Consume() {
		t.Fatal("killed lease must not be consumable")
	}
}

func TestLeaseWatchdogKillsOnContextCancellation(t *testing.T) {
	b, _, sc := newTestBroker(t, 25)
	var killed atomic.Int32
	b.OnLeaseExpired = func(l *Lease) { killed.Add(1) }
	ctx, cancel := context.WithCancel(context.Background())
	intent := httpIntent(sc)
	lease, _, err := b.Dispatch(ctx, intent, allowDecision(), time.Minute)
	if err != nil {
		t.Fatalf("Dispatch: %v", err)
	}
	cancel()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if err := b.AuthorizeExecution(lease, intent); err != nil && strings.Contains(err.Error(), "watchdog") {
			if killed.Load() != 1 {
				t.Fatalf("OnLeaseExpired fired %d times, want 1", killed.Load())
			}
			lease.Release()
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("watchdog did not kill the lease after dispatch-context cancellation")
}

func TestLeaseReleaseStopsWatchdogWithoutKill(t *testing.T) {
	b, _, sc := newTestBroker(t, 25)
	var kills atomic.Int32
	b.OnLeaseExpired = func(l *Lease) { kills.Add(1) }
	intent := httpIntent(sc)
	lease, _, err := b.Dispatch(context.Background(), intent, allowDecision(), time.Minute)
	if err != nil {
		t.Fatalf("Dispatch: %v", err)
	}
	lease.Release()
	time.Sleep(30 * time.Millisecond)
	if kills.Load() != 0 {
		t.Fatalf("released lease must not be killed, got %d kills", kills.Load())
	}
	// R2: Released is a terminal lifecycle state; a released lease no
	// longer authorizes or consumes (all production callers release only
	// after a terminal dispatch outcome).
	if err := b.AuthorizeExecution(lease, intent); err == nil {
		t.Fatal("released lease must not authorize execution (terminal state)")
	}
	if lease.Consume() {
		t.Fatal("released lease must not consume (terminal state)")
	}
}
