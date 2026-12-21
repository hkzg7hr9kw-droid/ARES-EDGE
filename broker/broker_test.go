package broker

import (
	"context"
	"crypto/ed25519"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"ares/dispatchstate"
	"ares/policy"
	edgev1 "ares/proto/ares/edge/v1"
)

// mockState wraps a real dispatchstate.Authority (G1 test migration):
// mutations are absorbing Authority operations, not toggles.
type mockState struct {
	auth *dispatchstate.Authority
}

func newMockState(t *testing.T, sc *edgev1.SignedScope) *mockState {
	t.Helper()
	auth, err := dispatchstate.NewAuthority(dispatchstate.Config{
		Recorder: dispatchstate.NewMemoryRecorder(),
	}, sc)
	if err != nil {
		t.Fatalf("NewAuthority: %v", err)
	}
	return &mockState{auth: auth}
}

func (m *mockState) revoke() {
	ticket, _ := m.auth.Revoke(m.auth.RegisteredScopeID())
	_ = m.auth.DeliverAndWait(ticket, []byte("revoke"))
}
func (m *mockState) kill() {
	ticket, _ := m.auth.Kill("test kill")
	_ = m.auth.DeliverAndWait(ticket, []byte("kill"))
}
func (m *mockState) rotate(sc *edgev1.SignedScope) {
	ticket, _ := m.auth.Rotate(sc)
	_ = m.auth.DeliverAndWait(ticket, []byte("rotate"))
}

const (
	leaseActive   = "active"
	leaseConsumed = "consumed"
	leaseKilled   = "killed"
	leaseReleased = "released"
)

func lifecycleOf(lease *Lease) string {
	if lease == nil || lease.auth == nil {
		return ""
	}
	info, ok := lease.auth.LeaseInfo(lease.state.handle)
	if !ok {
		return ""
	}
	return info.State
}

// tryConsume commits via the sole commit gate (no Consume bypass).
func tryConsume(b *Broker, lease *Lease, intent *edgev1.Intent) bool {
	return b.CommitExecution(context.Background(), lease, intent) == nil
}

// Fixed test signing key so tests exercise the real F6 verifier.
var testPriv = ed25519.NewKeyFromSeed([]byte("ares-broker-test-seed-32-bytes!!"))

func testKeyRing() policy.KeyRing {
	pub := testPriv.Public().(ed25519.PublicKey)
	return policy.NewStaticKeyRing(map[string]ed25519.PublicKey{"human-key-1": pub})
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
	state := newMockState(t, sc)
	return New(state.auth), state, sc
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
	if !tryConsume(b, lease, intent) {
		t.Fatal("first Consume must succeed")
	}
	if tryConsume(b, lease, intent) {
		t.Fatal("second Consume must fail: lease is single-use")
	}
	lease.Release()
}

func TestDispatchDeniesRevokedUnhealthyAndRotated(t *testing.T) {
	ctx := context.Background()
	// Unhealthy (kill is absorbing in the Authority).
	b, state, sc := newTestBroker(t, 25)
	intent := httpIntent(sc)
	state.kill()
	if _, dec, err := b.Dispatch(ctx, intent, allowDecision(), time.Minute); err == nil || !strings.Contains(dec.GetReason(), reasonDenyDispatchUnhealthy) {
		t.Fatalf("unhealthy system must deny, got dec=%+v err=%v", dec, err)
	}
	// Revoked.
	b, state, sc = newTestBroker(t, 25)
	intent = httpIntent(sc)
	state.revoke()
	if _, dec, err := b.Dispatch(ctx, intent, allowDecision(), time.Minute); err == nil || !strings.Contains(dec.GetReason(), reasonDenyDispatchRevoked) {
		t.Fatalf("revoked scope must deny, got dec=%+v err=%v", dec, err)
	}
	// Rotated.
	b, state, sc = newTestBroker(t, 25)
	intent = httpIntent(sc)
	rotated := &edgev1.SignedScope{
		ScopeId:           sc.GetScopeId(),
		AuthorizedTargets: []string{"other.example.test"},
		AllowedPorts:      sc.GetAllowedPorts(),
		MaxRequestsPerSec: sc.GetMaxRequestsPerSec(),
		ExpiresAtUnix:     sc.GetExpiresAtUnix(),
		IssuerKeyId:       sc.GetIssuerKeyId(),
		PolicyVersion:     "2",
	}
	state.rotate(rotated)
	if _, dec, err := b.Dispatch(ctx, intent, allowDecision(), time.Minute); err == nil || !strings.Contains(dec.GetReason(), reasonDenyDispatchRotated) {
		t.Fatalf("rotated scope must deny, got dec=%+v err=%v", dec, err)
	}
	// Prior denial / cancelled / TTL on a fresh broker.
	b, _, sc = newTestBroker(t, 25)
	intent = httpIntent(sc)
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
	sc := signedScope(t, "scope-broker-1", 25)
	sc.ExpiresAtUnix = 1000000000
	b := New(newMockState(t, sc).auth)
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
	zb := New(newMockState(t, zero).auth)
	if _, dec, err := zb.Dispatch(ctx, httpIntent(zero), allowDecision(), time.Minute); err == nil || !strings.Contains(dec.GetReason(), reasonDenyDispatchRateLimit) {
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
	// Live lease authorizes.
	b, _, sc := newTestBroker(t, 25)
	intent := httpIntent(sc)
	lease, _, err := b.Dispatch(context.Background(), intent, allowDecision(), time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if err := b.AuthorizeExecution(lease, intent); err != nil {
		t.Fatalf("AuthorizeExecution on a live lease: %v", err)
	}
	lease.Release()
	// Revocation between dispatch and execution.
	b, state, sc := newTestBroker(t, 25)
	intent = httpIntent(sc)
	lease, _, err = b.Dispatch(context.Background(), intent, allowDecision(), time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	defer lease.Release()
	state.revoke()
	if err := b.AuthorizeExecution(lease, intent); err == nil || !strings.Contains(err.Error(), "revoked") {
		t.Fatalf("revocation between dispatch and execution must fail closed: %v", err)
	}
	// Kill (unhealthy) between dispatch and execution.
	b, state, sc = newTestBroker(t, 25)
	intent = httpIntent(sc)
	lease, _, err = b.Dispatch(context.Background(), intent, allowDecision(), time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	defer lease.Release()
	state.kill()
	if err := b.AuthorizeExecution(lease, intent); err == nil || !strings.Contains(err.Error(), "healthy") {
		t.Fatalf("unhealthy system at execution time must fail closed: %v", err)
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
	if err := b.AuthorizeExecution(lease, intent); err == nil || !strings.Contains(err.Error(), "not active") {
		t.Fatalf("killed lease must not authorize execution: %v", err)
	}
	if tryConsume(b, lease, intent) {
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
		if killed.Load() == 1 {
			if err := b.AuthorizeExecution(lease, intent); err == nil {
				t.Fatal("killed lease authorized")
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
	if tryConsume(b, lease, intent) {
		t.Fatal("released lease must not consume (terminal state)")
	}
}
