package policy

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"strings"
	"testing"
	"time"

	edgev1 "ares/proto/ares/edge/v1"
)

func mustGenerateEd25519KeyPair(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}
	return pub, priv
}

func baseValidScope(t *testing.T, priv ed25519.PrivateKey) *edgev1.SignedScope {
	t.Helper()
	sc := &edgev1.SignedScope{
		ScopeId:           "scope-alpha-1",
		AuthorizedTargets: []string{"api.example.test", "93.184.216.34"},
		ExcludedTargets:   []string{"admin.example.test"},
		AllowedPorts:      []uint32{443, 80},
		MaxRequestsPerSec: 25,
		ExpiresAtUnix:     2000000000,
		IssuerKeyId:       "human-key-1",
		PolicyVersion:     "1",
	}
	if _, err := SignScope(priv, sc); err != nil {
		t.Fatalf("SignScope: %v", err)
	}
	return sc
}

func dnsIntent(scope *edgev1.SignedScope) *edgev1.Intent {
	return &edgev1.Intent{
		IntentId:   "int-1",
		Capability: edgev1.Capability_CAP_RECON_DNS,
		Request: &edgev1.Intent_Dns{
			Dns: &edgev1.DNSRequest{Hostname: "api.example.test", RecordType: "A"},
		},
		Scope: scope,
	}
}

func TestSignedScope_CanonicalOrderingAndSignature(t *testing.T) {
	pub, priv := mustGenerateEd25519KeyPair(t)
	ring := NewStaticKeyRing(map[string]ed25519.PublicKey{"human-key-1": pub})

	scA := &edgev1.SignedScope{
		ScopeId:           "scope-1",
		AuthorizedTargets: []string{"b.example.test", "a.example.test"},
		ExcludedTargets:   []string{"x.example.test", "w.example.test"},
		AllowedPorts:      []uint32{8443, 443},
		MaxRequestsPerSec: 50,
		ExpiresAtUnix:     1900000000,
		IssuerKeyId:       "human-key-1",
		PolicyVersion:     "1",
	}
	if _, err := SignScope(priv, scA); err != nil {
		t.Fatalf("SignScope: %v", err)
	}

	scB := &edgev1.SignedScope{
		ScopeId:           "scope-1",
		AuthorizedTargets: []string{"a.example.test", "b.example.test"},
		ExcludedTargets:   []string{"w.example.test", "x.example.test"},
		AllowedPorts:      []uint32{443, 8443},
		MaxRequestsPerSec: 50,
		ExpiresAtUnix:     1900000000,
		IssuerKeyId:       "human-key-1",
		PolicyVersion:     "1",
		Signature:         append([]byte(nil), scA.GetSignature()...),
	}

	digestA, err := ScopeDigest(scA)
	if err != nil {
		t.Fatalf("ScopeDigest(scA): %v", err)
	}
	digestB, err := ScopeDigest(scB)
	if err != nil {
		t.Fatalf("ScopeDigest(scB): %v", err)
	}
	if digestA != digestB {
		t.Fatal("expected identical canonical digest across slice permutations")
	}
	if err := VerifyScopeSignature(scB, ring); err != nil {
		t.Fatalf("expected valid signature on permuted canonical scope, got %v", err)
	}

	scTampered := &edgev1.SignedScope{
		ScopeId:           scB.GetScopeId(),
		AuthorizedTargets: scB.GetAuthorizedTargets(),
		ExcludedTargets:   scB.GetExcludedTargets(),
		AllowedPorts:      scB.GetAllowedPorts(),
		MaxRequestsPerSec: 999,
		ExpiresAtUnix:     scB.GetExpiresAtUnix(),
		IssuerKeyId:       scB.GetIssuerKeyId(),
		PolicyVersion:     scB.GetPolicyVersion(),
		Signature:         scB.GetSignature(),
	}
	if err := VerifyScopeSignature(scTampered, ring); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("expected ErrInvalidSignature after tampering, got %v", err)
	}

	scUnknownKey := &edgev1.SignedScope{
		ScopeId:           "scope-1",
		AuthorizedTargets: []string{"a.example.test"},
		AllowedPorts:      []uint32{443},
		MaxRequestsPerSec: 10,
		ExpiresAtUnix:     1900000000,
		IssuerKeyId:       "untrusted-key",
		PolicyVersion:     "1",
	}
	if _, err := SignScope(priv, scUnknownKey); err != nil {
		t.Fatalf("SignScope: %v", err)
	}
	if err := VerifyScopeSignature(scUnknownKey, ring); !errors.Is(err, ErrUnknownIssuerKey) {
		t.Fatalf("expected ErrUnknownIssuerKey, got %v", err)
	}

	if err := VerifyScopeSignature(nil, ring); !errors.Is(err, ErrNilScope) {
		t.Fatalf("expected ErrNilScope, got %v", err)
	}
}

func TestEvaluate_PolicyDecisions(t *testing.T) {
	pub, priv := mustGenerateEd25519KeyPair(t)
	ring := NewStaticKeyRing(map[string]ed25519.PublicKey{"human-key-1": pub})
	sc := baseValidScope(t, priv)

	allowedCaps := map[edgev1.Capability]bool{
		edgev1.Capability_CAP_RECON_DNS:      true,
		edgev1.Capability_CAP_RECON_HTTP:     true,
		edgev1.Capability_CAP_RECON_PORTSCAN: true,
	}

	tests := []struct {
		name            string
		intent          *edgev1.Intent
		nowUTC          uint64
		hitlCaps        map[edgev1.Capability]bool
		wantStatus      edgev1.DecisionStatus
		wantAuthorized  bool
		wantReasonParts []string
	}{
		{
			name:            "valid DNS intent allowed",
			intent:          dnsIntent(sc),
			nowUTC:          1800000000,
			wantStatus:      edgev1.DecisionStatus_DECISION_ALLOW,
			wantAuthorized:  true,
			wantReasonParts: []string{reasonAllow},
		},
		{
			name: "expired scope in UTC denied",
			intent: func() *edgev1.Intent {
				in := dnsIntent(sc)
				in.IntentId = "int-2"
				return in
			}(),
			nowUTC:          2000000000,
			wantStatus:      edgev1.DecisionStatus_DECISION_DENY,
			wantAuthorized:  false,
			wantReasonParts: []string{reasonDenyExpired},
		},
		{
			name: "excluded target denied even if listed elsewhere",
			intent: &edgev1.Intent{
				IntentId:   "int-3",
				Capability: edgev1.Capability_CAP_RECON_HTTP,
				Request: &edgev1.Intent_Http{
					Http: &edgev1.HTTPRequest{Url: "https://admin.example.test/health", Method: "GET"},
				},
				Scope: sc,
			},
			nowUTC:          1800000000,
			wantStatus:      edgev1.DecisionStatus_DECISION_DENY,
			wantAuthorized:  false,
			wantReasonParts: []string{reasonDenyScopeViolation, "admin.example.test"},
		},
		{
			name: "disallowed port in portscan denied",
			intent: &edgev1.Intent{
				IntentId:   "int-4",
				Capability: edgev1.Capability_CAP_RECON_PORTSCAN,
				Request: &edgev1.Intent_Portscan{
					Portscan: &edgev1.PortScanRequest{Target: "93.184.216.34", Ports: []uint32{22}},
				},
				Scope: sc,
			},
			nowUTC:          1800000000,
			wantStatus:      edgev1.DecisionStatus_DECISION_DENY,
			wantAuthorized:  false,
			wantReasonParts: []string{reasonDenyScopeViolation, "port 22"},
		},
		{
			name: "unspecified capability denied as unauthorized",
			intent: &edgev1.Intent{
				IntentId: "int-5",
				Scope:    sc,
			},
			nowUTC:          1800000000,
			wantStatus:      edgev1.DecisionStatus_DECISION_DENY,
			wantAuthorized:  false,
			wantReasonParts: []string{reasonDenyUnauthorized},
		},
		{
			name: "capability not in allowed set denied",
			intent: func() *edgev1.Intent {
				in := dnsIntent(sc)
				in.IntentId = "int-6"
				return in
			}(),
			nowUTC:          1800000000,
			wantStatus:      edgev1.DecisionStatus_DECISION_DENY,
			wantAuthorized:  false,
			wantReasonParts: []string{reasonDenyUnauthorized},
		},
		{
			name: "HITL capability returns DEFER",
			intent: &edgev1.Intent{
				IntentId:   "int-7",
				Capability: edgev1.Capability_CAP_RECON_PORTSCAN,
				Request: &edgev1.Intent_Portscan{
					Portscan: &edgev1.PortScanRequest{Target: "93.184.216.34", Ports: []uint32{443}},
				},
				Scope: sc,
			},
			nowUTC:          1800000000,
			hitlCaps:        map[edgev1.Capability]bool{edgev1.Capability_CAP_RECON_PORTSCAN: true},
			wantStatus:      edgev1.DecisionStatus_DECISION_DEFER,
			wantAuthorized:  false,
			wantReasonParts: []string{reasonRequireHITL},
		},
		{
			name: "tampered scope signature denied",
			intent: func() *edgev1.Intent {
				in := dnsIntent(sc)
				in.IntentId = "int-8"
				tampered := &edgev1.SignedScope{
					ScopeId:           sc.GetScopeId(),
					AuthorizedTargets: sc.GetAuthorizedTargets(),
					ExcludedTargets:   sc.GetExcludedTargets(),
					AllowedPorts:      sc.GetAllowedPorts(),
					MaxRequestsPerSec: 9999,
					ExpiresAtUnix:     sc.GetExpiresAtUnix(),
					IssuerKeyId:       sc.GetIssuerKeyId(),
					PolicyVersion:     sc.GetPolicyVersion(),
					Signature:         sc.GetSignature(),
				}
				in.Scope = tampered
				return in
			}(),
			nowUTC:          1800000000,
			wantStatus:      edgev1.DecisionStatus_DECISION_DENY,
			wantAuthorized:  false,
			wantReasonParts: []string{reasonDenySignature},
		},
		{
			name: "nil intent denied",
			intent: func() *edgev1.Intent {
				in := dnsIntent(sc)
				in.IntentId = "   "
				return in
			}(),
			nowUTC:          1800000000,
			wantStatus:      edgev1.DecisionStatus_DECISION_DENY,
			wantAuthorized:  false,
			wantReasonParts: []string{reasonDenyScopeViolation},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			caps := allowedCaps
			if tc.name == "capability not in allowed set denied" {
				caps = map[edgev1.Capability]bool{edgev1.Capability_CAP_RECON_HTTP: true}
			}
			dec := Evaluate(EvalInput{
				Intent:              tc.intent,
				ExecutionID:         "exec-test-1",
				NowUTCUnix:          tc.nowUTC,
				AllowedCapabilities: caps,
				RequireHITLCaps:     tc.hitlCaps,
			}, ring)

			if (dec.GetStatus() == edgev1.DecisionStatus_DECISION_ALLOW) != tc.wantAuthorized {
				t.Fatalf("Authorized = %v, want %v (reason: %s)", dec.GetStatus() == edgev1.DecisionStatus_DECISION_ALLOW, tc.wantAuthorized, dec.GetReason())
			}
			if dec.GetStatus() != tc.wantStatus {
				t.Fatalf("Status = %v, want %v (reason: %s)", dec.GetStatus(), tc.wantStatus, dec.GetReason())
			}
			for _, part := range tc.wantReasonParts {
				if !strings.Contains(dec.GetReason(), part) {
					t.Fatalf("reason %q missing %q", dec.GetReason(), part)
				}
			}
			if dec.GetPolicyVersion() != sc.GetPolicyVersion() {
				t.Fatalf("PolicyVersion = %q, want %q", dec.GetPolicyVersion(), sc.GetPolicyVersion())
			}
		})
	}
}

type mockStateProvider struct {
	scopes  map[string]*edgev1.SignedScope
	revoked map[string]bool
	nowUTC  uint64
	healthy bool
	allowed map[edgev1.Capability]bool
	hitl    map[edgev1.Capability]bool
}

func (m *mockStateProvider) CurrentScope(scopeID string) (*edgev1.SignedScope, bool) {
	sc, ok := m.scopes[scopeID]
	return sc, ok
}
func (m *mockStateProvider) IsRevoked(scopeID string) bool                   { return m.revoked[scopeID] }
func (m *mockStateProvider) NowUTCUnix() uint64                              { return m.nowUTC }
func (m *mockStateProvider) SystemHealthy() bool                             { return m.healthy }
func (m *mockStateProvider) AllowedCapabilities() map[edgev1.Capability]bool { return m.allowed }
func (m *mockStateProvider) HITLCapabilities() map[edgev1.Capability]bool    { return m.hitl }

func TestPreDispatchChecker_TOCTOU(t *testing.T) {
	pub, priv := mustGenerateEd25519KeyPair(t)
	ring := NewStaticKeyRing(map[string]ed25519.PublicKey{"human-key-1": pub})
	sc := baseValidScope(t, priv)

	intent := dnsIntent(sc)
	intent.IntentId = "int-toctou-1"

	provider := &mockStateProvider{
		scopes:  map[string]*edgev1.SignedScope{"scope-alpha-1": sc},
		revoked: map[string]bool{},
		nowUTC:  1800000000,
		healthy: true,
		allowed: map[edgev1.Capability]bool{edgev1.Capability_CAP_RECON_DNS: true},
		hitl:    map[edgev1.Capability]bool{},
	}

	initial := Evaluate(EvalInput{
		Intent:              intent,
		ExecutionID:         "exec-toctou-1",
		NowUTCUnix:          provider.NowUTCUnix(),
		AllowedCapabilities: provider.AllowedCapabilities(),
	}, ring)
	if initial.GetStatus() != edgev1.DecisionStatus_DECISION_ALLOW {
		t.Fatalf("expected initial ALLOW, got %+v", initial)
	}

	checker := NewPreDispatchChecker(provider, ring)
	ctx := context.Background()

	okDec := checker.Reverify(ctx, intent, initial, "exec-toctou-1")
	if okDec.GetStatus() != edgev1.DecisionStatus_DECISION_ALLOW {
		t.Fatalf("expected pre-dispatch ALLOW before state change, got %+v", okDec)
	}

	provider.revoked["scope-alpha-1"] = true
	revokedDec := checker.Reverify(ctx, intent, initial, "exec-toctou-1")
	if revokedDec.GetStatus() != edgev1.DecisionStatus_DECISION_DENY || !strings.Contains(revokedDec.GetReason(), reasonDenyScopeViolation) {
		t.Fatalf("expected DENY_SCOPE_VIOLATION after scope revocation, got %+v", revokedDec)
	}
	provider.revoked["scope-alpha-1"] = false

	provider.nowUTC = 2000000000
	expDec := checker.Reverify(ctx, intent, initial, "exec-toctou-1")
	if expDec.GetStatus() != edgev1.DecisionStatus_DECISION_DENY || !strings.Contains(expDec.GetReason(), reasonDenyExpired) {
		t.Fatalf("expected deny_expired after UTC clock passes expires_at_unix, got %+v", expDec)
	}
	provider.nowUTC = 1800000000

	provider.healthy = false
	unhealthyDec := checker.Reverify(ctx, intent, initial, "exec-toctou-1")
	if unhealthyDec.GetStatus() != edgev1.DecisionStatus_DECISION_DENY {
		t.Fatalf("expected denial when system unhealthy prior to dispatch, got %+v", unhealthyDec)
	}
	provider.healthy = true

	rotated := &edgev1.SignedScope{
		ScopeId:           sc.GetScopeId(),
		AuthorizedTargets: []string{"api.example.test"},
		AllowedPorts:      []uint32{443},
		MaxRequestsPerSec: 5,
		ExpiresAtUnix:     2000000000,
		IssuerKeyId:       "human-key-1",
		PolicyVersion:     "2",
	}
	if _, err := SignScope(priv, rotated); err != nil {
		t.Fatalf("SignScope(rotated): %v", err)
	}
	provider.scopes["scope-alpha-1"] = rotated
	rotatedDec := checker.Reverify(ctx, intent, initial, "exec-toctou-1")
	if rotatedDec.GetStatus() != edgev1.DecisionStatus_DECISION_DENY || !strings.Contains(rotatedDec.GetReason(), "rotated or amended") {
		t.Fatalf("expected denial on scope rotation, got %+v", rotatedDec)
	}
	provider.scopes["scope-alpha-1"] = sc

	cancelCtx, cancel := context.WithCancel(context.Background())
	cancel()
	cancelledDec := checker.Reverify(cancelCtx, intent, initial, "exec-toctou-1")
	if cancelledDec.GetStatus() == edgev1.DecisionStatus_DECISION_ALLOW {
		t.Fatalf("expected denial on cancelled context, got %+v", cancelledDec)
	}

	badPrior := &edgev1.PolicyDecision{Status: edgev1.DecisionStatus_DECISION_DENY, Reason: "x"}
	priorDec := checker.Reverify(ctx, intent, badPrior, "exec-toctou-1")
	if priorDec.GetStatus() == edgev1.DecisionStatus_DECISION_ALLOW {
		t.Fatalf("expected denial when prior decision is not ALLOW, got %+v", priorDec)
	}
}

func TestCanonicalScopeBytes_Validation(t *testing.T) {
	if _, err := CanonicalScopeBytes(nil); !errors.Is(err, ErrNilScope) {
		t.Fatalf("got %v, want ErrNilScope", err)
	}
	empty := &edgev1.SignedScope{}
	if _, err := CanonicalScopeBytes(empty); !errors.Is(err, ErrEmptyScopeID) {
		t.Fatalf("got %v, want ErrEmptyScopeID", err)
	}
	noIssuer := &edgev1.SignedScope{ScopeId: "s"}
	if _, err := CanonicalScopeBytes(noIssuer); !errors.Is(err, ErrEmptyIssuerKeyID) {
		t.Fatalf("got %v, want ErrEmptyIssuerKeyID", err)
	}
	noVersion := &edgev1.SignedScope{ScopeId: "s", IssuerKeyId: "k"}
	if _, err := CanonicalScopeBytes(noVersion); !errors.Is(err, ErrUnsupportedVersion) {
		t.Fatalf("got %v, want ErrUnsupportedVersion", err)
	}
	valid := &edgev1.SignedScope{ScopeId: "s", IssuerKeyId: "k", PolicyVersion: "1", ExpiresAtUnix: time.Now().Add(time.Hour).Unix()}
	if b, err := CanonicalScopeBytes(valid); err != nil || len(b) == 0 {
		t.Fatalf("CanonicalScopeBytes(valid) = %d bytes, %v", len(b), err)
	}
}
