package edge

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	edgev1 "ares/proto/ares/edge/v1"
)

func testKillKey(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	return priv
}

func TestVerifySignedKillAcceptsValidEnvelope(t *testing.T) {
	priv := testKillKey(t)
	keys := map[string]ed25519.PublicKey{"kill-op-1": priv.Public().(ed25519.PublicKey)}
	nonces := newNonceCache()
	now := time.Now().UTC()

	envelope, err := EncodeSignedKill("kill-op-1", priv, "edge-a", "operator drill", now, 30*time.Second)
	if err != nil {
		t.Fatalf("EncodeSignedKill: %v", err)
	}
	if err := verifySignedKill(envelope, "edge-a", keys, now, nonces); err != nil {
		t.Fatalf("valid envelope must verify: %v", err)
	}
}

func TestVerifySignedKillRejectsForgedAndTampered(t *testing.T) {
	priv := testKillKey(t)
	attacker := testKillKey(t)
	keys := map[string]ed25519.PublicKey{"kill-op-1": priv.Public().(ed25519.PublicKey)}
	nonces := newNonceCache()
	now := time.Now().UTC()

	t.Run("unknown key_id", func(t *testing.T) {
		envelope, err := EncodeSignedKill("not-pinned", attacker, "edge-a", "forged", now, 30*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		err = verifySignedKill(envelope, "edge-a", keys, now, nonces)
		if err == nil || !strings.Contains(err.Error(), "not pinned") {
			t.Fatalf("expected not-pinned rejection, got %v", err)
		}
	})

	t.Run("forged signature with pinned key id", func(t *testing.T) {
		envelope, err := EncodeSignedKill("kill-op-1", attacker, "edge-a", "forged", now, 30*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		err = verifySignedKill(envelope, "edge-a", keys, now, nonces)
		if err == nil || !strings.Contains(err.Error(), "signature verification failed") {
			t.Fatalf("expected signature rejection, got %v", err)
		}
	})

	t.Run("tampered payload", func(t *testing.T) {
		envelope, err := EncodeSignedKill("kill-op-1", priv, "edge-a", "legit", now, 30*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		mutated := envelope[:len(envelope)-8] + "AAAAAAA="
		if err := verifySignedKill(mutated, "edge-a", keys, now, nonces); err == nil {
			t.Fatal("mutated envelope must not verify")
		}
	})
}

func TestVerifySignedKillRejectsStaleAndFutureAndWrongTarget(t *testing.T) {
	priv := testKillKey(t)
	keys := map[string]ed25519.PublicKey{"kill-op-1": priv.Public().(ed25519.PublicKey)}
	nonces := newNonceCache()
	now := time.Now().UTC()

	t.Run("expired", func(t *testing.T) {
		envelope, err := EncodeSignedKill("kill-op-1", priv, "edge-a", "drill", now.Add(-2*time.Minute), 30*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		err = verifySignedKill(envelope, "edge-a", keys, now, nonces)
		if err == nil || !strings.Contains(err.Error(), "expired") {
			t.Fatalf("expected expiry rejection, got %v", err)
		}
	})

	t.Run("issued in the future beyond skew", func(t *testing.T) {
		envelope, err := EncodeSignedKill("kill-op-1", priv, "edge-a", "drill", now.Add(10*time.Minute), 30*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		err = verifySignedKill(envelope, "edge-a", keys, now, nonces)
		if err == nil || !strings.Contains(err.Error(), "future") {
			t.Fatalf("expected future-issuance rejection, got %v", err)
		}
	})

	t.Run("wrong target", func(t *testing.T) {
		envelope, err := EncodeSignedKill("kill-op-1", priv, "edge-b", "drill", now, 30*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		err = verifySignedKill(envelope, "edge-a", keys, now, nonces)
		if err == nil || !strings.Contains(err.Error(), "targets") {
			t.Fatalf("expected target mismatch rejection, got %v", err)
		}
	})
}

func TestVerifySignedKillRejectsReplayedNonce(t *testing.T) {
	priv := testKillKey(t)
	keys := map[string]ed25519.PublicKey{"kill-op-1": priv.Public().(ed25519.PublicKey)}
	nonces := newNonceCache()
	now := time.Now().UTC()

	envelope, err := EncodeSignedKill("kill-op-1", priv, "edge-a", "drill", now, 30*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if err := verifySignedKill(envelope, "edge-a", keys, now, nonces); err != nil {
		t.Fatalf("first use must verify: %v", err)
	}
	err = verifySignedKill(envelope, "edge-a", keys, now, nonces)
	if err == nil || !strings.Contains(err.Error(), "replayed") {
		t.Fatalf("identical envelope must be rejected as replay, got %v", err)
	}
}

func TestNonceCacheExpires(t *testing.T) {
	cache := newNonceCache()
	now := time.Now().UTC()
	if err := cache.Claim("n1", now, time.Second); err != nil {
		t.Fatalf("first claim: %v", err)
	}
	if err := cache.Claim("n1", now, time.Second); err == nil {
		t.Fatal("immediate replay must fail")
	}
	if err := cache.Claim("n1", now.Add(2*time.Second), time.Second); err != nil {
		t.Fatalf("nonce must be claimable again after expiry: %v", err)
	}
}

// --- edge-level end-to-end kill verification (signed envelope on the wire) ---

func buildKillPinnedServer(t *testing.T, killKey ed25519.PrivateKey) (*Server, []byte, ed25519.PrivateKey, string, ed25519.PrivateKey) {
	t.Helper()
	caPEM, caKey := generateTestCA(t)
	serverCertPEM, serverKeyPEM := mustCertKey(t, caPEM, caKey)
	issuerKeyID := "edge-test-issuer"
	_, issuerKey, _ := ed25519.GenerateKey(rand.Reader)
	server, err := NewServer(Config{
		ServerID:    "ares-edge-killpinned",
		CAPEM:       caPEM,
		CertPEM:     serverCertPEM,
		KeyPEM:      serverKeyPEM,
		AllowedCaps: []edgev1.Capability{edgev1.Capability_CAP_RECON_DNS},
		IssuerKeys:  map[string]ed25519.PublicKey{issuerKeyID: issuerKey.Public().(ed25519.PublicKey)},
		KillPubKeys: map[string]ed25519.PublicKey{"kill-op-1": killKey.Public().(ed25519.PublicKey)},
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	return server, caPEM, caKey, issuerKeyID, issuerKey
}

func assertSafeStateProbe(t *testing.T, server *Server) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		if killed, _, _ := server.state.Killed(); killed {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("edge never latched SAFE_STATE")
		}
		time.Sleep(5 * time.Millisecond)
	}
	decision := server.processFrame(context.Background(), &edgev1.PipeDataFrame{})
	if decision.GetStatus() != edgev1.DecisionStatus_DECISION_DENY || !strings.Contains(decision.GetReason(), "safe state") {
		t.Fatalf("edge must be latched in safe state, got %s %q", decision.GetStatus(), decision.GetReason())
	}
}

func TestSignedOperatorKillLatchesSafeState(t *testing.T) {
	killKey := testKillKey(t)
	server, caPEM, caKey, _, _ := buildKillPinnedServer(t, killKey)
	env := startEdgeBufconn(t, server, caPEM, caKey)

	envelope, err := EncodeSignedKill("kill-op-1", killKey, "ares-edge-killpinned", "operator drill", time.Now().UTC(), 30*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	raw := dialRawClient(t, env, caPEM, caKey)
	defer raw.close()
	raw.openControl(t)
	if err := raw.sendKill(edgev1.KillReason_KILL_HUMAN, envelope); err != nil {
		t.Fatalf("send signed kill: %v", err)
	}
	assertSafeStateProbe(t, server)
	if _, reason, _ := server.state.Killed(); reason != edgev1.KillReason_KILL_HUMAN {
		t.Fatalf("latched reason must be KILL_HUMAN, got %s", reason)
	}
}

func TestForgedKillDoesNotLatchSafeState(t *testing.T) {
	killKey := testKillKey(t)
	attacker := testKillKey(t)
	server, caPEM, caKey, _, _ := buildKillPinnedServer(t, killKey)
	env := startEdgeBufconn(t, server, caPEM, caKey)

	envelope, err := EncodeSignedKill("kill-op-1", attacker, "ares-edge-killpinned", "forged", time.Now().UTC(), 30*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	raw := dialRawClient(t, env, caPEM, caKey)
	defer raw.close()
	raw.openControl(t)
	if err := raw.sendKill(edgev1.KillReason_KILL_HUMAN, envelope); err != nil {
		t.Fatalf("send forged kill: %v", err)
	}

	decision := server.processFrame(context.Background(), &edgev1.PipeDataFrame{})
	if decision.GetStatus() == edgev1.DecisionStatus_DECISION_DENY && strings.Contains(decision.GetReason(), "safe state") {
		t.Fatal("forged kill must not latch SAFE_STATE")
	}
	if killed, _, _ := server.state.Killed(); killed {
		t.Fatal("forged kill must not latch the edge state")
	}
}

func TestReplayedSignedKillIsDroppedButEdgeStaysLatched(t *testing.T) {
	killKey := testKillKey(t)
	server, caPEM, caKey, _, _ := buildKillPinnedServer(t, killKey)
	env := startEdgeBufconn(t, server, caPEM, caKey)

	envelope, err := EncodeSignedKill("kill-op-1", killKey, "ares-edge-killpinned", "operator drill", time.Now().UTC(), 30*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	raw := dialRawClient(t, env, caPEM, caKey)
	defer raw.close()
	raw.openControl(t)
	if err := raw.sendKill(edgev1.KillReason_KILL_HUMAN, envelope); err != nil {
		t.Fatal(err)
	}
	assertSafeStateProbe(t, server)

	var dropped atomic.Int32
	server.OnDroppedFrame = func(_ string, _, _ uint64, _ error) { dropped.Add(1) }
	if err := raw.sendKill(edgev1.KillReason_KILL_HUMAN, envelope); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for dropped.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if dropped.Load() == 0 {
		t.Fatal("replayed kill envelope must be dropped by the nonce cache")
	}
	assertSafeStateProbe(t, server)
}

func TestUnpinnedKillKeysStillAcceptPlainKills(t *testing.T) {
	server, caPEM, caKey, _, _ := buildTestServer(t, nil)
	env := startEdgeBufconn(t, server, caPEM, caKey)
	raw := dialRawClient(t, env, caPEM, caKey)
	defer raw.close()
	raw.openControl(t)
	if err := raw.sendKill(edgev1.KillReason_KILL_WATCHDOG, "plain legacy kill"); err != nil {
		t.Fatal(err)
	}
	assertSafeStateProbe(t, server)
}
