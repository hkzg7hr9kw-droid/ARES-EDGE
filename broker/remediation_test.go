package broker

import (
	"context"
	"crypto/ed25519"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"ares/policy"
	edgev1 "ares/proto/ares/edge/v1"
)

// F7: copies share consumption state; Release cannot resurrect.
func TestLeaseCopySharesConsumptionState(t *testing.T) {
	b, _, sc := newTestBroker(t, 25)
	intent := httpIntent(sc)
	lease, _, err := b.Dispatch(context.Background(), intent, allowDecision(), time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	cp := *lease // copy shares internal state by pointer
	if !tryConsume(b, &cp, intent) {
		t.Fatal("first consume (via copy) must succeed")
	}
	if tryConsume(b, lease, intent) {
		t.Fatal("original must not consume after copy consumed")
	}
	lease.Release()
	cp.Release()
	if tryConsume(b, lease, intent) || tryConsume(b, &cp, intent) {
		t.Fatal("Release must not resurrect a consumed lease")
	}
	if err := b.AuthorizeExecution(&cp, httpIntent(sc)); err == nil {
		t.Fatal("consumed lease copy must not authorize execution")
	}
	// Getters expose read-only binding.
	if lease.IntentID() != "int-broker-1" || lease.ScopeID() != "scope-broker-1" ||
		lease.Capability() != edgev1.Capability_CAP_RECON_HTTP || lease.Deadline().IsZero() {
		t.Fatal("lease getters must reflect minted binding")
	}
}

// F7: concurrent consumption across copies is atomic (exactly one wins).
func TestLeaseConcurrentCopiesConsumeOnce(t *testing.T) {
	b, _, sc := newTestBroker(t, 25)
	intent := httpIntent(sc)
	lease, _, err := b.Dispatch(context.Background(), intent, allowDecision(), time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	var wins atomic.Int64
	var wg sync.WaitGroup
	for i := 0; i < 64; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			l := lease
			if i%2 == 1 {
				c := *lease
				l = &c
			}
			if tryConsume(b, l, intent) {
				wins.Add(1)
			}
		}(i)
	}
	wg.Wait()
	if wins.Load() != 1 {
		t.Fatalf("exactly one consume must win across copies, got %d", wins.Load())
	}
}

// F7: expiry kills copies too; deadline cannot be extended via fields
// (unexported — enforced at compile time).
func TestLeaseExpiryKillsCopies(t *testing.T) {
	b, _, sc := newTestBroker(t, 25)
	intent := httpIntent(sc)
	lease, _, err := b.Dispatch(context.Background(), intent, allowDecision(), 30*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	cp := *lease
	deadline := time.Now().Add(2 * time.Second)
	for lease.KillReason() == "" && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if lease.KillReason() == "" {
		t.Fatal("watchdog must kill expired lease")
	}
	if tryConsume(b, lease, intent) || tryConsume(b, &cp, intent) {
		t.Fatal("expired/killed lease and its copy must not consume")
	}
	cp.Release()
	if tryConsume(b, &cp, intent) {
		t.Fatal("Release must not resurrect a killed lease")
	}
}

// F5+F6 harness: real server, signed loopback scope.
func remediationSetup(t *testing.T, handler http.HandlerFunc) (*Broker, *mockState, *edgev1.SignedScope, string) {
	t.Helper()
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	_, portStr, _ := net.SplitHostPort(strings.TrimPrefix(srv.URL, "http://"))
	var port int
	fmt.Sscan(portStr, &port)
	sc := &edgev1.SignedScope{
		ScopeId: "scope-rem-1", AuthorizedTargets: []string{"127.0.0.1"},
		AllowedPorts: []uint32{uint32(port)}, MaxRequestsPerSec: 25,
		ExpiresAtUnix: 2000000000, IssuerKeyId: "human-key-1", PolicyVersion: "1",
	}
	if _, err := policy.SignScope(testPriv, sc); err != nil {
		t.Fatal(err)
	}
	state := newMockState(t, sc)
	return New(state.auth), state, sc, srv.URL
}

func remediationIntent(sc *edgev1.SignedScope, rawURL string) *edgev1.Intent {
	return &edgev1.Intent{
		IntentId: "int-rem-1", Capability: edgev1.Capability_CAP_RECON_HTTP,
		Request: &edgev1.Intent_Http{Http: &edgev1.HTTPRequest{
			Url: rawURL, Method: "GET", Headers: map[string]string{"X-Test": "original"}}},
		Scope: sc,
	}
}

// F5: mutating the original intent while resolution is blocked cannot
// change the executed request; it is identical to the entry snapshot.
func TestExecuteSnapshotImmuneToCallerMutation(t *testing.T) {
	var gotPath, gotHeader atomic.Value
	b, _, sc, base := remediationSetup(t, func(w http.ResponseWriter, r *http.Request) {
		gotPath.Store(r.URL.Path)
		gotHeader.Store(r.Header.Get("X-Test"))
		fmt.Fprint(w, "ok")
	})
	intent := remediationIntent(sc, base+"/original")
	lease, _, err := b.Dispatch(context.Background(), intent, allowDecision(), time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	e := mustHTTPExecutor(t, b, 2*time.Second, testKeyRing())
	entered := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	e.resolve = func(_ context.Context, _ string) ([]net.IP, error) {
		once.Do(func() { close(entered) })
		<-release
		return []net.IP{net.ParseIP("127.0.0.1")}, nil
	}
	done := make(chan error, 1)
	go func() {
		resp, err := e.Execute(context.Background(), intent, lease)
		if err == nil {
			io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
		}
		done <- err
	}()
	<-entered // resolution blocked; snapshot already taken
	intent.GetHttp().Url = base + "/mutated"
	intent.GetHttp().Headers["X-Test"] = "mutated"
	// Replace (not mutate in place) the caller's scope: intent.Scope is
	// the same object registered in provider state, so mutating it in
	// place would be a provider-side scope rotation, which the G2 commit
	// gate now correctly rejects fail-closed. Caller-side replacement
	// must not affect the entry snapshot.
	intent.Scope = &edgev1.SignedScope{ScopeId: sc.GetScopeId(), AuthorizedTargets: []string{"10.0.0.1"}}
	close(release)
	if err := <-done; err != nil {
		t.Fatalf("snapshot execution must succeed: %v", err)
	}
	if gotPath.Load() != "/original" || gotHeader.Load() != "original" {
		t.Fatalf("executed request must match snapshot, got path=%v header=%v", gotPath.Load(), gotHeader.Load())
	}
}

// F6/R4: nil keyring, wrong key, unknown key ID, invalid signature, and
// tampered scope all fail closed at execution admission.
func TestExecuteScopeVerifierGuard(t *testing.T) {
	b, state, sc, base := remediationSetup(t, func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, "ok")
	})
	run := func(e *HTTPExecutor, intent *edgev1.Intent) error {
		lease, _, err := b.Dispatch(context.Background(), intent, allowDecision(), time.Minute)
		if err != nil {
			return err
		}
		resp, err := e.Execute(context.Background(), intent, lease)
		if err == nil {
			resp.Body.Close()
		}
		return err
	}
	if err := run(mustHTTPExecutor(t, b, time.Second, nil), remediationIntent(sc, base+"/x")); err == nil ||
		!strings.Contains(err.Error(), "keyring unconfigured") {
		t.Fatalf("nil keyring must fail closed, got %v", err)
	}
	_, wrongPriv, _ := ed25519.GenerateKey(nilReader{})
	wrong := policy.NewStaticKeyRing(map[string]ed25519.PublicKey{
		"human-key-1": wrongPriv.Public().(ed25519.PublicKey)})
	if err := run(mustHTTPExecutor(t, b, time.Second, wrong), remediationIntent(sc, base+"/x")); err == nil ||
		!strings.Contains(err.Error(), "scope verification failed") {
		t.Fatalf("wrong-key keyring must fail closed, got %v", err)
	}
	// Tamper after signing; register tampered scope so dispatch equality
	// passes — signature verification at admission must still reject.
	tampered := remediationIntent(sc, base+"/x")
	sc.AuthorizedTargets = append(sc.AuthorizedTargets, "10.0.0.1")
	state.rotate(sc)
	if err := run(mustHTTPExecutor(t, b, time.Second, testKeyRing()), tampered); err == nil ||
		!strings.Contains(err.Error(), "scope verification failed") {
		t.Fatalf("tampered scope must fail signature verification, got %v", err)
	}
	// Unknown key ID: keyring without the scope's issuer fails closed.
	unknown := policy.NewStaticKeyRing(map[string]ed25519.PublicKey{
		"someone-else": testPriv.Public().(ed25519.PublicKey)})
	if err := run(mustHTTPExecutor(t, b, time.Second, unknown), remediationIntent(sc, base+"/x")); err == nil ||
		!strings.Contains(err.Error(), "scope verification failed") {
		t.Fatalf("unknown key ID must fail closed, got %v", err)
	}
	// Invalid signature bytes fail closed.
	badSig := remediationIntent(sc, base+"/x")
	badSig.Scope.Signature = make([]byte, ed25519.SignatureSize)
	state.rotate(badSig.Scope)
	if err := run(mustHTTPExecutor(t, b, time.Second, testKeyRing()), badSig); err == nil ||
		!strings.Contains(err.Error(), "scope verification failed") {
		t.Fatalf("invalid signature must fail closed, got %v", err)
	}
}

type nilReader struct{}

func (nilReader) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = 7
	}
	return len(p), nil
}
