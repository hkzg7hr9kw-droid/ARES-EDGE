package broker

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"ares/policy"
	edgev1 "ares/proto/ares/edge/v1"
)

// mustHTTPExecutor builds an executor or fails the test (G2 constructor
// returns an error for nil broker / non-positive timeout).
func mustHTTPExecutor(t *testing.T, b *Broker, timeout time.Duration, ring policy.KeyRing) *HTTPExecutor {
	t.Helper()
	e, err := NewHTTPExecutor(b, timeout, ring)
	if err != nil {
		t.Fatalf("NewHTTPExecutor: %v", err)
	}
	return e
}

func TestValidateHTTPTarget(t *testing.T) {
	sc := &edgev1.SignedScope{
		ScopeId:           "s",
		AuthorizedTargets: []string{"api.example.test"},
		ExcludedTargets:   []string{"admin.example.test"},
		AllowedPorts:      []uint32{80, 443},
	}
	tests := []struct {
		name    string
		url     string
		wantErr bool
	}{
		{name: "https default port allowed", url: "https://api.example.test/x"},
		{name: "http default port allowed", url: "http://api.example.test/x"},
		{name: "explicit allowed port", url: "https://api.example.test:443/x"},
		{name: "ftp scheme denied", url: "ftp://api.example.test/x", wantErr: true},
		{name: "file scheme denied", url: "file:///etc/passwd", wantErr: true},
		{name: "port not in allowed_ports denied", url: "https://api.example.test:8443/x", wantErr: true},
		{name: "unauthorized host denied", url: "https://evil.example.test/x", wantErr: true},
		{name: "excluded host denied", url: "https://admin.example.test/x", wantErr: true},
		{name: "userinfo denied", url: "https://user:pass@api.example.test/x", wantErr: true},
		{name: "empty host denied", url: "https:///path", wantErr: true},
		{name: "unparseable denied", url: "http://api.example.test:port/x", wantErr: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateHTTPTarget(tc.url, sc)
			if (err != nil) != tc.wantErr {
				t.Fatalf("ValidateHTTPTarget(%q) = %v, wantErr=%v", tc.url, err, tc.wantErr)
			}
			if err != nil && !strings.Contains(err.Error(), ErrEgressDenied.Error()) {
				t.Fatalf("error must wrap ErrEgressDenied: %v", err)
			}
		})
	}
}

func TestRedirectPolicyRevalidatesEveryHop(t *testing.T) {
	sc := &edgev1.SignedScope{
		ScopeId:           "s",
		AuthorizedTargets: []string{"api.example.test"},
		AllowedPorts:      []uint32{80, 443},
	}
	e := mustHTTPExecutor(t, New(&mockState{healthy: true}), time.Second, testKeyRing())
	first, _ := http.NewRequest("GET", "http://api.example.test/a", nil)
	first = first.WithContext(context.WithValue(context.Background(), scopeContextKey{}, sc))

	hop, _ := http.NewRequest("GET", "http://api.example.test/b", nil)
	hop = hop.WithContext(first.Context())
	if err := e.redirectPolicy(hop, []*http.Request{first}); err != nil {
		t.Fatalf("in-scope redirect hop must be allowed: %v", err)
	}

	offScope, _ := http.NewRequest("GET", "http://evil.example.test/b", nil)
	offScope = offScope.WithContext(first.Context())
	if err := e.redirectPolicy(offScope, []*http.Request{first}); err == nil {
		t.Fatal("off-scope redirect hop must be refused")
	}

	nonHTTP, _ := http.NewRequest("GET", "ftp://api.example.test/b", nil)
	nonHTTP = nonHTTP.WithContext(first.Context())
	if err := e.redirectPolicy(nonHTTP, []*http.Request{first}); err == nil {
		t.Fatal("scheme change on redirect must be refused")
	}

	tooMany := make([]*http.Request, maxRedirectHops)
	for i := range tooMany {
		tooMany[i] = first
	}
	if err := e.redirectPolicy(hop, tooMany); err == nil {
		t.Fatal("more than maxRedirectHops must be refused")
	}

	noScope, _ := http.NewRequest("GET", "http://api.example.test/c", nil)
	if err := e.redirectPolicy(noScope, []*http.Request{first}); err == nil {
		t.Fatal("redirect without a bound scope must be refused")
	}
}

func startMockEgressWithScope(t *testing.T, sc *edgev1.SignedScope, handler http.HandlerFunc) (*Broker, *HTTPExecutor) {
	t.Helper()
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)

	state := &mockState{
		scopes:  map[string]*edgev1.SignedScope{sc.GetScopeId(): sc},
		revoked: map[string]bool{},
		nowUTC:  1800000000,
		healthy: true,
	}
	b := New(state)
	e := mustHTTPExecutor(t, b, 2*time.Second, testKeyRing())
	e.resolve = func(ctx context.Context, host string) ([]net.IP, error) {
		if host == "api.example.test" {
			return []net.IP{net.ParseIP("93.184.216.34")}, nil
		}
		if host == "internal.example.test" {
			return []net.IP{net.ParseIP("10.0.0.5")}, nil
		}
		return nil, fmt.Errorf("no resolver entry for %q", host)
	}
	srvHost, srvPort, _ := net.SplitHostPort(srv.Listener.Addr().String())
	e.dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", net.JoinHostPort(srvHost, srvPort))
	}
	return b, e
}

func startMockEgress(t *testing.T, handler http.HandlerFunc) (*Broker, *HTTPExecutor, *edgev1.SignedScope) {
	t.Helper()
	sc := signedScope(t, "scope-egress-1", 25)
	b, e := startMockEgressWithScope(t, sc, handler)
	return b, e, sc
}

func TestExecuteHTTPEndToEnd(t *testing.T) {
	body := "recon-ok"
	b, e, sc := startMockEgress(t, func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, body)
	})
	intent := httpIntent(sc)
	lease, _, err := b.Dispatch(context.Background(), intent, allowDecision(), time.Minute)
	if err != nil {
		t.Fatalf("Dispatch: %v", err)
	}
	resp, err := e.Execute(context.Background(), intent, lease)
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	defer DrainAndClose(resp)
	buf := new(bytes.Buffer)
	if _, err := buf.ReadFrom(resp.Body); err != nil {
		t.Fatalf("read body: %v", err)
	}
	if resp.StatusCode != http.StatusOK || buf.String() != body {
		t.Fatalf("unexpected response: status=%d body=%q", resp.StatusCode, buf.String())
	}
	if lease.Consume() {
		t.Fatal("lease must be consumed by Execute")
	}
}

func TestExecuteBlocksPrivateResolution(t *testing.T) {
	sc := signedScopeWithTargets(t, "scope-priv-1", 25, "internal.example.test")
	b, e := startMockEgressWithScope(t, sc, func(w http.ResponseWriter, _ *http.Request) {
		t.Error("handler must not be reached for a private-resolution target")
	})
	intent := &edgev1.Intent{
		IntentId:   "int-priv-1",
		Capability: edgev1.Capability_CAP_RECON_HTTP,
		Request: &edgev1.Intent_Http{
			Http: &edgev1.HTTPRequest{Url: "http://internal.example.test/health", Method: "GET"},
		},
		Scope: sc,
	}
	lease, _, err := b.Dispatch(context.Background(), intent, allowDecision(), time.Minute)
	if err != nil {
		t.Fatalf("Dispatch: %v", err)
	}
	_, err = e.Execute(context.Background(), intent, lease)
	if err == nil || !strings.Contains(err.Error(), "not an authorized destination") {
		t.Fatalf("DNS resolving to a private address must be refused, got %v", err)
	}
}

func TestExecuteBlocksOffScopeRedirect(t *testing.T) {
	b, e, sc := startMockEgress(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Location", "http://evil.example.test/steal")
		w.WriteHeader(http.StatusFound)
	})
	intent := httpIntent(sc)
	lease, _, err := b.Dispatch(context.Background(), intent, allowDecision(), time.Minute)
	if err != nil {
		t.Fatalf("Dispatch: %v", err)
	}
	_, err = e.Execute(context.Background(), intent, lease)
	if err == nil || !strings.Contains(err.Error(), "out of scope or excluded") {
		t.Fatalf("off-scope redirect hop must be refused, got %v", err)
	}
}

func TestExecuteRequiresLiveLease(t *testing.T) {
	_, e, sc := startMockEgress(t, func(w http.ResponseWriter, _ *http.Request) {
		t.Error("handler must not be reached without a valid lease")
	})
	intent := httpIntent(sc)
	if _, err := e.Execute(context.Background(), intent, nil); err == nil {
		t.Fatal("nil lease must not authorize execution")
	}
	other := signedScopeWithTargets(t, "scope-egress-2", 25, "api.example.test")
	b2, e2 := startMockEgressWithScope(t, other, func(w http.ResponseWriter, _ *http.Request) {})
	lease2, _, err := b2.Dispatch(context.Background(), httpIntent(other), allowDecision(), time.Minute)
	if err != nil {
		t.Fatalf("Dispatch: %v", err)
	}
	wrongCap := httpIntent(other)
	wrongCap.Capability = edgev1.Capability_CAP_RECON_DNS
	if _, err := e.Execute(context.Background(), wrongCap, lease2); err == nil || !strings.Contains(err.Error(), "CAP_RECON_HTTP") {
		t.Fatalf("non-HTTP capability must be refused, got %v", err)
	}
	b2.SetPolicyGeneration(1)
	if _, err := e2.Execute(context.Background(), httpIntent(other), lease2); err == nil || !strings.Contains(err.Error(), reasonDenyLeaseInvalid) {
		t.Fatalf("execution bound to a stale policy generation must fail closed, got %v", err)
	}
}

func TestValidateHTTPTargetRejectsIPv6ZoneIDs(t *testing.T) {
	sc := &edgev1.SignedScope{
		ScopeId:           "s",
		AuthorizedTargets: []string{"api.example.test"},
		AllowedPorts:      []uint32{80, 443},
	}
	for _, raw := range []string{
		"http://[fe80::1%25eth0]/",
		"https://[::1%25lo]:443/",
	} {
		if err := ValidateHTTPTarget(raw, sc); err == nil {
			t.Fatalf("zone-identifier host %q must be refused", raw)
		}
	}
}

func TestRedirectPolicyStripsSensitiveHeadersOnHostChange(t *testing.T) {
	sc := &edgev1.SignedScope{
		ScopeId:           "s",
		AuthorizedTargets: []string{"api.example.test", "mirror.example.test"},
		AllowedPorts:      []uint32{80, 443},
	}
	e := mustHTTPExecutor(t, New(&mockState{healthy: true}), time.Second, testKeyRing())
	first, _ := http.NewRequest("GET", "http://api.example.test/a", nil)
	first = first.WithContext(context.WithValue(context.Background(), scopeContextKey{}, sc))
	first.Header.Set("Authorization", "Bearer secret")
	first.Header.Set("Cookie", "session=secret")
	first.Header.Set("X-Custom", "keep")

	sameHost, _ := http.NewRequest("GET", "http://api.example.test/b", nil)
	sameHost = sameHost.WithContext(first.Context())
	sameHost.Header = first.Header.Clone()
	if err := e.redirectPolicy(sameHost, []*http.Request{first}); err != nil {
		t.Fatalf("same-host hop must be allowed: %v", err)
	}
	if sameHost.Header.Get("Authorization") == "" {
		t.Fatal("same-host hop must keep its headers")
	}

	crossHost, _ := http.NewRequest("GET", "http://mirror.example.test/b", nil)
	crossHost = crossHost.WithContext(first.Context())
	crossHost.Header = first.Header.Clone()
	if err := e.redirectPolicy(crossHost, []*http.Request{first}); err != nil {
		t.Fatalf("in-scope cross-host hop must be allowed: %v", err)
	}
	if crossHost.Header.Get("Authorization") != "" || crossHost.Header.Get("Cookie") != "" || crossHost.Header.Get("Proxy-Authorization") != "" {
		t.Fatalf("cross-host hop must strip credential headers, got %v", crossHost.Header)
	}
	if crossHost.Header.Get("X-Custom") != "keep" {
		t.Fatalf("non-credential headers must survive the scrub, got %q", crossHost.Header.Get("X-Custom"))
	}
}

func TestExecuteCapsResponseBodyReads(t *testing.T) {
	big := bytes.Repeat([]byte("A"), int(maxResponseBodyBytes)+4096)
	b, e, sc := startMockEgress(t, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(big)
	})
	intent := httpIntent(sc)
	lease, _, err := b.Dispatch(context.Background(), intent, allowDecision(), time.Minute)
	if err != nil {
		t.Fatalf("Dispatch: %v", err)
	}
	resp, err := e.Execute(context.Background(), intent, lease)
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	n, _ := io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	if n != maxResponseBodyBytes {
		t.Fatalf("readable body = %d bytes, want capped at %d", n, maxResponseBodyBytes)
	}
}

func TestRedirectPolicyRejectsDowngrade(t *testing.T) {
	sc := &edgev1.SignedScope{
		ScopeId:           "s",
		AuthorizedTargets: []string{"api.example.test"},
		AllowedPorts:      []uint32{80, 443},
	}
	e := mustHTTPExecutor(t, New(&mockState{healthy: true}), time.Second, testKeyRing())
	first, _ := http.NewRequest("GET", "https://api.example.test/a", nil)
	first = first.WithContext(context.WithValue(context.Background(), scopeContextKey{}, sc))
	first.Header.Set("Authorization", "Bearer secret")
	first.Header.Set("X-Api-Key", "secret")
	down, _ := http.NewRequest("GET", "http://api.example.test/b", nil)
	down = down.WithContext(first.Context())
	down.Header = first.Header.Clone()
	if err := e.redirectPolicy(down, []*http.Request{first}); err == nil {
		t.Fatal("https->http downgrade hop must be rejected")
	}
	// Cross-origin hop strips API-key headers too.
	sc.AuthorizedTargets = append(sc.AuthorizedTargets, "mirror.example.test")
	cross, _ := http.NewRequest("GET", "https://mirror.example.test/b", nil)
	cross = cross.WithContext(first.Context())
	cross.Header = first.Header.Clone()
	if err := e.redirectPolicy(cross, []*http.Request{first}); err != nil {
		t.Fatalf("in-scope cross-origin hop must be allowed: %v", err)
	}
	if cross.Header.Get("Authorization") != "" || cross.Header.Get("X-Api-Key") != "" {
		t.Fatalf("credential headers crossed origin: %v", cross.Header)
	}
}

// TestExecuteExplicitPrivateTargetRealTransport is the F3 regression test:
// with the real NewHTTPExecutor transport (no injected dial/client), an
// explicitly signed private lab target connects, while the same address
// reached via an authorized hostname is blocked.
func TestExecuteExplicitPrivateTargetRealTransport(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, "lab-ok")
	}))
	defer srv.Close()
	_, portStr, _ := net.SplitHostPort(strings.TrimPrefix(srv.URL, "http://"))
	var port int
	if _, err := fmt.Sscan(portStr, &port); err != nil {
		t.Fatal(err)
	}
	priv := testPriv
	mkScope := func(targets ...string) *edgev1.SignedScope {
		sc := &edgev1.SignedScope{
			ScopeId:           "scope-lab-1",
			AuthorizedTargets: targets,
			AllowedPorts:      []uint32{uint32(port)},
			MaxRequestsPerSec: 25,
			ExpiresAtUnix:     2000000000,
			IssuerKeyId:       "human-key-1",
			PolicyVersion:     "1",
		}
		if _, err := policy.SignScope(priv, sc); err != nil {
			t.Fatal(err)
		}
		return sc
	}
	run := func(sc *edgev1.SignedScope, rawURL string) error {
		state := &mockState{
			scopes:  map[string]*edgev1.SignedScope{sc.GetScopeId(): sc},
			revoked: map[string]bool{},
			nowUTC:  1800000000,
			healthy: true,
		}
		b := New(state)
		e := mustHTTPExecutor(t, b, 2*time.Second, testKeyRing())
		intent := &edgev1.Intent{
			IntentId:   "int-lab-1",
			Capability: edgev1.Capability_CAP_RECON_HTTP,
			Request:    &edgev1.Intent_Http{Http: &edgev1.HTTPRequest{Url: rawURL, Method: "GET"}},
			Scope:      sc,
		}
		lease, _, err := b.Dispatch(context.Background(), intent, allowDecision(), time.Minute)
		if err != nil {
			return err
		}
		resp, err := e.Execute(context.Background(), intent, lease)
		if err != nil {
			return err
		}
		defer DrainAndClose(resp)
		body, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != http.StatusOK || string(body) != "lab-ok" {
			return fmt.Errorf("status=%d body=%q", resp.StatusCode, body)
		}
		return nil
	}
	// Explicitly signed private (loopback) lab target: connects for real.
	if err := run(mkScope("127.0.0.1"), srv.URL+"/health"); err != nil {
		t.Fatalf("explicitly signed private target must connect via real transport: %v", err)
	}
	// Same address via authorized hostname resolving to it: blocked.
	sc := mkScope("lab.example.test")
	state := &mockState{scopes: map[string]*edgev1.SignedScope{sc.GetScopeId(): sc}, revoked: map[string]bool{}, nowUTC: 1800000000, healthy: true}
	b := New(state)
	e := mustHTTPExecutor(t, b, 2*time.Second, testKeyRing())
	e.resolve = func(_ context.Context, _ string) ([]net.IP, error) {
		return []net.IP{net.ParseIP("127.0.0.1")}, nil
	}
	intent := &edgev1.Intent{
		IntentId:   "int-lab-2",
		Capability: edgev1.Capability_CAP_RECON_HTTP,
		Request:    &edgev1.Intent_Http{Http: &edgev1.HTTPRequest{Url: fmt.Sprintf("http://lab.example.test:%d/health", port), Method: "GET"}},
		Scope:      sc,
	}
	lease, _, err := b.Dispatch(context.Background(), intent, allowDecision(), time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.Execute(context.Background(), intent, lease); err == nil {
		t.Fatal("private address via authorized hostname must be blocked")
	}
}

// G2: constructor rejects nil broker and non-positive timeout; a nil
// keyring still constructs (Execute fails closed, R4 behavior unchanged).
func TestNewHTTPExecutorValidation(t *testing.T) {
	b := New(&mockState{healthy: true})
	if e, err := NewHTTPExecutor(nil, time.Second, testKeyRing()); err == nil || e != nil {
		t.Fatalf("nil broker must be rejected, got e=%v err=%v", e, err)
	}
	for _, timeout := range []time.Duration{0, -time.Second} {
		if e, err := NewHTTPExecutor(b, timeout, testKeyRing()); err == nil || e != nil {
			t.Fatalf("timeout %v must be rejected, got e=%v err=%v", timeout, e, err)
		}
	}
	if _, err := NewHTTPExecutor(b, time.Second, nil); err != nil {
		t.Fatalf("nil keyring must still construct (Execute fails closed): %v", err)
	}
	if _, err := NewHTTPExecutor(b, time.Second, testKeyRing()); err != nil {
		t.Fatalf("valid construction must succeed: %v", err)
	}
}

// g2Setup builds a recording server, broker, and executor whose resolve
// hook runs mutate (once, during preflight, after snapshot/signature/
// target validation and before the commit gate) and then returns a public
// IP; dial is redirected to the recording server.
type g2Harness struct {
	lease  *Lease
	cancel context.CancelFunc
}

func g2Setup(t *testing.T, mutate func(b *Broker, state *mockState, lease *Lease, cancel context.CancelFunc)) (*Broker, *HTTPExecutor, *edgev1.SignedScope, *atomic.Int64, *g2Harness) {
	t.Helper()
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		fmt.Fprint(w, "ok")
	}))
	t.Cleanup(srv.Close)
	sc := signedScope(t, "scope-g2-1", 25)
	state := &mockState{
		scopes:  map[string]*edgev1.SignedScope{sc.GetScopeId(): sc},
		revoked: map[string]bool{},
		nowUTC:  1800000000,
		healthy: true,
	}
	b := New(state)
	e := mustHTTPExecutor(t, b, 2*time.Second, testKeyRing())
	srvHost, srvPort, _ := net.SplitHostPort(srv.Listener.Addr().String())
	e.dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", net.JoinHostPort(srvHost, srvPort))
	}
	// The mutation closure needs the lease and cancel func, which exist
	// only after Dispatch; the test wires them through the harness.
	h := &g2Harness{}
	e.resolve = func(ctx context.Context, host string) ([]net.IP, error) {
		if mutate != nil && h.lease != nil {
			mutate(b, state, h.lease, h.cancel)
		}
		return []net.IP{net.ParseIP("93.184.216.34")}, nil
	}
	return b, e, sc, &hits, h
}

// G2 regression: kill / revocation / generation advance / expiry /
// cancellation landing during preflight (inside resolve, i.e. after the
// old AuthorizeExecution+Consume point and before the commit gate) must
// fail Execute with zero outbound requests and no lease consumption.
// Reverting Execute to Authorize+Consume before preflight makes every
// subtest fail: the lease would already be consumed and the request sent.
func TestExecuteCommitGateBlocksPreflightMutations(t *testing.T) {
	cases := []struct {
		name   string
		ttl    time.Duration
		mutate func(b *Broker, state *mockState, lease *Lease, cancel context.CancelFunc)
	}{
		{"kill", time.Minute, func(b *Broker, _ *mockState, lease *Lease, _ context.CancelFunc) {
			b.killLease(lease, "emergency kill during preflight")
		}},
		{"revoke", time.Minute, func(_ *Broker, state *mockState, lease *Lease, _ context.CancelFunc) {
			state.mu.Lock()
			state.revoked[lease.ScopeID()] = true
			state.mu.Unlock()
		}},
		{"generation", time.Minute, func(b *Broker, _ *mockState, _ *Lease, _ context.CancelFunc) {
			b.SetPolicyGeneration(b.PolicyGeneration() + 1)
		}},
		{"expiry", 50 * time.Millisecond, func(_ *Broker, _ *mockState, _ *Lease, _ context.CancelFunc) {
			time.Sleep(150 * time.Millisecond) // deadline passes during preflight
		}},
		{"cancel", time.Minute, func(_ *Broker, _ *mockState, _ *Lease, cancel context.CancelFunc) {
			cancel()
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b, e, sc, hits, h := g2Setup(t, tc.mutate)
			intent := httpIntent(sc)
			lease, _, err := b.Dispatch(context.Background(), intent, allowDecision(), tc.ttl)
			if err != nil {
				t.Fatalf("Dispatch: %v", err)
			}
			if tc.name == "expiry" {
				// Isolate the synchronous commit deadline check from the
				// watchdog, as in the commit-gate deadline test.
				lease.state.stopWatchdog()
				select {
				case <-lease.state.watchdogDone:
				case <-time.After(5 * time.Second):
					t.Fatal("watchdog did not exit after stop")
				}
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			h.lease, h.cancel = lease, cancel
			resp, err := e.Execute(ctx, intent, lease)
			if err == nil {
				DrainAndClose(resp)
				t.Fatalf("%s during preflight must fail Execute", tc.name)
			}
			if got := hits.Load(); got != 0 {
				t.Fatalf("%s during preflight: %d outbound requests, want 0", tc.name, got)
			}
			if lease.state.lifecycle.Load() == leaseConsumed {
				t.Fatalf("%s during preflight consumed the lease", tc.name)
			}
		})
	}
	// Happy path: no mutation, exactly one outbound request, lease consumed.
	t.Run("happy", func(t *testing.T) {
		b, e, sc, hits, h := g2Setup(t, nil)
		intent := httpIntent(sc)
		lease, _, err := b.Dispatch(context.Background(), intent, allowDecision(), time.Minute)
		if err != nil {
			t.Fatalf("Dispatch: %v", err)
		}
		h.lease = lease
		resp, err := e.Execute(context.Background(), intent, lease)
		if err != nil {
			t.Fatalf("Execute: %v", err)
		}
		DrainAndClose(resp)
		if got := hits.Load(); got != 1 {
			t.Fatalf("happy path: %d outbound requests, want exactly 1", got)
		}
		if lease.state.lifecycle.Load() != leaseConsumed {
			t.Fatal("happy path must consume the lease exactly once")
		}
	})
}

// G2 semantics: a preflight failure (private resolution) does not consume
// the lease; once preflight passes, the same lease commits and executes
// exactly once.
func TestExecutePreflightFailureLeavesLeaseActive(t *testing.T) {
	b, e, sc, hits, _ := g2Setup(t, nil)
	intent := httpIntent(sc)
	lease, _, err := b.Dispatch(context.Background(), intent, allowDecision(), time.Minute)
	if err != nil {
		t.Fatalf("Dispatch: %v", err)
	}
	e.resolve = func(_ context.Context, _ string) ([]net.IP, error) {
		return []net.IP{net.ParseIP("10.0.0.5")}, nil
	}
	if _, err := e.Execute(context.Background(), intent, lease); err == nil {
		t.Fatal("private resolution must fail preflight")
	}
	if hits.Load() != 0 {
		t.Fatal("preflight failure sent an outbound request")
	}
	if lease.state.lifecycle.Load() != leaseActive {
		t.Fatal("preflight failure must leave the lease Active")
	}
	e.resolve = func(_ context.Context, _ string) ([]net.IP, error) {
		return []net.IP{net.ParseIP("93.184.216.34")}, nil
	}
	resp, err := e.Execute(context.Background(), intent, lease)
	if err != nil {
		t.Fatalf("Execute after preflight recovery: %v", err)
	}
	DrainAndClose(resp)
	if hits.Load() != 1 {
		t.Fatalf("recovered execution: %d outbound requests, want exactly 1", hits.Load())
	}
}
