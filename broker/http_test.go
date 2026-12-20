package broker

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"ares/policy"
	edgev1 "ares/proto/ares/edge/v1"
)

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
	e := NewHTTPExecutor(New(&mockState{healthy: true}), time.Second)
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
	e := NewHTTPExecutor(b, 2*time.Second)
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
	e := NewHTTPExecutor(New(&mockState{healthy: true}), time.Second)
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
	e := NewHTTPExecutor(New(&mockState{healthy: true}), time.Second)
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
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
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
		e := NewHTTPExecutor(b, 2*time.Second)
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
	e := NewHTTPExecutor(b, 2*time.Second)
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
