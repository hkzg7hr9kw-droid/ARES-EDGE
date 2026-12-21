package edge

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	edgev1 "ares/proto/ares/edge/v1"
)

// redirectStub answers the first request with a redirect to location and
// records headers seen on the follow-up request.
type redirectStub struct {
	location string
	second   *http.Request
	calls    int
}

func (s *redirectStub) RoundTrip(req *http.Request) (*http.Response, error) {
	s.calls++
	if s.calls == 1 {
		h := make(http.Header)
		h.Set("Location", s.location)
		return &http.Response{StatusCode: 302, Header: h, Body: io.NopCloser(strings.NewReader("")), Request: req}, nil
	}
	clone := *req
	s.second = &clone
	return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader("ok")), Request: req}, nil
}

func resolveTo(ips ...string) func(ctx context.Context, host string) ([]net.IP, error) {
	return func(_ context.Context, _ string) ([]net.IP, error) {
		out := make([]net.IP, 0, len(ips))
		for _, s := range ips {
			out = append(out, net.ParseIP(s))
		}
		return out, nil
	}
}

func TestHTTPDestinationEnforcement(t *testing.T) {
	public := resolveTo("93.184.216.34")
	cases := []struct {
		name    string
		intent  *edgev1.Intent
		resolve func(ctx context.Context, host string) ([]net.IP, error)
		wantErr string
	}{
		{"prohibited port", httpIntent("http://example.com:2375/version", "GET"), public, "allowed_ports"},
		{"userinfo", httpIntent("https://user:pass@example.com/", "GET"), public, "userinfo"},
		{"hostname resolves private", httpIntent("http://example.com/", "GET"), resolveTo("10.0.0.5"), "not an authorized destination"},
		{"hostname resolves loopback", httpIntent("http://example.com/", "GET"), resolveTo("127.0.0.1"), "not an authorized destination"},
		{"hostname resolves metadata", httpIntent("http://example.com/", "GET"), resolveTo("169.254.169.254"), "not an authorized destination"},
		{"hostname resolves IPv6 ULA", httpIntent("http://example.com/", "GET"), resolveTo("fd00::1"), "not an authorized destination"},
		{"hostname resolves link-local v6", httpIntent("http://example.com/", "GET"), resolveTo("fe80::1"), "not an authorized destination"},
		{"mixed public and private answers", httpIntent("http://example.com/", "GET"), resolveTo("93.184.216.34", "192.168.1.1"), "not an authorized destination"},
		{"empty resolution fails closed", httpIntent("http://example.com/", "GET"), resolveTo(), "no addresses"},
		{"hostname resolves CGNAT", httpIntent("http://example.com/", "GET"), resolveTo("100.64.0.1"), "not an authorized destination"},
		{"hostname resolves NAT64 metadata", httpIntent("http://example.com/", "GET"), resolveTo("64:ff9b::a9fe:a9fe"), "not an authorized destination"},
		{"hostname resolves 6to4 metadata", httpIntent("http://example.com/", "GET"), resolveTo("2002:a9fe:a9fe::1"), "not an authorized destination"},
		{"hostname resolves benchmarking", httpIntent("http://example.com/", "GET"), resolveTo("198.18.0.1"), "not an authorized destination"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			exec := &HTTPExecutor{roundTripper: &stubRoundTripper{status: 200}, resolveOverride: tc.resolve}
			_, err := exec.Execute(context.Background(), tc.intent)
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("expected error containing %q, got %v", tc.wantErr, err)
			}
		})
	}
}

func TestHTTPExplicitPrivateTargetSucceeds(t *testing.T) {
	intent := httpIntent("http://192.168.50.10/status", "GET")
	intent.Scope = testScope("192.168.50.10")
	exec := &HTTPExecutor{roundTripper: &stubRoundTripper{status: 200}}
	summary, err := exec.Execute(context.Background(), intent)
	if err != nil {
		t.Fatalf("explicitly signed private lab target must succeed: %v", err)
	}
	if !strings.Contains(summary, "status=200") {
		t.Fatalf("unexpected summary %q", summary)
	}
	// The same address via an authorized public hostname is denied.
	viaName := httpIntent("http://example.com/status", "GET")
	exec2 := &HTTPExecutor{roundTripper: &stubRoundTripper{status: 200}, resolveOverride: resolveTo("192.168.50.10")}
	if _, err := exec2.Execute(context.Background(), viaName); err == nil {
		t.Fatal("private address reached via public hostname must be denied")
	}
}

func TestHTTPRedirectToLoopbackDenied(t *testing.T) {
	stub := &redirectStub{location: "http://127.0.0.1:2375/version"}
	exec := &HTTPExecutor{roundTripper: stub, resolveOverride: resolveTo("93.184.216.34")}
	if _, err := exec.Execute(context.Background(), httpIntent("http://example.com/redir", "GET")); err == nil {
		t.Fatal("redirect to loopback must be denied")
	}
	stub2 := &redirectStub{location: "http://169.254.169.254/latest/meta-data/"}
	exec2 := &HTTPExecutor{roundTripper: stub2, resolveOverride: resolveTo("93.184.216.34")}
	if _, err := exec2.Execute(context.Background(), httpIntent("http://example.com/redir", "GET")); err == nil {
		t.Fatal("redirect to link-local metadata must be denied")
	}
}

func TestHTTPRebindingBetweenHopsDenied(t *testing.T) {
	calls := 0
	resolve := func(_ context.Context, _ string) ([]net.IP, error) {
		calls++
		if calls == 1 {
			return []net.IP{net.ParseIP("93.184.216.34")}, nil
		}
		return []net.IP{net.ParseIP("10.0.0.5")}, nil // rebind
	}
	stub := &redirectStub{location: "http://example.com/next"}
	exec := &HTTPExecutor{roundTripper: stub, resolveOverride: resolve}
	if _, err := exec.Execute(context.Background(), httpIntent("http://example.com/redir", "GET")); err == nil {
		t.Fatal("DNS rebinding to a private address on a later hop must be denied")
	}
}

func TestHTTPCrossOriginRedirectStripsSensitiveHeaders(t *testing.T) {
	intent := httpIntent("http://example.com/redir", "GET")
	intent.Scope = testScope("example.com", "mirror.example.com")
	intent.GetHttp().Headers = map[string]string{
		"Authorization": "Bearer secret",
		"Cookie":        "session=secret",
		"X-Custom":      "keep",
	}
	stub := &redirectStub{location: "http://mirror.example.com/next"}
	exec := &HTTPExecutor{roundTripper: stub, resolveOverride: resolveTo("93.184.216.34")}
	if _, err := exec.Execute(context.Background(), intent); err != nil {
		t.Fatalf("in-scope cross-origin redirect must succeed: %v", err)
	}
	if stub.second == nil {
		t.Fatal("redirect was not followed")
	}
	if stub.second.Header.Get("Authorization") != "" || stub.second.Header.Get("Cookie") != "" {
		t.Fatalf("sensitive headers crossed origin: %v", stub.second.Header)
	}
	if stub.second.Header.Get("X-Custom") != "keep" {
		t.Fatalf("non-sensitive header must survive, got %q", stub.second.Header.Get("X-Custom"))
	}
}

func TestPortScanDestinationEnforcement(t *testing.T) {
	// Hostname resolving to a private address: denied before dialing.
	exec := &PortScanExecutor{
		resolveOverride: resolveTo("10.0.0.5"),
		dialer: func(_ context.Context, _ string) (net.Conn, error) {
			t.Fatal("dialer must not run for a private-resolution target")
			return nil, nil
		},
	}
	if _, err := exec.Execute(context.Background(), portscanIntent("example.com", 443)); err == nil {
		t.Fatal("portscan hostname resolving private must be denied")
	}
	// Explicitly signed private IP target: allowed.
	intent := portscanIntent("192.168.50.10", 443)
	intent.Scope = testScope("192.168.50.10")
	exec2 := &PortScanExecutor{dialer: func(_ context.Context, addr string) (net.Conn, error) {
		if addr != "192.168.50.10:443" {
			return nil, errors.New("refused")
		}
		return &net.TCPConn{}, nil
	}}
	summary, err := exec2.Execute(context.Background(), intent)
	if err != nil {
		t.Fatalf("explicit private portscan target must succeed: %v", err)
	}
	if !strings.Contains(summary, "open=[443]") {
		t.Fatalf("unexpected summary %q", summary)
	}
	// Metadata address is denied even if listed.
	intent3 := portscanIntent("169.254.169.254", 80)
	intent3.Scope = testScope("169.254.169.254")
	exec3 := &PortScanExecutor{dialer: func(_ context.Context, _ string) (net.Conn, error) {
		t.Fatal("dialer must not run for metadata target")
		return nil, nil
	}}
	if _, err := exec3.Execute(context.Background(), intent3); err == nil {
		t.Fatal("metadata portscan target must be denied")
	}
	// Non-allowed port denied at the executor, not just in policy.
	if _, err := exec2.Execute(context.Background(), portscanIntent("example.com", 2375)); err == nil {
		t.Fatal("portscan on non-allowed port must be denied")
	}
}

var _ = edgev1.Capability_CAP_RECON_HTTP

func TestHTTPDowngradeRedirectRejected(t *testing.T) {
	intent := httpIntent("https://example.com/redir", "GET")
	intent.GetHttp().Headers = map[string]string{"Authorization": "Bearer secret", "X-Api-Key": "secret"}
	stub := &redirectStub{location: "http://example.com/next"}
	exec := &HTTPExecutor{roundTripper: stub, resolveOverride: resolveTo("93.184.216.34")}
	if _, err := exec.Execute(context.Background(), intent); err == nil || !strings.Contains(err.Error(), "downgrade") {
		t.Fatalf("https->http downgrade must be rejected, got %v", err)
	}
	if stub.calls != 1 || stub.second != nil {
		t.Fatal("downgrade hop must never be transmitted")
	}
}

// TestHTTPRedirectHeadersOnWire uses real recording servers: a cross-port
// redirect must arrive without credential headers actually transmitted.
func TestHTTPRedirectHeadersOnWire(t *testing.T) {
	var secondAuth, secondKey, secondCustom atomic.Value
	second := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		secondAuth.Store(r.Header.Get("Authorization"))
		secondKey.Store(r.Header.Get("X-Api-Key"))
		secondCustom.Store(r.Header.Get("X-Custom"))
		_, _ = w.Write([]byte("ok"))
	}))
	defer second.Close()
	_, secondPortStr, _ := net.SplitHostPort(strings.TrimPrefix(second.URL, "http://"))
	first := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, second.URL+"/next", http.StatusFound)
	}))
	defer first.Close()
	_, firstPortStr, _ := net.SplitHostPort(strings.TrimPrefix(first.URL, "http://"))
	firstPort, _ := strconv.Atoi(firstPortStr)
	secondPort, _ := strconv.Atoi(secondPortStr)

	intent := httpIntent(fmt.Sprintf("http://127.0.0.1:%d/redir", firstPort), "GET")
	intent.Scope = testScope("127.0.0.1")
	intent.Scope.AllowedPorts = []uint32{uint32(firstPort), uint32(secondPort)}
	intent.GetHttp().Headers = map[string]string{
		"Authorization": "Bearer secret",
		"X-Api-Key":     "secret",
		"X-Custom":      "keep",
	}
	exec := &HTTPExecutor{}
	summary, err := exec.Execute(context.Background(), intent)
	if err != nil {
		t.Fatalf("cross-port redirect to signed private target must succeed: %v", err)
	}
	if !strings.Contains(summary, "status=200") {
		t.Fatalf("unexpected summary %q", summary)
	}
	if v := secondAuth.Load(); v != "" {
		t.Fatalf("Authorization transmitted across origins: %v", v)
	}
	if v := secondKey.Load(); v != "" {
		t.Fatalf("X-Api-Key transmitted across origins: %v", v)
	}
	if v := secondCustom.Load(); v != "keep" {
		t.Fatalf("non-sensitive header lost on wire: %v", v)
	}
}
