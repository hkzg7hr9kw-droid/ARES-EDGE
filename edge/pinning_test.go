package edge

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
)

// TestHTTPDialPinningRealDial proves the actual TCP connection goes to the
// validated IP (listener-observed), not to whatever a later DNS answer or
// the system resolver would produce. Removing the pinned DialContext makes
// this fail: example.com does not resolve to the test server.
func TestHTTPDialPinningRealDial(t *testing.T) {
	var hits atomic.Int32
	var remote atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		remote.Store(r.RemoteAddr)
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()
	_, portStr, _ := net.SplitHostPort(strings.TrimPrefix(srv.URL, "http://"))
	port, _ := strconv.Atoi(portStr)

	intent := httpIntent(fmt.Sprintf("http://example.com:%d/health", port), "GET")
	intent.Scope = testScope("example.com", "127.0.0.1")
	intent.Scope.AllowedPorts = []uint32{uint32(port)}
	exec := &HTTPExecutor{resolveOverride: resolveTo("127.0.0.1")}
	summary, err := exec.Execute(context.Background(), intent)
	if err != nil {
		t.Fatalf("pinned dial to validated IP must succeed: %v", err)
	}
	if !strings.Contains(summary, "status=200") || hits.Load() != 1 {
		t.Fatalf("server must observe exactly one connection, summary=%q hits=%d", summary, hits.Load())
	}
	if ra, _ := remote.Load().(string); !strings.HasPrefix(ra, "127.0.0.1:") {
		t.Fatalf("unexpected remote addr %q", ra)
	}

	// Resolver answer changes after validation: the changed answer is
	// revalidated at dial time and denied, server not hit again.
	calls := 0
	rebind := func(_ context.Context, _ string) ([]net.IP, error) {
		calls++
		if calls == 1 {
			return []net.IP{net.ParseIP("127.0.0.1")}, nil
		}
		return []net.IP{net.ParseIP("127.0.0.2")}, nil
	}
	exec2 := &HTTPExecutor{resolveOverride: rebind}
	if _, err := exec2.Execute(context.Background(), intent); err == nil {
		t.Fatal("changed DNS answer to unauthorized IP must be denied at dial time")
	}
	if hits.Load() != 1 {
		t.Fatalf("rebound connection must not reach server, hits=%d", hits.Load())
	}
}

// TestHTTPProxyEnvIgnored proves HTTP_PROXY/HTTPS_PROXY cannot bypass the
// pinned destination: the recording proxy must receive nothing.
func TestHTTPProxyEnvIgnored(t *testing.T) {
	var proxyHits atomic.Int32
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxyHits.Add(1)
		_, _ = w.Write([]byte("via-proxy"))
	}))
	defer proxy.Close()
	t.Setenv("HTTP_PROXY", proxy.URL)
	t.Setenv("HTTPS_PROXY", proxy.URL)
	t.Setenv("http_proxy", proxy.URL)
	t.Setenv("https_proxy", proxy.URL)

	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = w.Write([]byte("direct"))
	}))
	defer srv.Close()
	_, portStr, _ := net.SplitHostPort(strings.TrimPrefix(srv.URL, "http://"))
	port, _ := strconv.Atoi(portStr)
	intent := httpIntent(fmt.Sprintf("http://127.0.0.1:%d/health", port), "GET")
	intent.Scope = testScope("127.0.0.1")
	intent.Scope.AllowedPorts = []uint32{uint32(port)}
	exec := &HTTPExecutor{}
	if _, err := exec.Execute(context.Background(), intent); err != nil {
		t.Fatalf("direct pinned dial must succeed: %v", err)
	}
	if hits.Load() != 1 || proxyHits.Load() != 0 {
		t.Fatalf("target hits=%d proxy hits=%d, want 1/0", hits.Load(), proxyHits.Load())
	}
}
