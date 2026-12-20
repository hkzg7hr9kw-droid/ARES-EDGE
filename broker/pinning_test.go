package broker

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"ares/policy"
	edgev1 "ares/proto/ares/edge/v1"
)

func pinningScope(t *testing.T, port int, targets ...string) *edgev1.SignedScope {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sc := &edgev1.SignedScope{
		ScopeId:           "scope-pin-1",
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

func pinningRun(t *testing.T, sc *edgev1.SignedScope, rawURL string, resolve func(ctx context.Context, host string) ([]net.IP, error)) error {
	t.Helper()
	state := &mockState{
		scopes:  map[string]*edgev1.SignedScope{sc.GetScopeId(): sc},
		revoked: map[string]bool{},
		nowUTC:  1800000000,
		healthy: true,
	}
	b := New(state)
	e := NewHTTPExecutor(b, 2*time.Second)
	if resolve != nil {
		e.resolve = resolve
	}
	intent := &edgev1.Intent{
		IntentId:   "int-pin-1",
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
	if resp.StatusCode != http.StatusOK || string(body) != "pinned-ok" {
		return fmt.Errorf("status=%d body=%q", resp.StatusCode, body)
	}
	return nil
}

// TestBrokerDialPinningRealDial mirrors the edge F4 test: the listener must
// observe the connection at the validated IP; a changed DNS answer between
// validation and dial is denied. Removing pinned DialContext fails this.
func TestBrokerDialPinningRealDial(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = w.Write([]byte("pinned-ok"))
	}))
	defer srv.Close()
	_, portStr, _ := net.SplitHostPort(strings.TrimPrefix(srv.URL, "http://"))
	port, _ := strconv.Atoi(portStr)
	sc := pinningScope(t, port, "api.example.test", "127.0.0.1")
	resolve := func(_ context.Context, _ string) ([]net.IP, error) {
		return []net.IP{net.ParseIP("127.0.0.1")}, nil
	}
	if err := pinningRun(t, sc, fmt.Sprintf("http://api.example.test:%d/health", port), resolve); err != nil {
		t.Fatalf("pinned dial to validated IP must succeed: %v", err)
	}
	if hits.Load() != 1 {
		t.Fatalf("server hits=%d want 1", hits.Load())
	}
	calls := 0
	rebind := func(_ context.Context, _ string) ([]net.IP, error) {
		calls++
		if calls == 1 {
			return []net.IP{net.ParseIP("127.0.0.1")}, nil
		}
		return []net.IP{net.ParseIP("127.0.0.2")}, nil
	}
	if err := pinningRun(t, sc, fmt.Sprintf("http://api.example.test:%d/health", port), rebind); err == nil {
		t.Fatal("changed DNS answer must be denied at dial time")
	}
	if hits.Load() != 1 {
		t.Fatalf("rebound connection reached server, hits=%d", hits.Load())
	}
}

func TestBrokerProxyEnvIgnored(t *testing.T) {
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
		_, _ = w.Write([]byte("pinned-ok"))
	}))
	defer srv.Close()
	_, portStr, _ := net.SplitHostPort(strings.TrimPrefix(srv.URL, "http://"))
	port, _ := strconv.Atoi(portStr)
	sc := pinningScope(t, port, "127.0.0.1")
	if err := pinningRun(t, sc, srv.URL+"/health", nil); err != nil {
		t.Fatalf("direct pinned dial must succeed: %v", err)
	}
	if hits.Load() != 1 || proxyHits.Load() != 0 {
		t.Fatalf("target hits=%d proxy hits=%d, want 1/0", hits.Load(), proxyHits.Load())
	}
}
