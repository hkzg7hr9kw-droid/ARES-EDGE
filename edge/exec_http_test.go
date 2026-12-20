package edge

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	edgev1 "ares/proto/ares/edge/v1"
)

func testScope(targets ...string) *edgev1.SignedScope {
	return &edgev1.SignedScope{
		ScopeId:           "scope-edge-unit",
		AuthorizedTargets: targets,
		AllowedPorts:      []uint32{80, 443},
		MaxRequestsPerSec: 25,
		ExpiresAtUnix:     2000000000,
		IssuerKeyId:       "human-key-1",
		PolicyVersion:     "1",
	}
}

func httpIntent(url, method string) *edgev1.Intent {
	return &edgev1.Intent{
		IntentId:   "intent-http-unit",
		Capability: edgev1.Capability_CAP_RECON_HTTP,
		Request:    &edgev1.Intent_Http{Http: &edgev1.HTTPRequest{Url: url, Method: method}},
		Scope:      testScope("example.com"),
	}
}

type stubRoundTripper struct {
	status int
	body   string
	seen   *http.Request
	delay  time.Duration
	cancel <-chan struct{}
}

func (s *stubRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	if s.seen != nil {
		*s.seen = *req
	}
	if s.delay > 0 {
		select {
		case <-time.After(s.delay):
		case <-req.Context().Done():
			return nil, req.Context().Err()
		}
	}
	if s.cancel != nil {
		select {
		case <-s.cancel:
			return nil, errors.New("stub cancelled")
		case <-req.Context().Done():
			return nil, req.Context().Err()
		default:
		}
	}
	return &http.Response{
		StatusCode: s.status,
		Body:       http.NoBody,
		Request:    req,
	}, nil
}

func TestHTTPExecutorHappyPath(t *testing.T) {
	var seen http.Request
	exec := &HTTPExecutor{RoundTripper: &stubRoundTripper{status: 200, body: "ok", seen: &seen}}
	summary, err := exec.Execute(context.Background(), httpIntent("https://example.com/status", "get"))
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if seen.Method != "GET" || seen.URL.String() != "https://example.com/status" {
		t.Fatalf("unexpected request %s %s", seen.Method, seen.URL)
	}
	if !strings.Contains(summary, "status=200") || !strings.Contains(summary, "method=GET") {
		t.Fatalf("unexpected summary %q", summary)
	}
}

func TestHTTPExecutorRejectsBadInput(t *testing.T) {
	cases := []struct {
		name   string
		intent *edgev1.Intent
		want   string
	}{
		{"POST rejected", httpIntent("https://example.com", "POST"), "unsupported HTTP method"},
		{"file scheme rejected", httpIntent("file:///etc/passwd", "GET"), "not in {http, https}"},
		{"no host", httpIntent("https://", "GET"), "has no host"},
		{"missing request", &edgev1.Intent{IntentId: "i", Capability: edgev1.Capability_CAP_RECON_HTTP}, "no request"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			exec := &HTTPExecutor{RoundTripper: &stubRoundTripper{status: 200}}
			_, err := exec.Execute(context.Background(), tc.intent)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("expected error containing %q, got %v", tc.want, err)
			}
		})
	}
}

func TestHTTPExecutorTimeout(t *testing.T) {
	exec := &HTTPExecutor{RoundTripper: &stubRoundTripper{status: 200, delay: time.Second}, Timeout: 50 * time.Millisecond}
	start := time.Now()
	_, err := exec.Execute(context.Background(), httpIntent("https://example.com", "GET"))
	if err == nil {
		t.Fatal("expected timeout error")
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("timeout not enforced, took %v", elapsed)
	}
}
