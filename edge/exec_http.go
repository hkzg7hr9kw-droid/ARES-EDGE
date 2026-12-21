package edge

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"google.golang.org/protobuf/proto"

	"ares/policy"
	edgev1 "ares/proto/ares/edge/v1"
)

// HTTPExecutor executes CAP_RECON_HTTP with scope-driven destination
// enforcement at the edge (issue #16): scheme/host/port must match the
// signed scope, userinfo is rejected, hostname authorization does not
// authorize private/special resolved IPs (only an explicitly signed
// private IP target is permitted), every redirect hop is revalidated,
// sensitive headers are stripped on cross-origin redirects, and dialing is
// pinned to validated IPs so DNS cannot rebind between check and connect.
type HTTPExecutor struct {
	// Test-only injection seams, unexported so production callers cannot
	// inject an arbitrary transport/resolver/dialer bypassing destination
	// enforcement (F4). Production construction is &HTTPExecutor{} with
	// internal transport construction. API change: these fields were
	// previously exported (RoundTripper/Resolve/Dial); the only in-repo
	// production caller constructs the zero value.
	roundTripper    http.RoundTripper
	resolveOverride func(ctx context.Context, host string) ([]net.IP, error)
	dialOverride    func(ctx context.Context, network, addr string) (net.Conn, error)
	// Timeout bounds one request (<= 0 → 5s).
	Timeout time.Duration
	// MaxRedirects caps redirect following (<= 0 → 3).
	MaxRedirects int
	// MaxBodyBytes caps the body read (<= 0 → 64KiB).
	MaxBodyBytes int64
}

var httpMethods = map[string]bool{"GET": true, "HEAD": true}

func (e *HTTPExecutor) resolve(ctx context.Context, host string) ([]net.IP, error) {
	if e.resolveOverride != nil {
		return e.resolveOverride(ctx, host)
	}
	if ip := net.ParseIP(host); ip != nil {
		return []net.IP{ip}, nil
	}
	addrs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, err
	}
	ips := make([]net.IP, 0, len(addrs))
	for _, a := range addrs {
		ips = append(ips, a.IP)
	}
	return ips, nil
}

// validateDestination checks one URL (initial or redirect hop) against the
// signed scope, including resolved-IP destination rules.
func (e *HTTPExecutor) validateDestination(ctx context.Context, rawURL string, sc *edgev1.SignedScope) error {
	if err := policy.ValidateHTTPDestination(rawURL, sc); err != nil {
		return err
	}
	parsed, _ := url.Parse(rawURL)
	host := parsed.Hostname()
	if ip := net.ParseIP(host); ip != nil {
		return nil // literal already checked by ValidateHTTPDestination
	}
	if e.roundTripper != nil && e.resolveOverride == nil {
		return nil // test transport: no real dialing occurs
	}
	ips, err := e.resolve(ctx, host)
	if err != nil {
		return fmt.Errorf("edge: DNS resolution failed for %q: %w", host, err)
	}
	return policy.ValidateResolvedDestination(ips, sc)
}

// dialPinned resolves, validates, and dials a validated IP directly.
func (e *HTTPExecutor) dialPinned(sc *edgev1.SignedScope) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, fmt.Errorf("edge: undialable address %q: %w", addr, err)
		}
		dial := e.dialOverride
		if dial == nil {
			var nd net.Dialer
			dial = nd.DialContext
		}
		if ip := net.ParseIP(host); ip != nil {
			if !policy.DestinationIPAllowed(ip, sc) {
				return nil, fmt.Errorf("edge: refusing to dial %q: not an authorized destination for this scope", addr)
			}
			return dial(ctx, network, addr)
		}
		ips, err := e.resolve(ctx, host)
		if err != nil {
			return nil, fmt.Errorf("edge: DNS resolution failed for %q: %w", host, err)
		}
		if err := policy.ValidateResolvedDestination(ips, sc); err != nil {
			return nil, err
		}
		var lastErr error
		for _, ip := range ips {
			conn, err := dial(ctx, network, net.JoinHostPort(ip.String(), port))
			if err == nil {
				return conn, nil
			}
			lastErr = err
		}
		return nil, lastErr
	}
}

// Execute runs the HTTP recon request and returns a bounded summary.
func (e *HTTPExecutor) Execute(ctx context.Context, intent *edgev1.Intent) (string, error) {
	// F5 (symmetry with broker): snapshot before validation/resolution so
	// caller mutation cannot change the validated/executed operation.
	if intent != nil {
		intent = proto.Clone(intent).(*edgev1.Intent)
	}
	req := intent.GetHttp()
	if req == nil {
		return "", errNoRequest
	}
	sc := intent.GetScope()
	if sc == nil {
		return "", fmt.Errorf("edge: intent carries no signed scope; destination cannot be authorized")
	}
	method := strings.ToUpper(strings.TrimSpace(req.GetMethod()))
	if method == "" {
		method = "GET"
	}
	if !httpMethods[method] {
		return "", fmt.Errorf("edge: unsupported HTTP method %q (GET/HEAD only)", req.GetMethod())
	}
	rawURL := strings.TrimSpace(req.GetUrl())
	if err := e.validateDestination(ctx, rawURL, sc); err != nil {
		return "", err
	}

	timeout := e.Timeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	maxRedirects := e.MaxRedirects
	if maxRedirects <= 0 {
		maxRedirects = 3
	}
	maxBody := e.MaxBodyBytes
	if maxBody <= 0 {
		maxBody = 64 * 1024
	}

	request, err := http.NewRequestWithContext(ctx, method, rawURL, nil)
	if err != nil {
		return "", fmt.Errorf("edge: build request: %w", err)
	}
	headerKeys := make([]string, 0, len(req.GetHeaders()))
	for k := range req.GetHeaders() {
		headerKeys = append(headerKeys, k)
	}
	sort.Strings(headerKeys)
	for i, key := range headerKeys {
		if i >= 16 {
			break
		}
		switch http.CanonicalHeaderKey(key) {
		case "Host", "Content-Length", "Transfer-Encoding", "Connection":
			return "", fmt.Errorf("edge: header %q is not permitted", key)
		}
		request.Header.Set(key, req.GetHeaders()[key])
	}

	transport := e.roundTripper
	if transport == nil {
		transport = &http.Transport{
			Proxy:                 nil, // never honor proxy env vars (F4)
			DialContext:           e.dialPinned(sc),
			MaxIdleConns:          4,
			IdleConnTimeout:       10 * time.Second,
			ResponseHeaderTimeout: timeout,
			DisableKeepAlives:     true,
		}
	}
	client := &http.Client{
		Transport: transport,
		CheckRedirect: func(next *http.Request, via []*http.Request) error {
			if len(via) > maxRedirects {
				return fmt.Errorf("edge: exceeded %d redirects", maxRedirects)
			}
			if err := policy.CheckRedirectHop(next, via[len(via)-1]); err != nil {
				return err
			}
			// Revalidate scheme/host/port/userinfo and resolved IPs for
			// every hop; a redirect cannot escape the signed scope.
			return e.validateDestination(next.Context(), next.URL.String(), sc)
		},
	}
	requestCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	response, err := client.Do(request.WithContext(requestCtx))
	if err != nil {
		return "", fmt.Errorf("edge: http request: %w", err)
	}
	defer response.Body.Close()

	body, readErr := io.ReadAll(io.LimitReader(response.Body, maxBody))
	truncated := readErr == nil && int64(len(body)) == maxBody
	summary := fmt.Sprintf("http method=%s url=%s status=%d bytes=%d truncated=%t",
		method, response.Request.URL.String(), response.StatusCode, len(body), truncated)
	return summary, nil
}
