package broker

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"syscall"
	"time"

	"ares/policy"
	edgev1 "ares/proto/ares/edge/v1"
)

// maxRedirectHops bounds redirect following; every hop is re-validated.
const maxRedirectHops = 10

// maxResponseBodyBytes caps how much of any response body may be read, so an
// authorized target cannot exhaust memory before the lease watchdog fires.
const maxResponseBodyBytes = int64(1) << 20

// sensitiveRedirectHeaders are stripped from a redirect request when the hop
// changes host: the scope authorizes each target, but it never authorizes
// replaying the intent's credentials at a different one.
var sensitiveRedirectHeaders = []string{"Authorization", "Cookie", "Proxy-Authorization"}

// ErrEgressDenied reports a refused outbound HTTP target or hop.
var ErrEgressDenied = errors.New("broker: HTTP egress denied")

type scopeContextKey struct{}

// ValidateHTTPTarget enforces the strict CAP_RECON_HTTP target policy
// (Fix F) against a signed scope, before any outbound connection:
//
//   - scheme is http or https only;
//   - no userinfo (user:pass@host) is permitted;
//   - the port, explicit or the scheme default (80/443), must be listed in
//     the scope's allowed_ports;
//   - the host must be explicitly authorized by the scope, exclusions win.
//
// Host/IP-level SSRF checks (resolution, loopback/private/link-local/
// multicast/unspecified/metadata rejection) are enforced by
// validateResolvedIPs and the dial control hook at connection time.
func ValidateHTTPTarget(rawURL string, sc *edgev1.SignedScope) error {
	if err := policy.ValidateHTTPDestination(rawURL, sc); err != nil {
		return fmt.Errorf("%w: %v", ErrEgressDenied, err)
	}
	return nil
}

// forbiddenIP reports whether ip belongs to a class that outbound recon
// traffic must never reach: loopback, RFC1918/ULA private space, IPv6
// link-local, link-local (including the 169.254.169.254 metadata address),
// multicast, or the unspecified address.
func forbiddenIP(ip net.IP) bool {
	return policy.ForbiddenDestinationIP(ip)
}

// validateResolvedIPs denies unless every resolved address is an
// authorized destination for the scope (explicit private lab IPs allowed;
// hostname-resolved private addresses are not).
func validateResolvedIPs(ips []net.IP, sc *edgev1.SignedScope) error {
	if err := policy.ValidateResolvedDestination(ips, sc); err != nil {
		return fmt.Errorf("%w: %v", ErrEgressDenied, err)
	}
	return nil
}

// HTTPExecutor executes admitted CAP_RECON_HTTP intents. The default client
// resolves DNS up front and re-validates, rejects forbidden IPs again at
// connect time via the dialer control hook (closing the DNS-rebinding
// window), and re-validates every redirect hop against the signed scope.
// All fields are internal; tests inject resolve/dial/client.
type HTTPExecutor struct {
	Broker  *Broker
	Timeout time.Duration

	resolve func(ctx context.Context, host string) ([]net.IP, error)
	dial    func(ctx context.Context, network, addr string) (net.Conn, error)
	client  *http.Client
	// injectedClient, when true, honors e.client exactly (tests only).
	injectedClient bool
}

// NewHTTPExecutor builds an executor on top of b with per-request timeout.
func NewHTTPExecutor(b *Broker, timeout time.Duration) *HTTPExecutor {
	e := &HTTPExecutor{Broker: b, Timeout: timeout}
	e.resolve = func(ctx context.Context, host string) ([]net.IP, error) {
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
	dialer := &net.Dialer{
		Timeout: timeout,
		Control: func(network, address string, _ syscall.RawConn) error {
			return e.controlConn(network, address)
		},
	}
	e.dial = dialer.DialContext
	e.client = &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			DialContext:         e.dial,
			DisableKeepAlives:   true,
			MaxIdleConnsPerHost: -1,
		},
		CheckRedirect: e.redirectPolicy,
	}
	return e
}

// controlConn is the connect-time SSRF gate: it runs after DNS resolution on
// the exact address being dialed, so a rebinding swap between validation and
// dial is still rejected.
func (e *HTTPExecutor) controlConn(network, address string) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return fmt.Errorf("%w: undialable address %q: %v", ErrEgressDenied, address, err)
	}
	ip := net.ParseIP(host)
	if forbiddenIP(ip) {
		return fmt.Errorf("%w: refusing to dial %q: forbidden IP class", ErrEgressDenied, address)
	}
	return nil
}

// controlConnForScope is controlConn with the scope-driven exception for
// explicitly signed private lab targets.
func (e *HTTPExecutor) controlConnForScope(sc *edgev1.SignedScope) func(network, address string, _ syscall.RawConn) error {
	return func(network, address string, _ syscall.RawConn) error {
		host, _, err := net.SplitHostPort(address)
		if err != nil {
			return fmt.Errorf("%w: undialable address %q: %v", ErrEgressDenied, address, err)
		}
		if !policy.DestinationIPAllowed(net.ParseIP(host), sc) {
			return fmt.Errorf("%w: refusing to dial %q: not an authorized destination for this scope", ErrEgressDenied, address)
		}
		return nil
	}
}

// dialPinned resolves host, validates every answer against the scope, and
// dials a validated IP directly so DNS cannot rebind between validation
// and connection. Redirect hops go through the same path.
func (e *HTTPExecutor) dialPinned(sc *edgev1.SignedScope) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, fmt.Errorf("%w: undialable address %q: %v", ErrEgressDenied, addr, err)
		}
		if ip := net.ParseIP(host); ip != nil {
			if !policy.DestinationIPAllowed(ip, sc) {
				return nil, fmt.Errorf("%w: refusing to dial %q: not an authorized destination for this scope", ErrEgressDenied, addr)
			}
			return e.dial(ctx, network, addr)
		}
		ips, err := e.resolve(ctx, host)
		if err != nil {
			return nil, fmt.Errorf("%w: DNS resolution failed for %q: %v", ErrEgressDenied, host, err)
		}
		if err := validateResolvedIPs(ips, sc); err != nil {
			return nil, err
		}
		var lastErr error
		for _, ip := range ips {
			conn, err := e.dial(ctx, network, net.JoinHostPort(ip.String(), port))
			if err == nil {
				return conn, nil
			}
			lastErr = err
		}
		return nil, lastErr
	}
}

// redirectPolicy re-validates every redirect hop (Fix F): the new target
// must again satisfy scheme/port/host scope checks, the hop count is capped,
// and credential-bearing headers are stripped when the hop changes host. The
// signed scope travels on the request context.
func (e *HTTPExecutor) redirectPolicy(req *http.Request, via []*http.Request) error {
	if len(via) >= maxRedirectHops {
		return fmt.Errorf("%w: more than %d redirect hops", ErrEgressDenied, maxRedirectHops)
	}
	sc, ok := req.Context().Value(scopeContextKey{}).(*edgev1.SignedScope)
	if !ok || sc == nil {
		return fmt.Errorf("%w: no signed scope bound to redirect target", ErrEgressDenied)
	}
	if req.URL.Host != via[len(via)-1].URL.Host {
		for _, h := range sensitiveRedirectHeaders {
			req.Header.Del(h)
		}
	}
	return ValidateHTTPTarget(req.URL.String(), sc)
}

// Execute performs the outbound HTTP request for an admitted CAP_RECON_HTTP
// intent under a live lease. Order is fail-closed: authorization gate, lease
// single-use consumption, strict target validation, DNS pre-resolution with
// forbidden-class rejection, then the guarded request itself.
func (e *HTTPExecutor) Execute(ctx context.Context, intent *edgev1.Intent, lease *Lease) (*http.Response, error) {
	req := intent.GetHttp()
	if intent == nil || intent.GetCapability() != edgev1.Capability_CAP_RECON_HTTP || req == nil {
		return nil, fmt.Errorf("%w: intent is not a CAP_RECON_HTTP request", ErrEgressDenied)
	}
	method := strings.ToUpper(strings.TrimSpace(req.GetMethod()))
	if method == "" {
		method = "GET"
	}
	if method != "GET" && method != "HEAD" {
		return nil, fmt.Errorf("%w: HTTP method %q not in {GET, HEAD}", ErrEgressDenied, req.GetMethod())
	}
	if err := e.Broker.AuthorizeExecution(lease, intent); err != nil {
		return nil, fmt.Errorf("%s: %v", reasonDenyLeaseInvalid, err)
	}
	if !lease.Consume() {
		return nil, fmt.Errorf("%s: %w: lease could not be consumed exactly once", reasonDenyLeaseInvalid, ErrLeaseInvalid)
	}
	sc := intent.GetScope()
	if err := ValidateHTTPTarget(req.GetUrl(), sc); err != nil {
		return nil, err
	}
	ips, err := e.resolve(ctx, mustHost(req.GetUrl()))
	if err != nil {
		return nil, fmt.Errorf("%w: DNS resolution failed for %q: %v", ErrEgressDenied, mustHost(req.GetUrl()), err)
	}
	if err := validateResolvedIPs(ips, sc); err != nil {
		return nil, err
	}

	outReq, err := http.NewRequestWithContext(ctx, method, req.GetUrl(), bytes.NewReader(req.GetBody()))
	if err != nil {
		return nil, fmt.Errorf("%w: invalid HTTP request: %v", ErrEgressDenied, err)
	}
	// Bind the signed scope to the request context: net/http carries the
	// initial request's context across every redirect hop, so the redirect
	// policy re-validates each hop against the same scope.
	outReq = outReq.WithContext(context.WithValue(outReq.Context(), scopeContextKey{}, sc))
	headerKeys := make([]string, 0, len(req.GetHeaders()))
	for k := range req.GetHeaders() {
		headerKeys = append(headerKeys, k)
	}
	sort.Strings(headerKeys)
	for i, k := range headerKeys {
		if i >= 16 {
			break
		}
		switch http.CanonicalHeaderKey(k) {
		case "Host", "Content-Length", "Transfer-Encoding", "Connection":
			return nil, fmt.Errorf("%w: header %q is not permitted", ErrEgressDenied, k)
		}
		outReq.Header.Set(k, req.GetHeaders()[k])
	}
	// Per-execution client: dialing is pinned to scope-validated IPs (no
	// rebinding gap, redirect hops included), while tests may still inject
	// resolve/dial. A fully injected client is honored as-is.
	client := e.client
	if client == nil || !e.injectedClient {
		timeout := e.Timeout
		client = &http.Client{
			Timeout: timeout,
			Transport: &http.Transport{
				DialContext:         e.dialPinned(sc),
				DisableKeepAlives:   true,
				MaxIdleConnsPerHost: -1,
			},
			CheckRedirect: e.redirectPolicy,
		}
	}
	resp, err := client.Do(outReq)
	if err != nil {
		return nil, fmt.Errorf("%w: outbound request failed: %v", ErrEgressDenied, err)
	}
	// Cap the readable body at maxResponseBodyBytes so a response from an
	// authorized target cannot exhaust memory before the lease watchdog or
	// the request context ends the execution.
	resp.Body = limitBody(resp.Body)
	return resp, nil
}

// limitBody wraps rc so at most maxResponseBodyBytes can be read.
func limitBody(rc io.ReadCloser) io.ReadCloser {
	return struct {
		io.Reader
		io.Closer
	}{io.LimitReader(rc, maxResponseBodyBytes), rc}
}

// DrainAndClose reads and closes the response body so the connection is not
// leaked; callers must always invoke it. The read is capped at
// maxResponseBodyBytes.
func DrainAndClose(resp *http.Response) {
	if resp == nil || resp.Body == nil {
		return
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxResponseBodyBytes))
	_ = resp.Body.Close()
}

func mustHost(rawURL string) string {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return ""
	}
	return parsed.Hostname()
}
