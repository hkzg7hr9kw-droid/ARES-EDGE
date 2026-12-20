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
	"time"

	"google.golang.org/protobuf/proto"

	"ares/policy"
	edgev1 "ares/proto/ares/edge/v1"
)

// maxRedirectHops bounds redirect following; every hop is re-validated.
const maxRedirectHops = 10

// maxResponseBodyBytes caps how much of any response body may be read, so an
// authorized target cannot exhaust memory before the lease watchdog fires.
const maxResponseBodyBytes = int64(1) << 20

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
// Host/IP-level SSRF checks are enforced by validateResolvedIPs and the
// scope-aware pinned dialer at connection time.
func ValidateHTTPTarget(rawURL string, sc *edgev1.SignedScope) error {
	if err := policy.ValidateHTTPDestination(rawURL, sc); err != nil {
		return fmt.Errorf("%w: %v", ErrEgressDenied, err)
	}
	return nil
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

// HTTPExecutor executes admitted CAP_RECON_HTTP intents. Each execution
// builds a client whose transport dials only scope-validated IPs via the
// pinned dialer (closing the DNS-rebinding window, explicit private lab
// targets included) and re-validates every redirect hop against the signed
// scope. Test hooks are unexported; production transport construction is
// internal and cannot be injected.
type HTTPExecutor struct {
	Broker  *Broker
	Timeout time.Duration

	// ring is the trusted scope-signing keyring (R4). Verification is
	// constructed internally from it; there is no injectable verifier.
	ring    policy.KeyRing
	resolve func(ctx context.Context, host string) ([]net.IP, error)
	dial    func(ctx context.Context, network, addr string) (net.Conn, error)
}

// NewHTTPExecutor builds an executor on top of b with per-request timeout.
//
// R4 trust boundary: the constructor accepts the trusted policy.KeyRing
// directly and Ed25519 scope verification (policy.VerifyScopeSignature) is
// constructed internally. There is deliberately no injectable verifier
// function type, so a permissive implementation cannot satisfy the API and
// cryptographic verification at execution admission is unavoidable. A nil
// keyring makes Execute fail closed, and no alternate constructor creates a
// production-capable executor without verification. Broker HTTP execution
// is not wired into production dispatch paths; wiring it remains blocked on
// integration review (see PR #28 remediation report).
//
// API change (R4): NewHTTPExecutor(b, timeout, ScopeVerifier) →
// NewHTTPExecutor(b, timeout, policy.KeyRing); ScopeVerifier and
// NewPolicyScopeVerifier are removed.
func NewHTTPExecutor(b *Broker, timeout time.Duration, ring policy.KeyRing) *HTTPExecutor {
	e := &HTTPExecutor{Broker: b, Timeout: timeout, ring: ring}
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
	// Raw dialing only: destination authorization happens in dialPinned,
	// which validates the exact IP before handing it here. No blanket
	// control hook — it cannot see the scope and would reject explicitly
	// signed private lab targets (F3).
	dialer := &net.Dialer{Timeout: timeout}
	e.dial = dialer.DialContext
	return e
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
	if err := policy.CheckRedirectHop(req, via[len(via)-1]); err != nil {
		return err
	}
	return ValidateHTTPTarget(req.URL.String(), sc)
}

// Execute performs the outbound HTTP request for an admitted CAP_RECON_HTTP
// intent under a live lease. Order is fail-closed: authorization gate, lease
// single-use consumption, strict target validation, DNS pre-resolution with
// forbidden-class rejection, then the guarded request itself.
func (e *HTTPExecutor) Execute(ctx context.Context, intent *edgev1.Intent, lease *Lease) (*http.Response, error) {
	// F5: snapshot BEFORE any authorization, verification, resolution, or
	// async work; every check and the executed request use only the clone,
	// so caller mutation after entry cannot alter the executed operation.
	if intent != nil {
		intent = proto.Clone(intent).(*edgev1.Intent)
	}
	if e.ring == nil {
		return nil, fmt.Errorf("%w: scope verifier keyring unconfigured (F6/R4 guard)", ErrLeaseInvalid)
	}
	if err := policy.VerifyScopeSignature(intent.GetScope(), e.ring); err != nil {
		return nil, fmt.Errorf("%w: scope verification failed at execution admission: %v", ErrLeaseInvalid, err)
	}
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
	// Per-execution client: the real transport, dialing pinned to
	// scope-validated IPs (no rebinding gap, redirect hops included).
	// Tests may inject resolve/dial seams only, never a whole client.
	client := &http.Client{
		Timeout: e.Timeout,
		Transport: &http.Transport{
			Proxy:               nil, // never honor proxy env vars (F4)
			DialContext:         e.dialPinned(sc),
			DisableKeepAlives:   true,
			MaxIdleConnsPerHost: -1,
		},
		CheckRedirect: e.redirectPolicy,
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
