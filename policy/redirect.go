package policy

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"
)

// sensitiveRedirectHeaders are credential-bearing headers stripped whenever
// a redirect changes origin. Unexported (R3): the stripping policy is a
// security constant and must not be mutable by importing packages.
// a redirect crosses origins. The signed scope authorizes destinations; it
// never authorizes replaying credentials at a different origin. This is a
// denylist (see PR #28 limitations); origin handling is the enforcement.
var sensitiveRedirectHeaders = []string{
	"Authorization",
	"Cookie",
	"Proxy-Authorization",
	"X-Api-Key",
	"Api-Key",
	"X-Auth-Token",
	"X-Access-Token",
	"X-Session-Token",
}

// NormalizedOrigin returns scheme://host:effective-port with default ports
// made explicit and the host canonicalized, for origin comparison.
func NormalizedOrigin(u *url.URL) string {
	if u == nil {
		return ""
	}
	scheme := strings.ToLower(u.Scheme)
	host := canonicalTarget(u.Hostname())
	port := u.Port()
	if port == "" {
		if scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}
	return scheme + "://" + host + ":" + port
}

// CheckRedirectHop enforces redirect credential policy for one hop:
// https->http downgrades are rejected outright (credentials must never
// cross to plaintext, and a recon tool reports rather than silently
// follows a downgrade), and sensitive headers are stripped from next
// whenever the normalized origin changes.
func CheckRedirectHop(next, prev *http.Request) error {
	if next == nil || prev == nil || next.URL == nil || prev.URL == nil {
		return fmt.Errorf("%w: redirect hop missing URL", ErrDestinationDenied)
	}
	if strings.EqualFold(prev.URL.Scheme, "https") && strings.EqualFold(next.URL.Scheme, "http") {
		return fmt.Errorf("%w: https->http redirect downgrade rejected", ErrDestinationDenied)
	}
	if NormalizedOrigin(next.URL) != NormalizedOrigin(prev.URL) {
		for _, h := range sensitiveRedirectHeaders {
			next.Header.Del(h)
		}
	}
	return nil
}
