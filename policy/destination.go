package policy

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"

	edgev1 "ares/proto/ares/edge/v1"
)

// ErrDestinationDenied reports a refused outbound destination.
var ErrDestinationDenied = errors.New("policy: destination denied")

// ForbiddenDestinationIP reports whether ip belongs to a class outbound
// recon traffic must never reach indirectly: loopback, private, link-local
// (including 169.254.169.254), multicast, or unspecified. The 0.0.0.0/8
// "this host" range and IPv4-mapped forms are covered via normalization.
func ForbiddenDestinationIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	if v4 := ip.To4(); v4 != nil {
		ip = v4
		if ip[0] == 0 {
			return true // 0.0.0.0/8
		}
	}
	return ip.IsLoopback() ||
		ip.IsPrivate() ||
		ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() ||
		ip.IsMulticast() ||
		ip.IsUnspecified()
}

// ExplicitIPTargetAuthorized reports whether ip itself is an exact-match
// authorized target in the signed scope (exclusions win). Hostname
// authorization never implies this: a name resolving to a private address
// is not an explicitly authorized private target.
func ExplicitIPTargetAuthorized(ip net.IP, sc *edgev1.SignedScope) bool {
	if ip == nil || sc == nil {
		return false
	}
	return targetAuthorized(ip.String(), sc)
}

// DestinationIPAllowed is the scope-driven destination rule: public
// addresses are allowed; private/loopback addresses only when that exact
// IP is an explicitly signed target (deliberate lab scope). Link-local
// (incl. cloud metadata), multicast, unspecified, and 0.0.0.0/8 are never
// allowed, even if listed.
func DestinationIPAllowed(ip net.IP, sc *edgev1.SignedScope) bool {
	if ip == nil {
		return false
	}
	if !ForbiddenDestinationIP(ip) {
		return true
	}
	if !(ip.IsPrivate() || ip.IsLoopback()) {
		return false
	}
	return ExplicitIPTargetAuthorized(ip, sc)
}

// ValidateResolvedDestination denies unless every resolved address is
// allowed for the scope. Empty resolution fails closed.
func ValidateResolvedDestination(ips []net.IP, sc *edgev1.SignedScope) error {
	if len(ips) == 0 {
		return fmt.Errorf("%w: DNS resolution returned no addresses (fail closed)", ErrDestinationDenied)
	}
	for _, ip := range ips {
		if !DestinationIPAllowed(ip, sc) {
			return fmt.Errorf("%w: resolved address %s is not an authorized destination for this scope", ErrDestinationDenied, ip)
		}
	}
	return nil
}

// ValidateHTTPDestination enforces scheme, userinfo, host, and port against
// the signed scope. IP-literal hosts must also satisfy DestinationIPAllowed.
// Hostname destinations still require resolved-IP validation at dial time.
func ValidateHTTPDestination(rawURL string, sc *edgev1.SignedScope) error {
	if sc == nil {
		return fmt.Errorf("%w: no signed scope bound to destination", ErrDestinationDenied)
	}
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return fmt.Errorf("%w: unparseable URL %q: %v", ErrDestinationDenied, rawURL, err)
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return fmt.Errorf("%w: scheme %q not in {http, https}", ErrDestinationDenied, parsed.Scheme)
	}
	if parsed.User != nil {
		return fmt.Errorf("%w: userinfo is not permitted in the target URL", ErrDestinationDenied)
	}
	host := parsed.Hostname()
	if host == "" {
		return fmt.Errorf("%w: URL %q has no host", ErrDestinationDenied, rawURL)
	}
	if strings.Contains(host, "%") {
		return fmt.Errorf("%w: IPv6 zone identifiers are not permitted in the target host", ErrDestinationDenied)
	}
	port := parsed.Port()
	if port == "" {
		if parsed.Scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}
	portNum, convErr := strconv.ParseUint(port, 10, 32)
	if convErr != nil || portNum == 0 || portNum > 65535 {
		return fmt.Errorf("%w: invalid port %q", ErrDestinationDenied, port)
	}
	if !portAllowed(uint32(portNum), sc.GetAllowedPorts()) {
		return fmt.Errorf("%w: port %d not in signed scope allowed_ports", ErrDestinationDenied, portNum)
	}
	if !targetAuthorized(host, sc) {
		return fmt.Errorf("%w: HTTP host %q out of scope or excluded", ErrDestinationDenied, host)
	}
	if ip := net.ParseIP(host); ip != nil && !DestinationIPAllowed(ip, sc) {
		return fmt.Errorf("%w: HTTP host %q is not an authorized destination for this scope", ErrDestinationDenied, host)
	}
	return nil
}
