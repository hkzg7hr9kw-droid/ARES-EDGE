package policy

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"

	edgev1 "ares/proto/ares/edge/v1"
)

// ErrDestinationDenied reports a refused outbound destination.
var ErrDestinationDenied = errors.New("policy: destination denied")

// Destination classification policy (F1).
//
// Source of truth: IANA IPv4 Special-Purpose Address Registry
// (https://www.iana.org/assignments/iana-ipv4-special-registry/iana-ipv4-special-registry.xhtml)
// and IANA IPv6 Special-Purpose Address Registry
// (https://www.iana.org/assignments/iana-ipv6-special-registry/iana-ipv6-special-registry.xhtml),
// accessed 2026-12-20. Those registries
// distinguish Destination, Forwardable, and Globally Reachable properties;
// not every special-purpose block is non-routable (for example
// 192.0.0.9/32 and 192.0.0.10/32 are globally reachable exceptions inside
// 192.0.0.0/24, and the NAT64 well-known prefix 64:ff9b::/96 is globally
// reachable). ARES intentionally applies a conservative deny-all policy to
// the special-purpose blocks below regardless: outbound recon may reach a
// globally routable public address, or an explicitly signed exact
// private/loopback lab address, and nothing else. That is a security
// policy choice, not a claim that every listed block is technically
// non-routable. Translation/transition prefixes (NAT64, 6to4, Teredo) are
// denied outright rather than decoding embedded IPv4, so an embedded
// forbidden destination can never be reached through translation semantics.
// IsGlobalUnicast is deliberately not used as the policy: it reports true
// for CGNAT, documentation, benchmarking, NAT64, and RFC1918/ULA space.

// explicitOnlyPrefixes may be reached only when that exact IP is an
// explicitly signed target (deliberate private lab scope).
var explicitOnlyPrefixes = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"),     // RFC1918 private
	netip.MustParsePrefix("172.16.0.0/12"),  // RFC1918 private
	netip.MustParsePrefix("192.168.0.0/16"), // RFC1918 private
	netip.MustParsePrefix("127.0.0.0/8"),    // loopback
	netip.MustParsePrefix("fc00::/7"),       // unique-local
	netip.MustParsePrefix("::1/128"),        // loopback
}

// neverAllowedPrefixes are denied even when explicitly listed in a scope.
var neverAllowedPrefixes = []netip.Prefix{
	// IPv4 special-purpose (IANA registry).
	netip.MustParsePrefix("0.0.0.0/8"),       // "this host on this network"
	netip.MustParsePrefix("100.64.0.0/10"),   // CGNAT shared address space
	netip.MustParsePrefix("169.254.0.0/16"),  // link-local incl. cloud metadata
	netip.MustParsePrefix("192.0.0.0/24"),    // IETF protocol assignments (conservative: incl. .9/.10 exceptions)
	netip.MustParsePrefix("192.0.2.0/24"),    // TEST-NET-1 documentation
	netip.MustParsePrefix("192.31.196.0/24"), // AS112-v4
	netip.MustParsePrefix("192.52.193.0/24"), // AMT
	netip.MustParsePrefix("192.88.99.0/24"),  // deprecated 6to4 relay anycast
	netip.MustParsePrefix("192.175.48.0/24"), // direct delegation AS112
	netip.MustParsePrefix("198.18.0.0/15"),   // benchmarking
	netip.MustParsePrefix("198.51.100.0/24"), // TEST-NET-2 documentation
	netip.MustParsePrefix("203.0.113.0/24"),  // TEST-NET-3 documentation
	netip.MustParsePrefix("224.0.0.0/4"),     // multicast
	netip.MustParsePrefix("240.0.0.0/4"),     // reserved (incl. 255.255.255.255)
	// IPv6 special-purpose (IANA registry).
	netip.MustParsePrefix("::/128"),         // unspecified
	netip.MustParsePrefix("64:ff9b::/96"),   // NAT64 well-known (embedded IPv4)
	netip.MustParsePrefix("64:ff9b:1::/48"), // NAT64 local-use
	netip.MustParsePrefix("100::/64"),       // discard-only
	netip.MustParsePrefix("2001::/23"),      // IETF protocol assignments (Teredo, benchmarking, ORCHID, AMT, AS112, ...)
	netip.MustParsePrefix("2001:db8::/32"),  // documentation
	netip.MustParsePrefix("2002::/16"),      // 6to4 (embedded IPv4)
	netip.MustParsePrefix("3fff::/20"),      // documentation
	netip.MustParsePrefix("5f00::/16"),      // SRv6 SIDs
	netip.MustParsePrefix("fec0::/10"),      // site-local (deprecated)
	netip.MustParsePrefix("fe80::/10"),      // link-local
	netip.MustParsePrefix("ff00::/8"),       // multicast
}

// normalizeIP canonicalizes ip for classification and exact-match
// comparison: IPv4-mapped IPv6 forms unmap to IPv4. Returns false for
// nil/invalid addresses (fail closed).
func normalizeIP(ip net.IP) (netip.Addr, bool) {
	if ip == nil {
		return netip.Addr{}, false
	}
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return netip.Addr{}, false
	}
	return addr.Unmap(), true
}

func inPrefixes(addr netip.Addr, prefixes []netip.Prefix) bool {
	for _, p := range prefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// ForbiddenDestinationIP reports whether ip is not a globally routable
// public destination under the policy above: private/loopback (explicit
// signed target only) and every never-allowed special-use range.
func ForbiddenDestinationIP(ip net.IP) bool {
	addr, ok := normalizeIP(ip)
	if !ok {
		return true
	}
	return inPrefixes(addr, explicitOnlyPrefixes) || inPrefixes(addr, neverAllowedPrefixes)
}

// ExplicitIPTargetAuthorized reports whether ip itself is an exact-match
// authorized target in the signed scope (exclusions win, compared after
// IP normalization so alternate forms cannot evade an exclusion).
// Hostname authorization never implies this: a name resolving to a private
// address is not an explicitly authorized private target.
func ExplicitIPTargetAuthorized(ip net.IP, sc *edgev1.SignedScope) bool {
	addr, ok := normalizeIP(ip)
	if !ok || sc == nil {
		return false
	}
	return targetAuthorized(addr.String(), sc)
}

// DestinationIPAllowed is the scope-driven destination rule: public
// addresses are allowed; private/loopback addresses only when that exact
// IP is an explicitly signed target (deliberate lab scope). Every other
// special-use range is never allowed, even if listed.
func DestinationIPAllowed(ip net.IP, sc *edgev1.SignedScope) bool {
	addr, ok := normalizeIP(ip)
	if !ok {
		return false
	}
	if inPrefixes(addr, neverAllowedPrefixes) {
		return false
	}
	if inPrefixes(addr, explicitOnlyPrefixes) {
		return ExplicitIPTargetAuthorized(ip, sc)
	}
	return true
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
