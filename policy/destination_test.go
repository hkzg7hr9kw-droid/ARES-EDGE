package policy

import (
	"net"
	"testing"

	edgev1 "ares/proto/ares/edge/v1"
)

func TestDestinationIPAllowedScopeDriven(t *testing.T) {
	lab := &edgev1.SignedScope{ScopeId: "s", AuthorizedTargets: []string{"example.com", "192.168.50.10", "127.0.0.1", "169.254.169.254", "fe80::1"}, AllowedPorts: []uint32{80, 443}}
	cases := []struct {
		ip   string
		want bool
	}{
		{"93.184.216.34", true},
		{"192.168.50.10", true},  // explicitly signed private lab target
		{"192.168.50.11", false}, // private, not explicitly signed
		{"10.0.0.5", false},
		{"127.0.0.1", true}, // explicitly signed loopback lab target
		{"127.0.0.2", false},
		{"169.254.169.254", false}, // metadata: never, even if listed
		{"fe80::1", false},         // link-local: never, even if listed
		{"::1", false},
		{"fd00::1", false},
		{"224.0.0.1", false},
		{"0.0.0.0", false},
		{"0.1.2.3", false},
		{"::", false},
	}
	for _, tc := range cases {
		if got := DestinationIPAllowed(net.ParseIP(tc.ip), lab); got != tc.want {
			t.Errorf("DestinationIPAllowed(%s) = %v, want %v", tc.ip, got, tc.want)
		}
	}
	if DestinationIPAllowed(nil, lab) {
		t.Error("nil IP must be denied")
	}
	// Exclusions win over an explicit private target.
	lab.ExcludedTargets = []string{"192.168.50.10"}
	if DestinationIPAllowed(net.ParseIP("192.168.50.10"), lab) {
		t.Error("excluded private target must be denied")
	}
}

func TestValidateHTTPDestination(t *testing.T) {
	sc := &edgev1.SignedScope{ScopeId: "s", AuthorizedTargets: []string{"example.com", "192.168.50.10"}, AllowedPorts: []uint32{80, 443}}
	cases := []struct {
		url     string
		wantErr bool
	}{
		{"https://example.com/x", false},
		{"http://example.com:2375/x", true}, // prohibited port
		{"https://user:pass@example.com/x", true},
		{"http://192.168.50.10/x", false}, // explicit private lab target
		{"http://192.168.50.11/x", true},
		{"http://169.254.169.254/latest/meta-data/", true},
		{"http://[::1]/x", true},
		{"ftp://example.com/x", true},
	}
	for _, tc := range cases {
		if err := ValidateHTTPDestination(tc.url, sc); (err != nil) != tc.wantErr {
			t.Errorf("ValidateHTTPDestination(%q) err=%v wantErr=%v", tc.url, err, tc.wantErr)
		}
	}
}

// TestSpecialUseRangesDeniedByDefault covers every IANA special-purpose
// block in the destination policy table: none may be reached via an
// authorized hostname, and never-allowed ranges stay denied even when
// explicitly listed in the signed scope.
func TestSpecialUseRangesDeniedByDefault(t *testing.T) {
	never := []string{
		"0.1.2.3", "100.64.0.1", "100.127.255.254", "169.254.169.254",
		"192.0.0.1", "192.0.0.9", "192.0.0.10", "192.0.2.10",
		"192.31.196.1", "192.52.193.1", "192.88.99.1", "192.175.48.1",
		"198.18.0.1", "198.51.100.7", "203.0.113.5", "224.0.0.1",
		"240.0.0.1", "255.255.255.255",
		"::", "64:ff9b::a9fe:a9fe", "64:ff9b::7f00:1", "64:ff9b:1::1",
		"100::1", "2001::1", "2001:2::1", "2001:db8::1", "2001:20::1",
		"2002:a9fe:a9fe::1", "3fff::1", "5f00::1", "fec0::1",
		"fe80::1", "ff02::1",
	}
	for _, s := range never {
		ip := net.ParseIP(s)
		if ip == nil {
			t.Fatalf("bad test IP %q", s)
		}
		if !ForbiddenDestinationIP(ip) {
			t.Errorf("ForbiddenDestinationIP(%s) = false, want true", s)
		}
		// Denied via hostname scope and even when explicitly listed.
		viaName := &edgev1.SignedScope{ScopeId: "s", AuthorizedTargets: []string{"example.com"}, AllowedPorts: []uint32{80, 443}}
		if DestinationIPAllowed(ip, viaName) {
			t.Errorf("DestinationIPAllowed(%s, hostname scope) = true, want false", s)
		}
		listed := &edgev1.SignedScope{ScopeId: "s", AuthorizedTargets: []string{s}, AllowedPorts: []uint32{80, 443}}
		if DestinationIPAllowed(ip, listed) {
			t.Errorf("DestinationIPAllowed(%s, explicitly listed) = true, want false (never-allowed)", s)
		}
		if err := ValidateResolvedDestination([]net.IP{ip}, viaName); err == nil {
			t.Errorf("ValidateResolvedDestination(%s) must fail", s)
		}
	}
	// Explicit-only ranges: allowed only as exact signed targets, including
	// IPv4-mapped forms matching the signed IPv4 target and vice versa.
	explicit := []string{"10.0.0.5", "172.16.0.5", "192.168.50.10", "127.0.0.1", "fd00::1", "::1"}
	for _, s := range explicit {
		ip := net.ParseIP(s)
		viaName := &edgev1.SignedScope{ScopeId: "s", AuthorizedTargets: []string{"example.com"}, AllowedPorts: []uint32{80, 443}}
		if DestinationIPAllowed(ip, viaName) {
			t.Errorf("DestinationIPAllowed(%s, hostname scope) = true, want false", s)
		}
		listed := &edgev1.SignedScope{ScopeId: "s", AuthorizedTargets: []string{s}, AllowedPorts: []uint32{80, 443}}
		if !DestinationIPAllowed(ip, listed) {
			t.Errorf("DestinationIPAllowed(%s, explicitly listed) = false, want true", s)
		}
	}
	mapped := &edgev1.SignedScope{ScopeId: "s", AuthorizedTargets: []string{"192.168.50.10"}, AllowedPorts: []uint32{80}}
	if !DestinationIPAllowed(net.ParseIP("::ffff:192.168.50.10"), mapped) {
		t.Error("IPv4-mapped form of explicitly signed private target must be allowed")
	}
	mapped.ExcludedTargets = []string{"::ffff:192.168.50.10"}
	if DestinationIPAllowed(net.ParseIP("192.168.50.10"), mapped) {
		t.Error("exclusion in IPv4-mapped form must deny the IPv4 target")
	}
	// Genuinely public addresses remain allowed.
	for _, s := range []string{"93.184.216.34", "8.8.8.8", "2606:4700:4700::1111", "100.63.255.255", "100.128.0.1"} {
		if ForbiddenDestinationIP(net.ParseIP(s)) {
			t.Errorf("ForbiddenDestinationIP(%s) = true, want false (public)", s)
		}
	}
}
