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
