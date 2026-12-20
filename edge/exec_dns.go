package edge

import (
	"context"
	"fmt"
	"net"
	"strings"
	"time"

	"ares/policy"
	edgev1 "ares/proto/ares/edge/v1"
)

// LookupFunc resolves one DNS record type; injected so tests are
// deterministic and no real network is touched unless configured.
type LookupFunc func(ctx context.Context, hostname, recordType string) ([]string, error)

// DNSExecutor executes CAP_RECON_DNS. Bounded: at most MaxAnswers answers
// in the summary, per-request Timeout, and strict hostname/type validation.
//
// Destination policy decision (issue #16): DNS answers — including private
// addresses — are reported as data. This executor never connects to an
// answer, so reporting a private answer creates no SSRF path; suppressing
// it would only hide rebinding evidence from the operator. Connection
// executors (HTTP/portscan) enforce destination rules on resolved IPs.
type DNSExecutor struct {
	// lookup overrides resolution (tests only, unexported); nil uses the
	// system resolver.
	lookup LookupFunc
	// Timeout bounds one lookup (<= 0 → 5s).
	Timeout time.Duration
	// MaxAnswers caps the returned answer list (<= 0 → 32).
	MaxAnswers int
}

var dnsRecordTypes = map[string]bool{"A": true, "AAAA": true, "CNAME": true, "TXT": true, "MX": true, "NS": true}

// Execute runs the DNS recon request and returns a bounded summary.
func (e *DNSExecutor) Execute(ctx context.Context, intent *edgev1.Intent) (string, error) {
	req := intent.GetDns()
	if req == nil {
		return "", errNoRequest
	}
	hostname := strings.TrimSpace(req.GetHostname())
	if err := validateHostname(hostname); err != nil {
		return "", err
	}
	sc := intent.GetScope()
	if sc == nil {
		return "", fmt.Errorf("edge: intent carries no signed scope; destination cannot be authorized")
	}
	if !policy.TargetAuthorized(hostname, sc) {
		return "", fmt.Errorf("edge: DNS target %q out of scope or excluded", hostname)
	}
	recordType := strings.ToUpper(strings.TrimSpace(req.GetRecordType()))
	if recordType == "" {
		recordType = "A"
	}
	if !dnsRecordTypes[recordType] {
		return "", fmt.Errorf("edge: unsupported DNS record type %q", req.GetRecordType())
	}

	lookup := e.lookup
	if lookup == nil {
		lookup = systemLookup
	}
	timeout := e.Timeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	lookupCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	answers, err := lookup(lookupCtx, hostname, recordType)
	if err != nil {
		return "", fmt.Errorf("edge: dns lookup %s %s: %w", hostname, recordType, err)
	}
	maxAnswers := e.MaxAnswers
	if maxAnswers <= 0 {
		maxAnswers = 32
	}
	truncated := false
	if len(answers) > maxAnswers {
		answers = answers[:maxAnswers]
		truncated = true
	}
	summary := fmt.Sprintf("dns hostname=%s type=%s answers=[%s]", hostname, recordType, strings.Join(answers, "; "))
	if truncated {
		summary += fmt.Sprintf(" ...(capped at %d answers)", maxAnswers)
	}
	return summary, nil
}

// systemLookup resolves via the OS resolver with per-type semantics.
func systemLookup(ctx context.Context, hostname, recordType string) ([]string, error) {
	resolver := net.DefaultResolver
	switch recordType {
	case "A", "AAAA":
		addrs, err := resolver.LookupHost(ctx, hostname)
		if err != nil {
			return nil, err
		}
		wantV4 := recordType == "A"
		filtered := []string{}
		for _, addr := range addrs {
			ip := net.ParseIP(addr)
			if ip == nil {
				continue
			}
			if (ip.To4() != nil) == wantV4 {
				filtered = append(filtered, addr)
			}
		}
		return filtered, nil
	case "CNAME":
		cname, err := resolver.LookupCNAME(ctx, hostname)
		if err != nil {
			return nil, err
		}
		return []string{cname}, nil
	case "TXT":
		return resolver.LookupTXT(ctx, hostname)
	case "MX":
		records, err := resolver.LookupMX(ctx, hostname)
		if err != nil {
			return nil, err
		}
		out := make([]string, 0, len(records))
		for _, mx := range records {
			out = append(out, fmt.Sprintf("%d %s", mx.Pref, mx.Host))
		}
		return out, nil
	case "NS":
		servers, err := resolver.LookupNS(ctx, hostname)
		if err != nil {
			return nil, err
		}
		out := make([]string, 0, len(servers))
		for _, ns := range servers {
			out = append(out, ns.Host)
		}
		return out, nil
	default:
		return nil, fmt.Errorf("edge: unsupported DNS record type %q", recordType)
	}
}
