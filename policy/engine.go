package policy

import (
	"fmt"
	"net"
	"net/netip"
	"strings"

	edgev1 "ares/proto/ares/edge/v1"
)

// Denial granularity is carried in PolicyDecision.reason (frozen enum has
// only DECISION_ALLOW / DECISION_DENY / DECISION_DEFER); these stable reason
// prefixes keep decisions machine-auditable without schema changes.
const (
	reasonDenyScopeViolation = "deny_scope_violation"
	reasonDenyExpired        = "deny_expired"
	reasonDenyUnauthorized   = "deny_capability_unauthorized"
	reasonDenySignature      = "deny_invalid_signature"
	reasonRequireHITL        = "require_hitl"
	reasonAllow              = "allow"
)

// EvalInput is one policy evaluation: the intent (which embeds its
// SignedScope), the execution context, the current UTC time, and the
// configured capability sets.
type EvalInput struct {
	Intent              *edgev1.Intent
	ExecutionID         string
	NowUTCUnix          uint64
	AllowedCapabilities map[edgev1.Capability]bool
	RequireHITLCaps     map[edgev1.Capability]bool
}

func makeDecision(
	status edgev1.DecisionStatus,
	scope *edgev1.SignedScope,
	capability edgev1.Capability,
	intentID, executionID, prefix, detail string,
) *edgev1.PolicyDecision {
	return &edgev1.PolicyDecision{
		ScopeId:       scope.GetScopeId(),
		Capability:    capability,
		Status:        status,
		Reason:        fmt.Sprintf("%s: %s (intent_id=%q, execution_id=%q)", prefix, detail, intentID, executionID),
		PolicyVersion: scope.GetPolicyVersion(),
	}
}

// Evaluate resolves an Intent against its embedded SignedScope and the
// allowed/HITL capability sets, returning a frozen-schema PolicyDecision.
// Every failure path denies.
func Evaluate(in EvalInput, ring KeyRing) *edgev1.PolicyDecision {
	intentID := ""
	if in.Intent != nil {
		intentID = in.Intent.GetIntentId()
	}

	deny := func(prefix, detail string) *edgev1.PolicyDecision {
		scope := in.Intent.GetScope()
		return makeDecision(edgev1.DecisionStatus_DECISION_DENY, scope, in.Intent.GetCapability(), intentID, in.ExecutionID, prefix, detail)
	}

	if in.Intent == nil || strings.TrimSpace(in.Intent.GetIntentId()) == "" {
		return deny(reasonDenyScopeViolation, "missing intent_id or embedded signed scope")
	}
	scope := in.Intent.GetScope()
	if scope == nil {
		return deny(reasonDenyScopeViolation, "intent carries no embedded signed scope")
	}
	if err := VerifyScopeSignature(scope, ring); err != nil {
		return deny(reasonDenySignature, err.Error())
	}
	if scope.GetExpiresAtUnix() <= 0 || in.NowUTCUnix >= uint64(scope.GetExpiresAtUnix()) {
		return deny(reasonDenyExpired, "signed scope expired in UTC time")
	}

	capCode := in.Intent.GetCapability()
	if capCode == edgev1.Capability_CAP_UNSPECIFIED || !in.AllowedCapabilities[capCode] {
		return deny(reasonDenyUnauthorized, fmt.Sprintf("capability %s unauthorized", capCode.String()))
	}

	if reason, ok := validateTypedRequestAndScope(in.Intent, scope); !ok {
		return deny(reasonDenyScopeViolation, reason)
	}

	if in.RequireHITLCaps[capCode] {
		return makeDecision(
			edgev1.DecisionStatus_DECISION_DEFER,
			scope, capCode, intentID, in.ExecutionID,
			reasonRequireHITL,
			fmt.Sprintf("human-in-the-loop approval required for %s", capCode.String()),
		)
	}

	return makeDecision(
		edgev1.DecisionStatus_DECISION_ALLOW,
		scope, capCode, intentID, in.ExecutionID,
		reasonAllow,
		"permitted by signed scope and policy",
	)
}

// validateTypedRequestAndScope checks the strictly typed request payload
// against the signed scope: every target must be authorized and not
// excluded; portscan ports must be within allowed_ports.
func validateTypedRequestAndScope(intent *edgev1.Intent, sc *edgev1.SignedScope) (string, bool) {
	switch intent.GetCapability() {
	case edgev1.Capability_CAP_RECON_DNS:
		req := intent.GetDns()
		if req == nil {
			return "missing DNSRequest payload", false
		}
		host := strings.TrimSpace(req.GetHostname())
		if host == "" || strings.TrimSpace(req.GetRecordType()) == "" {
			return "invalid DNSRequest payload", false
		}
		if !targetAuthorized(host, sc) {
			return fmt.Sprintf("DNS target %q out of scope or excluded", host), false
		}
		return "", true

	case edgev1.Capability_CAP_RECON_HTTP:
		req := intent.GetHttp()
		if req == nil {
			return "invalid HTTPRequest payload", false
		}
		method := strings.ToUpper(strings.TrimSpace(req.GetMethod()))
		if method != "" && method != "GET" && method != "HEAD" {
			return fmt.Sprintf("HTTP method %q not in {GET, HEAD}", req.GetMethod()), false
		}
		if err := ValidateHTTPDestination(req.GetUrl(), sc); err != nil {
			return err.Error(), false
		}
		return "", true

	case edgev1.Capability_CAP_RECON_PORTSCAN:
		req := intent.GetPortscan()
		if req == nil {
			return "missing PortScanRequest payload", false
		}
		target := strings.TrimSpace(req.GetTarget())
		if target == "" || len(req.GetPorts()) == 0 {
			return "invalid PortScanRequest payload", false
		}
		if !targetAuthorized(target, sc) {
			return fmt.Sprintf("portscan target %q out of scope or excluded", target), false
		}
		for _, p := range req.GetPorts() {
			if p == 0 || !portAllowed(p, sc.GetAllowedPorts()) {
				return fmt.Sprintf("port %d not in signed scope allowed_ports", p), false
			}
		}
		return "", true

	default:
		return "missing typed request payload for capability", false
	}
}

// canonicalTarget normalizes a target for exact-match comparison: IP
// literals (including IPv4-mapped IPv6 forms) canonicalize to the unmapped
// address, hostnames are lower-cased with any trailing dot removed. This
// keeps signing and enforcement consistent and prevents alternate-form
// exclusions from being evaded.
func canonicalTarget(target string) string {
	t := strings.TrimSpace(target)
	t = strings.TrimPrefix(t, "[")
	t = strings.TrimSuffix(t, "]")
	if ip := net.ParseIP(t); ip != nil {
		if addr, ok := netip.AddrFromSlice(ip); ok {
			return addr.Unmap().String()
		}
	}
	return strings.TrimSuffix(strings.ToLower(t), ".")
}

// targetAuthorized is exact-match after canonicalization: targets must be
// explicitly listed in authorized_targets and not listed in
// excluded_targets. Exclusions always win.
func targetAuthorized(target string, sc *edgev1.SignedScope) bool {
	norm := canonicalTarget(target)
	if norm == "" {
		return false
	}
	for _, ex := range sc.GetExcludedTargets() {
		if canonicalTarget(ex) == norm {
			return false
		}
	}
	for _, auth := range sc.GetAuthorizedTargets() {
		if canonicalTarget(auth) == norm {
			return true
		}
	}
	return false
}

func portAllowed(port uint32, allowed []uint32) bool {
	for _, p := range allowed {
		if p == port {
			return true
		}
	}
	return false
}

// TargetAuthorized reports whether target is explicitly authorized by the
// signed scope (exclusions always win). Exported for the Phase 3 broker
// egress validator; it changes no Stage 1 evaluation behavior.
func TargetAuthorized(target string, sc *edgev1.SignedScope) bool {
	return targetAuthorized(target, sc)
}

// PortAllowed reports whether port is listed in the signed scope's
// allowed_ports. Exported for the Phase 3 broker egress validator.
func PortAllowed(port uint32, allowed []uint32) bool {
	return portAllowed(port, allowed)
}
