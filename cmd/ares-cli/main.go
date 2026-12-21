// Command ares-cli is the flag- and profile-driven policy evaluation CLI for
// ARES-EDGE. It builds a signed scope and typed intent from flags plus an
// optional JSON configuration profile, evaluates them with policy.Evaluate,
// and exits 0 (ALLOW), 1 (DENY or usage error), or 2 (DEFER / HITL approval
// required). It performs no network execution and never treats ALLOW as
// final execution authorization.
package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"

	"ares/policy"
	edgev1 "ares/proto/ares/edge/v1"
)

const (
	exitAllow = 0
	exitDeny  = 1
	exitDefer = 2
)

const defaultPolicyVersion = "v0.1"

var capabilityByName = map[string]edgev1.Capability{
	"dns":      edgev1.Capability_CAP_RECON_DNS,
	"http":     edgev1.Capability_CAP_RECON_HTTP,
	"portscan": edgev1.Capability_CAP_RECON_PORTSCAN,
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

type config struct {
	configFile            string
	keyFile               string
	issuerKeyID           string
	devEphemeralKey       bool
	capName               string
	hitlRaw               string
	portsRaw              string
	target                string
	allowRaw              string
	excludeRaw            string
	recordType            string
	ttlSeconds            int
	reverify              bool
	simulateRevoked       bool
	simulateUnhealthy     bool
	simulateDispatchDelay time.Duration
	simulateScopeRotated  bool
	hitlApprovalPath      string
	hitlPubkeyFile        string
	devHITLEphemeral      bool
	scopeIDFlag           string
	intentIDFlag          string
	executionIDFlag       string
	dispatch              bool
	pipeAddr              string
	pipeServerName        string
	pipeCAFile            string
	pipeCertFile          string
	pipeKeyFile           string
	pipeClientID          string
	dispatchTTL           time.Duration
	verifyEvidence        bool
	evidenceDir           string
	verifyEvidenceDir     string
	exportEvidence        string
	pipeCAPEM             []byte
	pipeCertPEM           []byte
	pipeKeyPEM            []byte
}

type jsonProfile struct {
	AuthorizedTargets   []string `json:"authorized_targets"`
	ExcludedTargets     []string `json:"excluded_targets"`
	AllowedPorts        []int    `json:"allowed_ports"`
	AllowedCapabilities []string `json:"allowed_capabilities"`
	HITLCapabilities    []string `json:"hitl_capabilities"`
	TTLSeconds          *int     `json:"ttl_seconds"`
	MaxRequestsPerSec   *int     `json:"max_requests_per_sec"`
	IssuerKeyID         string   `json:"issuer_key_id"`
	PolicyVersion       *string  `json:"policy_version"`
}

func parseConfig(args []string, stderr io.Writer) (*config, map[string]bool, error) {
	fs := flag.NewFlagSet("ares-cli", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfg := &config{}
	fs.StringVar(&cfg.configFile, "config", "", "path to a JSON configuration profile (explicit flags override profile values)")
	fs.StringVar(&cfg.keyFile, "key-file", "", "path to an Ed25519 private key (PKCS#8 PEM, raw 64-byte private key, or 32-byte seed)")
	fs.StringVar(&cfg.issuerKeyID, "issuer-key-id", "", "issuer key ID registered in the ARES-ACC key ring (required; profile value used if flag unset)")
	fs.BoolVar(&cfg.devEphemeralKey, "dev-ephemeral-key", false, "generate a non-persistent ephemeral key (development only, never production)")
	fs.StringVar(&cfg.capName, "cap", "", "capability to evaluate: dns, http, or portscan (required)")
	fs.StringVar(&cfg.hitlRaw, "hitl", "", "comma-separated capabilities requiring HITL approval (dns, http, portscan)")
	fs.StringVar(&cfg.portsRaw, "ports", "", "comma-separated ports in 1..65535 (required for -cap portscan)")
	fs.StringVar(&cfg.target, "target", "", "request target for the evaluated intent (required)")
	fs.StringVar(&cfg.allowRaw, "allow-targets", "", "comma-separated targets authorized by the scope")
	fs.StringVar(&cfg.excludeRaw, "exclude-targets", "", "comma-separated targets excluded from the scope (exclusions win)")
	fs.StringVar(&cfg.recordType, "record-type", "A", "DNS record type (used with -cap dns)")
	fs.IntVar(&cfg.ttlSeconds, "ttl-seconds", 3600, "signed scope validity window in seconds (must be > 0)")
	fs.BoolVar(&cfg.reverify, "reverify", false, "run pre-dispatch TOCTOU re-verification after initial evaluation")
	fs.BoolVar(&cfg.simulateRevoked, "simulate-revoked", false, "mark the scope revoked before dispatch (requires -reverify)")
	fs.BoolVar(&cfg.simulateUnhealthy, "simulate-unhealthy", false, "report an unhealthy system before dispatch (requires -reverify)")
	fs.DurationVar(&cfg.simulateDispatchDelay, "simulate-dispatch-delay", 0, "advance dispatch time by this duration before re-verification, >= 0 (requires -reverify)")
	fs.BoolVar(&cfg.simulateScopeRotated, "simulate-scope-rotated", false, "amend the current scope so it differs at re-verification (requires -reverify)")
	fs.StringVar(&cfg.hitlApprovalPath, "hitl-approval", "", "path to a signed ARES-ACC HITL approval artifact (JSON)")
	fs.StringVar(&cfg.hitlPubkeyFile, "hitl-pubkey-file", "", "path to the ARES-ACC approver Ed25519 public key (PKIX PEM or raw 32 bytes)")
	fs.BoolVar(&cfg.devHITLEphemeral, "dev-hitl-ephemeral-key", false, "generate an ephemeral ARES-ACC approver key and self-sign the HITL approval (development only, never production)")
	fs.StringVar(&cfg.scopeIDFlag, "scope-id", "", "explicit scope_id for reproducible scope and approval binding (random if unset)")
	fs.StringVar(&cfg.intentIDFlag, "intent-id", "", "explicit intent_id for reproducible approval binding (random if unset)")
	fs.StringVar(&cfg.executionIDFlag, "execution-id", "", "explicit execution_id for reproducible approval binding (random if unset)")
	fs.BoolVar(&cfg.dispatch, "dispatch", false, "dispatch the intent to the Edge over mTLS pipe after Evaluate → Reverify → broker lease authorization")
	fs.StringVar(&cfg.pipeAddr, "pipe-addr", "", "Edge pipe endpoint host:port (required in -dispatch mode)")
	fs.StringVar(&cfg.pipeServerName, "pipe-server-name", "", "TLS server name for the Edge pipe endpoint (required in -dispatch mode)")
	fs.StringVar(&cfg.pipeCAFile, "pipe-ca-file", "", "path to the Edge CA certificate PEM (required in -dispatch mode)")
	fs.StringVar(&cfg.pipeCertFile, "pipe-cert-file", "", "path to the planner client certificate PEM (required in -dispatch mode)")
	fs.StringVar(&cfg.pipeKeyFile, "pipe-key-file", "", "path to the planner client TLS key PEM; must differ from -key-file (required in -dispatch mode)")
	fs.StringVar(&cfg.pipeClientID, "pipe-client-id", "", "planner client identity for the pipe handshake (required in -dispatch mode)")
	fs.DurationVar(&cfg.dispatchTTL, "dispatch-ttl", 30*time.Second, "intent dispatch TTL; capped by the signed scope's UTC expiry (must be > 0)")
	fs.BoolVar(&cfg.verifyEvidence, "verify-evidence", false, "record dispatch outcomes and EmergencyKill events into an in-memory evidence chain and verify it fail-closed at end of run (requires -dispatch)")
	fs.StringVar(&cfg.evidenceDir, "evidence-dir", "", "persist the evidence JSONL log and artifact vault under this directory so forensic records survive process exit; the chain resumes from any existing log (requires -dispatch and -verify-evidence)")
	fs.StringVar(&cfg.verifyEvidenceDir, "verify-evidence-dir", "", "standalone offline verification of an evidence directory (evidence.log + artifacts/); takes no keys or policy flags")
	fs.StringVar(&cfg.exportEvidence, "export-evidence", "", "export a verified evidence directory to a deterministic .tar.gz/.tgz archive or directory bundle (requires -verify-evidence-dir)")
	if err := fs.Parse(args); err != nil {
		return nil, nil, err
	}
	if fs.NArg() > 0 {
		return nil, nil, fmt.Errorf("unexpected positional argument %q", fs.Arg(0))
	}
	visited := make(map[string]bool)
	fs.Visit(func(f *flag.Flag) { visited[f.Name] = true })
	return cfg, visited, nil
}

func loadProfile(path string) (*jsonProfile, error) {
	if path == "" {
		return nil, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config %s: %w", path, err)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	prof := &jsonProfile{}
	if err := dec.Decode(prof); err != nil {
		return nil, fmt.Errorf("parse config %s: %w", path, err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, fmt.Errorf("parse config %s: unexpected trailing data after JSON object", path)
	}
	return prof, nil
}

func run(args []string, stdout, stderr io.Writer) int {
	cfg, visited, err := parseConfig(args, stderr)
	if err != nil {
		fmt.Fprintf(stderr, "ares-cli: %v\n", err)
		return exitDeny
	}

	if cfg.verifyEvidenceDir != "" {
		if conflict := firstOfflineConflict(visited); conflict != "" {
			fmt.Fprintf(stderr, "ares-cli: -verify-evidence-dir cannot be combined with -%s (offline verification takes no keys or policy flags)\n", conflict)
			return exitDeny
		}
		return runVerifyEvidenceDir(cfg, stdout, stderr)
	}
	if cfg.exportEvidence != "" {
		fmt.Fprintln(stderr, "ares-cli: -export-evidence requires -verify-evidence-dir")
		return exitDeny
	}

	prof, err := loadProfile(cfg.configFile)
	if err != nil {
		fmt.Fprintf(stderr, "ares-cli: %v\n", err)
		return exitDeny
	}
	if prof == nil {
		prof = &jsonProfile{}
	}

	if cfg.simulateDispatchDelay < 0 {
		fmt.Fprintln(stderr, "ares-cli: -simulate-dispatch-delay must be >= 0")
		return exitDeny
	}
	if !cfg.reverify && (cfg.simulateRevoked || cfg.simulateUnhealthy || cfg.simulateDispatchDelay != 0 || cfg.simulateScopeRotated) {
		fmt.Fprintln(stderr, "ares-cli: -simulate-* flags require -reverify")
		return exitDeny
	}
	if cfg.devHITLEphemeral && cfg.hitlPubkeyFile != "" {
		fmt.Fprintln(stderr, "ares-cli: -dev-hitl-ephemeral-key and -hitl-pubkey-file are mutually exclusive")
		return exitDeny
	}
	if cfg.devHITLEphemeral && cfg.hitlApprovalPath != "" {
		fmt.Fprintln(stderr, "ares-cli: -dev-hitl-ephemeral-key fabricates its own approval; -hitl-approval must not be combined with it")
		return exitDeny
	}
	if cfg.hitlApprovalPath != "" && cfg.hitlPubkeyFile == "" {
		fmt.Fprintln(stderr, "ares-cli: -hitl-approval requires -hitl-pubkey-file (never auto-trust unknown approver keys)")
		return exitDeny
	}

	priv, err := resolvePrivateKey(cfg, stderr)
	if err != nil {
		fmt.Fprintf(stderr, "ares-cli: %v\n", err)
		return exitDeny
	}
	pub, ok := priv.Public().(ed25519.PublicKey)
	if !ok {
		fmt.Fprintln(stderr, "ares-cli: signing key is not an Ed25519 key")
		return exitDeny
	}

	if cfg.verifyEvidence && !cfg.dispatch {
		fmt.Fprintln(stderr, "ares-cli: -verify-evidence requires -dispatch")
		return exitDeny
	}
	if cfg.evidenceDir != "" && (!cfg.dispatch || !cfg.verifyEvidence) {
		fmt.Fprintln(stderr, "ares-cli: -evidence-dir requires -dispatch and -verify-evidence")
		return exitDeny
	}
	if cfg.dispatch {
		if err := validateDispatchConfig(cfg, pub); err != nil {
			fmt.Fprintf(stderr, "ares-cli: %v\n", err)
			return exitDeny
		}
	}

	issuerKeyID := strings.TrimSpace(cfg.issuerKeyID)
	if !visited["issuer-key-id"] && prof != nil {
		issuerKeyID = strings.TrimSpace(prof.IssuerKeyID)
	}
	if issuerKeyID == "" {
		fmt.Fprintln(stderr, "ares-cli: -issuer-key-id must not be empty")
		return exitDeny
	}

	cap, err := parseCapability(cfg.capName, "cap")
	if err != nil {
		fmt.Fprintf(stderr, "ares-cli: %v\n", err)
		return exitDeny
	}

	allowedCaps, err := parseCapabilityList(prof.AllowedCapabilities, "allowed_capabilities")
	if err != nil {
		fmt.Fprintf(stderr, "ares-cli: %v\n", err)
		return exitDeny
	}

	hitlCaps := make(map[edgev1.Capability]bool)
	if visited["hitl"] {
		hitlNames, err := splitList(cfg.hitlRaw, "hitl")
		if err != nil {
			fmt.Fprintf(stderr, "ares-cli: %v\n", err)
			return exitDeny
		}
		for _, name := range hitlNames {
			hitlCap, err := parseCapability(name, "hitl")
			if err != nil {
				fmt.Fprintf(stderr, "ares-cli: %v\n", err)
				return exitDeny
			}
			hitlCaps[hitlCap] = true
		}
	} else {
		hitlCaps, err = parseCapabilityList(prof.HITLCapabilities, "hitl_capabilities")
		if err != nil {
			fmt.Fprintf(stderr, "ares-cli: %v\n", err)
			return exitDeny
		}
	}

	reqTarget, err := validateTarget(cfg.target, cap)
	if err != nil {
		fmt.Fprintf(stderr, "ares-cli: %v\n", err)
		return exitDeny
	}

	authorized, err := resolveList(visited["allow-targets"], cfg.allowRaw, "allow-targets", prof.AuthorizedTargets, "authorized_targets")
	if err != nil {
		fmt.Fprintf(stderr, "ares-cli: %v\n", err)
		return exitDeny
	}
	excluded, err := resolveList(visited["exclude-targets"], cfg.excludeRaw, "exclude-targets", prof.ExcludedTargets, "excluded_targets")
	if err != nil {
		fmt.Fprintf(stderr, "ares-cli: %v\n", err)
		return exitDeny
	}

	ports, err := resolvePorts(visited["ports"], cfg.portsRaw, prof.AllowedPorts)
	if err != nil {
		fmt.Fprintf(stderr, "ares-cli: %v\n", err)
		return exitDeny
	}
	if cap == edgev1.Capability_CAP_RECON_HTTP && len(ports) == 0 {
		// F8: never silently sign a non-default URL port into the
		// scope-global allowed_ports — that would authorize it for every
		// target in the profile. The scheme-default port may be derived
		// (and is disclosed below before signing); anything else requires
		// an explicit -ports argument.
		parsed, err := url.Parse(reqTarget)
		if err != nil {
			fmt.Fprintf(stderr, "ares-cli: -target: invalid URL %q\n", reqTarget)
			return exitDeny
		}
		defaultPort := uint32(80)
		if parsed.Scheme == "https" {
			defaultPort = 443
		}
		if portStr := parsed.Port(); portStr != "" {
			n, err := strconv.ParseUint(portStr, 10, 32)
			if err != nil || n == 0 || n > 65535 {
				fmt.Fprintf(stderr, "ares-cli: -target: invalid port %q in URL (must be 1..65535)\n", portStr)
				return exitDeny
			}
			if uint32(n) != defaultPort {
				fmt.Fprintf(stderr, "ares-cli: target URL uses non-default port %d; pass -ports %d explicitly to authorize it (allowed_ports apply scope-wide to all targets)\n", n, n)
				return exitDeny
			}
		}
		ports = []uint32{defaultPort}
	}
	if cap == edgev1.Capability_CAP_RECON_PORTSCAN && len(ports) == 0 {
		fmt.Fprintln(stderr, "ares-cli: -ports is required and must not be empty when -cap portscan is selected")
		return exitDeny
	}

	recordType := ""
	if cap == edgev1.Capability_CAP_RECON_DNS {
		recordType = strings.ToUpper(strings.TrimSpace(cfg.recordType))
		if recordType == "" {
			fmt.Fprintln(stderr, "ares-cli: -record-type must not be empty when -cap dns is selected")
			return exitDeny
		}
	}

	ttlSeconds := cfg.ttlSeconds
	if !visited["ttl-seconds"] && prof != nil && prof.TTLSeconds != nil {
		ttlSeconds = *prof.TTLSeconds
	}
	if ttlSeconds <= 0 {
		fmt.Fprintln(stderr, "ares-cli: ttl_seconds must be greater than 0")
		return exitDeny
	}

	maxRequestsPerSec := 0
	if prof != nil && prof.MaxRequestsPerSec != nil {
		if *prof.MaxRequestsPerSec < 0 {
			fmt.Fprintln(stderr, "ares-cli: max_requests_per_sec must not be negative")
			return exitDeny
		}
		maxRequestsPerSec = *prof.MaxRequestsPerSec
	}

	policyVersion := defaultPolicyVersion
	if prof != nil && prof.PolicyVersion != nil {
		policyVersion = strings.TrimSpace(*prof.PolicyVersion)
		if policyVersion == "" {
			fmt.Fprintln(stderr, "ares-cli: policy_version must not be empty")
			return exitDeny
		}
	}

	scopeID, err := resolveIdentifier(cfg.scopeIDFlag, "scope_id")
	if err != nil {
		fmt.Fprintf(stderr, "ares-cli: %v\n", err)
		return exitDeny
	}
	intentID, err := resolveIdentifier(cfg.intentIDFlag, "intent_id")
	if err != nil {
		fmt.Fprintf(stderr, "ares-cli: %v\n", err)
		return exitDeny
	}
	executionID, err := resolveIdentifier(cfg.executionIDFlag, "execution_id")
	if err != nil {
		fmt.Fprintf(stderr, "ares-cli: %v\n", err)
		return exitDeny
	}
	if err != nil {
		fmt.Fprintf(stderr, "ares-cli: %v\n", err)
		return exitDeny
	}

	now := time.Now().UTC()
	scope := &edgev1.SignedScope{
		ScopeId:           scopeID,
		AuthorizedTargets: authorized,
		ExcludedTargets:   excluded,
		AllowedPorts:      ports,
		MaxRequestsPerSec: uint32(maxRequestsPerSec),
		ExpiresAtUnix:     now.Add(time.Duration(ttlSeconds) * time.Second).Unix(),
		IssuerKeyId:       issuerKeyID,
		PolicyVersion:     policyVersion,
	}
	// Disclose the effective authorization being signed (F8): targets,
	// exclusions, and scope-global allowed_ports, before signing.
	fmt.Fprintf(stdout, "signing scope: authorized_targets=%v excluded_targets=%v allowed_ports=%v\n",
		scope.GetAuthorizedTargets(), scope.GetExcludedTargets(), scope.GetAllowedPorts())
	if _, err := policy.SignScope(priv, scope); err != nil {
		fmt.Fprintf(stderr, "ares-cli: sign scope: %v\n", err)
		return exitDeny
	}

	intent := &edgev1.Intent{
		IntentId:   intentID,
		Capability: cap,
		Scope:      scope,
	}
	switch cap {
	case edgev1.Capability_CAP_RECON_DNS:
		intent.Request = &edgev1.Intent_Dns{Dns: &edgev1.DNSRequest{Hostname: reqTarget, RecordType: recordType}}
	case edgev1.Capability_CAP_RECON_HTTP:
		intent.Request = &edgev1.Intent_Http{Http: &edgev1.HTTPRequest{Method: "GET", Url: reqTarget}}
	case edgev1.Capability_CAP_RECON_PORTSCAN:
		intent.Request = &edgev1.Intent_Portscan{Portscan: &edgev1.PortScanRequest{Target: reqTarget, Ports: ports}}
	}

	ring := policy.NewStaticKeyRing(map[string]ed25519.PublicKey{issuerKeyID: pub})
	decision := policy.Evaluate(policy.EvalInput{
		Intent:              intent,
		ExecutionID:         executionID,
		NowUTCUnix:          uint64(now.Unix()),
		AllowedCapabilities: allowedCaps,
		RequireHITLCaps:     hitlCaps,
	}, ring)

	fmt.Fprintf(stdout, "scope_id=%s intent_id=%s execution_id=%s\n", scope.GetScopeId(), intentID, executionID)
	fmt.Fprintf(stdout, "decision=%s reason=%q\n", decision.GetStatus().String(), decision.GetReason())

	effectiveHitl := hitlCaps
	if decision.GetStatus() == edgev1.DecisionStatus_DECISION_DEFER && (cfg.hitlApprovalPath != "" || cfg.devHITLEphemeral) {
		artifact, accPub, err := resolveHITLApproval(cfg, stderr, now, intentID, scopeID, cap, executionID)
		if err != nil {
			fmt.Fprintf(stderr, "ares-cli: HITL approval verification failed: %v\n", err)
			return exitDeny
		}
		if bytes.Equal([]byte(accPub), []byte(pub)) {
			fmt.Fprintln(stderr, "ares-cli: -hitl-pubkey-file must not equal the operator scope-signing key (key confusion)")
			return exitDeny
		}
		if err := verifyHITLApproval(artifact, accPub, now.Unix(), intentID, scopeID, cap, executionID); err != nil {
			fmt.Fprintf(stderr, "ares-cli: HITL approval verification failed: %v\n", err)
			return exitDeny
		}
		fmt.Fprintf(stdout, "HITL approval verified approval_id=%s approver_key_id=%s\n", artifact.ApprovalID, artifact.ApproverKeyID)
		satisfied := make(map[edgev1.Capability]bool, len(hitlCaps))
		for hitlCap := range hitlCaps {
			if hitlCap != cap {
				satisfied[hitlCap] = true
			}
		}
		effectiveHitl = satisfied
		decision = policy.Evaluate(policy.EvalInput{
			Intent:              intent,
			ExecutionID:         executionID,
			NowUTCUnix:          uint64(now.Unix()),
			AllowedCapabilities: allowedCaps,
			RequireHITLCaps:     satisfied,
		}, ring)
		fmt.Fprintf(stdout, "post-approval decision=%s reason=%q\n", decision.GetStatus().String(), decision.GetReason())
	}

	var reDecision *edgev1.PolicyDecision
	if cfg.reverify {
		state := &dispatchState{
			scope:   scope,
			revoked: cfg.simulateRevoked,
			healthy: !cfg.simulateUnhealthy,
			now:     uint64(now.Add(cfg.simulateDispatchDelay).Unix()),
			allowed: allowedCaps,
			hitl:    effectiveHitl,
			rotated: cfg.simulateScopeRotated,
		}
		checker := policy.NewPreDispatchChecker(state, ring)
		reDecision = checker.Reverify(context.Background(), intent, decision, executionID)
		fmt.Fprintf(stdout, "pre-dispatch re-verification decision=%s reason=%q\n", reDecision.GetStatus().String(), reDecision.GetReason())
	}

	if cfg.dispatch && reDecision != nil && reDecision.GetStatus() == edgev1.DecisionStatus_DECISION_ALLOW {
		return runDispatch(cfg, stdout, stderr, intent, reDecision, allowedCaps, effectiveHitl, scope)
	}

	switch decision.GetStatus() {
	case edgev1.DecisionStatus_DECISION_ALLOW:
		if cfg.reverify {
			if reDecision.GetStatus() == edgev1.DecisionStatus_DECISION_ALLOW {
				fmt.Fprintln(stdout, "Pre-dispatch TOCTOU re-verification ALLOW; dispatch state verified (execution remains outside this CLI)")
				return exitAllow
			}
			fmt.Fprintln(stdout, "Pre-dispatch TOCTOU re-verification DENY; execution blocked")
			return exitDeny
		}
		fmt.Fprintln(stdout, "Policy evaluation ALLOW (not execution-authorized; pre-dispatch TOCTOU check required)")
		return exitAllow
	case edgev1.DecisionStatus_DECISION_DENY:
		fmt.Fprintln(stdout, "Policy evaluation DENY; execution blocked")
		return exitDeny
	case edgev1.DecisionStatus_DECISION_DEFER:
		fmt.Fprintln(stdout, "HITL approval required by ARES-ACC; execution blocked")
		return exitDefer
	default:
		fmt.Fprintln(stdout, "Policy evaluation returned no decision; execution blocked")
		return exitDeny
	}
}

type dispatchState struct {
	mu      sync.Mutex
	scope   *edgev1.SignedScope
	revoked bool
	healthy bool
	now     uint64
	allowed map[edgev1.Capability]bool
	hitl    map[edgev1.Capability]bool
	rotated bool
}

func (s *dispatchState) CurrentScope(scopeID string) (*edgev1.SignedScope, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.scope == nil || s.scope.GetScopeId() != scopeID {
		return nil, false
	}
	if s.rotated {
		amended, ok := proto.Clone(s.scope).(*edgev1.SignedScope)
		if !ok {
			return nil, false
		}
		amended.MaxRequestsPerSec = amended.GetMaxRequestsPerSec() + 1
		return amended, true
	}
	return s.scope, true
}

func (s *dispatchState) IsRevoked(scopeID string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.revoked
}

func (s *dispatchState) NowUTCUnix() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.now
}

func (s *dispatchState) SystemHealthy() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.healthy
}

func (s *dispatchState) AllowedCapabilities() map[edgev1.Capability]bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.allowed
}

func (s *dispatchState) HITLCapabilities() map[edgev1.Capability]bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.hitl
}

const hitlApprovalDomain = "ares-acc:hitl-approval:v1:"

const devACCApproverKeyID = "dev-ephemeral-acc-approver"

type hitlApproval struct {
	ApprovalID    string `json:"approval_id"`
	IntentID      string `json:"intent_id"`
	ScopeID       string `json:"scope_id"`
	Capability    string `json:"capability"`
	ExecutionID   string `json:"execution_id"`
	ApproverKeyID string `json:"approver_key_id"`
	Approved      bool   `json:"approved"`
	ExpiresAtUnix int64  `json:"expires_at_unix"`
	Signature     []byte `json:"signature"`
}

func loadHITLApproval(path string) (*hitlApproval, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read HITL approval %s: %w", path, err)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	approval := &hitlApproval{}
	if err := dec.Decode(approval); err != nil {
		return nil, fmt.Errorf("parse HITL approval %s: %w", path, err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, fmt.Errorf("parse HITL approval %s: unexpected trailing data after JSON object", path)
	}
	return approval, nil
}

func loadHITLPublicKey(path string) (ed25519.PublicKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read HITL public key: %w", err)
	}
	// Exact-length binary key before any text treatment, as in
	// loadPrivateKey: whitespace-valued edge bytes are valid key bytes.
	if len(data) == ed25519.PublicKeySize {
		return ed25519.PublicKey(append([]byte(nil), data...)), nil
	}
	if block, _ := pem.Decode(data); block != nil {
		if block.Type != "PUBLIC KEY" {
			return nil, fmt.Errorf("unsupported PEM block type %q (want PKIX \"PUBLIC KEY\")", block.Type)
		}
		key, err := x509.ParsePKIXPublicKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parse PKIX public key: %w", err)
		}
		pub, ok := key.(ed25519.PublicKey)
		if !ok {
			return nil, errors.New("HITL public key file does not contain an Ed25519 public key")
		}
		return pub, nil
	}
	raw := strings.TrimSpace(string(data))
	if len(raw) == ed25519.PublicKeySize {
		return ed25519.PublicKey(raw), nil
	}
	return nil, fmt.Errorf("HITL public key file must be PKIX PEM or a raw %d-byte Ed25519 public key", ed25519.PublicKeySize)
}

func canonicalHITLApprovalBytes(a *hitlApproval) ([]byte, error) {
	if a == nil {
		return nil, errors.New("HITL approval artifact missing")
	}
	var buf bytes.Buffer
	buf.WriteString(hitlApprovalDomain)
	writeHITLLenString(&buf, a.ApprovalID)
	writeHITLLenString(&buf, a.IntentID)
	writeHITLLenString(&buf, a.ScopeID)
	writeHITLLenString(&buf, a.Capability)
	writeHITLLenString(&buf, a.ExecutionID)
	writeHITLLenString(&buf, a.ApproverKeyID)
	if a.Approved {
		buf.WriteByte(1)
	} else {
		buf.WriteByte(0)
	}
	writeHITLUint64(&buf, uint64(a.ExpiresAtUnix))
	return buf.Bytes(), nil
}

func signHITLApproval(priv ed25519.PrivateKey, a *hitlApproval) error {
	if len(priv) != ed25519.PrivateKeySize {
		return fmt.Errorf("invalid ed25519 private key length %d", len(priv))
	}
	canonical, err := canonicalHITLApprovalBytes(a)
	if err != nil {
		return err
	}
	a.Signature = ed25519.Sign(priv, canonical)
	return nil
}

func verifyHITLApproval(a *hitlApproval, accPub ed25519.PublicKey, nowUTCUnix int64, intentID, scopeID string, cap edgev1.Capability, executionID string) error {
	if a == nil {
		return errors.New("HITL approval artifact missing")
	}
	if strings.TrimSpace(a.ApprovalID) == "" {
		return errors.New("approval_id must not be empty")
	}
	if strings.TrimSpace(a.ApproverKeyID) == "" {
		return errors.New("approver_key_id must not be empty")
	}
	approvalCap, err := parseCapability(a.Capability, "capability")
	if err != nil {
		return err
	}
	if approvalCap != cap {
		return fmt.Errorf("approval capability %q does not match requested capability", a.Capability)
	}
	if !a.Approved {
		return errors.New("approval is not approved")
	}
	if a.ExpiresAtUnix <= nowUTCUnix {
		return errors.New("approval expired in UTC time")
	}
	if a.IntentID != intentID {
		return fmt.Errorf("approval intent_id %q does not match evaluated intent %q", a.IntentID, intentID)
	}
	if a.ScopeID != scopeID {
		return fmt.Errorf("approval scope_id %q does not match evaluated scope %q", a.ScopeID, scopeID)
	}
	if a.ExecutionID != executionID {
		return fmt.Errorf("approval execution_id %q does not match evaluated execution %q", a.ExecutionID, executionID)
	}
	if len(accPub) != ed25519.PublicKeySize {
		return errors.New("invalid ARES-ACC approver public key")
	}
	canonical, err := canonicalHITLApprovalBytes(a)
	if err != nil {
		return err
	}
	if !ed25519.Verify(accPub, canonical, a.Signature) {
		return errors.New("HITL approval signature verification failed")
	}
	return nil
}

func resolveHITLApproval(cfg *config, stderr io.Writer, now time.Time, intentID, scopeID string, cap edgev1.Capability, executionID string) (*hitlApproval, ed25519.PublicKey, error) {
	if cfg.devHITLEphemeral {
		fmt.Fprintln(stderr, "WARNING: -dev-hitl-ephemeral-key generates a non-persistent ephemeral ARES-ACC approver key and self-signs the HITL approval; this mode is not for production use")
		accPub, accPriv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, nil, fmt.Errorf("generate ephemeral ARES-ACC key: %w", err)
		}
		approvalID, err := randomID()
		if err != nil {
			return nil, nil, fmt.Errorf("generate approval_id: %w", err)
		}
		artifact := &hitlApproval{
			ApprovalID:    approvalID,
			IntentID:      intentID,
			ScopeID:       scopeID,
			Capability:    strings.ToLower(strings.TrimSpace(cfg.capName)),
			ExecutionID:   executionID,
			ApproverKeyID: devACCApproverKeyID,
			Approved:      true,
			ExpiresAtUnix: now.Add(time.Hour).Unix(),
		}
		if err := signHITLApproval(accPriv, artifact); err != nil {
			return nil, nil, err
		}
		return artifact, accPub, nil
	}
	artifact, err := loadHITLApproval(cfg.hitlApprovalPath)
	if err != nil {
		return nil, nil, err
	}
	accPub, err := loadHITLPublicKey(cfg.hitlPubkeyFile)
	if err != nil {
		return nil, nil, err
	}
	return artifact, accPub, nil
}

func writeHITLLenString(buf *bytes.Buffer, s string) {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], uint32(len(s)))
	buf.Write(b[:])
	buf.WriteString(s)
}

func writeHITLUint64(buf *bytes.Buffer, v uint64) {
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], v)
	buf.Write(b[:])
}

func resolvePrivateKey(cfg *config, stderr io.Writer) (ed25519.PrivateKey, error) {
	if cfg.devEphemeralKey && cfg.keyFile != "" {
		return nil, errors.New("-dev-ephemeral-key and -key-file are mutually exclusive")
	}
	if cfg.devEphemeralKey {
		fmt.Fprintln(stderr, "WARNING: -dev-ephemeral-key generates a non-persistent ephemeral Ed25519 signing key; this mode is not for production use")
		_, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, fmt.Errorf("generate ephemeral key: %w", err)
		}
		return priv, nil
	}
	if cfg.keyFile == "" {
		return nil, errors.New("either -key-file or -dev-ephemeral-key is required")
	}
	return loadPrivateKey(cfg.keyFile)
}

func loadPrivateKey(path string) (ed25519.PrivateKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read key file: %w", err)
	}
	// Exact-length binary keys are checked before any text treatment:
	// TrimSpace would strip valid whitespace-valued bytes from the edges
	// of a random seed/private key and corrupt its length. A PKCS#8 PEM
	// encoding is always longer than a raw private key, so this cannot
	// shadow the PEM path.
	switch len(data) {
	case ed25519.PrivateKeySize:
		return ed25519.PrivateKey(append([]byte(nil), data...)), nil
	case ed25519.SeedSize:
		return ed25519.NewKeyFromSeed(data), nil
	}
	if block, _ := pem.Decode(data); block != nil {
		if block.Type != "PRIVATE KEY" {
			return nil, fmt.Errorf("unsupported PEM block type %q (want PKCS#8 \"PRIVATE KEY\")", block.Type)
		}
		key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parse PKCS#8 private key: %w", err)
		}
		priv, ok := key.(ed25519.PrivateKey)
		if !ok {
			return nil, errors.New("key file does not contain an Ed25519 private key")
		}
		return priv, nil
	}
	raw := strings.TrimSpace(string(data))
	switch len(raw) {
	case ed25519.PrivateKeySize:
		return ed25519.PrivateKey(raw), nil
	case ed25519.SeedSize:
		return ed25519.NewKeyFromSeed([]byte(raw)), nil
	}
	return nil, fmt.Errorf("key file must be PKCS#8 PEM, a raw %d-byte Ed25519 private key, or a %d-byte seed", ed25519.PrivateKeySize, ed25519.SeedSize)
}

func parseCapability(name, flagName string) (edgev1.Capability, error) {
	normalized := strings.ToLower(strings.TrimSpace(name))
	if normalized == "" {
		return edgev1.Capability_CAP_UNSPECIFIED, fmt.Errorf("-%s must not be empty", flagName)
	}
	cap, ok := capabilityByName[normalized]
	if !ok {
		return edgev1.Capability_CAP_UNSPECIFIED, fmt.Errorf("-%s: unknown capability %q (allowed: dns, http, portscan)", flagName, name)
	}
	return cap, nil
}

func parseCapabilityList(names []string, fieldName string) (map[edgev1.Capability]bool, error) {
	caps := make(map[edgev1.Capability]bool)
	for _, name := range names {
		cap, err := parseCapability(name, fieldName)
		if err != nil {
			return nil, err
		}
		caps[cap] = true
	}
	return caps, nil
}

func normalizeList(values []string, label string) ([]string, error) {
	out := make([]string, 0, len(values))
	for _, value := range values {
		normalized := strings.ToLower(strings.TrimSpace(value))
		if normalized == "" {
			return nil, fmt.Errorf("%s contains an empty entry", label)
		}
		out = append(out, normalized)
	}
	return out, nil
}

func splitList(raw, flagName string) ([]string, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	return normalizeList(strings.Split(raw, ","), "-"+flagName)
}

func resolveList(flagSet bool, flagRaw, flagName string, profileValues []string, fieldName string) ([]string, error) {
	if flagSet {
		values, err := splitList(flagRaw, flagName)
		if err != nil {
			return nil, err
		}
		return dedupe(values), nil
	}
	values, err := normalizeList(profileValues, fieldName)
	if err != nil {
		return nil, err
	}
	return dedupe(values), nil
}

func parsePorts(raw string) ([]uint32, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	parts := strings.Split(raw, ",")
	ports := make([]uint32, 0, len(parts))
	for _, part := range parts {
		token := strings.TrimSpace(part)
		port, err := strconv.Atoi(token)
		if err != nil {
			return nil, fmt.Errorf("-ports: invalid port %q", token)
		}
		if port < 1 || port > 65535 {
			return nil, fmt.Errorf("-ports: port %d out of range 1..65535", port)
		}
		ports = append(ports, uint32(port))
	}
	return ports, nil
}

func parseProfilePorts(values []int) ([]uint32, error) {
	ports := make([]uint32, 0, len(values))
	for _, port := range values {
		if port < 1 || port > 65535 {
			return nil, fmt.Errorf("allowed_ports: port %d out of range 1..65535", port)
		}
		ports = append(ports, uint32(port))
	}
	return dedupe(ports), nil
}

func resolvePorts(flagSet bool, flagRaw string, profileValues []int) ([]uint32, error) {
	if flagSet {
		return parsePorts(flagRaw)
	}
	return parseProfilePorts(profileValues)
}

func validateTarget(raw string, cap edgev1.Capability) (requestTarget string, err error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", errors.New("-target must not be empty")
	}
	switch cap {
	case edgev1.Capability_CAP_RECON_DNS:
		normalized := strings.ToLower(trimmed)
		if err := validateHostnameToken(normalized); err != nil {
			return "", fmt.Errorf("-target: %w", err)
		}
		return normalized, nil
	case edgev1.Capability_CAP_RECON_HTTP:
		parsed, err := url.ParseRequestURI(trimmed)
		if err != nil {
			return "", fmt.Errorf("-target: invalid URL %q for http capability", trimmed)
		}
		if parsed.Scheme != "http" && parsed.Scheme != "https" {
			return "", fmt.Errorf("-target: URL scheme %q is not http or https", parsed.Scheme)
		}
		host := parsed.Hostname()
		if host == "" {
			return "", fmt.Errorf("-target: URL %q has no host", trimmed)
		}
		return trimmed, nil
	case edgev1.Capability_CAP_RECON_PORTSCAN:
		normalized := strings.ToLower(trimmed)
		if ip := net.ParseIP(normalized); ip != nil {
			return normalized, nil
		}
		if err := validateHostnameToken(normalized); err != nil {
			return "", fmt.Errorf("-target: %q is neither an IP address nor a valid hostname", trimmed)
		}
		return normalized, nil
	}
	return "", fmt.Errorf("-target: unsupported capability %s", cap.String())
}

func validateHostnameToken(host string) error {
	if host == "" {
		return errors.New("hostname must not be empty")
	}
	if strings.ContainsAny(host, "/ \t") || strings.Contains(host, "://") || strings.Contains(host, ":") {
		return fmt.Errorf("hostname %q must be a bare name without scheme, path, or port", host)
	}
	return nil
}

func resolveIdentifier(flagValue, label string) (string, error) {
	trimmed := strings.TrimSpace(flagValue)
	if trimmed != "" {
		return trimmed, nil
	}
	id, err := randomID()
	if err != nil {
		return "", fmt.Errorf("generate %s: %w", label, err)
	}
	return id, nil
}

func randomID() (string, error) {
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

func dedupe[T comparable](values []T) []T {
	seen := make(map[T]struct{}, len(values))
	out := make([]T, 0, len(values))
	for _, value := range values {
		if _, ok := seen[value]; ok {
			continue
		}
		seen[value] = struct{}{}
		out = append(out, value)
	}
	return out
}
