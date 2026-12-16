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

	scopeID, intentID, executionID, err := newIdentifiers()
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

	var reDecision *edgev1.PolicyDecision
	if cfg.reverify {
		state := &dispatchState{
			scope:   scope,
			revoked: cfg.simulateRevoked,
			healthy: !cfg.simulateUnhealthy,
			now:     uint64(now.Add(cfg.simulateDispatchDelay).Unix()),
			allowed: allowedCaps,
			hitl:    hitlCaps,
			rotated: cfg.simulateScopeRotated,
		}
		checker := policy.NewPreDispatchChecker(state, ring)
		reDecision = checker.Reverify(context.Background(), intent, decision, executionID)
		fmt.Fprintf(stdout, "pre-dispatch re-verification decision=%s reason=%q\n", reDecision.GetStatus().String(), reDecision.GetReason())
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

func newIdentifiers() (scopeID, intentID, executionID string, err error) {
	scopeID, err = randomID()
	if err != nil {
		return "", "", "", fmt.Errorf("generate scope_id: %w", err)
	}
	intentID, err = randomID()
	if err != nil {
		return "", "", "", fmt.Errorf("generate intent_id: %w", err)
	}
	executionID, err = randomID()
	if err != nil {
		return "", "", "", fmt.Errorf("generate execution_id: %w", err)
	}
	return scopeID, intentID, executionID, nil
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
