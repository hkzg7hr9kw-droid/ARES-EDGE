// Command ares-edge is the Edge worker half of ARES-EDGE. It serves the
// frozen pipe transport over mTLS 1.3, admits only frames carrying a valid
// Intent plus a DECISION_ALLOW PolicyDecision, re-enforces the full policy
// evaluation Edge-side, executes strictly typed recon capabilities, and
// returns the PolicyDecision response frame. Any EmergencyKill latches
// SAFE_STATE for the process lifetime (operator restart only). It fails
// closed on missing or invalid flags and certificates.
package main

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"io"
	"net"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"ares/edge"
	edgev1 "ares/proto/ares/edge/v1"
)

const (
	exitOK   = 0
	exitFail = 1
)

var capabilityByName = map[string]edgev1.Capability{
	"dns":      edgev1.Capability_CAP_RECON_DNS,
	"http":     edgev1.Capability_CAP_RECON_HTTP,
	"portscan": edgev1.Capability_CAP_RECON_PORTSCAN,
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

type stringList []string

func (s *stringList) String() string { return strings.Join(*s, ",") }

func (s *stringList) Set(value string) error {
	*s = append(*s, value)
	return nil
}

type edgeConfig struct {
	listen         string
	serverID       string
	caFile         string
	certFile       string
	keyFile        string
	allowedCapsRaw string
	issuerKeyFiles stringList
	killKeyFiles   stringList
	execTimeout    time.Duration
}

func parseArgs(args []string, stderr io.Writer) (*edgeConfig, error) {
	cfg := &edgeConfig{}
	fs := flag.NewFlagSet("ares-edge", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.StringVar(&cfg.listen, "listen", "", "host:port to serve the pipe transport on (required)")
	fs.StringVar(&cfg.serverID, "server-id", "", "edge identity used in logs and handshake (required)")
	fs.StringVar(&cfg.caFile, "ca-file", "", "PEM file with the CA that signs planner client certs (required)")
	fs.StringVar(&cfg.certFile, "cert-file", "", "PEM file with this edge's server certificate (required)")
	fs.StringVar(&cfg.keyFile, "key-file", "", "PEM file with this edge's private key (required)")
	fs.StringVar(&cfg.allowedCapsRaw, "allowed-caps", "", "comma-separated capabilities this edge may execute: dns,http,portscan (required)")
	fs.Var(&cfg.issuerKeyFiles, "issuer-pubkey-file", "scope issuer public key as key_id=path (repeatable; at least one required)")
	fs.Var(&cfg.killKeyFiles, "kill-pubkey-file", "operator kill public key as key_id=path (repeatable; when set, EmergencyKill frames must carry a valid signed envelope)")
	fs.DurationVar(&cfg.execTimeout, "exec-timeout", 5*time.Second, "per-execution timeout (default 5s)")
	if err := fs.Parse(args); err != nil {
		return nil, err
	}
	if fs.NArg() > 0 {
		return nil, fmt.Errorf("unexpected positional arguments: %v", fs.Args())
	}
	return cfg, nil
}

func run(args []string, stdout, stderr io.Writer) int {
	cfg, err := parseArgs(args, stderr)
	if err != nil {
		fmt.Fprintf(stderr, "ares-edge: %v\n", err)
		return exitFail
	}
	server, err := buildServer(cfg, stderr)
	if err != nil {
		fmt.Fprintf(stderr, "ares-edge: %v\n", err)
		return exitFail
	}
	return serve(cfg, server, stdout, stderr)
}

func buildServer(cfg *edgeConfig, stderr io.Writer) (*edge.Server, error) {
	for flagName, value := range map[string]string{
		"listen":       cfg.listen,
		"server-id":    cfg.serverID,
		"ca-file":      cfg.caFile,
		"cert-file":    cfg.certFile,
		"key-file":     cfg.keyFile,
		"allowed-caps": cfg.allowedCapsRaw,
	} {
		if strings.TrimSpace(value) == "" {
			return nil, fmt.Errorf("-%s is required", flagName)
		}
	}
	if len(cfg.issuerKeyFiles) == 0 {
		return nil, errors.New("-issuer-pubkey-file is required at least once (the edge fails closed with no issuer keys)")
	}
	if cfg.execTimeout <= 0 {
		return nil, errors.New("-exec-timeout must be positive")
	}

	allowedCaps := make([]edgev1.Capability, 0, 3)
	for _, name := range strings.Split(cfg.allowedCapsRaw, ",") {
		cap, ok := capabilityByName[strings.ToLower(strings.TrimSpace(name))]
		if !ok || cap == edgev1.Capability_CAP_UNSPECIFIED {
			return nil, fmt.Errorf("-allowed-caps: unknown capability %q (allowed: dns, http, portscan)", name)
		}
		allowedCaps = append(allowedCaps, cap)
	}

	caPEM, err := os.ReadFile(cfg.caFile)
	if err != nil {
		return nil, fmt.Errorf("read -ca-file: %w", err)
	}
	certPEM, err := os.ReadFile(cfg.certFile)
	if err != nil {
		return nil, fmt.Errorf("read -cert-file: %w", err)
	}
	keyPEM, err := os.ReadFile(cfg.keyFile)
	if err != nil {
		return nil, fmt.Errorf("read -key-file: %w", err)
	}

	killKeys := make(map[string]ed25519.PublicKey)
	for _, spec := range cfg.killKeyFiles {
		keyID, path, found := strings.Cut(spec, "=")
		keyID = strings.TrimSpace(keyID)
		path = strings.TrimSpace(path)
		if !found || keyID == "" || path == "" {
			return nil, fmt.Errorf("-kill-pubkey-file must be key_id=path, got %q", spec)
		}
		if _, exists := killKeys[keyID]; exists {
			return nil, fmt.Errorf("-kill-pubkey-file: duplicate key_id %q", keyID)
		}
		pub, err := loadEd25519PublicKey(path)
		if err != nil {
			return nil, fmt.Errorf("-kill-pubkey-file %s: %w", keyID, err)
		}
		killKeys[keyID] = pub
	}

	issuerKeys := make(map[string]ed25519.PublicKey)
	for _, spec := range cfg.issuerKeyFiles {
		keyID, path, found := strings.Cut(spec, "=")
		keyID = strings.TrimSpace(keyID)
		path = strings.TrimSpace(path)
		if !found || keyID == "" || path == "" {
			return nil, fmt.Errorf("-issuer-pubkey-file must be key_id=path, got %q", spec)
		}
		if _, exists := issuerKeys[keyID]; exists {
			return nil, fmt.Errorf("-issuer-pubkey-file: duplicate key_id %q", keyID)
		}
		pub, err := loadEd25519PublicKey(path)
		if err != nil {
			return nil, fmt.Errorf("-issuer-pubkey-file %s: %w", keyID, err)
		}
		issuerKeys[keyID] = pub
	}
	if len(issuerKeys) == 0 {
		return nil, errors.New("no issuer public keys loaded; refusing to start")
	}

	return edge.NewServer(edge.Config{
		ServerID:    cfg.serverID,
		CAPEM:       caPEM,
		CertPEM:     certPEM,
		KeyPEM:      keyPEM,
		AllowedCaps: allowedCaps,
		IssuerKeys:  issuerKeys,
		KillPubKeys: killKeys,
		ExecTimeout: cfg.execTimeout,
	})
}

func serve(cfg *edgeConfig, server *edge.Server, stdout, stderr io.Writer) int {
	lis, err := net.Listen("tcp", cfg.listen)
	if err != nil {
		fmt.Fprintf(stderr, "ares-edge: listen %s: %v\n", cfg.listen, err)
		return exitFail
	}
	grpcServer := grpc.NewServer(grpc.Creds(credentials.NewTLS(server.TLSConfig())))
	edgev1.RegisterPipeTransportServer(grpcServer, server)
	fmt.Fprintf(stdout, "ares-edge: %s serving on %s (caps: %s)\n", cfg.serverID, lis.Addr(), cfg.allowedCapsRaw)

	reload := make(chan os.Signal, 1)
	signal.Notify(reload, syscall.SIGHUP)
	go func() {
		for range reload {
			certPEM, cerr := os.ReadFile(cfg.certFile)
			keyPEM, kerr := os.ReadFile(cfg.keyFile)
			if cerr != nil || kerr != nil {
				fmt.Fprintln(stderr, "ares-edge: SIGHUP cert reload: read failed; keeping current certificate")
				continue
			}
			if rerr := server.ReloadCert(certPEM, keyPEM); rerr != nil {
				fmt.Fprintf(stderr, "ares-edge: SIGHUP cert reload rejected: %v; keeping current certificate\n", rerr)
				continue
			}
			fmt.Fprintln(stdout, "ares-edge: server certificate reloaded")
		}
	}()

	if err := grpcServer.Serve(lis); err != nil {
		fmt.Fprintf(stderr, "ares-edge: serve: %v\n", err)
		return exitFail
	}
	return exitOK
}

func loadEd25519PublicKey(path string) (ed25519.PublicKey, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read: %w", err)
	}
	block, _ := pem.Decode(raw)
	if block == nil {
		return nil, errors.New("no PEM block found")
	}
	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse public key: %w", err)
	}
	pub, ok := parsed.(ed25519.PublicKey)
	if !ok {
		return nil, fmt.Errorf("key is %T, want Ed25519 public key", parsed)
	}
	return pub, nil
}
