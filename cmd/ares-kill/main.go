// Command ares-kill is the operator EmergencyKill tool for ARES-EDGE. It
// connects to a target Edge over the existing mTLS 1.3 pipe, sends a signed
// kill envelope (Ed25519, key pinned on the Edge via -kill-pubkey-file),
// verifies the Edge actually latched SAFE_STATE by probing its data plane,
// and records the signed kill plus the observed ack into a dedicated
// hash-chained kill audit log (offline-verifiable via -verify-kill-log). It fails closed: TLS/SAN rejection, unreachability, timeout, or a
// missing SAFE_STATE confirmation all exit non-zero without claiming
// success. It never reuses planner dispatch keys: kill authority is pinned
// separately on the Edge.
package main

import (
	"ares/opcmd"
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	edgev1 "ares/proto/ares/edge/v1"
)

const (
	exitOK   = 0
	exitFail = 1
)

// ackProbeReason is the reason fragment a latched Edge returns for any
// data-plane frame; observing it is the SAFE_STATE ack.
const ackProbeReason = "safe state"

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr, os.Stdin))
}

type killConfig struct {
	edgeAddr    string
	serverName  string
	caFile      string
	certFile    string
	keyFile     string
	killKeyFile string
	killKeyID   string
	target      string
	reason      string
	timeout     time.Duration
	ttl         time.Duration
	confirm     bool
	evidenceDir string
	verifyLog   string
}

func parseArgs(args []string, stderr io.Writer) (*killConfig, error) {
	cfg := &killConfig{}
	fs := flag.NewFlagSet("ares-kill", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.StringVar(&cfg.edgeAddr, "edge-addr", "", "mTLS endpoint host:port of the target Edge (required)")
	fs.StringVar(&cfg.serverName, "server-name", "", "TLS server name of the Edge certificate (required)")
	fs.StringVar(&cfg.caFile, "ca-file", "", "PEM file with the CA that signed the Edge certificate (required)")
	fs.StringVar(&cfg.certFile, "cert-file", "", "PEM file with this operator client certificate (required)")
	fs.StringVar(&cfg.keyFile, "key-file", "", "PEM file with this operator client TLS key (required)")
	fs.StringVar(&cfg.killKeyFile, "kill-key", "", "Ed25519 operator kill private key, PKCS#8 PEM (required; pinned on the Edge via -kill-pubkey-file)")
	fs.StringVar(&cfg.killKeyID, "kill-key-id", "", "kill key ID the Edge has pinned (required)")
	fs.StringVar(&cfg.target, "target", "", "target Edge server ID, or * for all edges (required)")
	fs.StringVar(&cfg.reason, "reason", "", "operator reason for the emergency stop (required)")
	fs.DurationVar(&cfg.timeout, "timeout", 10*time.Second, "bounded connect + send + ack timeout (must be > 0)")
	fs.DurationVar(&cfg.ttl, "ttl", 30*time.Second, "signed kill envelope TTL (1s..2m)")
	fs.BoolVar(&cfg.confirm, "confirm", false, "skip the interactive KILL prompt (for scripted watchdog use)")
	fs.StringVar(&cfg.evidenceDir, "evidence-dir", "", "append the signed kill and ack to the hash-chained kill audit log under this directory (kill-audit.log)")
	fs.StringVar(&cfg.verifyLog, "verify-kill-log", "", "offline mode: verify an existing kill audit log and exit; no kill is sent")
	if err := fs.Parse(args); err != nil {
		return nil, err
	}
	if fs.NArg() > 0 {
		return nil, fmt.Errorf("unexpected positional arguments: %v", fs.Args())
	}
	if cfg.verifyLog != "" {
		return cfg, nil
	}
	for flagName, value := range map[string]string{
		"edge-addr":   cfg.edgeAddr,
		"server-name": cfg.serverName,
		"ca-file":     cfg.caFile,
		"cert-file":   cfg.certFile,
		"key-file":    cfg.keyFile,
		"kill-key":    cfg.killKeyFile,
		"kill-key-id": cfg.killKeyID,
		"target":      cfg.target,
		"reason":      cfg.reason,
	} {
		if strings.TrimSpace(value) == "" {
			return nil, fmt.Errorf("-%s is required", flagName)
		}
	}
	if cfg.timeout <= 0 {
		return nil, errors.New("-timeout must be > 0")
	}
	if cfg.ttl <= 0 || cfg.ttl > 2*time.Minute {
		return nil, errors.New("-ttl must be > 0 and at most 2m")
	}
	return cfg, nil
}

func run(args []string, stdout, stderr io.Writer, stdin io.Reader) int {
	cfg, err := parseArgs(args, stderr)
	if err != nil {
		fmt.Fprintf(stderr, "ares-kill: %v\n", err)
		return exitFail
	}
	if cfg.verifyLog != "" {
		lastHash, count, err := verifyKillAuditLog(cfg.verifyLog)
		if err != nil {
			fmt.Fprintf(stderr, "ares-kill: kill audit log invalid: %v\n", err)
			return exitFail
		}
		fmt.Fprintf(stdout, "kill-audit: entries=%d chain_valid=true last_entry_hash=%s path=%s\n",
			count, lastHash, cfg.verifyLog)
		return exitOK
	}
	if !cfg.confirm {
		if err := promptConfirm(cfg, stderr, stdin); err != nil {
			fmt.Fprintf(stderr, "ares-kill: %v\n", err)
			return exitFail
		}
	}
	if err := execute(cfg, stdout, stderr); err != nil {
		fmt.Fprintf(stderr, "ares-kill: %v\n", err)
		return exitFail
	}
	return exitOK
}

func promptConfirm(cfg *killConfig, stderr io.Writer, stdin io.Reader) error {
	fmt.Fprintf(stderr, "EMERGENCY KILL target=%s edge=%s reason=%q\nThis latches SAFE_STATE on the Edge until operator restart.\nType 'KILL' to confirm: ", cfg.target, cfg.edgeAddr, cfg.reason)
	line, err := bufio.NewReader(stdin).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return fmt.Errorf("confirmation aborted: %w", err)
	}
	if strings.TrimSpace(line) != "KILL" {
		return errors.New("confirmation rejected; no kill frame was sent")
	}
	return nil
}

func execute(cfg *killConfig, stdout, stderr io.Writer) error {
	priv, err := loadEd25519PrivateKey(cfg.killKeyFile)
	if err != nil {
		return fmt.Errorf("-kill-key: %w", err)
	}

	now := time.Now().UTC()
	envelope, err := opcmd.EncodeSignedKill(cfg.killKeyID, priv, cfg.target, cfg.reason, now, cfg.ttl)
	if err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(context.Background(), cfg.timeout)
	defer cancel()

	client, err := dialEdge(ctx, cfg)
	if err != nil {
		return err
	}
	defer client.close()

	handshake, err := client.handshake(ctx, "ares-kill-operator")
	if err != nil {
		return fmt.Errorf("pipe handshake (fail-closed): %w", err)
	}

	kill := emergencyKillWithEnvelope(envelope, now.Unix())
	if err := client.sendKill(ctx, handshake.activeEpoch, kill); err != nil {
		return fmt.Errorf("send emergency kill (fail-closed): %w", err)
	}

	ack, err := client.probeSafeState(ctx, handshake.activeEpoch)
	if err != nil {
		return fmt.Errorf("SAFE_STATE ack not observed (fail-closed): %w", err)
	}

	fmt.Fprintf(stdout, "OK: edge=%s latched=SAFE_STATE reason=%q nonce=%s ack_reason=%q\n",
		cfg.target, cfg.reason, ack.nonce, ack.reason)

	return recordKillEvidence(cfg, envelope, kill, ack.reason, stdout)
}

// recordKillEvidence appends the signed kill envelope and the observed
// SAFE_STATE ack to a dedicated, hash-chained kill audit log so the operator
// action survives process exit. The frozen evidence chain's Capability enum
// has no kill value, so operator kills are audited in their own tamper-evident
// log (kill-audit.log) instead of the recon evidence chain. Audit failure
// never un-latches the Edge, but it is reported loudly.
func recordKillEvidence(cfg *killConfig, envelope string, kill *edgev1.EmergencyKill, ackReason string, stdout io.Writer) error {
	if cfg.evidenceDir == "" {
		return nil
	}
	payload := map[string]string{
		"event":            "operator_emergency_kill",
		"target":           cfg.target,
		"reason":           cfg.reason,
		"kill_key_id":      cfg.killKeyID,
		"issued_at_unix":   fmt.Sprintf("%d", kill.GetIssuedAtUnix()),
		"signed_envelope":  envelope,
		"edge_ack_reason":  ackReason,
		"recorded_at_unix": fmt.Sprintf("%d", time.Now().UTC().Unix()),
	}
	content, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("encode kill audit content: %w", err)
	}
	recordID := fmt.Sprintf("kill-%s-%d", cfg.target, time.Now().UTC().UnixNano())
	if _, err := appendKillAudit(cfg.evidenceDir+"/kill-audit.log", recordID, "operator-kill", string(content), time.Now().UTC()); err != nil {
		return fmt.Errorf("record kill audit: %w", err)
	}
	_, count, err := verifyKillAuditLog(cfg.evidenceDir + "/kill-audit.log")
	if err != nil {
		return fmt.Errorf("kill audit log failed verification after append: %w", err)
	}
	fmt.Fprintf(stdout, "kill-audit: entries=%d chain_valid=true dir=%s\n", count, cfg.evidenceDir)
	return nil
}
