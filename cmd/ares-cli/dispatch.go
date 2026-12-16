package main

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"ares/evidence"
	"ares/planner"
	edgev1 "ares/proto/ares/edge/v1"
)

const (
	dispatchConnectTimeout = 30 * time.Second
	// dispatchConnectWait bounds the pre-dispatch wait for the async mTLS
	// session: long enough for any reachable Edge, short enough that an
	// unreachable endpoint fails closed without stalling the run.
	dispatchConnectWait = 5 * time.Second
)

func validateDispatchConfig(cfg *config, operatorPub ed25519.PublicKey) error {
	if !cfg.reverify {
		return fmt.Errorf("-dispatch requires -reverify (pre-dispatch TOCTOU check is mandatory before dispatch)")
	}
	for flag, value := range map[string]string{
		"pipe-addr":        cfg.pipeAddr,
		"pipe-server-name": cfg.pipeServerName,
		"pipe-ca-file":     cfg.pipeCAFile,
		"pipe-cert-file":   cfg.pipeCertFile,
		"pipe-key-file":    cfg.pipeKeyFile,
		"pipe-client-id":   cfg.pipeClientID,
	} {
		if value == "" {
			return fmt.Errorf("-%s is required in -dispatch mode", flag)
		}
	}
	if cfg.dispatchTTL <= 0 {
		return fmt.Errorf("-dispatch-ttl must be greater than 0")
	}

	var err error
	if cfg.pipeCAPEM, err = os.ReadFile(cfg.pipeCAFile); err != nil {
		return fmt.Errorf("read pipe CA PEM: %w", err)
	}
	if cfg.pipeCertPEM, err = os.ReadFile(cfg.pipeCertFile); err != nil {
		return fmt.Errorf("read pipe certificate PEM: %w", err)
	}
	if cfg.pipeKeyPEM, err = os.ReadFile(cfg.pipeKeyFile); err != nil {
		return fmt.Errorf("read pipe key PEM: %w", err)
	}
	if cfg.pipeKeyFile == cfg.keyFile && cfg.keyFile != "" {
		return fmt.Errorf("-pipe-key-file must not reuse the operator scope-signing key file (key separation)")
	}
	cert, err := tls.X509KeyPair(cfg.pipeCertPEM, cfg.pipeKeyPEM)
	if err != nil {
		return fmt.Errorf("invalid pipe TLS material: %w", err)
	}
	if pipeKeyReusesOperatorKey(operatorPub, cert) {
		return fmt.Errorf("-pipe-key-file must not reuse the operator scope-signing key (key separation)")
	}
	return nil
}

func pipeKeyReusesOperatorKey(operatorPub ed25519.PublicKey, cert tls.Certificate) bool {
	signer, ok := cert.PrivateKey.(crypto.Signer)
	if !ok {
		return true
	}
	operatorDER, err := x509.MarshalPKIXPublicKey(operatorPub)
	if err != nil {
		return true
	}
	pipeDER, err := x509.MarshalPKIXPublicKey(signer.Public())
	if err != nil {
		return true
	}
	return bytes.Equal(operatorDER, pipeDER)
}

func runDispatch(
	cfg *config,
	stdout, stderr io.Writer,
	intent *edgev1.Intent,
	prior *edgev1.PolicyDecision,
	allowedCaps, hitlCaps map[edgev1.Capability]bool,
	scope *edgev1.SignedScope,
) int {
	var chain *evidence.Chain
	var recorder planner.EvidenceRecorder
	if cfg.verifyEvidence {
		if cfg.evidenceDir != "" {
			persisted, err := openDiskEvidence(cfg.evidenceDir)
			if err != nil {
				fmt.Fprintf(stderr, "ares-cli: evidence persistence failed: %v\n", err)
				return exitDeny
			}
			defer persisted.close()
			chain = persisted.chain
		} else {
			chain = evidence.New(evidence.NewMemoryArtifactStore(), nil)
		}
		recorder = chain
	}
	state := planner.NewDispatchState(scope, allowedCaps, hitlCaps, nil)
	dispatcher, err := planner.NewDispatcher(planner.Config{
		ClientID:    cfg.pipeClientID,
		ServerAddr:  cfg.pipeAddr,
		ServerName:  cfg.pipeServerName,
		CAPEM:       cfg.pipeCAPEM,
		CertPEM:     cfg.pipeCertPEM,
		KeyPEM:      cfg.pipeKeyPEM,
		BackoffBase: 200 * time.Millisecond,
		Recorder:    recorder,
	}, state)
	if err != nil {
		fmt.Fprintf(stderr, "ares-cli: dispatch setup failed: %v\n", err)
		return exitDeny
	}

	ctx, cancel := context.WithTimeout(context.Background(), cfg.dispatchTTL+dispatchConnectTimeout)
	defer cancel()
	dispatcher.Start(ctx)
	waitCtx, waitCancel := context.WithTimeout(ctx, dispatchConnectWait)
	waitErr := dispatcher.WaitConnected(waitCtx)
	waitCancel()
	if waitErr != nil {
		fmt.Fprintf(stderr, "ares-cli: pipe session not ready after %s; dispatch will fail closed if it never connects\n", dispatchConnectWait)
	}

	exitCode := dispatchIntent(cfg, dispatcher, stdout, stderr, intent, prior, scope)
	if chain != nil && !evidenceRunClean(dispatcher, chain, stdout, stderr) {
		return exitDeny
	}
	return exitCode
}

// diskEvidence bundles the on-disk vault and JSONL log for one dispatch
// run, resuming from any existing log so forensic records survive process
// exit.
type diskEvidence struct {
	chain *evidence.Chain
	log   *evidence.JSONLLog
}

func openDiskEvidence(dir string) (*diskEvidence, error) {
	store, err := evidence.NewFileArtifactStore(filepath.Join(dir, "artifacts"))
	if err != nil {
		return nil, err
	}
	logPath := filepath.Join(dir, "evidence.log")
	records, err := evidence.LoadRecords(logPath)
	if err != nil {
		return nil, err
	}
	log, err := evidence.OpenJSONLLog(logPath)
	if err != nil {
		return nil, err
	}
	chain, err := evidence.LoadChain(store, nil, log, records)
	if err != nil {
		log.Close()
		return nil, err
	}
	return &diskEvidence{chain: chain, log: log}, nil
}

func (d *diskEvidence) close() {
	_ = d.log.Close()
}

func dispatchIntent(
	cfg *config,
	dispatcher *planner.Dispatcher,
	stdout, stderr io.Writer,
	intent *edgev1.Intent,
	prior *edgev1.PolicyDecision,
	scope *edgev1.SignedScope,
) int {
	ctx, cancel := context.WithTimeout(context.Background(), cfg.dispatchTTL+dispatchConnectTimeout)
	defer cancel()

	final, err := dispatcher.Dispatch(ctx, intent, prior, cfg.dispatchTTL)
	if err != nil {
		fmt.Fprintf(stderr, "ares-cli: dispatch failed: %v\n", err)
		return exitDeny
	}

	fmt.Fprintf(stdout, "dispatched intent_id=%s scope_id=%s lease_ttl=%s\n", intent.GetIntentId(), scope.GetScopeId(), cfg.dispatchTTL)
	fmt.Fprintf(stdout, "edge decision=%s reason=%q\n", final.GetStatus().String(), final.GetReason())
	if final.GetStatus() == edgev1.DecisionStatus_DECISION_ALLOW {
		return exitAllow
	}
	return exitDeny
}

// evidenceRunClean verifies the run's evidence chain fail-closed: exit
// override to 1 unless the chain is valid, every entry's vault artifact
// matches its content_sha256, and no kill event went unrecorded.
func evidenceRunClean(dispatcher *planner.Dispatcher, chain *evidence.Chain, stdout, stderr io.Writer) bool {
	report := chain.Verify(context.Background())
	entries := report.Entries
	contentOK := 0
	for _, entry := range entries {
		if entry.ContentOK {
			contentOK++
		}
	}
	fmt.Fprintf(stdout, "evidence: records=%d chain_valid=%t broken_at=%d content_ok=%d/%d\n",
		len(entries), report.ChainValid, report.BrokenAt, contentOK, len(entries))
	if !report.ChainValid || contentOK != len(entries) || dispatcher.EvidenceDegraded() {
		if reason := dispatcher.EvidenceDegradedReason(); reason != nil {
			fmt.Fprintf(stderr, "ares-cli: evidence degraded: %v\n", reason)
		}
		fmt.Fprintln(stderr, "ares-cli: evidence verification failed; dispatch run not clean")
		return false
	}
	return true
}
