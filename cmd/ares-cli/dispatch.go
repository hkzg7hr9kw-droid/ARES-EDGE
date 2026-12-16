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
	"time"

	"ares/planner"
	edgev1 "ares/proto/ares/edge/v1"
)

const dispatchConnectTimeout = 30 * time.Second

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
	state := planner.NewDispatchState(scope, allowedCaps, hitlCaps, nil)
	dispatcher, err := planner.NewDispatcher(planner.Config{
		ClientID:    cfg.pipeClientID,
		ServerAddr:  cfg.pipeAddr,
		ServerName:  cfg.pipeServerName,
		CAPEM:       cfg.pipeCAPEM,
		CertPEM:     cfg.pipeCertPEM,
		KeyPEM:      cfg.pipeKeyPEM,
		BackoffBase: 200 * time.Millisecond,
	}, state)
	if err != nil {
		fmt.Fprintf(stderr, "ares-cli: dispatch setup failed: %v\n", err)
		return exitDeny
	}

	ctx, cancel := context.WithTimeout(context.Background(), cfg.dispatchTTL+dispatchConnectTimeout)
	defer cancel()
	dispatcher.Start(ctx)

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
