package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func genOperatorKeyPEM(t *testing.T) (string, ed25519.PrivateKey) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate operator key: %v", err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatalf("marshal operator key: %v", err)
	}
	path := filepath.Join(t.TempDir(), "operator.pem")
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	if err := os.WriteFile(path, append(pemBytes, '\n'), 0o600); err != nil {
		t.Fatalf("write operator key: %v", err)
	}
	return path, priv
}

func writePipeTLSFiles(t *testing.T, leafKey ed25519.PrivateKey) (caPath, certPath, keyPath string) {
	t.Helper()
	caPub, caPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate CA: %v", err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "pipe-test-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		DNSNames:              []string{"localhost"},
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, caPub, caPriv)
	if err != nil {
		t.Fatalf("create CA: %v", err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatalf("parse CA: %v", err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "planner-test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"localhost"},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, leafKey.Public(), caPriv)
	if err != nil {
		t.Fatalf("create leaf: %v", err)
	}
	dir := t.TempDir()
	caPath = filepath.Join(dir, "ca.pem")
	certPath = filepath.Join(dir, "client-cert.pem")
	keyPath = filepath.Join(dir, "client-key.pem")
	write := func(path string, block *pem.Block) {
		if err := os.WriteFile(path, pem.EncodeToMemory(block), 0o600); err != nil {
			t.Fatalf("write %s: %v", path, err)
		}
	}
	write(caPath, &pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	write(certPath, &pem.Block{Type: "CERTIFICATE", Bytes: leafDER})
	leafDERKey, err := x509.MarshalPKCS8PrivateKey(leafKey)
	if err != nil {
		t.Fatalf("marshal leaf key: %v", err)
	}
	write(keyPath, &pem.Block{Type: "PRIVATE KEY", Bytes: leafDERKey})
	return caPath, certPath, keyPath
}

func dispatchArgs(t *testing.T, keyPath string) []string {
	caPath, certPath, pipeKeyPath := writePipeTLSFiles(t, mustFreshKey(t))
	return []string{
		"-key-file", keyPath, "-issuer-key-id", testKeyID,
		"-cap", "dns", "-target", testDNSHost, "-allow-targets", testDNSHost,
		"-config", dnsProfile(t), "-reverify", "-dispatch",
		"-pipe-addr", "127.0.0.1:1", "-pipe-server-name", "localhost",
		"-pipe-ca-file", caPath, "-pipe-cert-file", certPath, "-pipe-key-file", pipeKeyPath,
		"-pipe-client-id", "planner-cli-test",
	}
}

func mustFreshKey(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate pipe key: %v", err)
	}
	return priv
}

func TestDispatchRequiresReverify(t *testing.T) {
	keyPath, _ := genOperatorKeyPEM(t)
	args := dispatchArgs(t, keyPath)
	filtered := []string{}
	for _, arg := range args {
		if arg == "-reverify" {
			continue
		}
		filtered = append(filtered, arg)
	}
	res := runCLI(t, filtered...)
	if res.exitCode != 1 {
		t.Fatalf("-dispatch without -reverify must exit 1, got %d", res.exitCode)
	}
	if !strings.Contains(res.stderr, "-dispatch requires -reverify") {
		t.Fatalf("expected require-reverify error, got: %s", res.stderr)
	}
}

func TestDispatchModeMissingPipeFlagsFailsClosed(t *testing.T) {
	keyPath, _ := genOperatorKeyPEM(t)
	base := dispatchArgs(t, keyPath)
	removable := []string{
		"-pipe-addr",
		"-pipe-server-name",
		"-pipe-ca-file",
		"-pipe-cert-file",
		"-pipe-key-file",
		"-pipe-client-id",
	}
	for _, flag := range removable {
		filtered := []string{}
		for i := 0; i < len(base); i++ {
			if base[i] == flag {
				i++
				continue
			}
			filtered = append(filtered, base[i])
		}
		res := runCLI(t, filtered...)
		if res.exitCode != 1 {
			t.Fatalf("missing %s in -dispatch mode must exit 1, got %d", flag, res.exitCode)
		}
		if !strings.Contains(res.stderr, "required in -dispatch mode") {
			t.Fatalf("expected missing-flag error for %s, got: %s", flag, res.stderr)
		}
	}
}

func TestDispatchPipeKeyFileReuseRejected(t *testing.T) {
	keyPath, _ := genOperatorKeyPEM(t)
	caPath, certPath, _ := writePipeTLSFiles(t, mustFreshKey(t))
	res := runCLI(t, "-key-file", keyPath, "-issuer-key-id", testKeyID,
		"-cap", "dns", "-target", testDNSHost, "-allow-targets", testDNSHost,
		"-config", dnsProfile(t), "-reverify", "-dispatch",
		"-pipe-addr", "127.0.0.1:1", "-pipe-server-name", "localhost",
		"-pipe-ca-file", caPath, "-pipe-cert-file", certPath, "-pipe-key-file", keyPath,
		"-pipe-client-id", "planner-cli-test")
	if res.exitCode != 1 {
		t.Fatalf("reusing -key-file as -pipe-key-file must exit 1, got %d", res.exitCode)
	}
	if !strings.Contains(res.stderr, "key separation") {
		t.Fatalf("expected key-separation error, got: %s", res.stderr)
	}
}

func TestDispatchPipeKeyParsedReuseRejected(t *testing.T) {
	keyPath, opPriv := genOperatorKeyPEM(t)
	caPath, certPath, _ := writePipeTLSFiles(t, opPriv)
	der, err := x509.MarshalPKCS8PrivateKey(opPriv)
	if err != nil {
		t.Fatalf("marshal pipe key: %v", err)
	}
	sameKeyOtherFile := filepath.Join(t.TempDir(), "pipe-key.pem")
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	if err := os.WriteFile(sameKeyOtherFile, append([]byte("\n"), pemBytes...), 0o600); err != nil {
		t.Fatalf("write pipe key: %v", err)
	}
	res := runCLI(t, "-key-file", keyPath, "-issuer-key-id", testKeyID,
		"-cap", "dns", "-target", testDNSHost, "-allow-targets", testDNSHost,
		"-config", dnsProfile(t), "-reverify", "-dispatch",
		"-pipe-addr", "127.0.0.1:1", "-pipe-server-name", "localhost",
		"-pipe-ca-file", caPath, "-pipe-cert-file", certPath, "-pipe-key-file", sameKeyOtherFile,
		"-pipe-client-id", "planner-cli-test")
	if res.exitCode != 1 {
		t.Fatalf("re-encoded operator key as pipe key must exit 1, got %d", res.exitCode)
	}
	if !strings.Contains(res.stderr, "key separation") {
		t.Fatalf("expected key-separation error for parsed reuse, got: %s", res.stderr)
	}
}

func TestDispatchInvalidCAMFailsClosed(t *testing.T) {
	keyPath, _ := genOperatorKeyPEM(t)
	caPath := writeFile(t, "bad-ca.pem", "not a certificate")
	_, certPath, keyPathPipe := writePipeTLSFiles(t, mustFreshKey(t))
	res := runCLI(t, "-key-file", keyPath, "-issuer-key-id", testKeyID,
		"-cap", "dns", "-target", testDNSHost, "-allow-targets", testDNSHost,
		"-config", dnsProfile(t), "-reverify", "-dispatch",
		"-pipe-addr", "127.0.0.1:1", "-pipe-server-name", "localhost",
		"-pipe-ca-file", caPath, "-pipe-cert-file", certPath, "-pipe-key-file", keyPathPipe,
		"-pipe-client-id", "planner-cli-test")
	if res.exitCode != 1 {
		t.Fatalf("invalid pipe CA must exit 1, got %d", res.exitCode)
	}
	if !strings.Contains(res.stderr, "dispatch setup failed") {
		t.Fatalf("expected dispatch setup failure, got: %s", res.stderr)
	}
}

func TestDispatchTTLZeroRejected(t *testing.T) {
	keyPath, _ := genOperatorKeyPEM(t)
	caPath, certPath, keyPathPipe := writePipeTLSFiles(t, mustFreshKey(t))
	res := runCLI(t, "-key-file", keyPath, "-issuer-key-id", testKeyID,
		"-cap", "dns", "-target", testDNSHost, "-allow-targets", testDNSHost,
		"-config", dnsProfile(t), "-reverify", "-dispatch",
		"-pipe-addr", "127.0.0.1:1", "-pipe-server-name", "localhost",
		"-pipe-ca-file", caPath, "-pipe-cert-file", certPath, "-pipe-key-file", keyPathPipe,
		"-pipe-client-id", "planner-cli-test", "-dispatch-ttl", "0s")
	if res.exitCode != 1 {
		t.Fatalf("-dispatch-ttl 0 must exit 1, got %d", res.exitCode)
	}
	if !strings.Contains(res.stderr, "-dispatch-ttl must be greater than 0") {
		t.Fatalf("expected ttl error, got: %s", res.stderr)
	}
}

func TestVerifyEvidenceRequiresDispatch(t *testing.T) {
	keyPath, _ := genOperatorKeyPEM(t)
	base := dispatchArgs(t, keyPath)
	filtered := []string{}
	for _, arg := range base {
		if arg == "-dispatch" {
			continue
		}
		filtered = append(filtered, arg)
	}
	res := runCLI(t, append(filtered, "-verify-evidence")...)
	if res.exitCode != 1 {
		t.Fatalf("-verify-evidence without -dispatch must exit 1, got %d", res.exitCode)
	}
	if !strings.Contains(res.stderr, "-verify-evidence requires -dispatch") {
		t.Fatalf("expected requires-dispatch error, got: %s", res.stderr)
	}
}

func TestDispatchVerifyEvidenceSummaryPrinted(t *testing.T) {
	keyPath, _ := genOperatorKeyPEM(t)
	res := runCLI(t, append(dispatchArgs(t, keyPath), "-verify-evidence")...)
	if res.exitCode != 1 {
		t.Fatalf("dispatch to unreachable edge must exit 1, got %d", res.exitCode)
	}
	if !strings.Contains(res.stdout, "evidence: records=") {
		t.Fatalf("expected evidence summary on stdout, got: %s", res.stdout)
	}
	if !strings.Contains(res.stdout, "chain_valid=true") || !strings.Contains(res.stdout, "content_ok=") {
		t.Fatalf("expected clean evidence summary, got: %s", res.stdout)
	}
	if !strings.Contains(res.stderr, "dispatch failed") {
		t.Fatalf("expected dispatch failure on stderr, got: %s", res.stderr)
	}
}

func TestEvidenceDirRequiresDispatchAndVerify(t *testing.T) {
	keyPath, _ := genOperatorKeyPEM(t)
	base := dispatchArgs(t, keyPath)
	filtered := []string{}
	for _, arg := range base {
		if arg == "-verify-evidence" || arg == "-dispatch" {
			continue
		}
		filtered = append(filtered, arg)
	}
	res := runCLI(t, append(filtered, "-evidence-dir", t.TempDir())...)
	if res.exitCode != 1 {
		t.Fatalf("-evidence-dir without -dispatch/-verify-evidence must exit 1, got %d", res.exitCode)
	}
	if !strings.Contains(res.stderr, "-evidence-dir requires -dispatch and -verify-evidence") {
		t.Fatalf("expected evidence-dir requirement error, got: %s", res.stderr)
	}
}

func TestEvidenceDirPersistsLogAndArtifactsAcrossRuns(t *testing.T) {
	keyPath, _ := genOperatorKeyPEM(t)
	dir := t.TempDir()
	logPath := filepath.Join(dir, "evidence.log")

	res := runCLI(t, append(dispatchArgs(t, keyPath), "-verify-evidence", "-evidence-dir", dir)...)
	if res.exitCode != 1 {
		t.Fatalf("dispatch to unreachable edge must exit 1, got %d", res.exitCode)
	}
	if !strings.Contains(res.stdout, "evidence: records=1") {
		t.Fatalf("first run must record one outcome, got: %s", res.stdout)
	}
	logBytes, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("evidence.log must exist after run 1: %v", err)
	}
	firstLines := strings.Count(string(logBytes), "\n")
	if firstLines != 1 {
		t.Fatalf("expected 1 JSONL line after run 1, got %d", firstLines)
	}
	artifacts, err := os.ReadDir(filepath.Join(dir, "artifacts"))
	if err != nil || len(artifacts) != 1 {
		t.Fatalf("expected 1 artifact file after run 1, err=%v", err)
	}

	res = runCLI(t, append(dispatchArgs(t, keyPath), "-verify-evidence", "-evidence-dir", dir)...)
	if res.exitCode != 1 {
		t.Fatalf("second run must exit 1, got %d", res.exitCode)
	}
	logBytes, err = os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("evidence.log must exist after run 2: %v", err)
	}
	if lines := strings.Count(string(logBytes), "\n"); lines != 2 {
		t.Fatalf("expected 2 JSONL lines after run 2 (resumed chain), got %d", lines)
	}
	if !strings.Contains(res.stdout, "evidence: records=2") {
		t.Fatalf("second run summary must cover the resumed chain, got: %s", res.stdout)
	}
	if !strings.Contains(res.stdout, "chain_valid=true") || !strings.Contains(res.stdout, "content_ok=2/2") {
		t.Fatalf("resumed chain must verify across the restart boundary, got: %s", res.stdout)
	}
}
