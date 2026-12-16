package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"flag"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"
)

func runDevPKI(args []string, stderr io.Writer) error {
	fs := flag.NewFlagSet("dev-pki", flag.ContinueOnError)
	fs.SetOutput(stderr)
	outDir := fs.String("out-dir", "", "directory for ca.pem, server-{cert,key}.pem and client-{cert,key}.pem (required)")
	hours := fs.Int("hours", 24, "certificate validity in hours (must be > 0)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected positional argument %q", fs.Arg(0))
	}
	if strings.TrimSpace(*outDir) == "" {
		return fmt.Errorf("-out-dir is required")
	}
	if *hours <= 0 {
		return fmt.Errorf("-hours must be > 0, got %d", *hours)
	}

	targets := []string{
		filepath.Join(*outDir, "ca.pem"),
		filepath.Join(*outDir, "server-cert.pem"),
		filepath.Join(*outDir, "server-key.pem"),
		filepath.Join(*outDir, "client-cert.pem"),
		filepath.Join(*outDir, "client-key.pem"),
	}
	for _, path := range targets {
		if _, err := os.Stat(path); err == nil {
			return fmt.Errorf("refusing to overwrite existing file %s", path)
		} else if !os.IsNotExist(err) {
			return err
		}
	}
	if err := os.MkdirAll(*outDir, 0o755); err != nil {
		return err
	}

	caPEM, caKey, err := generateDevCA(*hours)
	if err != nil {
		return err
	}
	serverCertPEM, serverKeyPEM, err := generateDevLeaf(caPEM, caKey, *hours, "ares-acc-dev-server", []string{"localhost"}, []net.IP{net.ParseIP("127.0.0.1")})
	if err != nil {
		return err
	}
	clientCertPEM, clientKeyPEM, err := generateDevLeaf(caPEM, caKey, *hours, "ares-acc-dev-client", []string{"localhost"}, []net.IP{net.ParseIP("127.0.0.1")})
	if err != nil {
		return err
	}

	writes := []struct {
		path string
		data []byte
		perm os.FileMode
	}{
		{targets[0], caPEM, 0o644},
		{targets[1], serverCertPEM, 0o644},
		{targets[2], serverKeyPEM, 0o600},
		{targets[3], clientCertPEM, 0o644},
		{targets[4], clientKeyPEM, 0o600},
	}
	for _, w := range writes {
		if err := writeFileNoClobber(w.path, w.data, w.perm); err != nil {
			return err
		}
	}
	fmt.Fprintln(stderr, "WARNING: dev-pki material is for local non-production testing only; keys are unencrypted and never leave this directory unattended in a real deployment")
	fmt.Fprintf(stderr, "ares-acc: wrote CA, server and client certificates under %s\n", *outDir)
	return nil
}

func generateDevCA(hours int) ([]byte, ed25519.PrivateKey, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("generate CA key: %w", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: "ares-acc-dev-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Duration(hours) * time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		return nil, nil, fmt.Errorf("create CA certificate: %w", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), priv, nil
}

func generateDevLeaf(caPEM []byte, caKey ed25519.PrivateKey, hours int, cn string, dnsNames []string, ips []net.IP) (certPEM, keyPEM []byte, err error) {
	block, _ := pem.Decode(caPEM)
	if block == nil {
		return nil, nil, fmt.Errorf("decode CA PEM")
	}
	caCert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, nil, fmt.Errorf("parse CA certificate: %w", err)
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("generate leaf key: %w", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Duration(hours) * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
		DNSNames:     dnsNames,
		IPAddresses:  ips,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, pub, caKey)
	if err != nil {
		return nil, nil, fmt.Errorf("create leaf certificate: %w", err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, nil, fmt.Errorf("marshal leaf key: %w", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), nil
}
