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

func writeTempFile(t *testing.T, name string, content []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatalf("write %s: %v", name, err)
	}
	return path
}

func writeEd25519PubKeyPEM(t *testing.T, pub ed25519.PublicKey) []byte {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatalf("MarshalPKIXPublicKey: %v", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
}

func validBaseArgs(t *testing.T) []string {
	t.Helper()
	return []string{
		"-listen", "127.0.0.1:0",
		"-server-id", "ares-edge-test",
	}
}

func TestRunFailsClosedOnMissingRequiredFlags(t *testing.T) {
	cases := [][]string{
		{"-server-id", "e", "-ca-file", "ca", "-cert-file", "c", "-key-file", "k", "-allowed-caps", "dns", "-issuer-pubkey-file", "k1=p"},
		{"-listen", "127.0.0.1:0", "-ca-file", "ca", "-cert-file", "c", "-key-file", "k", "-allowed-caps", "dns", "-issuer-pubkey-file", "k1=p"},
		{"-listen", "127.0.0.1:0", "-server-id", "e", "-cert-file", "c", "-key-file", "k", "-allowed-caps", "dns", "-issuer-pubkey-file", "k1=p"},
		{"-listen", "127.0.0.1:0", "-server-id", "e", "-ca-file", "ca", "-key-file", "k", "-allowed-caps", "dns", "-issuer-pubkey-file", "k1=p"},
		{"-listen", "127.0.0.1:0", "-server-id", "e", "-ca-file", "ca", "-cert-file", "c", "-allowed-caps", "dns", "-issuer-pubkey-file", "k1=p"},
	}
	for i, args := range cases {
		t.Run(strings.Join([]string{"missing", string(rune('a' + i))}, "-"), func(t *testing.T) {
			if code := run(args, os.Stdout, os.Stderr); code != exitFail {
				t.Fatalf("expected exit %d for missing required flag, got %d", exitFail, code)
			}
		})
	}
}

func TestRunFailsClosedOnNoIssuerKeys(t *testing.T) {
	args := append(validBaseArgs(t),
		"-ca-file", "ca.pem", "-cert-file", "cert.pem", "-key-file", "key.pem",
		"-allowed-caps", "dns",
	)
	if code := run(args, os.Stdout, os.Stderr); code != exitFail {
		t.Fatalf("no issuer keys must fail closed, got exit %d", code)
	}
}

func TestRunFailsClosedOnInvalidPEMFiles(t *testing.T) {
	issuerPub, _, _ := ed25519.GenerateKey(rand.Reader)
	issuerPubPath := writeTempFile(t, "issuer.pem", writeEd25519PubKeyPEM(t, issuerPub))
	caPath := writeTempFile(t, "ca.pem", []byte("not a pem"))

	args := append(validBaseArgs(t),
		"-ca-file", caPath, "-cert-file", "cert.pem", "-key-file", "key.pem",
		"-allowed-caps", "dns",
		"-issuer-pubkey-file", "issuer="+issuerPubPath,
	)
	if code := run(args, os.Stdout, os.Stderr); code != exitFail {
		t.Fatalf("invalid CA PEM must fail closed, got exit %d", code)
	}
}

func TestRunFailsClosedOnEmptyAllowedCaps(t *testing.T) {
	if code := run(append(validBaseArgs(t), "-ca-file", "ca", "-cert-file", "c", "-key-file", "k", "-allowed-caps", "  ", "-issuer-pubkey-file", "k1=p"), os.Stdout, os.Stderr); code != exitFail {
		t.Fatalf("empty -allowed-caps must fail closed, got exit %d", code)
	}
}

func TestRunFailsClosedOnUnknownCapability(t *testing.T) {
	issuerPub, _, _ := ed25519.GenerateKey(rand.Reader)
	issuerPubPath := writeTempFile(t, "issuer.pem", writeEd25519PubKeyPEM(t, issuerPub))
	args := append(validBaseArgs(t),
		"-ca-file", "ca.pem", "-cert-file", "cert.pem", "-key-file", "key.pem",
		"-allowed-caps", "dns,ssh",
		"-issuer-pubkey-file", "issuer="+issuerPubPath,
	)
	if code := run(args, os.Stdout, os.Stderr); code != exitFail {
		t.Fatalf("unknown capability must fail closed, got exit %d", code)
	}
}

func TestRunFailsClosedOnMalformedIssuerSpec(t *testing.T) {
	args := append(validBaseArgs(t),
		"-ca-file", "ca.pem", "-cert-file", "cert.pem", "-key-file", "key.pem",
		"-allowed-caps", "dns",
		"-issuer-pubkey-file", "no-path-here",
	)
	if code := run(args, os.Stdout, os.Stderr); code != exitFail {
		t.Fatalf("malformed issuer spec must fail closed, got exit %d", code)
	}
}

func TestBuildServerHappyPath(t *testing.T) {
	caPEM, caKey := generateMainTestCA(t)
	serverCertPEM, serverKeyPEM := generateMainTestCert(t, caPEM, caKey)
	caPath := writeTempFile(t, "ca.pem", caPEM)
	certPath := writeTempFile(t, "cert.pem", serverCertPEM)
	keyPath := writeTempFile(t, "key.pem", serverKeyPEM)
	issuerPub, _, _ := ed25519.GenerateKey(rand.Reader)
	issuerPubPath := writeTempFile(t, "issuer.pem", writeEd25519PubKeyPEM(t, issuerPub))

	cfg := &edgeConfig{
		listen:         "127.0.0.1:0",
		serverID:       "ares-edge-ok",
		caFile:         caPath,
		certFile:       certPath,
		keyFile:        keyPath,
		allowedCapsRaw: "dns,http,portscan",
		issuerKeyFiles: stringList{"issuer=" + issuerPubPath},
		execTimeout:    time.Second,
	}
	server, err := buildServer(cfg, os.Stderr)
	if err != nil {
		t.Fatalf("buildServer: %v", err)
	}
	if server == nil {
		t.Fatal("expected a server")
	}
}

func TestLoadEd25519PublicKeyRejectsNonEd25519AndGarbage(t *testing.T) {
	if _, err := loadEd25519PublicKey(filepath.Join(t.TempDir(), "missing.pem")); err == nil {
		t.Fatal("missing file must error")
	}
	garbage := writeTempFile(t, "garbage.pem", []byte("hello world"))
	if _, err := loadEd25519PublicKey(garbage); err == nil {
		t.Fatal("garbage file must error")
	}
	rsaPath := writeTempFile(t, "ed25519-wrong-type.pem", []byte("not-a-real-key"))
	if _, err := loadEd25519PublicKey(rsaPath); err == nil {
		t.Fatal("invalid key PEM must error")
	}
}

// --- main-test PKI helpers (mirror of the edge test setup) ---

func generateMainTestCA(t *testing.T) ([]byte, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "ares-edge-main-test-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), priv
}

func generateMainTestCert(t *testing.T, caPEM []byte, caKey ed25519.PrivateKey) ([]byte, []byte) {
	t.Helper()
	block, _ := pem.Decode(caPEM)
	if block == nil {
		t.Fatal("decode CA PEM")
	}
	caCert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: "ares-edge-main-test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, pub, caKey)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatalf("MarshalPKCS8PrivateKey: %v", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	return certPEM, keyPEM
}
