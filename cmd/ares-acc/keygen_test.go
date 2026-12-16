package main

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
)

func tempPath(t *testing.T, name string) string {
	t.Helper()
	return filepath.Join(t.TempDir(), name)
}

func TestKeygenRoundTripAndPerms(t *testing.T) {
	privPath := tempPath(t, "operator.pem")
	pubPath := tempPath(t, "operator.pub")

	if err := runKeygen([]string{"-out-priv", privPath, "-out-pub", pubPath}, os.Stderr); err != nil {
		t.Fatalf("runKeygen: %v", err)
	}

	privData, err := os.ReadFile(privPath)
	if err != nil {
		t.Fatalf("read private key: %v", err)
	}
	if fi, err := os.Stat(privPath); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("private key perm = %v, want 0600", fi.Mode().Perm())
	}
	block, _ := pem.Decode(privData)
	if block == nil || block.Type != "PRIVATE KEY" {
		t.Fatalf("private key must be PKCS#8 PEM \"PRIVATE KEY\", got %+v", block)
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		t.Fatalf("ParsePKCS8PrivateKey: %v", err)
	}
	priv, ok := parsed.(ed25519.PrivateKey)
	if !ok {
		t.Fatalf("parsed key is %T, want ed25519.PrivateKey", parsed)
	}

	pubData, err := os.ReadFile(pubPath)
	if err != nil {
		t.Fatalf("read public key: %v", err)
	}
	if fi, err := os.Stat(pubPath); err != nil || fi.Mode().Perm() != 0o644 {
		t.Fatalf("public key perm = %v, want 0644", fi.Mode().Perm())
	}
	pubBlock, _ := pem.Decode(pubData)
	if pubBlock == nil || pubBlock.Type != "PUBLIC KEY" {
		t.Fatalf("public key must be PKIX PEM \"PUBLIC KEY\", got %+v", pubBlock)
	}
	pubParsed, err := x509.ParsePKIXPublicKey(pubBlock.Bytes)
	if err != nil {
		t.Fatalf("ParsePKIXPublicKey: %v", err)
	}
	pub, ok := pubParsed.(ed25519.PublicKey)
	if !ok {
		t.Fatalf("parsed key is %T, want ed25519.PublicKey", pubParsed)
	}

	msg := []byte("ares-acc keygen round trip")
	if !ed25519.Verify(pub, msg, ed25519.Sign(priv, msg)) {
		t.Fatal("generated public key must verify signatures of the generated private key")
	}
}

func TestKeygenNoClobber(t *testing.T) {
	privPath := tempPath(t, "k.pem")
	pubPath := tempPath(t, "k.pub")
	if err := runKeygen([]string{"-out-priv", privPath, "-out-pub", pubPath}, os.Stderr); err != nil {
		t.Fatalf("first keygen: %v", err)
	}
	privBefore, _ := os.ReadFile(privPath)
	pubBefore, _ := os.ReadFile(pubPath)

	err := runKeygen([]string{"-out-priv", privPath, "-out-pub", pubPath}, os.Stderr)
	if err == nil {
		t.Fatal("second keygen must refuse to overwrite")
	}
	privAfter, _ := os.ReadFile(privPath)
	pubAfter, _ := os.ReadFile(pubPath)
	if string(privBefore) != string(privAfter) || string(pubBefore) != string(pubAfter) {
		t.Fatal("no-clobber must leave existing files byte-identical")
	}
}

func TestKeygenFailClosed(t *testing.T) {
	dir := t.TempDir()
	cases := []struct {
		name string
		args []string
	}{
		{"missing out-priv", []string{"-out-pub", filepath.Join(dir, "p.pub")}},
		{"missing out-pub", []string{"-out-priv", filepath.Join(dir, "k.pem")}},
		{"empty out-priv", []string{"-out-priv", "   ", "-out-pub", filepath.Join(dir, "p.pub")}},
		{"positional arg", []string{"-out-priv", filepath.Join(dir, "k.pem"), "-out-pub", filepath.Join(dir, "p.pub"), "extra"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := runKeygen(tc.args, os.Stderr); err == nil {
				t.Fatalf("expected failure for %s", tc.name)
			}
		})
	}
}

func TestKeygenCleanupOnFailedPublicWrite(t *testing.T) {
	dir := t.TempDir()
	privPath := filepath.Join(dir, "k.pem")
	if err := runKeygen([]string{"-out-priv", privPath, "-out-pub", dir}, os.Stderr); err == nil {
		t.Fatal("public-key path being a directory must fail")
	}
	if _, err := os.Stat(privPath); !os.IsNotExist(err) {
		t.Fatal("failed keygen must not leave a half-written private key")
	}
}
