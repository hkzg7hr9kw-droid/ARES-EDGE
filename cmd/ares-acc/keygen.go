package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
)

func runKeygen(args []string, stderr io.Writer) error {
	fs := flag.NewFlagSet("keygen", flag.ContinueOnError)
	fs.SetOutput(stderr)
	outPriv := fs.String("out-priv", "", "path for the PKCS#8 Ed25519 private key PEM (mode 0600, required)")
	outPub := fs.String("out-pub", "", "path for the PKIX Ed25519 public key PEM (mode 0644, required)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected positional argument %q", fs.Arg(0))
	}
	if strings.TrimSpace(*outPriv) == "" {
		return fmt.Errorf("-out-priv is required")
	}
	if strings.TrimSpace(*outPub) == "" {
		return fmt.Errorf("-out-pub is required")
	}

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return fmt.Errorf("generate keypair: %w", err)
	}

	privDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return fmt.Errorf("marshal private key: %w", err)
	}
	privPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privDER})
	if err := writeFileNoClobber(*outPriv, privPEM, 0o600); err != nil {
		return err
	}

	pubDER, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return fmt.Errorf("marshal public key: %w", err)
	}
	pubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER})
	if err := writeFileNoClobber(*outPub, pubPEM, 0o644); err != nil {
		os.Remove(*outPriv)
		return err
	}
	fmt.Fprintf(stderr, "ares-acc: wrote private key %s (0600) and public key %s (0644)\n", *outPriv, *outPub)
	return nil
}
