package main

import (
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDevPKIGeneratesValidMaterial(t *testing.T) {
	outDir := filepath.Join(t.TempDir(), "pki")
	if err := runDevPKI([]string{"-out-dir", outDir}, os.Stderr); err != nil {
		t.Fatalf("runDevPKI: %v", err)
	}

	caPEM, err := os.ReadFile(filepath.Join(outDir, "ca.pem"))
	if err != nil {
		t.Fatalf("read ca.pem: %v", err)
	}
	caBlock, _ := pem.Decode(caPEM)
	if caBlock == nil {
		t.Fatal("ca.pem must contain a PEM block")
	}
	caCert, err := x509.ParseCertificate(caBlock.Bytes)
	if err != nil {
		t.Fatalf("parse CA: %v", err)
	}
	if !caCert.IsCA {
		t.Fatal("ca.pem must be a CA certificate")
	}

	checks := []struct {
		file string
	}{
		{"server-cert.pem"},
		{"client-cert.pem"},
	}
	for _, c := range checks {
		data, err := os.ReadFile(filepath.Join(outDir, c.file))
		if err != nil {
			t.Fatalf("read %s: %v", c.file, err)
		}
		block, _ := pem.Decode(data)
		if block == nil || block.Type != "CERTIFICATE" {
			t.Fatalf("%s must be a CERTIFICATE PEM", c.file)
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			t.Fatalf("parse %s: %v", c.file, err)
		}
		if err := cert.CheckSignatureFrom(caCert); err != nil {
			t.Fatalf("%s must be signed by the CA: %v", c.file, err)
		}
		host := "localhost"
		if err := cert.VerifyHostname(host); err != nil {
			t.Fatalf("%s must be valid for localhost: %v", c.file, err)
		}
		if err := cert.VerifyHostname("127.0.0.1"); err != nil {
			t.Fatalf("%s must be valid for 127.0.0.1: %v", c.file, err)
		}
		hasClientAuth := false
		for _, eku := range cert.ExtKeyUsage {
			if eku == x509.ExtKeyUsageClientAuth {
				hasClientAuth = true
			}
		}
		if !hasClientAuth {
			t.Fatalf("%s must carry ClientAuth EKU", c.file)
		}
	}

	keyPerms := map[string]os.FileMode{
		"server-key.pem": 0o600,
		"client-key.pem": 0o600,
		"ca.pem":         0o644,
	}
	for file, want := range keyPerms {
		fi, err := os.Stat(filepath.Join(outDir, file))
		if err != nil {
			t.Fatalf("stat %s: %v", file, err)
		}
		if fi.Mode().Perm() != want {
			t.Fatalf("%s perm = %v, want %v", file, fi.Mode().Perm(), want)
		}
	}
}

func TestDevPKINoClobberPreWrite(t *testing.T) {
	outDir := t.TempDir()
	if err := runDevPKI([]string{"-out-dir", outDir}, os.Stderr); err != nil {
		t.Fatalf("first dev-pki: %v", err)
	}
	before := map[string]string{}
	for _, f := range []string{"ca.pem", "server-cert.pem", "server-key.pem", "client-cert.pem", "client-key.pem"} {
		data, err := os.ReadFile(filepath.Join(outDir, f))
		if err != nil {
			t.Fatal(err)
		}
		before[f] = string(data)
	}
	if err := runDevPKI([]string{"-out-dir", outDir}, os.Stderr); err == nil {
		t.Fatal("second dev-pki must refuse to overwrite")
	}
	for f, want := range before {
		data, _ := os.ReadFile(filepath.Join(outDir, f))
		if string(data) != want {
			t.Fatalf("%s must remain byte-identical after no-clobber abort", f)
		}
	}
}

func TestDevPKINoClobberInDirtyDirectory(t *testing.T) {
	outDir := t.TempDir()
	stray := filepath.Join(outDir, "ca.pem")
	if err := os.WriteFile(stray, []byte("keep me"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := runDevPKI([]string{"-out-dir", outDir}, os.Stderr); err == nil {
		t.Fatal("dev-pki must abort before writing anything when a target file exists")
	}
	data, _ := os.ReadFile(stray)
	if string(data) != "keep me" {
		t.Fatal("stray ca.pem must not be touched")
	}
	for _, f := range []string{"server-cert.pem", "client-key.pem"} {
		if _, err := os.Stat(filepath.Join(outDir, f)); !os.IsNotExist(err) {
			t.Fatalf("%s must not be written when the abort happens pre-write", f)
		}
	}
}

func TestDevPKIFailClosed(t *testing.T) {
	dir := t.TempDir()
	if err := runDevPKI([]string{"-out-dir", "  "}, os.Stderr); err == nil {
		t.Fatal("empty -out-dir must fail")
	}
	if err := runDevPKI([]string{"-out-dir", filepath.Join(dir, "pki"), "-hours", "0"}, os.Stderr); err == nil {
		t.Fatal("-hours 0 must fail")
	}
	if err := runDevPKI([]string{"-out-dir", filepath.Join(dir, "pki"), "extra"}, os.Stderr); err == nil {
		t.Fatal("positional args must fail")
	}
}

func TestWriteFileNoClobber(t *testing.T) {
	path := filepath.Join(t.TempDir(), "f")
	if err := writeFileNoClobber(path, []byte("first"), 0o600); err != nil {
		t.Fatalf("first write: %v", err)
	}
	if err := writeFileNoClobber(path, []byte("second"), 0o600); err == nil {
		t.Fatal("second write must fail")
	}
	data, _ := os.ReadFile(path)
	if string(data) != "first" {
		t.Fatal("existing file content must be preserved")
	}
	if strings.Contains(string(data), "second") {
		t.Fatal("must not truncate")
	}
}
