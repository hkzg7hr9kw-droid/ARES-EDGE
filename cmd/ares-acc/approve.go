package main

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"
)

// hitlApprovalDomain must stay byte-identical to the frozen cmd/ares-cli
// verifier (cmd/ares-cli/main.go hitlApprovalDomain).
const hitlApprovalDomain = "ares-acc:hitl-approval:v1:"

var capabilityByName = map[string]bool{
	"dns":      true,
	"http":     true,
	"portscan": true,
}

type hitlApproval struct {
	ApprovalID    string `json:"approval_id"`
	IntentID      string `json:"intent_id"`
	ScopeID       string `json:"scope_id"`
	Capability    string `json:"capability"`
	ExecutionID   string `json:"execution_id"`
	ApproverKeyID string `json:"approver_key_id"`
	Approved      bool   `json:"approved"`
	ExpiresAtUnix int64  `json:"expires_at_unix"`
	Signature     []byte `json:"signature"`
}

func runApprove(args []string, stderr io.Writer) error {
	fs := flag.NewFlagSet("approve", flag.ContinueOnError)
	fs.SetOutput(stderr)
	keyFile := fs.String("key-file", "", "approver Ed25519 private key, PKCS#8 PEM (required)")
	approverKeyID := fs.String("approver-key-id", "", "approver key ID recorded in the artifact (required)")
	approvalID := fs.String("approval-id", "", "unique approval_id (required)")
	intentID := fs.String("intent-id", "", "intent_id the approval binds to (required)")
	scopeID := fs.String("scope-id", "", "scope_id the approval binds to (required)")
	capName := fs.String("cap", "", "capability: dns, http, or portscan (required)")
	executionID := fs.String("execution-id", "", "execution_id the approval binds to (required)")
	ttlSeconds := fs.Int("ttl-seconds", 0, "approval validity in seconds, UTC (must be > 0)")
	approved := fs.Bool("approved", true, "approval decision; false artifacts exist for negative tests and always fail ares-cli verification")
	out := fs.String("out", "", "output JSON artifact path (required, no-clobber)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected positional argument %q", fs.Arg(0))
	}

	for flagName, value := range map[string]string{
		"key-file":        *keyFile,
		"approver-key-id": *approverKeyID,
		"approval-id":     *approvalID,
		"intent-id":       *intentID,
		"scope-id":        *scopeID,
		"cap":             *capName,
		"execution-id":    *executionID,
		"out":             *out,
	} {
		if strings.TrimSpace(value) == "" {
			return fmt.Errorf("-%s is required", flagName)
		}
	}
	capability := strings.ToLower(strings.TrimSpace(*capName))
	if !capabilityByName[capability] {
		return fmt.Errorf("-cap: unknown capability %q (allowed: dns, http, portscan)", *capName)
	}
	if *ttlSeconds <= 0 {
		return fmt.Errorf("-ttl-seconds must be > 0, got %d", *ttlSeconds)
	}

	priv, err := loadEd25519PrivateKey(*keyFile)
	if err != nil {
		return fmt.Errorf("-key-file: %w", err)
	}

	artifact := &hitlApproval{
		ApprovalID:    *approvalID,
		IntentID:      *intentID,
		ScopeID:       *scopeID,
		Capability:    capability,
		ExecutionID:   *executionID,
		ApproverKeyID: *approverKeyID,
		Approved:      *approved,
		ExpiresAtUnix: time.Now().UTC().Add(time.Duration(*ttlSeconds) * time.Second).Unix(),
	}
	canonical, err := canonicalHITLApprovalBytes(artifact)
	if err != nil {
		return err
	}
	artifact.Signature = ed25519.Sign(priv, canonical)

	data, err := json.Marshal(artifact)
	if err != nil {
		return fmt.Errorf("marshal approval artifact: %w", err)
	}
	if err := writeFileNoClobber(*out, data, 0o600); err != nil {
		return err
	}
	fmt.Fprintf(stderr, "ares-acc: wrote approval %s approval_id=%s expires_at_unix=%d\n", *out, artifact.ApprovalID, artifact.ExpiresAtUnix)
	return nil
}

func loadEd25519PrivateKey(path string) (ed25519.PrivateKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read: %w", err)
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("no PEM block found (want PKCS#8 \"PRIVATE KEY\")")
	}
	if block.Type != "PRIVATE KEY" {
		return nil, fmt.Errorf("unsupported PEM block type %q (want PKCS#8 \"PRIVATE KEY\")", block.Type)
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse PKCS#8 private key: %w", err)
	}
	priv, ok := parsed.(ed25519.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("key is %T, want Ed25519 private key", parsed)
	}
	return priv, nil
}

func writeHITLLenString(buf *byteWriter, s string) {
	var b [4]byte
	l := len(s)
	b[0] = byte(l >> 24)
	b[1] = byte(l >> 16)
	b[2] = byte(l >> 8)
	b[3] = byte(l)
	buf.write(b[:])
	buf.writeString(s)
}

func writeHITLUint64(buf *byteWriter, v uint64) {
	var b [8]byte
	for i := 0; i < 8; i++ {
		b[i] = byte(v >> (56 - 8*i))
	}
	buf.write(b[:])
}

type byteWriter struct {
	data []byte
}

func (w *byteWriter) write(b []byte) { w.data = append(w.data, b...) }
func (w *byteWriter) writeString(s string) {
	w.data = append(w.data, s...)
}

// canonicalHITLApprovalBytes mirrors cmd/ares-cli canonicalHITLApprovalBytes
// byte for byte; compatibility is enforced by TestCrossCLIAresAccWithAresCli.
func canonicalHITLApprovalBytes(a *hitlApproval) ([]byte, error) {
	if a == nil {
		return nil, fmt.Errorf("approval artifact missing")
	}
	w := &byteWriter{}
	w.writeString(hitlApprovalDomain)
	writeHITLLenString(w, a.ApprovalID)
	writeHITLLenString(w, a.IntentID)
	writeHITLLenString(w, a.ScopeID)
	writeHITLLenString(w, a.Capability)
	writeHITLLenString(w, a.ExecutionID)
	writeHITLLenString(w, a.ApproverKeyID)
	if a.Approved {
		w.write([]byte{1})
	} else {
		w.write([]byte{0})
	}
	writeHITLUint64(w, uint64(a.ExpiresAtUnix))
	return w.data, nil
}
