package main

import (
	"bufio"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func buildBinaryForKill(t *testing.T, pkg string) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), filepath.Base(pkg))
	cmd := exec.Command("go", "build", "-o", bin, pkg)
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("go build %s: %v", pkg, err)
	}
	return bin
}

func writeKillKeyPair(t *testing.T, dir, name string) (privPath, pubPath string) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	privDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	pubDER, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	privPath = filepath.Join(dir, name+".pem")
	pubPath = filepath.Join(dir, name+".pub")
	if err := os.WriteFile(privPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pubPath, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER}), 0o644); err != nil {
		t.Fatal(err)
	}
	return privPath, pubPath
}

// startKillSmokeEdge starts an ares-edge subprocess on an ephemeral port
// with a pinned kill key and returns its announced host:port.
func startKillSmokeEdge(t *testing.T, aresEdge, dir, serverID string, killPub string) string {
	t.Helper()
	pkiDir := filepath.Join(dir, "pki")
	edgeCmd := exec.Command(aresEdge,
		"-listen", "127.0.0.1:0",
		"-server-id", serverID,
		"-ca-file", filepath.Join(pkiDir, "ca.pem"),
		"-cert-file", filepath.Join(pkiDir, "server-cert.pem"),
		"-key-file", filepath.Join(pkiDir, "server-key.pem"),
		"-allowed-caps", "dns",
		"-issuer-pubkey-file", "issuer-1="+filepath.Join(dir, "operator.pub"),
		"-kill-pubkey-file", "kill-op-1="+killPub,
	)
	stdout, err := edgeCmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	edgeCmd.Stderr = os.Stderr
	if err := edgeCmd.Start(); err != nil {
		t.Fatalf("start ares-edge: %v", err)
	}
	t.Cleanup(func() {
		_ = edgeCmd.Process.Kill()
		_, _ = edgeCmd.Process.Wait()
	})

	type result struct {
		addr string
		ok   bool
	}
	ch := make(chan result, 1)
	go func() {
		sc := bufio.NewScanner(stdout)
		for sc.Scan() {
			line := sc.Text()
			idx := strings.Index(line, " serving on ")
			if idx < 0 {
				continue
			}
			rest := line[idx+len(" serving on "):]
			if space := strings.Index(rest, " "); space >= 0 {
				rest = rest[:space]
			}
			ch <- result{addr: rest, ok: true}
			return
		}
		ch <- result{}
	}()
	select {
	case r := <-ch:
		if !r.ok {
			t.Fatalf("ares-edge exited before announcing its address")
		}
		return r.addr
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for ares-edge to announce its address")
		return ""
	}
}

func provisionKillSmokePKI(t *testing.T, dir string) {
	t.Helper()
	acc := buildBinaryForKill(t, "ares/cmd/ares-acc")
	for _, spec := range []struct {
		sub  string
		args []string
	}{
		{"dev-pki", []string{"-out-dir", filepath.Join(dir, "pki")}},
		{"keygen", []string{"-out-priv", filepath.Join(dir, "operator.pem"), "-out-pub", filepath.Join(dir, "operator.pub")}},
	} {
		out, err := exec.Command(acc, append([]string{spec.sub}, spec.args...)...).CombinedOutput()
		if err != nil {
			t.Fatalf("ares-acc %s: %v\n%s", spec.sub, err, out)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "profile.json"), []byte(`{"allowed_capabilities": ["dns"], "max_requests_per_sec": 100}`), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestLiveKillTwoProcessSmoke(t *testing.T) {
	dir := t.TempDir()
	aresEdge := buildBinaryForKill(t, "ares/cmd/ares-edge")
	aresKill := buildBinaryForKill(t, "ares/cmd/ares-kill")
	aresCLI := buildBinaryForKill(t, "ares/cmd/ares-cli")
	provisionKillSmokePKI(t, dir)
	killPriv, killPub := writeKillKeyPair(t, dir, "kill-operator")

	edgeAddr := startKillSmokeEdge(t, aresEdge, dir, "edge-kill-smoke", killPub)

	killArgs := []string{
		"-edge-addr", edgeAddr,
		"-server-name", "localhost",
		"-ca-file", filepath.Join(dir, "pki", "ca.pem"),
		"-cert-file", filepath.Join(dir, "pki", "client-cert.pem"),
		"-key-file", filepath.Join(dir, "pki", "client-key.pem"),
		"-kill-key", killPriv,
		"-kill-key-id", "kill-op-1",
		"-target", "edge-kill-smoke",
		"-reason", "smoke drill",
		"-timeout", "15s",
		"-confirm",
		"-evidence-dir", filepath.Join(dir, "kill-evidence"),
	}
	killOut, kerr := exec.Command(aresKill, killArgs...).CombinedOutput()
	if kerr != nil {
		t.Fatalf("ares-kill must succeed against the live edge: %v\n%s", kerr, killOut)
	}
	if !strings.Contains(string(killOut), "latched=SAFE_STATE") {
		t.Fatalf("expected SAFE_STATE confirmation, got:\n%s", killOut)
	}
	if !strings.Contains(string(killOut), "chain_valid=true") {
		t.Fatalf("expected clean kill evidence chain, got:\n%s", killOut)
	}

	vOut, verr := exec.Command(aresKill, "-verify-kill-log", filepath.Join(dir, "kill-evidence", "kill-audit.log")).CombinedOutput()
	if verr != nil {
		t.Fatalf("kill audit log must verify offline, got: %v\n%s", verr, vOut)
	}
	if !strings.Contains(string(vOut), "chain_valid=true") {
		t.Fatalf("expected kill audit chain_valid=true, got:\n%s", vOut)
	}

	dispatchOut, derr := exec.Command(aresCLI,
		"-config", filepath.Join(dir, "profile.json"),
		"-key-file", filepath.Join(dir, "operator.pem"),
		"-issuer-key-id", "issuer-1",
		"-cap", "dns", "-target", "localhost", "-allow-targets", "localhost",
		"-ttl-seconds", "600",
		"-dispatch",
		"-pipe-addr", edgeAddr, "-pipe-server-name", "localhost",
		"-pipe-ca-file", filepath.Join(dir, "pki", "ca.pem"),
		"-pipe-cert-file", filepath.Join(dir, "pki", "client-cert.pem"),
		"-pipe-key-file", filepath.Join(dir, "pki", "client-key.pem"),
		"-pipe-client-id", "planner-kill-smoke",
		"-reverify",
	).CombinedOutput()
	dExit, dIsExit := derr.(*exec.ExitError)
	if !dIsExit || dExit.ExitCode() != 1 {
		t.Fatalf("dispatch after kill must exit 1, got err=%v\n%s", derr, dispatchOut)
	}
	if !strings.Contains(string(dispatchOut), "DECISION_DENY") || !strings.Contains(string(dispatchOut), "safe state") {
		t.Fatalf("post-kill dispatch must be denied in safe state, got:\n%s", dispatchOut)
	}
}

func TestForgedKillTwoProcessNegative(t *testing.T) {
	dir := t.TempDir()
	aresEdge := buildBinaryForKill(t, "ares/cmd/ares-edge")
	aresKill := buildBinaryForKill(t, "ares/cmd/ares-kill")
	provisionKillSmokePKI(t, dir)
	realPriv, realPub := writeKillKeyPair(t, dir, "kill-real")
	forgePriv, _ := writeKillKeyPair(t, dir, "kill-forge")

	edgeAddr := startKillSmokeEdge(t, aresEdge, dir, "edge-forge-smoke", realPub)

	killArgs := []string{
		"-edge-addr", edgeAddr,
		"-server-name", "localhost",
		"-ca-file", filepath.Join(dir, "pki", "ca.pem"),
		"-cert-file", filepath.Join(dir, "pki", "client-cert.pem"),
		"-key-file", filepath.Join(dir, "pki", "client-key.pem"),
		"-kill-key", forgePriv,
		"-kill-key-id", "kill-op-1",
		"-target", "edge-forge-smoke",
		"-reason", "forged attempt",
		"-timeout", "15s",
		"-confirm",
	}
	out, err := exec.Command(aresKill, killArgs...).CombinedOutput()
	exitErr, ok := err.(*exec.ExitError)
	if !ok || exitErr.ExitCode() != 1 {
		t.Fatalf("forged kill must exit 1, got err=%v\n%s", err, out)
	}

	legitArgs := append([]string{}, killArgs...)
	for i := 0; i < len(legitArgs); i += 2 {
		if legitArgs[i] == "-kill-key" {
			legitArgs[i+1] = realPriv
			break
		}
	}
	killOut, kerr := exec.Command(aresKill, legitArgs...).CombinedOutput()
	if kerr != nil {
		t.Fatalf("legitimate kill after forged attempt must succeed: %v\n%s", kerr, killOut)
	}
}
