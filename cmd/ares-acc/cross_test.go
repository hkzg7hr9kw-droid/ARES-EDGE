package main

import (
	"encoding/json"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// buildBinary compiles a package from this module into a test binary. The
// cross-CLI and two-process tests are the executable proof that ares-acc's
// artifacts and PKI match the frozen cmd/ares-cli and cmd/ares-edge
// expectations byte for byte.
func buildBinary(t *testing.T, pkg string) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), filepath.Base(pkg))
	cmd := exec.Command("go", "build", "-o", bin, pkg)
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("go build %s: %v", pkg, err)
	}
	return bin
}

func runCmd(t *testing.T, timeout time.Duration, args ...string) (int, string) {
	t.Helper()
	cmd := exec.Command(args[0], args[1:]...)
	out, err := cmd.CombinedOutput()
	code := 0
	if exit, ok := err.(*exec.ExitError); ok {
		code = exit.ExitCode()
	} else if err != nil {
		t.Fatalf("run %v: %v", args, err)
	}
	return code, string(out)
}

func setupCrossCLI(t *testing.T, dir string) (aresCLI, operatorKey, approverKey, approverPub string) {
	t.Helper()
	aresCLI = buildBinary(t, "ares/cmd/ares-cli")
	if err := runKeygen([]string{"-out-priv", filepath.Join(dir, "operator.pem"), "-out-pub", filepath.Join(dir, "operator.pub")}, io.Discard); err != nil {
		t.Fatalf("operator keygen: %v", err)
	}
	if err := runKeygen([]string{"-out-priv", filepath.Join(dir, "approver.pem"), "-out-pub", filepath.Join(dir, "approver.pub")}, io.Discard); err != nil {
		t.Fatalf("approver keygen: %v", err)
	}
	return aresCLI, filepath.Join(dir, "operator.pem"), filepath.Join(dir, "approver.pem"), filepath.Join(dir, "approver.pub")
}

func aresCLIBaseArgs(operatorKey, profilePath string) []string {
	return []string{
		"-config", profilePath,
		"-key-file", operatorKey,
		"-issuer-key-id", "issuer-1",
		"-cap", "dns",
		"-target", "example.com",
		"-allow-targets", "example.com",
		"-ttl-seconds", "600",
		"-scope-id", "scope-run-1",
		"-intent-id", "intent-run-1",
		"-execution-id", "exec-run-1",
		"-hitl", "dns",
	}
}

func TestCrossCLIAresAccWithAresCli(t *testing.T) {
	dir := t.TempDir()
	aresCLI, operatorKey, approverKey, approverPub := setupCrossCLI(t, dir)
	profilePath := filepath.Join(dir, "profile.json")
	if err := os.WriteFile(profilePath, []byte(`{"allowed_capabilities": ["dns"], "max_requests_per_sec": 100}`), 0o600); err != nil {
		t.Fatal(err)
	}
	approvalPath := filepath.Join(dir, "appr-001.json")

	if err := runApprove([]string{
		"-key-file", approverKey,
		"-approver-key-id", "acc-approver-1",
		"-approval-id", "appr-001",
		"-intent-id", "intent-run-1",
		"-scope-id", "scope-run-1",
		"-cap", "dns",
		"-execution-id", "exec-run-1",
		"-ttl-seconds", "600",
		"-out", approvalPath,
	}, io.Discard); err != nil {
		t.Fatalf("approve: %v", err)
	}

	t.Run("valid approval exits 0", func(t *testing.T) {
		args := append(aresCLIBaseArgs(operatorKey, profilePath), "-hitl-approval", approvalPath, "-hitl-pubkey-file", approverPub)
		code, out := runCmd(t, 30*time.Second, append([]string{aresCLI}, args...)...)
		if code != 0 {
			t.Fatalf("expected exit 0 with valid ARES-ACC approval, got %d\n%s", code, out)
		}
		if !strings.Contains(out, "HITL approval verified approval_id=appr-001") {
			t.Fatalf("expected ares-cli to verify the ares-acc artifact, got:\n%s", out)
		}
	})

	t.Run("missing approval exits 2", func(t *testing.T) {
		args := aresCLIBaseArgs(operatorKey, profilePath)
		code, out := runCmd(t, 30*time.Second, append([]string{aresCLI}, args...)...)
		if code != 2 {
			t.Fatalf("expected DEFER exit 2 without approval, got %d\n%s", code, out)
		}
	})

	t.Run("tampered signature exits 1", func(t *testing.T) {
		tamperedPath := filepath.Join(dir, "appr-tampered.json")
		data, err := os.ReadFile(approvalPath)
		if err != nil {
			t.Fatal(err)
		}
		artifact := &hitlApproval{}
		if err := json.Unmarshal(data, artifact); err != nil {
			t.Fatal(err)
		}
		artifact.Signature[0] ^= 0x01
		mutated, err := json.Marshal(artifact)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(tamperedPath, mutated, 0o600); err != nil {
			t.Fatal(err)
		}
		args := append(aresCLIBaseArgs(operatorKey, profilePath), "-hitl-approval", tamperedPath, "-hitl-pubkey-file", approverPub)
		code, out := runCmd(t, 30*time.Second, append([]string{aresCLI}, args...)...)
		if code != 1 {
			t.Fatalf("expected exit 1 for tampered signature, got %d\n%s", code, out)
		}
	})

	t.Run("approved false exits 1", func(t *testing.T) {
		deniedPath := filepath.Join(dir, "appr-denied.json")
		if err := runApprove([]string{
			"-key-file", approverKey,
			"-approver-key-id", "acc-approver-1",
			"-approval-id", "appr-denied",
			"-intent-id", "intent-run-1",
			"-scope-id", "scope-run-1",
			"-cap", "dns",
			"-execution-id", "exec-run-1",
			"-ttl-seconds", "600",
			"-approved=false",
			"-out", deniedPath,
		}, io.Discard); err != nil {
			t.Fatalf("approve denied: %v", err)
		}
		args := append(aresCLIBaseArgs(operatorKey, profilePath), "-hitl-approval", deniedPath, "-hitl-pubkey-file", approverPub)
		code, out := runCmd(t, 30*time.Second, append([]string{aresCLI}, args...)...)
		if code != 1 {
			t.Fatalf("expected exit 1 for approved:false artifact, got %d\n%s", code, out)
		}
	})

	t.Run("wrong approver key exits 1", func(t *testing.T) {
		otherKey := filepath.Join(dir, "other.pem")
		otherPub := filepath.Join(dir, "other.pub")
		if err := runKeygen([]string{"-out-priv", otherKey, "-out-pub", otherPub}, io.Discard); err != nil {
			t.Fatal(err)
		}
		args := append(aresCLIBaseArgs(operatorKey, profilePath), "-hitl-approval", approvalPath, "-hitl-pubkey-file", otherPub)
		code, out := runCmd(t, 30*time.Second, append([]string{aresCLI}, args...)...)
		if code != 1 {
			t.Fatalf("expected exit 1 for wrong approver key, got %d\n%s", code, out)
		}
	})

	t.Run("expired approval exits 1", func(t *testing.T) {
		expiredPath := filepath.Join(dir, "appr-expired.json")
		if err := runApprove([]string{
			"-key-file", approverKey,
			"-approver-key-id", "acc-approver-1",
			"-approval-id", "appr-expired",
			"-intent-id", "intent-run-1",
			"-scope-id", "scope-run-1",
			"-cap", "dns",
			"-execution-id", "exec-run-1",
			"-ttl-seconds", "1",
			"-out", expiredPath,
		}, io.Discard); err != nil {
			t.Fatalf("approve expired: %v", err)
		}
		time.Sleep(2 * time.Second)
		args := append(aresCLIBaseArgs(operatorKey, profilePath), "-hitl-approval", expiredPath, "-hitl-pubkey-file", approverPub)
		code, out := runCmd(t, 30*time.Second, append([]string{aresCLI}, args...)...)
		if code != 1 {
			t.Fatalf("expected exit 1 for expired approval, got %d\n%s", code, out)
		}
	})
}

func TestLiveTwoProcessSmoke(t *testing.T) {
	dir := t.TempDir()
	aresCLI := buildBinary(t, "ares/cmd/ares-cli")
	aresEdge := buildBinary(t, "ares/cmd/ares-edge")

	pkiDir := filepath.Join(dir, "pki")
	if err := runDevPKI([]string{"-out-dir", pkiDir}, io.Discard); err != nil {
		t.Fatalf("dev-pki: %v", err)
	}
	_, operatorKey, approverKey, approverPub := setupCrossCLI(t, dir)
	profilePath := filepath.Join(dir, "profile.json")
	if err := os.WriteFile(profilePath, []byte(`{"allowed_capabilities": ["dns"], "max_requests_per_sec": 100}`), 0o600); err != nil {
		t.Fatal(err)
	}
	approvalPath := filepath.Join(dir, "appr-001.json")
	if err := runApprove([]string{
		"-key-file", approverKey,
		"-approver-key-id", "acc-approver-1",
		"-approval-id", "appr-001",
		"-intent-id", "intent-run-1",
		"-scope-id", "scope-run-1",
		"-cap", "dns",
		"-execution-id", "exec-run-1",
		"-ttl-seconds", "600",
		"-out", approvalPath,
	}, io.Discard); err != nil {
		t.Fatalf("approve: %v", err)
	}

	edgeCmd := exec.Command(aresEdge,
		"-listen", "127.0.0.1:0",
		"-server-id", "edge-smoke",
		"-ca-file", filepath.Join(pkiDir, "ca.pem"),
		"-cert-file", filepath.Join(pkiDir, "server-cert.pem"),
		"-key-file", filepath.Join(pkiDir, "server-key.pem"),
		"-allowed-caps", "dns",
		"-issuer-pubkey-file", "issuer-1="+filepath.Join(dir, "operator.pub"),
	)
	edgeStdout, err := edgeCmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	edgeCmd.Stderr = os.Stderr
	if err := edgeCmd.Start(); err != nil {
		t.Fatalf("start ares-edge: %v", err)
	}
	defer func() {
		_ = edgeCmd.Process.Kill()
		_, _ = edgeCmd.Process.Wait()
	}()

	var edgeAddr string
	addrCh := make(chan string, 1)
	go func() {
		buf := make([]byte, 4096)
		var acc string
		for {
			n, err := edgeStdout.Read(buf)
			acc += string(buf[:n])
			if line := extractServingAddr(acc); line != "" {
				addrCh <- line
				return
			}
			if err != nil {
				close(addrCh)
				return
			}
		}
	}()
	select {
	case edgeAddr = <-addrCh:
		if edgeAddr == "" {
			t.Fatal("ares-edge exited before announcing its address")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for ares-edge to announce its listen address")
	}

	evidenceDir := filepath.Join(dir, "evidence")
	smokeArgs := append(aresCLIBaseArgs(operatorKey, profilePath),
		"-target", "localhost", "-allow-targets", "localhost",
		"-dispatch",
		"-pipe-addr", edgeAddr,
		"-pipe-server-name", "localhost",
		"-pipe-ca-file", filepath.Join(pkiDir, "ca.pem"),
		"-pipe-cert-file", filepath.Join(pkiDir, "client-cert.pem"),
		"-pipe-key-file", filepath.Join(pkiDir, "client-key.pem"),
		"-pipe-client-id", "planner-smoke",
		"-hitl-approval", approvalPath,
		"-hitl-pubkey-file", approverPub,
		"-reverify",
		"-verify-evidence",
		"-evidence-dir", evidenceDir,
	)
	code, out := runCmd(t, 60*time.Second, append([]string{aresCLI}, smokeArgs...)...)
	if code != 0 {
		t.Fatalf("expected live dispatch exit 0, got %d\nargs: %v\n%s", code, smokeArgs, out)
	}

	vCode, vOut := runCmd(t, 30*time.Second, aresCLI, "-verify-evidence-dir", evidenceDir)
	if vCode != 0 {
		t.Fatalf("expected offline evidence verification exit 0, got %d\n%s", vCode, vOut)
	}
}

// extractServingAddr pulls the announced host:port from ares-edge's
// "ares-edge: <id> serving on <addr> (caps: ...)" startup line.
func extractServingAddr(output string) string {
	for _, line := range strings.Split(output, "\n") {
		idx := strings.Index(line, " serving on ")
		if idx < 0 {
			continue
		}
		rest := line[idx+len(" serving on "):]
		if space := strings.Index(rest, " "); space >= 0 {
			rest = rest[:space]
		}
		if _, _, err := net.SplitHostPort(rest); err == nil {
			return rest
		}
	}
	return ""
}
