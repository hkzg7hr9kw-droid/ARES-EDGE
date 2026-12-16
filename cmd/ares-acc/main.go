// Command ares-acc is the ARES-ACC supervisory helper CLI. It generates
// Ed25519 keypairs for scope signing and HITL approval, creates and signs
// HITLApproval JSON artifacts in the exact canonical format ares-cli
// verifies ("ares-acc:hitl-approval:v1:"), and provisions local dev PKI for
// mTLS testing. Every write is no-clobber and every subcommand fails closed
// on invalid flags; it never touches policy evaluation or dispatch itself.
package main

import (
	"errors"
	"fmt"
	"io"
	"os"
)

const (
	exitOK   = 0
	exitFail = 1
)

const usage = `ares-acc — ARES-ACC supervisory helper

Usage:
  ares-acc keygen -out-priv <path> -out-pub <path>
  ares-acc approve -key-file <path> -approver-key-id <id> -approval-id <id>
                   -intent-id <id> -scope-id <id> -cap <dns|http|portscan>
                   -execution-id <id> -ttl-seconds <n> [-approved=true] -out <path>
  ares-acc dev-pki -out-dir <dir> [-hours <n>]
`

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return exitFail
	}
	switch args[0] {
	case "keygen":
		if err := runKeygen(args[1:], stderr); err != nil {
			fmt.Fprintf(stderr, "ares-acc keygen: %v\n", err)
			return exitFail
		}
	case "approve":
		if err := runApprove(args[1:], stderr); err != nil {
			fmt.Fprintf(stderr, "ares-acc approve: %v\n", err)
			return exitFail
		}
	case "dev-pki":
		if err := runDevPKI(args[1:], stderr); err != nil {
			fmt.Fprintf(stderr, "ares-acc dev-pki: %v\n", err)
			return exitFail
		}
	case "-h", "-help", "--help", "help":
		fmt.Fprint(stdout, usage)
		return exitOK
	default:
		fmt.Fprintf(stderr, "ares-acc: unknown subcommand %q\n\n%s", args[0], usage)
		return exitFail
	}
	return exitOK
}

// writeFileNoClobber writes data to path creating it exclusively; an
// existing file is never overwritten or truncated.
func writeFileNoClobber(path string, data []byte, perm os.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return fmt.Errorf("refusing to overwrite existing file %s", path)
		}
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		os.Remove(path)
		return fmt.Errorf("write %s: %w", path, err)
	}
	if err := f.Close(); err != nil {
		os.Remove(path)
		return fmt.Errorf("close %s: %w", path, err)
	}
	return nil
}
