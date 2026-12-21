package edge

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	edgev1 "ares/proto/ares/edge/v1"
)

func dnsIntent(hostname, recordType string) *edgev1.Intent {
	return &edgev1.Intent{
		IntentId:   "intent-dns-unit",
		Capability: edgev1.Capability_CAP_RECON_DNS,
		Request:    &edgev1.Intent_Dns{Dns: &edgev1.DNSRequest{Hostname: hostname, RecordType: recordType}},
		Scope:      testScope("example.com"),
	}
}

func TestDNSExecutorHappyPath(t *testing.T) {
	exec := &DNSExecutor{lookup: func(_ context.Context, hostname, recordType string) ([]string, error) {
		if hostname != "example.com" || recordType != "A" {
			t.Fatalf("unexpected lookup %s %s", hostname, recordType)
		}
		return []string{"93.184.216.34", "93.184.216.35"}, nil
	}}
	summary, err := exec.Execute(context.Background(), dnsIntent("example.com", "a"))
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if !strings.Contains(summary, "93.184.216.34") || !strings.Contains(summary, "type=A") {
		t.Fatalf("unexpected summary %q", summary)
	}
}

func TestDNSExecutorCapsAnswers(t *testing.T) {
	answers := make([]string, 0, 33)
	for i := 0; i < 33; i++ {
		answers = append(answers, "10.0.0.1")
	}
	exec := &DNSExecutor{lookup: func(_ context.Context, _, _ string) ([]string, error) {
		return answers, nil
	}, MaxAnswers: 32}
	summary, err := exec.Execute(context.Background(), dnsIntent("example.com", "A"))
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if !strings.Contains(summary, "capped at 32 answers") {
		t.Fatalf("expected capped summary, got %q", summary)
	}
	if got := strings.Count(summary, "10.0.0.1"); got != 32 {
		t.Fatalf("expected 32 answers in summary, got %d", got)
	}
}

func TestDNSExecutorRejectsBadInput(t *testing.T) {
	cases := []struct {
		name    string
		intent  *edgev1.Intent
		wantErr string
	}{
		{"empty hostname", dnsIntent("   ", "A"), "hostname must not be empty"},
		{"bad record type", dnsIntent("example.com", "ANY"), "unsupported DNS record type"},
		{"whitespace hostname", dnsIntent("evil\nexample.com", "A"), "forbidden rune"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			exec := &DNSExecutor{lookup: func(_ context.Context, _, _ string) ([]string, error) {
				t.Fatal("lookup must not run for invalid input")
				return nil, nil
			}}
			_, err := exec.Execute(context.Background(), tc.intent)
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("expected error containing %q, got %v", tc.wantErr, err)
			}
		})
	}
}

func TestDNSExecutorMissingRequest(t *testing.T) {
	exec := &DNSExecutor{}
	intent := &edgev1.Intent{IntentId: "i", Capability: edgev1.Capability_CAP_RECON_DNS}
	if _, err := exec.Execute(context.Background(), intent); !errors.Is(err, errNoRequest) {
		t.Fatalf("expected errNoRequest, got %v", err)
	}
}

func TestDNSExecutorTimeout(t *testing.T) {
	exec := &DNSExecutor{lookup: func(ctx context.Context, _, _ string) ([]string, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	}, Timeout: 50 * time.Millisecond}
	start := time.Now()
	_, err := exec.Execute(context.Background(), dnsIntent("example.com", "A"))
	if err == nil {
		t.Fatal("expected timeout error")
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("timeout not enforced, took %v", elapsed)
	}
}
