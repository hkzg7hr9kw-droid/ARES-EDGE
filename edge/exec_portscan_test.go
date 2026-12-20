package edge

import (
	"context"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	edgev1 "ares/proto/ares/edge/v1"
)

func portscanIntent(target string, ports ...uint32) *edgev1.Intent {
	return &edgev1.Intent{
		IntentId:   "intent-portscan-unit",
		Capability: edgev1.Capability_CAP_RECON_PORTSCAN,
		Request:    &edgev1.Intent_Portscan{Portscan: &edgev1.PortScanRequest{Target: target, Ports: ports}},
		Scope:      testScope("example.com", "slow.example.com"),
	}
}

// fakeDialer marks ports in the open set as reachable.
type fakeDialer struct {
	open    map[string]bool
	slowFor string
	delay   time.Duration
}

func (f *fakeDialer) DialContext(ctx context.Context, addr string) (net.Conn, error) {
	if addr == f.slowFor {
		select {
		case <-time.After(f.delay):
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	if f.open[addr] {
		return &net.TCPConn{}, nil
	}
	return nil, errors.New("connection refused")
}

func TestPortScanExecutorHappyPath(t *testing.T) {
	dialer := &fakeDialer{open: map[string]bool{"example.com:443": true}}
	exec := &PortScanExecutor{dialer: dialer.DialContext}
	summary, err := exec.Execute(context.Background(), portscanIntent("example.com", 443, 80, 80))
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if !strings.Contains(summary, "scanned=2") {
		t.Fatalf("expected deduplicated scan of 2 ports, got %q", summary)
	}
	if !strings.Contains(summary, "open=[443]") || !strings.Contains(summary, "closed=1") {
		t.Fatalf("unexpected summary %q", summary)
	}
}

func TestPortScanExecutorRejectsBadInput(t *testing.T) {
	cases := []struct {
		name   string
		intent *edgev1.Intent
		want   string
	}{
		{"port 0", portscanIntent("example.com", 0), "out of range"},
		{"port 65536", portscanIntent("example.com", 65536), "out of range"},
		{"no ports", portscanIntent("example.com"), "at least one port"},
		{"empty target", portscanIntent("   ", 80), "target must not be empty"},
		{"bad hostname", portscanIntent("evil\nhost", 80), "invalid portscan target"},
		{"missing request", &edgev1.Intent{IntentId: "i", Capability: edgev1.Capability_CAP_RECON_PORTSCAN}, "no request"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			exec := &PortScanExecutor{dialer: func(_ context.Context, _ string) (net.Conn, error) {
				t.Fatal("dialer must not run for invalid input")
				return nil, nil
			}}
			_, err := exec.Execute(context.Background(), tc.intent)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("expected error containing %q, got %v", tc.want, err)
			}
		})
	}
}

func TestPortScanExecutorCapsPortList(t *testing.T) {
	ports := make([]uint32, 0, 1025)
	for i := 1; i <= 1025; i++ {
		ports = append(ports, uint32(i))
	}
	exec := &PortScanExecutor{dialer: func(_ context.Context, _ string) (net.Conn, error) {
		t.Fatal("dialer must not run when the port list is over the cap")
		return nil, nil
	}}
	intent := portscanIntent("example.com", ports...)
	intent.Scope.AllowedPorts = ports
	_, err := exec.Execute(context.Background(), intent)
	if err == nil || !strings.Contains(err.Error(), "port list exceeds") {
		t.Fatalf("expected port-list cap error, got %v", err)
	}
}

func TestPortScanExecutorTimeoutBoundsAndEnforcement(t *testing.T) {
	dialer := &fakeDialer{slowFor: "slow.example.com:80", delay: time.Second}
	exec := &PortScanExecutor{dialer: dialer.DialContext, MaxPortTimeout: 50 * time.Millisecond}
	intent := &edgev1.Intent{
		IntentId:   "intent-portscan-timeout",
		Capability: edgev1.Capability_CAP_RECON_PORTSCAN,
		Request: &edgev1.Intent_Portscan{Portscan: &edgev1.PortScanRequest{
			Target:    "slow.example.com",
			Ports:     []uint32{80},
			TimeoutMs: 60000,
		}},
		Scope: testScope("slow.example.com"),
	}
	start := time.Now()
	summary, err := exec.Execute(context.Background(), intent)
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("per-port timeout not clamped, took %v", elapsed)
	}
	if !strings.Contains(summary, "closed=1") {
		t.Fatalf("slow port must report closed, got %q", summary)
	}
}

func TestPortScanExecutorHonorsContextCancellation(t *testing.T) {
	dialer := &fakeDialer{slowFor: "slow.example.com:80", delay: 5 * time.Second}
	exec := &PortScanExecutor{dialer: dialer.DialContext}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	_, err := exec.Execute(ctx, portscanIntent("slow.example.com", 80))
	if err == nil || !strings.Contains(err.Error(), "cancelled") {
		t.Fatalf("expected cancellation error, got %v", err)
	}
}
