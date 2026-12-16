package edge

import (
	"context"
	"fmt"
	"net"
	"sort"
	"strings"
	"sync"
	"time"

	edgev1 "ares/proto/ares/edge/v1"
)

// DialFunc probes one host:port; injected for deterministic tests.
type DialFunc func(ctx context.Context, addr string) (net.Conn, error)

// PortScanExecutor executes CAP_RECON_PORTSCAN. Bounded: ports come only
// from the typed request (≤ MaxPorts, each 1..65535, deduplicated), per-port
// timeout from TimeoutMs (bounded 1..5000ms), a worker pool cap, and an
// injectable dialer. Open/closed results only — no banners are captured.
type PortScanExecutor struct {
	// Dialer overrides probing (tests); nil uses a plain net.Dialer.
	Dialer DialFunc
	// MaxPorts caps the port list (<= 0 → 1024).
	MaxPorts int
	// MaxPortTimeout bounds the per-port timeout (<= 0 → 5s).
	MaxPortTimeout time.Duration
	// Workers caps concurrency (<= 0 → 16).
	Workers int
}

// Execute runs the port scan and returns a bounded open/closed summary.
func (e *PortScanExecutor) Execute(ctx context.Context, intent *edgev1.Intent) (string, error) {
	req := intent.GetPortscan()
	if req == nil {
		return "", errNoRequest
	}
	target := strings.TrimSpace(req.GetTarget())
	if target == "" {
		return "", fmt.Errorf("edge: portscan target must not be empty")
	}
	if err := validateHostname(strings.Split(target, ":")[0]); err != nil {
		return "", fmt.Errorf("edge: invalid portscan target: %w", err)
	}

	maxPorts := e.MaxPorts
	if maxPorts <= 0 {
		maxPorts = 1024
	}
	seen := make(map[uint32]bool, len(req.GetPorts()))
	ports := make([]int, 0, len(req.GetPorts()))
	for _, port := range req.GetPorts() {
		if port < 1 || port > 65535 {
			return "", fmt.Errorf("edge: port %d out of range 1..65535", port)
		}
		if seen[port] {
			continue
		}
		seen[port] = true
		if len(ports) >= maxPorts {
			return "", fmt.Errorf("edge: port list exceeds %d entries", maxPorts)
		}
		ports = append(ports, int(port))
	}
	if len(ports) == 0 {
		return "", fmt.Errorf("edge: portscan requires at least one port")
	}
	sort.Ints(ports)

	maxTimeout := e.MaxPortTimeout
	if maxTimeout <= 0 {
		maxTimeout = 5 * time.Second
	}
	portTimeout := time.Duration(req.GetTimeoutMs()) * time.Millisecond
	if portTimeout <= 0 {
		portTimeout = 1000 * time.Millisecond
	}
	if portTimeout > maxTimeout {
		portTimeout = maxTimeout
	}

	dialer := e.Dialer
	if dialer == nil {
		var nd net.Dialer
		dialer = func(ctx context.Context, addr string) (net.Conn, error) {
			return nd.DialContext(ctx, "tcp", addr)
		}
	}
	workers := e.Workers
	if workers <= 0 {
		workers = 16
	}
	if workers > len(ports) {
		workers = len(ports)
	}

	results := make([]bool, len(ports))
	jobs := make(chan int, len(ports))
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for idx := range jobs {
				addr := net.JoinHostPort(strings.Split(target, ":")[0], fmt.Sprintf("%d", ports[idx]))
				portCtx, cancel := context.WithTimeout(ctx, portTimeout)
				conn, err := dialer(portCtx, addr)
				cancel()
				if err == nil {
					results[idx] = true
					_ = conn.Close()
				}
			}
		}()
	}
	for idx := range ports {
		jobs <- idx
	}
	close(jobs)
	wg.Wait()
	if ctx.Err() != nil {
		return "", fmt.Errorf("edge: portscan cancelled: %w", ctx.Err())
	}

	open := []string{}
	closed := 0
	for idx, isOpen := range results {
		if isOpen {
			open = append(open, fmt.Sprintf("%d", ports[idx]))
		} else {
			closed++
		}
	}
	if len(open) > 256 {
		closed += len(open) - 256
		open = open[:256]
		open = append(open, "...")
	}
	summary := fmt.Sprintf("portscan target=%s scanned=%d open=[%s] closed=%d",
		target, len(ports), strings.Join(open, ";"), closed)
	return summary, nil
}
