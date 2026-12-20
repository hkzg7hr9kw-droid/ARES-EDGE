package edge

import (
	"context"
	"fmt"
	"net"
	"sort"
	"strings"
	"sync"
	"time"

	"ares/policy"
	edgev1 "ares/proto/ares/edge/v1"
)

// DialFunc probes one host:port; injected for deterministic tests.
type DialFunc func(ctx context.Context, addr string) (net.Conn, error)

// PortScanExecutor executes CAP_RECON_PORTSCAN. Bounded: ports come only
// from the typed request (≤ MaxPorts, each 1..65535, deduplicated), per-port
// timeout from TimeoutMs (bounded 1..5000ms), a worker pool cap, and an
// injectable dialer. Open/closed results only — no banners are captured.
type PortScanExecutor struct {
	// Dialer overrides probing (tests); nil uses a plain net.Dialer dialing
	// scope-validated, pinned IPs.
	Dialer DialFunc
	// Resolve overrides DNS resolution (tests); nil uses the system resolver.
	Resolve func(ctx context.Context, host string) ([]net.IP, error)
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
	host := target
	if ip := net.ParseIP(host); ip == nil {
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
		if err := validateHostname(host); err != nil {
			return "", fmt.Errorf("edge: invalid portscan target: %w", err)
		}
	}
	sc := intent.GetScope()
	if sc == nil {
		return "", fmt.Errorf("edge: intent carries no signed scope; destination cannot be authorized")
	}
	if !policy.TargetAuthorized(host, sc) {
		return "", fmt.Errorf("edge: portscan target %q out of scope or excluded", host)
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
		if !policy.PortAllowed(port, sc.GetAllowedPorts()) {
			return "", fmt.Errorf("edge: port %d not in signed scope allowed_ports", port)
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

	// Destination validation: hostname authorization does not authorize
	// private/special resolved IPs; only an explicitly signed private IP
	// target may be reached. With a real dialer, probing is pinned to the
	// validated IPs so DNS cannot rebind between check and connect.
	dialHost := host
	if ip := net.ParseIP(host); ip != nil {
		if !policy.DestinationIPAllowed(ip, sc) {
			return "", fmt.Errorf("edge: portscan target %q is not an authorized destination for this scope", host)
		}
	} else if e.Dialer == nil || e.Resolve != nil {
		resolve := e.Resolve
		if resolve == nil {
			resolve = func(ctx context.Context, h string) ([]net.IP, error) {
				addrs, err := net.DefaultResolver.LookupIPAddr(ctx, h)
				if err != nil {
					return nil, err
				}
				ips := make([]net.IP, 0, len(addrs))
				for _, a := range addrs {
					ips = append(ips, a.IP)
				}
				return ips, nil
			}
		}
		ips, err := resolve(ctx, host)
		if err != nil {
			return "", fmt.Errorf("edge: DNS resolution failed for %q: %w", host, err)
		}
		if err := policy.ValidateResolvedDestination(ips, sc); err != nil {
			return "", err
		}
		dialHost = ips[0].String()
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
				addr := net.JoinHostPort(dialHost, fmt.Sprintf("%d", ports[idx]))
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
