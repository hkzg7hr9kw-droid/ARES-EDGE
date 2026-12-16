package edge

import (
	"context"
	"errors"
	"fmt"
	"strings"

	edgev1 "ares/proto/ares/edge/v1"
)

// Executor runs one strictly typed capability request. There is no shell
// execution path anywhere in the Edge (THREAT_MODEL T7): implementations
// consume only the typed proto request fields and return a bounded summary
// string. Implementations must honor ctx cancellation and must never
// persist state on the Edge (THREAT_MODEL T13).
type Executor interface {
	Execute(ctx context.Context, intent *edgev1.Intent) (summary string, err error)
}

const (
	// MaxSummaryBytes bounds any executor summary before it enters the
	// PolicyDecision.Reason response field.
	MaxSummaryBytes = 64 * 1024
	// hardReasonLimit is the final fail-safe truncation applied to every
	// response reason.
	hardReasonLimit = 4096
)

// truncateSummary clamps a summary to MaxSummaryBytes and the final reason
// to hardReasonLimit, so no unbounded response can cross the PIPE.
func truncateSummary(summary string) string {
	if len(summary) > MaxSummaryBytes {
		summary = summary[:MaxSummaryBytes] + "...(truncated)"
	}
	return summary
}

func finalReason(reason string) string {
	if len(reason) > hardReasonLimit {
		reason = reason[:hardReasonLimit] + "...(truncated)"
	}
	return reason
}

var errNoRequest = errors.New("edge: intent carries no request for this capability")

// validateHostname enforces a bounded, injection-free DNS name: non-empty,
// at most 253 bytes, and no whitespace or control characters.
func validateHostname(hostname string) error {
	hostname = strings.TrimSpace(hostname)
	if hostname == "" {
		return errors.New("edge: hostname must not be empty")
	}
	if len(hostname) > 253 {
		return errors.New("edge: hostname exceeds 253 bytes")
	}
	for _, r := range hostname {
		if r <= ' ' || r == 0x7f {
			return fmt.Errorf("edge: hostname contains forbidden rune %q", r)
		}
	}
	return nil
}
