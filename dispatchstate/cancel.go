// Package dispatchstate owns the single Authority synchronization
// boundary for planner dispatch state (G1): scope, revocation, kill,
// policy generation, lease registry, mint rate window, and the audit
// sequencer all linearize under one mutex. No exported method accepts
// context.Context or a func; no caller code executes inside the
// boundary. See ARES-EDGE-G1-revocation-design-v8.md.
package dispatchstate

import (
	"context"
	"time"
)

// Cancellation is the concrete cancellation value presented to
// CommitLease. The boundary performs exactly one operation on it: a
// non-blocking select on done. Zero value is invalid, fails closed.
type Cancellation struct {
	done     <-chan struct{}
	deadline time.Time
	present  bool
	cancel   context.CancelFunc
}

// CancellationFromContext extracts Done channel and deadline once, in
// caller code, outside the boundary. Nil Done => invalid (fail
// closed) unless caller explicitly uses NeverCancelled.
func CancellationFromContext(ctx context.Context) Cancellation {
	if ctx == nil {
		return Cancellation{}
	}
	done := ctx.Done()
	if done == nil {
		return Cancellation{}
	}
	dl, _ := ctx.Deadline()
	return Cancellation{done: done, deadline: dl, present: true}
}

// NewCancellation creates a manually cancelled source. Cancel closes
// the channel synchronously before returning (this design's own
// guarantee, not a context.Context claim).
func NewCancellation() Cancellation {
	ctx, cancel := context.WithCancel(context.Background())
	return Cancellation{done: ctx.Done(), present: true, cancel: cancel}
}

// NeverCancelled is the explicit opt-in uncancellable source.
func NeverCancelled() Cancellation {
	return Cancellation{done: make(chan struct{}), present: true}
}

func (c Cancellation) Cancel() {
	if c.cancel != nil {
		c.cancel()
	}
}

func (c Cancellation) Done() <-chan struct{} { return c.done }
func (c Cancellation) Valid() bool           { return c.present && c.done != nil }
