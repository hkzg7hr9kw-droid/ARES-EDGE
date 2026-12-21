package planner

// G1 Commit 2 planner-side matrix (design v8 §4 base 6/7):
// DispatchState surface pin, single-Authority identity across the
// construction paths that exist, no stray dispatch-state fields.
//
// FLAG (reviewed on merits, prod code unchanged in Commit 2):
// DispatchState.Authority() and Broker.Authority() expose the shared
// *dispatchstate.Authority to any holder. That does not breach the
// boundary — every mutation still linearizes inside typed Authority
// operations — but it does let a holder bypass broker binding checks
// and planner composition policy (e.g. mint/commit directly, or
// MarkDegraded). Recommendation: keep for composition root/tests in
// Commit 1/2, narrow or remove before production wiring (commit 6),
// or split into a read-only advisory interface. The pins below freeze
// the actual reviewed surface so growth is deliberate.

import (
	"context"
	"crypto/tls"
	"reflect"
	"sort"
	"testing"

	"ares/broker"
	"ares/dispatchstate"
	edgev1 "ares/proto/ares/edge/v1"
)

func methodNames(v any) []string {
	typ := reflect.TypeOf(v)
	var out []string
	for i := 0; i < typ.NumMethod(); i++ {
		out = append(out, typ.Method(i).Name)
	}
	sort.Strings(out)
	return out
}

func TestG1DispatchStateSurfacePinned(t *testing.T) {
	// Actual exported surface of planner.DispatchState (the design's
	// "planner.State" adapter as landed in Commit 1). Advisory reads
	// plus Authority(); no exported mutation methods — mutations go
	// through typed Authority operations only.
	want := []string{
		"AllowedCapabilities", "Authority", "CurrentScope", "HITLCapabilities",
		"IsRevoked", "KillDetail", "NowUTCUnix", "RegisteredScopeID", "SystemHealthy",
	}
	if got := methodNames(&DispatchState{}); !reflect.DeepEqual(got, want) {
		t.Fatalf("DispatchState surface changed:\ngot  %v\nwant %v", got, want)
	}
	// Dispatcher surface pin (construction paths used for identity).
	wantDispatcher := []string{"Dispatch", "EvidenceDegraded", "EvidenceDegradedReason", "Start", "WaitConnected"}
	if got := methodNames(&Dispatcher{}); !reflect.DeepEqual(got, wantDispatcher) {
		t.Fatalf("Dispatcher surface changed:\ngot  %v\nwant %v", got, wantDispatcher)
	}
}

func TestG1SingleAuthorityIdentityPlanner(t *testing.T) {
	fixture := makeIntentFixture(t, 10)

	// Path 1: NewDispatchState builds the Authority; dispatcher
	// construction shares the identical pointer with its broker.
	state := NewDispatchState(fixture.scope, allowCaps(), map[edgev1.Capability]bool{}, nil)
	if state.Authority() == nil {
		t.Fatal("NewDispatchState produced nil Authority for valid scope")
	}
	d := NewDispatcherWithDialer(
		func(ctx context.Context) (edgev1.PipeTransportClient, func() error, error) {
			return nil, nil, context.Canceled
		},
		&tls.Config{MinVersion: tls.VersionTLS13},
		Config{ClientID: "g1-identity"},
		state,
	)
	if d.state != state {
		t.Fatal("dispatcher state is not the construction DispatchState")
	}
	if d.broker == nil || d.broker.Authority() != state.Authority() {
		t.Fatal("dispatcher broker does not share the DispatchState Authority pointer")
	}

	// Path 2: NewDispatchStateWithAuthority shares an existing
	// Authority; broker.New on it is the same pointer again.
	auth, err := dispatchstate.NewAuthority(
		dispatchstate.Config{Recorder: dispatchstate.NewMemoryRecorder()}, fixture.scope)
	if err != nil {
		t.Fatal(err)
	}
	shared := NewDispatchStateWithAuthority(auth, allowCaps(), map[edgev1.Capability]bool{})
	if shared.Authority() != auth {
		t.Fatal("NewDispatchStateWithAuthority did not retain the Authority pointer")
	}
	if broker.New(shared.Authority()).Authority() != auth {
		t.Fatal("broker.New(shared.Authority()) diverged")
	}
	// Mutation through one holder is visible through the other
	// (same instance, divergence unrepresentable).
	ticket, err := shared.Authority().Revoke(fixture.scope.GetScopeId())
	if err != nil {
		t.Fatal(err)
	}
	if err := auth.DeliverAndWait(ticket, []byte("revoke")); err != nil {
		t.Fatal(err)
	}
	if !shared.IsRevoked(fixture.scope.GetScopeId()) || !auth.Revoked(fixture.scope.GetScopeId()) {
		t.Fatal("revocation not visible across holders of the shared Authority")
	}

	// Fail-closed: invalid scope yields nil Authority and advisory
	// reads deny rather than panic.
	bad := NewDispatchState(&edgev1.SignedScope{}, allowCaps(), map[edgev1.Capability]bool{}, nil)
	if bad.Authority() != nil {
		t.Fatal("invalid scope must fail closed with nil Authority")
	}
	if !bad.IsRevoked("anything") || bad.SystemHealthy() {
		t.Fatal("nil-Authority advisory reads must fail closed")
	}
	if _, ok := bad.CurrentScope("anything"); ok {
		t.Fatal("nil-Authority CurrentScope must miss")
	}
}

// No stray stateMu/sequencer fields in planner holders; exactly one
// Authority pointer in DispatchState, none embedded anywhere.
func TestG1PlannerNoStrayStateFields(t *testing.T) {
	for _, typ := range []reflect.Type{reflect.TypeOf(DispatchState{}), reflect.TypeOf(Dispatcher{})} {
		authPtrs := 0
		for i := 0; i < typ.NumField(); i++ {
			f := typ.Field(i)
			if f.Name == "stateMu" || f.Name == "sequencer" {
				t.Errorf("%s has stray field %s", typ.Name(), f.Name)
			}
			if f.Type == reflect.TypeOf(&dispatchstate.Authority{}) {
				authPtrs++
			}
			if f.Anonymous {
				t.Errorf("%s embeds %s (no embedded state holders)", typ.Name(), f.Type)
			}
		}
		want := 0
		if typ.Name() == "DispatchState" {
			want = 1
		}
		if authPtrs != want {
			t.Errorf("%s Authority pointers=%d want %d", typ.Name(), authPtrs, want)
		}
	}
}
