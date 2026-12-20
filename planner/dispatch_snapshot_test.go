package planner

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"ares/broker"
	"ares/pipe"
	edgev1 "ares/proto/ares/edge/v1"
)

type capturingRecorder struct {
	contents [][]byte
}

func (c *capturingRecorder) Ingest(_ context.Context, rec *edgev1.EvidenceRecord, content []byte) (*edgev1.EvidenceRecord, error) {
	c.contents = append(c.contents, append([]byte(nil), content...))
	return rec, nil
}

func intentDigest(t *testing.T, intent *edgev1.Intent) string {
	t.Helper()
	raw, err := proto.MarshalOptions{Deterministic: true}.Marshal(intent)
	if err != nil {
		t.Fatalf("marshal intent: %v", err)
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// TestDispatchSnapshotSurvivesCallerMutationAtEmitBoundary proves R1 at the
// actual authorization-to-emission boundary: the caller mutates its original
// intent and prior decision after the broker has authorized the lease but
// before the frame is emitted. The emitted frame and the evidence record
// must still carry the authorized snapshot.
func TestDispatchSnapshotSurvivesCallerMutationAtEmitBoundary(t *testing.T) {
	fixture := makeIntentFixture(t, 10)
	state := NewDispatchState(fixture.scope, allowCaps(), map[edgev1.Capability]bool{}, nil)
	recorder := &capturingRecorder{}
	d := &Dispatcher{
		state:     state,
		broker:    broker.New(state),
		recorder:  recorder,
		session:   pipe.NewClientSession(0),
		outbound:  make(chan *edgev1.PipeDataFrame, 1),
		decisions: make(chan *edgev1.PipeDataFrame, 1),
		started:   make(chan struct{}),
		connected: true,
	}
	wantDigest := intentDigest(t, fixture.intent)
	wantIntentID := fixture.intent.GetIntentId()
	wantScopeID := fixture.intent.GetScope().GetScopeId()

	// Mutate the caller's originals at the exact boundary: after broker
	// authorization, before emission.
	d.beforeEmit = func() {
		fixture.intent.IntentId = "intent-mutated-after-authorization"
		fixture.intent.Capability = edgev1.Capability_CAP_RECON_HTTP
		fixture.intent.Scope.ScopeId = "scope-mutated"
		fixture.intent.Scope.AuthorizedTargets = []string{"attacker.example"}
		fixture.intent.Request = &edgev1.Intent_Dns{Dns: &edgev1.DNSRequest{Hostname: "attacker.example", RecordType: "A"}}
		fixture.decision.Status = edgev1.DecisionStatus_DECISION_DENY
		fixture.decision.Reason = "mutated"
	}

	// Return-path decision so Dispatch completes.
	d.decisions <- &edgev1.PipeDataFrame{Decision: &edgev1.PolicyDecision{Status: edgev1.DecisionStatus_DECISION_ALLOW}}

	decision, err := d.Dispatch(context.Background(), fixture.intent, fixture.decision, time.Minute)
	if err != nil {
		t.Fatalf("Dispatch: %v", err)
	}
	if decision.GetStatus() != edgev1.DecisionStatus_DECISION_ALLOW {
		t.Fatalf("decision = %s, want ALLOW", decision.GetStatus())
	}

	select {
	case frame := <-d.outbound:
		if got := intentDigest(t, frame.GetIntent()); got != wantDigest {
			t.Fatalf("emitted intent digest = %s, want authorized snapshot %s (intent_id=%q)", got, wantDigest, frame.GetIntent().GetIntentId())
		}
		if frame.GetIntent().GetIntentId() != wantIntentID || frame.GetIntent().GetScope().GetScopeId() != wantScopeID {
			t.Fatalf("emitted frame attribution mutated: intent=%q scope=%q", frame.GetIntent().GetIntentId(), frame.GetIntent().GetScope().GetScopeId())
		}
		if frame.GetDecision().GetStatus() != edgev1.DecisionStatus_DECISION_ALLOW {
			t.Fatalf("emitted prior decision mutated: %s", frame.GetDecision().GetStatus())
		}
	default:
		t.Fatal("no frame emitted")
	}

	if len(recorder.contents) == 0 {
		t.Fatal("no evidence recorded")
	}
	for _, content := range recorder.contents {
		if strings.Contains(string(content), "mutated") {
			t.Fatalf("evidence attribution mutated: %s", content)
		}
		if !strings.Contains(string(content), wantIntentID) {
			t.Fatalf("evidence missing authorized intent id: %s", content)
		}
	}
}
