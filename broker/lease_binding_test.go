package broker

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	edgev1 "ares/proto/ares/edge/v1"
)

// A lease minted for one intent must not authorize a different or altered
// intent — including one retaining the original intent_id (issue #17).
func TestLeaseBindingRejectsAlteredOrMismatchedIntent(t *testing.T) {
	b, _, sc := newTestBroker(t, 25)
	intent := httpIntent(sc)
	lease, _, err := b.Dispatch(context.Background(), intent, allowDecision(), time.Minute)
	if err != nil {
		t.Fatalf("Dispatch: %v", err)
	}
	defer lease.Release()
	if err := b.AuthorizeExecution(lease, intent); err != nil {
		t.Fatalf("bound intent must authorize: %v", err)
	}

	otherScope := signedScopeWithTargets(t, "scope-other", 25, "api.example.test")
	mutations := []struct {
		name   string
		mutate func(*edgev1.Intent)
	}{
		{"altered URL, same intent_id", func(i *edgev1.Intent) { i.GetHttp().Url = "http://api.example.test/admin" }},
		{"altered method, same intent_id", func(i *edgev1.Intent) { i.GetHttp().Method = "HEAD" }},
		{"altered headers, same intent_id", func(i *edgev1.Intent) {
			i.GetHttp().Headers = map[string]string{"Authorization": "Bearer x"}
		}},
		{"altered body, same intent_id", func(i *edgev1.Intent) { i.GetHttp().Body = []byte("x") }},
		{"different intent_id", func(i *edgev1.Intent) { i.IntentId = "int-other" }},
		{"different capability", func(i *edgev1.Intent) { i.Capability = edgev1.Capability_CAP_RECON_DNS }},
		{"fabricated unsigned scope", func(i *edgev1.Intent) {
			i.Scope = &edgev1.SignedScope{
				ScopeId:           sc.GetScopeId(),
				AuthorizedTargets: []string{"evil.example.test"},
				AllowedPorts:      []uint32{80},
				ExpiresAtUnix:     2000000000,
			}
		}},
		{"different signed scope", func(i *edgev1.Intent) { i.Scope = otherScope }},
	}
	for _, tc := range mutations {
		t.Run(tc.name, func(t *testing.T) {
			altered := proto.Clone(intent).(*edgev1.Intent)
			tc.mutate(altered)
			err := b.AuthorizeExecution(lease, altered)
			if err == nil || !strings.Contains(err.Error(), "not bound") {
				t.Fatalf("mismatched intent must be rejected as unbound, got %v", err)
			}
		})
	}
	if err := b.AuthorizeExecution(lease, nil); err == nil {
		t.Fatal("nil intent must not authorize")
	}
	if err := b.AuthorizeExecution(nil, intent); err == nil {
		t.Fatal("nil lease must not authorize")
	}
}

// The broker HTTP executor must reject a lease presented with an altered
// intent, and non-GET/HEAD methods, before any outbound request.
func TestBrokerExecuteRejectsAlteredIntentAndMethod(t *testing.T) {
	b, e, sc := startMockEgress(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	intent := httpIntent(sc)
	lease, _, err := b.Dispatch(context.Background(), intent, allowDecision(), time.Minute)
	if err != nil {
		t.Fatalf("Dispatch: %v", err)
	}
	defer lease.Release()
	altered := proto.Clone(intent).(*edgev1.Intent)
	altered.GetHttp().Url = "http://api.example.test/admin"
	if _, err := e.Execute(context.Background(), altered, lease); err == nil ||
		!strings.Contains(err.Error(), "not bound") {
		t.Fatalf("altered intent must be rejected by executor, got %v", err)
	}
	// Lease was not consumed by the rejected attempt; the bound intent works.
	resp, err := e.Execute(context.Background(), intent, lease)
	if err != nil {
		t.Fatalf("bound intent must execute after rejected alteration: %v", err)
	}
	DrainAndClose(resp)

	post := httpIntent(sc)
	post.IntentId = "int-post-1"
	post.GetHttp().Method = "POST"
	lease2, _, err := b.Dispatch(context.Background(), post, allowDecision(), time.Minute)
	if err != nil {
		t.Fatalf("Dispatch POST intent: %v", err)
	}
	defer lease2.Release()
	if _, err := e.Execute(context.Background(), post, lease2); err == nil ||
		!strings.Contains(err.Error(), "GET, HEAD") {
		t.Fatalf("POST must be rejected by method allow-list, got %v", err)
	}
}
