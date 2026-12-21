package edge

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

// F5 (edge symmetry): mutating the original intent while resolution is
// blocked cannot change the executed request.
func TestHTTPExecuteSnapshotImmuneToCallerMutation(t *testing.T) {
	var gotPath atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath.Store(r.URL.Path)
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()
	_, portStr, _ := net.SplitHostPort(strings.TrimPrefix(srv.URL, "http://"))
	port, _ := strconv.Atoi(portStr)

	intent := httpIntent(fmt.Sprintf("http://example.com:%d/original", port), "GET")
	intent.Scope = testScope("example.com", "127.0.0.1")
	intent.Scope.AllowedPorts = []uint32{uint32(port)}

	entered := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	exec := &HTTPExecutor{resolveOverride: func(_ context.Context, _ string) ([]net.IP, error) {
		once.Do(func() { close(entered) })
		<-release
		return []net.IP{net.ParseIP("127.0.0.1")}, nil
	}}
	done := make(chan error, 1)
	go func() {
		_, err := exec.Execute(context.Background(), intent)
		done <- err
	}()
	<-entered
	intent.GetHttp().Url = fmt.Sprintf("http://example.com:%d/mutated", port)
	intent.Scope.AuthorizedTargets = []string{"10.0.0.1"}
	close(release)
	if err := <-done; err != nil {
		t.Fatalf("snapshot execution must succeed: %v", err)
	}
	if gotPath.Load() != "/original" {
		t.Fatalf("executed path must match snapshot, got %v", gotPath.Load())
	}
}
