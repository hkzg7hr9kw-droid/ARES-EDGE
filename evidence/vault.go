package evidence

import (
	"context"
	"fmt"
	"sync"
)

// ArtifactStore persists artifact content bytes outside the records and
// outside Edge tmpfs. Implementations must be write-once per recordID:
// replacing a stored blob is impossible, so content verification detects
// tamper rather than silent substitution.
type ArtifactStore interface {
	Put(ctx context.Context, recordID string, content []byte) error
	Get(ctx context.Context, recordID string) ([]byte, bool, error)
}

// MemoryArtifactStore is the in-memory reference ArtifactStore.
type MemoryArtifactStore struct {
	mu    sync.RWMutex
	blobs map[string][]byte
}

// NewMemoryArtifactStore builds an empty in-memory store.
func NewMemoryArtifactStore() *MemoryArtifactStore {
	return &MemoryArtifactStore{blobs: make(map[string][]byte)}
}

// Put stores content write-once; a second Put for the same recordID fails
// closed.
func (s *MemoryArtifactStore) Put(ctx context.Context, recordID string, content []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.blobs[recordID]; exists {
		return fmt.Errorf("evidence: artifact %q already stored (write-once)", recordID)
	}
	stored := make([]byte, len(content))
	copy(stored, content)
	s.blobs[recordID] = stored
	return nil
}

// Get returns a copy of the stored artifact bytes.
func (s *MemoryArtifactStore) Get(ctx context.Context, recordID string) ([]byte, bool, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	blob, ok := s.blobs[recordID]
	if !ok {
		return nil, false, nil
	}
	out := make([]byte, len(blob))
	copy(out, blob)
	return out, true, nil
}

// overwrite replaces a stored blob directly. It exists only for adversarial
// tests that simulate vault tampering; production stores provide no such
// path.
func (s *MemoryArtifactStore) overwrite(recordID string, content []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	stored := make([]byte, len(content))
	copy(stored, content)
	s.blobs[recordID] = stored
}
