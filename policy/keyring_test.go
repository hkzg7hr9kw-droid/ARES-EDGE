package policy

import (
	"bytes"
	"crypto/ed25519"
	"testing"
)

// StaticKeyRing deep immutability, constructor direction: mutating the
// caller's map or key slices after construction must not alter the ring.
func TestStaticKeyRingConstructorClonesInput(t *testing.T) {
	pub, _ := mustGenerateEd25519KeyPair(t)
	original := append(ed25519.PublicKey(nil), pub...)
	keys := map[string]ed25519.PublicKey{"human-key-1": pub}
	ring := NewStaticKeyRing(keys)

	// Mutate caller slice in place, replace map entry, add a new entry.
	for i := range pub {
		pub[i] ^= 0xff
	}
	keys["human-key-1"] = ed25519.PublicKey(bytes.Repeat([]byte{0xaa}, ed25519.PublicKeySize))
	keys["attacker-key"] = ed25519.PublicKey(bytes.Repeat([]byte{0xbb}, ed25519.PublicKeySize))

	got, ok := ring.PublicKey("human-key-1")
	if !ok {
		t.Fatal("human-key-1 missing after caller mutation")
	}
	if !bytes.Equal(got, original) {
		t.Fatal("ring key changed when caller mutated input slice/map")
	}
	if _, ok := ring.PublicKey("attacker-key"); ok {
		t.Fatal("key added to caller map after construction appeared in ring")
	}
}

// StaticKeyRing deep immutability, accessor direction: mutating a returned
// key must not alter the ring; subsequent lookups return the original.
func TestStaticKeyRingPublicKeyReturnsCopy(t *testing.T) {
	pub, _ := mustGenerateEd25519KeyPair(t)
	ring := NewStaticKeyRing(map[string]ed25519.PublicKey{"human-key-1": pub})

	first, ok := ring.PublicKey("human-key-1")
	if !ok {
		t.Fatal("human-key-1 missing")
	}
	for i := range first {
		first[i] ^= 0xff
	}

	second, ok := ring.PublicKey("human-key-1")
	if !ok {
		t.Fatal("human-key-1 missing on second lookup")
	}
	if !bytes.Equal(second, pub) {
		t.Fatal("ring key changed when caller mutated returned slice")
	}
	if bytes.Equal(first, second) {
		t.Fatal("returned slices alias each other")
	}
}

// Fail-closed behavior is preserved: unknown IDs, wrong-length keys, and a
// nil ring all report not-found.
func TestStaticKeyRingFailClosed(t *testing.T) {
	ring := NewStaticKeyRing(map[string]ed25519.PublicKey{
		"short": ed25519.PublicKey{1, 2, 3},
	})
	if _, ok := ring.PublicKey("unknown"); ok {
		t.Fatal("unknown issuer key ID resolved")
	}
	if _, ok := ring.PublicKey("short"); ok {
		t.Fatal("wrong-length key resolved")
	}
	var nilRing *StaticKeyRing
	if _, ok := nilRing.PublicKey("human-key-1"); ok {
		t.Fatal("nil ring resolved a key")
	}
}
