package edge

import (
	"crypto/ed25519"
	"time"

	"ares/opcmd"
)

// Kill envelope encode/verify moved to the shared opcmd package (G1
// design v8 section 7.3), wire-identical. These wrappers preserve the
// edge package surface; killKeys pinning/aliasing remains #19.
const KillEnvelopeDomain = opcmd.KillEnvelopeDomain

const KillSkew = opcmd.KillSkew

type nonceCache = opcmd.NonceCache

func newNonceCache() *nonceCache { return opcmd.NewNonceCache() }

// EncodeSignedKill builds the Detail string for an operator kill.
func EncodeSignedKill(keyID string, priv ed25519.PrivateKey, target, reason string, now time.Time, ttl time.Duration) (string, error) {
	return opcmd.EncodeSignedKill(keyID, priv, target, reason, now, ttl)
}

func verifySignedKill(detail, serverID string, keys map[string]ed25519.PublicKey, now time.Time, nonces *nonceCache) error {
	return opcmd.VerifySignedKill(detail, serverID, keys, now, nonces)
}
