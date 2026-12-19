// Package anchor implements Phase 11 Slice 1: signed checkpoints that pin
// the head of an evidence chain to an operator-verifiable artifact, plus
// offline verification of those checkpoints against a live ChainReader and
// an anchor receipt. Signing uses the same Ed25519 domain-separated
// canonical-bytes convention as the frozen HITL approval and kill envelope
// formats, with the single canonical preimage Checkpoint.SigningBytes().
package anchor

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"encoding/binary"
	"errors"
	"fmt"
)

// CheckpointDomain is the domain prefix of the one canonical signing
// preimage, Checkpoint.SigningBytes. Every checkpoint signature is computed
// and verified over exactly these bytes and nothing else.
const CheckpointDomain = "ares-acc:anchor:v1:"

var (
	ErrInvalidDomain  = errors.New("anchor: invalid checkpoint domain")
	ErrMissingFields  = errors.New("anchor: checkpoint missing required fields")
	ErrBadPublicKey   = errors.New("anchor: invalid ed25519 public key")
	ErrBadPrivateKey  = errors.New("anchor: invalid ed25519 private key")
	ErrBadSignature   = errors.New("anchor: signature verification failed")
	ErrKeyConfusion   = errors.New("anchor: key type not allowed for checkpoint signing")
	ErrDigestMismatch = errors.New("anchor: digest mismatch")
)

// Checkpoint is the digest material pinned at anchoring time: the identity
// and head of an evidence chain, the number of records covered, and the
// SHA-256 of the exported evidence bundle the checkpoint vouches for.
type Checkpoint struct {
	ChainID        string `json:"chain_id"`
	Height         uint64 `json:"height"`
	HeadRecordHash string `json:"head_record_hash"`
	ExportSha256   string `json:"export_sha256"`
	TimestampUnix  int64  `json:"timestamp_unix"`
}

// SignedCheckpoint is a Checkpoint plus its Ed25519 signature over
// Checkpoint.SigningBytes, the signer key ID the verifier must have pinned,
// and the domain guard.
type SignedCheckpoint struct {
	Domain      string     `json:"domain"`
	Checkpoint  Checkpoint `json:"checkpoint"`
	SignerKeyID string     `json:"signer_key_id"`
	Signature   []byte     `json:"signature"`
}

// Receipt is the anchoring sink's attestation that a SignedCheckpoint was
// accepted: the checkpoint ID it covers and where the anchored artifact can
// be retrieved for offline re-verification.
type Receipt struct {
	CheckpointID   string `json:"checkpoint_id"`
	SinkID         string `json:"sink_id"`
	ReceiptURI     string `json:"receipt_uri"`
	ReceivedAtUnix int64  `json:"received_at_unix"`
}

// Validate fail-closes a Checkpoint: every field must be present and both
// digests must be 64 lowercase hex characters.
func (c *Checkpoint) Validate() error {
	if c == nil {
		return fmt.Errorf("%w: checkpoint is nil", ErrMissingFields)
	}
	if c.ChainID == "" {
		return fmt.Errorf("%w: chain_id must not be empty", ErrMissingFields)
	}
	if c.Height == 0 {
		return fmt.Errorf("%w: height must be > 0", ErrMissingFields)
	}
	if !isSha256Hex(c.HeadRecordHash) {
		return fmt.Errorf("%w: head_record_hash must be 64 lowercase hex characters", ErrMissingFields)
	}
	if !isSha256Hex(c.ExportSha256) {
		return fmt.Errorf("%w: export_sha256 must be 64 lowercase hex characters", ErrMissingFields)
	}
	if c.TimestampUnix <= 0 {
		return fmt.Errorf("%w: timestamp_unix must be a positive UTC unix timestamp", ErrMissingFields)
	}
	return nil
}

// Validate fail-closes a SignedCheckpoint: domain guard, signer key ID,
// signature size, and the inner Checkpoint.
func (sc *SignedCheckpoint) Validate() error {
	if sc == nil {
		return fmt.Errorf("%w: signed checkpoint is nil", ErrMissingFields)
	}
	if sc.Domain != CheckpointDomain {
		return fmt.Errorf("%w: got %q, want %q", ErrInvalidDomain, sc.Domain, CheckpointDomain)
	}
	if sc.SignerKeyID == "" {
		return fmt.Errorf("%w: signer_key_id must not be empty", ErrMissingFields)
	}
	if len(sc.Signature) != ed25519.SignatureSize {
		return fmt.Errorf("%w: signature must be %d bytes, got %d", ErrMissingFields, ed25519.SignatureSize, len(sc.Signature))
	}
	if err := sc.Checkpoint.Validate(); err != nil {
		return err
	}
	return nil
}

// SigningBytes returns the one canonical signing preimage:
// CheckpointDomain followed by length-prefixed fields in fixed order. Both
// signer and verifier must use this method and nothing else.
func (c *Checkpoint) SigningBytes() ([]byte, error) {
	if c == nil {
		return nil, fmt.Errorf("anchor: checkpoint is nil")
	}
	var buf bytes.Buffer
	buf.WriteString(CheckpointDomain)
	writeLenString(&buf, c.ChainID)
	writeUint64(&buf, c.Height)
	writeLenString(&buf, c.HeadRecordHash)
	writeLenString(&buf, c.ExportSha256)
	writeUint64(&buf, uint64(c.TimestampUnix))
	return buf.Bytes(), nil
}

// SignCheckpoint validates cp and returns its Ed25519-signed checkpoint.
// Only ed25519.PrivateKey is accepted: any other key type fails closed with
// ErrKeyConfusion so cross-protocol key reuse cannot produce anchor
// signatures.
func SignCheckpoint(priv crypto.PrivateKey, signerKeyID string, cp *Checkpoint) (*SignedCheckpoint, error) {
	if signerKeyID == "" {
		return nil, fmt.Errorf("%w: signer_key_id must not be empty", ErrMissingFields)
	}
	if err := cp.Validate(); err != nil {
		return nil, err
	}
	key, ok := priv.(ed25519.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("%w: got %T, want ed25519.PrivateKey", ErrKeyConfusion, priv)
	}
	if len(key) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("%w: got %d bytes, want %d", ErrBadPrivateKey, len(key), ed25519.PrivateKeySize)
	}
	preimage, err := cp.SigningBytes()
	if err != nil {
		return nil, err
	}
	return &SignedCheckpoint{
		Domain:      CheckpointDomain,
		Checkpoint:  *cp,
		SignerKeyID: signerKeyID,
		Signature:   ed25519.Sign(key, preimage),
	}, nil
}

// VerifyCheckpoint fail-closes a SignedCheckpoint against a pinned public
// key: domain, fields, key type and size, then the signature over the exact
// canonical preimage.
func VerifyCheckpoint(sc *SignedCheckpoint, pub crypto.PublicKey) error {
	if err := sc.Validate(); err != nil {
		return err
	}
	key, ok := pub.(ed25519.PublicKey)
	if !ok {
		return fmt.Errorf("%w: got %T, want ed25519.PublicKey", ErrKeyConfusion, pub)
	}
	if len(key) != ed25519.PublicKeySize {
		return fmt.Errorf("%w: got %d bytes, want %d", ErrBadPublicKey, len(key), ed25519.PublicKeySize)
	}
	preimage, err := sc.Checkpoint.SigningBytes()
	if err != nil {
		return err
	}
	if !ed25519.Verify(key, preimage, sc.Signature) {
		return ErrBadSignature
	}
	return nil
}

func isSha256Hex(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func writeLenString(buf *bytes.Buffer, s string) {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], uint32(len(s)))
	buf.Write(b[:])
	buf.WriteString(s)
}

func writeUint64(buf *bytes.Buffer, v uint64) {
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], v)
	buf.Write(b[:])
}
