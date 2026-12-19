package anchor

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"
)

var (
	// ErrInvalidReceiptURI reports a receipt URI that is malformed or does
	// not match the sink's bucket and deterministic checkpoint key.
	ErrInvalidReceiptURI = errors.New("anchor: invalid anchor receipt URI")
	// ErrWormViolation reports that the anchored object's S3 Object Lock
	// state does not provide the fail-closed WORM guarantees required.
	ErrWormViolation = errors.New("anchor: S3 Object Lock violation")
)

// ObjectLockMode mirrors the S3 Object Lock retention modes. Only
// ObjectLockCompliance is accepted by S3WormSink: governance mode is
// bypassable by privileged principals and never provides a WORM guarantee.
type ObjectLockMode string

const (
	ObjectLockCompliance ObjectLockMode = "COMPLIANCE"
	ObjectLockGovernance ObjectLockMode = "GOVERNANCE"
)

// PutObjectInput is one ObjectLockClient write. Body is stored verbatim and
// covered by the retention lock.
type PutObjectInput struct {
	Bucket          string
	Key             string
	Body            []byte
	Mode            ObjectLockMode
	RetainUntilUnix int64
}

// PutObjectOutput reports where the object landed. S3 assigns VersionID;
// an empty VersionID means bucket versioning is not enabled and must fail
// closed.
type PutObjectOutput struct {
	Bucket    string
	Key       string
	VersionID string
}

// HeadObjectOutput is the Object Lock state of a stored object.
type HeadObjectOutput struct {
	Mode            ObjectLockMode
	RetainUntilUnix int64
	VersionID       string
	ContentSha256   string
}

// ObjectLockClient isolates S3 Object Lock behind the minimal surface
// S3WormSink needs, so real S3 is wired in by an adapter and tests use a
// fake. No AWS SDK dependency lives in this package.
type ObjectLockClient interface {
	PutObject(ctx context.Context, in *PutObjectInput) (*PutObjectOutput, error)
	HeadObject(ctx context.Context, bucket, key, versionID string) (*HeadObjectOutput, error)
}

// S3WormSink is an InclusionVerifier backed by an S3 Object Lock WORM
// bucket. It serializes a SignedCheckpoint, stores it under a
// deterministic key with a COMPLIANCE-mode retention lock, and verifies
// inclusion by reading the object's lock state back and comparing every
// binding in constant time. S3WormSink is immutable after construction and
// safe for concurrent use with a concurrency-safe ObjectLockClient.
type S3WormSink struct {
	client    ObjectLockClient
	bucket    string
	keyPrefix string
	now       func() time.Time
}

// NewS3WormSink fail-closes on a nil client or empty bucket.
func NewS3WormSink(client ObjectLockClient, bucket, keyPrefix string) (*S3WormSink, error) {
	if client == nil {
		return nil, fmt.Errorf("anchor: object lock client is nil")
	}
	if strings.TrimSpace(bucket) == "" {
		return nil, fmt.Errorf("anchor: WORM bucket must not be empty")
	}
	keyPrefix = strings.TrimPrefix(keyPrefix, "/")
	if keyPrefix != "" && !strings.HasSuffix(keyPrefix, "/") {
		keyPrefix += "/"
	}
	return &S3WormSink{
		client:    client,
		bucket:    bucket,
		keyPrefix: keyPrefix,
		now:       time.Now,
	}, nil
}

// Put serializes sc, stores it in the WORM bucket under the deterministic
// checkpoint key with a COMPLIANCE-mode retention lock, and returns the
// receipt VerifyInclusion (and VerifyAgainstChain) accept. Every
// degraded Object Lock condition — a non-COMPLIANCE echo, an empty
// VersionID, a bucket/key mismatch — fails closed.
func (s *S3WormSink) Put(ctx context.Context, sc *SignedCheckpoint, retention time.Duration) (*Receipt, error) {
	if err := sc.Validate(); err != nil {
		return nil, err
	}
	if retention <= 0 {
		return nil, fmt.Errorf("anchor: retention must be > 0, got %s", retention)
	}
	body, err := json.Marshal(sc)
	if err != nil {
		return nil, fmt.Errorf("anchor: marshal signed checkpoint: %w", err)
	}
	retainUntil := s.now().UTC().Add(retention).Unix()
	id, err := checkpointID(sc)
	if err != nil {
		return nil, err
	}
	key := s.checkpointKey(id)
	out, err := s.client.PutObject(ctx, &PutObjectInput{
		Bucket:          s.bucket,
		Key:             key,
		Body:            body,
		Mode:            ObjectLockCompliance,
		RetainUntilUnix: retainUntil,
	})
	if err != nil {
		return nil, fmt.Errorf("%w: put anchored checkpoint: %v", ErrWormViolation, err)
	}
	if out == nil {
		return nil, fmt.Errorf("%w: object lock client returned no put result", ErrWormViolation)
	}
	if out.Bucket != "" && out.Bucket != s.bucket {
		return nil, fmt.Errorf("%w: object stored in bucket %q, want %q", ErrWormViolation, out.Bucket, s.bucket)
	}
	if out.Key != "" && out.Key != key {
		return nil, fmt.Errorf("%w: object stored under key %q, want %q", ErrWormViolation, out.Key, key)
	}
	if out.VersionID == "" {
		return nil, fmt.Errorf("%w: object lock client returned an empty VersionID (is bucket versioning enabled?)", ErrWormViolation)
	}
	return &Receipt{
		CheckpointID:   id,
		SinkID:         "s3-worm://" + s.bucket,
		ReceiptURI:     wormReceiptURI(s.bucket, key, out.VersionID),
		ReceivedAtUnix: s.now().UTC().Unix(),
	}, nil
}

// VerifyInclusion fail-closes a receipt against the WORM bucket: signature
// shape, checkpoint-id binding, receipt URI structure and bucket/key
// bindings, existence under the pinned VersionID, COMPLIANCE retention
// mode, an unexpired retention window, a non-empty VersionID on the stored
// object, and the stored content digest. Implements the frozen
// anchor.InclusionVerifier contract exactly.
func (s *S3WormSink) VerifyInclusion(ctx context.Context, receipt *Receipt, sc *SignedCheckpoint) error {
	if err := sc.Validate(); err != nil {
		return err
	}
	if receipt == nil {
		return ErrMissingReceipt
	}
	id, err := checkpointID(sc)
	if err != nil {
		return err
	}
	if !ctEqual(receipt.CheckpointID, id) {
		return fmt.Errorf("%w: receipt checkpoint_id does not cover this signed checkpoint", ErrDigestMismatch)
	}
	bucket, key, versionID, err := parseWormReceiptURI(receipt.ReceiptURI)
	if err != nil {
		return err
	}
	if !ctEqual(bucket, s.bucket) {
		return fmt.Errorf("%w: receipt bucket %q, want %q", ErrInvalidReceiptURI, bucket, s.bucket)
	}
	if want := s.checkpointKey(id); !ctEqual(key, want) {
		return fmt.Errorf("%w: receipt key %q, want %q", ErrInvalidReceiptURI, key, want)
	}
	head, err := s.client.HeadObject(ctx, bucket, key, versionID)
	if err != nil {
		return fmt.Errorf("%w: head anchored checkpoint: %v", ErrWormViolation, err)
	}
	if head == nil {
		return fmt.Errorf("%w: object lock client returned no object state", ErrWormViolation)
	}
	if head.Mode != ObjectLockCompliance {
		return fmt.Errorf("%w: retention mode %q, want COMPLIANCE", ErrWormViolation, head.Mode)
	}
	if head.VersionID == "" {
		return fmt.Errorf("%w: stored object has an empty VersionID", ErrWormViolation)
	}
	if !ctEqual(head.VersionID, versionID) {
		return fmt.Errorf("%w: stored VersionID %q does not match receipt VersionID %q", ErrWormViolation, head.VersionID, versionID)
	}
	if head.RetainUntilUnix <= s.now().Unix() {
		return fmt.Errorf("%w: retention window expired at unix %d", ErrWormViolation, head.RetainUntilUnix)
	}
	body, err := json.Marshal(sc)
	if err != nil {
		return fmt.Errorf("anchor: marshal signed checkpoint: %w", err)
	}
	sum := sha256.Sum256(body)
	if !ctEqual(head.ContentSha256, hex.EncodeToString(sum[:])) {
		return fmt.Errorf("%w: stored content digest does not match the signed checkpoint", ErrDigestMismatch)
	}
	return nil
}

// checkpointKey is the deterministic in-bucket location of a checkpoint:
// two sinks with the same bucket and prefix agree on it, and a receipt
// pointing anywhere else is rejected.
func (s *S3WormSink) checkpointKey(checkpointIDHex string) string {
	return s.keyPrefix + checkpointIDHex + ".json"
}

func wormReceiptURI(bucket, key, versionID string) string {
	return "s3://" + bucket + "/" + key + "?versionId=" + url.QueryEscape(versionID)
}

func parseWormReceiptURI(uri string) (bucket, key, versionID string, err error) {
	parsed, perr := url.Parse(strings.TrimSpace(uri))
	if perr != nil {
		return "", "", "", fmt.Errorf("%w: parse: %v", ErrInvalidReceiptURI, perr)
	}
	if parsed.Scheme != "s3" {
		return "", "", "", fmt.Errorf("%w: scheme %q, want s3", ErrInvalidReceiptURI, parsed.Scheme)
	}
	bucket = parsed.Host
	if bucket == "" {
		return "", "", "", fmt.Errorf("%w: missing bucket", ErrInvalidReceiptURI)
	}
	key = strings.TrimPrefix(parsed.Path, "/")
	if key == "" {
		return "", "", "", fmt.Errorf("%w: missing object key", ErrInvalidReceiptURI)
	}
	versionID = parsed.Query().Get("versionId")
	if versionID == "" {
		return "", "", "", fmt.Errorf("%w: missing versionId", ErrInvalidReceiptURI)
	}
	return bucket, key, versionID, nil
}
