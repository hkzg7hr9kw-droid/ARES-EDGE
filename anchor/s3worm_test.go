package anchor

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"
)

type wormObject struct {
	bucket        string
	key           string
	versionID     string
	mode          ObjectLockMode
	retainUntil   int64
	contentSha256 string
}

type fakeWormClient struct {
	mu                sync.Mutex
	objects           map[string]*wormObject
	versionSeq        int
	putErr            error
	headErr           error
	emptyVersionOnPut bool
}

func newFakeWormClient() *fakeWormClient {
	return &fakeWormClient{objects: make(map[string]*wormObject)}
}

func (f *fakeWormClient) PutObject(ctx context.Context, in *PutObjectInput) (*PutObjectOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.putErr != nil {
		return nil, f.putErr
	}
	f.versionSeq++
	version := fmt.Sprintf("v-%d", f.versionSeq)
	if f.emptyVersionOnPut {
		version = ""
	}
	sum := sha256.Sum256(in.Body)
	f.objects[in.Bucket+"/"+in.Key] = &wormObject{
		bucket:        in.Bucket,
		key:           in.Key,
		versionID:     version,
		mode:          in.Mode,
		retainUntil:   in.RetainUntilUnix,
		contentSha256: hex.EncodeToString(sum[:]),
	}
	return &PutObjectOutput{Bucket: in.Bucket, Key: in.Key, VersionID: version}, nil
}

func (f *fakeWormClient) HeadObject(ctx context.Context, bucket, key, versionID string) (*HeadObjectOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.headErr != nil {
		return nil, f.headErr
	}
	obj, ok := f.objects[bucket+"/"+key]
	if !ok {
		return nil, fmt.Errorf("fake: object %s/%s not found", bucket, key)
	}
	if obj.versionID != versionID {
		return nil, fmt.Errorf("fake: version %q not found for %s/%s", versionID, bucket, key)
	}
	return &HeadObjectOutput{
		Mode:            obj.mode,
		RetainUntilUnix: obj.retainUntil,
		VersionID:       obj.versionID,
		ContentSha256:   obj.contentSha256,
	}, nil
}

func newTestWormSink(t *testing.T) (*S3WormSink, *fakeWormClient) {
	t.Helper()
	client := newFakeWormClient()
	sink, err := NewS3WormSink(client, "ares-anchor-worm", "checkpoints")
	if err != nil {
		t.Fatal(err)
	}
	fixed := time.Unix(1700000000, 0).UTC()
	sink.now = func() time.Time { return fixed }
	return sink, client
}

func newTestSignedCheckpoint(t *testing.T) *SignedCheckpoint {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cp := &Checkpoint{
		ChainID:        "chain-1",
		Height:         3,
		HeadRecordHash: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
		ExportSha256:   "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
		TimestampUnix:  time.Unix(1700000000, 0).UTC().Unix(),
	}
	sc, err := SignCheckpoint(key, "anchor-op-1", cp)
	if err != nil {
		t.Fatal(err)
	}
	return sc
}

func TestS3WormPutAndVerifyInclusion(t *testing.T) {
	sink, _ := newTestWormSink(t)
	sc := newTestSignedCheckpoint(t)
	ctx := context.Background()

	receipt, err := sink.Put(ctx, sc, 24*time.Hour)
	if err != nil {
		t.Fatalf("Put: %v", err)
	}
	if receipt.ReceiptURI == "" || receipt.CheckpointID == "" {
		t.Fatalf("receipt must carry a URI and checkpoint id, got %+v", receipt)
	}
	if err := sink.VerifyInclusion(ctx, receipt, sc); err != nil {
		t.Fatalf("VerifyInclusion on freshly anchored checkpoint: %v", err)
	}

	reader := buildTestChain(t, "chain-1", 3)
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cp := &Checkpoint{
		ChainID:        reader.ChainID(),
		Height:         uint64(len(reader.Records())),
		HeadRecordHash: reader.Records()[len(reader.Records())-1].GetRecordHash(),
		ExportSha256:   "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		TimestampUnix:  time.Unix(1700000000, 0).UTC().Unix(),
	}
	sc, err = SignCheckpoint(key, "anchor-op-1", cp)
	if err != nil {
		t.Fatal(err)
	}
	receipt, err = sink.Put(ctx, sc, 24*time.Hour)
	if err != nil {
		t.Fatalf("Put: %v", err)
	}
	opts := VerifyOptions{ChainID: "chain-1", ExportSha256: cp.ExportSha256, Inclusion: sink}
	if err := VerifyAgainstChain(ctx, sc, pub, reader, receipt, opts); err != nil {
		t.Fatalf("VerifyAgainstChain with S3WormSink inclusion: %v", err)
	}
}

func TestS3WormVerifyRequiresComplianceMode(t *testing.T) {
	sink, client := newTestWormSink(t)
	sc := newTestSignedCheckpoint(t)
	ctx := context.Background()

	receipt, err := sink.Put(ctx, sc, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	key := sink.checkpointKey(receipt.CheckpointID)

	client.objects["ares-anchor-worm/"+key].mode = ""
	if err := sink.VerifyInclusion(ctx, receipt, sc); !errors.Is(err, ErrWormViolation) {
		t.Fatalf("missing retention mode must fail closed, got %v", err)
	}
	client.objects["ares-anchor-worm/"+key].mode = ObjectLockGovernance
	if err := sink.VerifyInclusion(ctx, receipt, sc); !errors.Is(err, ErrWormViolation) {
		t.Fatalf("GOVERNANCE mode must fail closed, got %v", err)
	}
}

func TestS3WormRejectsEmptyVersionID(t *testing.T) {
	sink, client := newTestWormSink(t)
	sc := newTestSignedCheckpoint(t)
	ctx := context.Background()

	client.emptyVersionOnPut = true
	if _, err := sink.Put(ctx, sc, 24*time.Hour); !errors.Is(err, ErrWormViolation) {
		t.Fatalf("Put with empty VersionID must fail closed, got %v", err)
	}

	client.emptyVersionOnPut = false
	receipt, err := sink.Put(ctx, sc, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	key := sink.checkpointKey(receipt.CheckpointID)
	client.objects["ares-anchor-worm/"+key].versionID = ""
	if err := sink.VerifyInclusion(ctx, receipt, sc); !errors.Is(err, ErrWormViolation) {
		t.Fatalf("VerifyInclusion with empty stored VersionID must fail closed, got %v", err)
	}
	client.objects["ares-anchor-worm/"+key].versionID = "v-999"
	if err := sink.VerifyInclusion(ctx, receipt, sc); !errors.Is(err, ErrWormViolation) {
		t.Fatalf("VerifyInclusion with mismatched stored VersionID must fail closed, got %v", err)
	}
}

func TestS3WormVerifyRejectsExpiredRetention(t *testing.T) {
	sink, client := newTestWormSink(t)
	sc := newTestSignedCheckpoint(t)
	ctx := context.Background()

	receipt, err := sink.Put(ctx, sc, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	key := sink.checkpointKey(receipt.CheckpointID)
	obj := client.objects["ares-anchor-worm/"+key]

	obj.retainUntil = sink.now().Unix()
	if err := sink.VerifyInclusion(ctx, receipt, sc); !errors.Is(err, ErrWormViolation) {
		t.Fatalf("retention ending now must fail closed, got %v", err)
	}
	obj.retainUntil = sink.now().Unix() - 1
	if err := sink.VerifyInclusion(ctx, receipt, sc); !errors.Is(err, ErrWormViolation) {
		t.Fatalf("expired retention must fail closed, got %v", err)
	}
	obj.retainUntil = sink.now().Unix() + 1
	if err := sink.VerifyInclusion(ctx, receipt, sc); err != nil {
		t.Fatalf("still-valid retention must verify, got %v", err)
	}
}

func TestS3WormReceiptURIMalformedAndMismatched(t *testing.T) {
	sink, _ := newTestWormSink(t)
	sc := newTestSignedCheckpoint(t)
	ctx := context.Background()

	receipt, err := sink.Put(ctx, sc, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	id := receipt.CheckpointID
	key := sink.checkpointKey(id)

	cases := []struct {
		name string
		uri  string
	}{
		{"garbage", "not a uri at all"},
		{"wrong scheme", "https://ares-anchor-worm/" + key + "?versionId=v-1"},
		{"no bucket", "s3:///keys"},
		{"no key", "s3://ares-anchor-worm?versionId=v-1"},
		{"no versionId", "s3://ares-anchor-worm/" + key},
		{"bucket mismatch", "s3://other-bucket/" + key + "?versionId=v-1"},
		{"key mismatch", "s3://ares-anchor-worm/tampered.json?versionId=v-1"},
		{"unknown version", "s3://ares-anchor-worm/" + key + "?versionId=v-404"},
	}
	for _, tc := range cases {
		bad := &Receipt{CheckpointID: id, ReceiptURI: tc.uri}
		err := sink.VerifyInclusion(ctx, bad, sc)
		if !errors.Is(err, ErrInvalidReceiptURI) && !errors.Is(err, ErrWormViolation) {
			t.Fatalf("%s: must fail closed, got %v", tc.name, err)
		}
	}

	if _, _, _, err := parseWormReceiptURI("s3://bucket/key%zz.json?versionId=v"); err == nil {
		t.Fatal("unparseable URI must return an error")
	}
}

func TestS3WormVerifyRejectsCheckpointIDMismatch(t *testing.T) {
	sink, _ := newTestWormSink(t)
	sc := newTestSignedCheckpoint(t)
	other := newTestSignedCheckpoint(t)
	ctx := context.Background()

	receipt, err := sink.Put(ctx, other, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if err := sink.VerifyInclusion(ctx, receipt, sc); !errors.Is(err, ErrDigestMismatch) {
		t.Fatalf("receipt covering another checkpoint must fail closed, got %v", err)
	}
	if err := sink.VerifyInclusion(ctx, nil, sc); !errors.Is(err, ErrMissingReceipt) {
		t.Fatalf("nil receipt must fail closed, got %v", err)
	}

	client := newFakeWormClient()
	if _, err := NewS3WormSink(nil, "bucket", ""); err == nil {
		t.Fatal("nil client must fail constructor")
	}
	if _, err := NewS3WormSink(client, "  ", ""); err == nil {
		t.Fatal("empty bucket must fail constructor")
	}
	if _, err := sink.Put(ctx, sc, 0); err == nil {
		t.Fatal("non-positive retention must fail Put")
	}
}

func TestS3WormStoredContentDigestEnforced(t *testing.T) {
	sink, client := newTestWormSink(t)
	sc := newTestSignedCheckpoint(t)
	ctx := context.Background()

	receipt, err := sink.Put(ctx, sc, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	key := sink.checkpointKey(receipt.CheckpointID)
	obj := client.objects["ares-anchor-worm/"+key]
	sum := sha256.Sum256([]byte("totally different content"))
	obj.contentSha256 = hex.EncodeToString(sum[:])
	if err := sink.VerifyInclusion(ctx, receipt, sc); !errors.Is(err, ErrDigestMismatch) {
		t.Fatalf("stored content drift must fail closed, got %v", err)
	}
	obj.contentSha256 = strings.Repeat("0", 64)
	if err := sink.VerifyInclusion(ctx, receipt, sc); !errors.Is(err, ErrDigestMismatch) {
		t.Fatalf("zeroed stored digest must fail closed, got %v", err)
	}
}

func TestS3WormConcurrentAccessRaceSafe(t *testing.T) {
	sink, _ := newTestWormSink(t)
	ctx := context.Background()
	checkpoints := make([]*SignedCheckpoint, 16)
	for i := range checkpoints {
		checkpoints[i] = newTestSignedCheckpoint(t)
	}
	receipts := make([]*Receipt, len(checkpoints))
	var wg sync.WaitGroup
	for i, sc := range checkpoints {
		wg.Add(1)
		go func(i int, sc *SignedCheckpoint) {
			defer wg.Done()
			receipt, err := sink.Put(ctx, sc, 24*time.Hour)
			if err != nil {
				t.Errorf("concurrent Put %d: %v", i, err)
				return
			}
			receipts[i] = receipt
		}(i, sc)
	}
	wg.Wait()
	for i, sc := range checkpoints {
		wg.Add(1)
		go func(i int, sc *SignedCheckpoint) {
			defer wg.Done()
			if err := sink.VerifyInclusion(ctx, receipts[i], sc); err != nil {
				t.Errorf("concurrent VerifyInclusion %d: %v", i, err)
			}
		}(i, sc)
	}
	wg.Wait()
}
