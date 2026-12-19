package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"ares/anchor"
)

func hardenTestTLSConfig(t *testing.T, ts *httptest.Server) s3AdapterConfig {
	t.Helper()
	pool := x509.NewCertPool()
	pool.AddCert(ts.Certificate())
	return s3AdapterConfig{
		Endpoint:          ts.URL,
		Region:            "us-east-1",
		Bucket:            "worm-bucket",
		AccessKeyID:       "AKIDEXAMPLE",
		SecretAccessKey:   "test-secret",
		RootCAs:           pool,
		AllowPrivateAddrs: true,
		Now:               func() time.Time { return time.Unix(1700000000, 0).UTC() },
	}
}

func testPutInput(body []byte) *anchor.PutObjectInput {
	return &anchor.PutObjectInput{
		Bucket:          "worm-bucket",
		Key:             "checkpoints/abc.json",
		Body:            body,
		Mode:            anchor.ObjectLockCompliance,
		RetainUntilUnix: time.Unix(1700000000, 0).UTC().Add(24 * time.Hour).Unix(),
	}
}

func TestValidateEndpointURLRejectsUnsafeEndpoints(t *testing.T) {
	blocked := []string{
		"",
		"http://s3.us-east-1.amazonaws.com",
		"ftp://s3.us-east-1.amazonaws.com",
		"https://user:pass@s3.us-east-1.amazonaws.com",
		"https://s3.us-east-1.amazonaws.com/bucket",
		"https://s3.us-east-1.amazonaws.com?x=1",
		"https://localhost:9000",
		"https://127.0.0.1:9000",
		"https://10.1.2.3",
		"https://172.16.0.9",
		"https://192.168.1.1",
		"https://169.254.169.254",
		"https://100.64.0.1",
		"https://[::1]:9000",
		"https://[fe80::1]",
		"https://[fc00::1]:9000",
		"https://0.0.0.0",
	}
	for _, raw := range blocked {
		if _, err := validateEndpointURL(raw, false); err == nil {
			t.Fatalf("endpoint %q must be rejected", raw)
		}
	}
	allowed := []string{
		"https://s3.us-east-1.amazonaws.com",
		"https://minio.internal.example:9000",
		"https://s3.us-east-1.amazonaws.com/",
	}
	for _, raw := range allowed {
		if _, err := validateEndpointURL(raw, false); err != nil {
			t.Fatalf("endpoint %q must be allowed, got %v", raw, err)
		}
	}
	if _, err := validateEndpointURL("https://127.0.0.1:9000", true); err != nil {
		t.Fatalf("private endpoint must be allowed only under AllowPrivateAddrs, got %v", err)
	}
}

func TestIsBlockedIPRanges(t *testing.T) {
	cases := map[string]bool{
		"127.0.0.1":            true,
		"10.0.0.5":             true,
		"172.16.0.9":           true,
		"172.31.255.255":       true,
		"192.168.1.1":          true,
		"169.254.169.254":      true,
		"100.64.0.1":           true,
		"100.127.255.255":      true,
		"0.0.0.0":              true,
		"::1":                  true,
		"fe80::1":              true,
		"fc00::1":              true,
		"fd12:3456::1":         true,
		"ff02::1":              true,
		"8.8.8.8":              false,
		"52.219.32.1":          false,
		"100.128.0.1":          false,
		"172.32.0.1":           false,
		"2606:4700:4700::1111": false,
	}
	for raw, wantBlocked := range cases {
		if got := isBlockedIP(net.ParseIP(raw)); got != wantBlocked {
			t.Fatalf("isBlockedIP(%s) = %v, want %v", raw, got, wantBlocked)
		}
	}
	if !isBlockedIP(nil) {
		t.Fatal("nil IP must be blocked")
	}
}

func TestHardenedClientPutRoundTripAndVerifyInclusion(t *testing.T) {
	body := []byte(`{"signed_checkpoint":"fixture"}`)
	bodySum := sha256.Sum256(body)

	var putBody atomic.Value
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPut {
			if got := r.Header.Get("x-amz-object-lock-mode"); got != "COMPLIANCE" {
				t.Errorf("object lock mode = %q, want COMPLIANCE", got)
			}
			if got := r.Header.Get("x-amz-object-lock-retain-until-date"); got == "" {
				t.Error("missing retain-until header")
			}
			if got := r.Header.Get("x-amz-content-sha256"); got != hex.EncodeToString(bodySum[:]) {
				t.Errorf("content sha = %q, want %q", got, hex.EncodeToString(bodySum[:]))
			}
			if got := r.Header.Get("Authorization"); !strings.HasPrefix(got, "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/") {
				t.Errorf("authorization = %q", got)
			}
			if r.TLS == nil || r.TLS.Version != tls.VersionTLS13 {
				t.Errorf("negotiated TLS version = %#v, want TLS 1.3", r.TLS)
			}
			putBody.Store(string(body))
			w.Header().Set("x-amz-version-id", "v-put-1")
			w.WriteHeader(http.StatusOK)
			return
		}
		if r.Method == http.MethodHead {
			if got := r.URL.Query().Get("versionId"); got != "v-put-1" {
				t.Errorf("head versionId = %q, want v-put-1", got)
			}
			w.Header().Set("x-amz-version-id", "v-put-1")
			w.Header().Set("x-amz-object-lock-mode", "COMPLIANCE")
			w.Header().Set("x-amz-object-lock-retain-until-date", time.Unix(1700000000, 0).UTC().Add(48*time.Hour).Format(time.RFC3339))
			w.Header().Set("x-amz-checksum-sha256", base64.StdEncoding.EncodeToString(bodySum[:]))
			w.WriteHeader(http.StatusOK)
			return
		}
		t.Errorf("unexpected method %s", r.Method)
		w.WriteHeader(http.StatusMethodNotAllowed)
	}))
	defer ts.Close()

	client, err := newHardenedS3ObjectLockClient(hardenTestTLSConfig(t, ts))
	if err != nil {
		t.Fatal(err)
	}
	out, err := client.PutObject(context.Background(), testPutInput(body))
	if err != nil {
		t.Fatalf("PutObject: %v", err)
	}
	if out.VersionID != "v-put-1" || out.Bucket != "worm-bucket" || out.Key != "checkpoints/abc.json" {
		t.Fatalf("put output = %+v", out)
	}

	head, err := client.HeadObject(context.Background(), "worm-bucket", "checkpoints/abc.json", "v-put-1")
	if err != nil {
		t.Fatalf("HeadObject: %v", err)
	}
	if head.Mode != anchor.ObjectLockCompliance || head.VersionID != "v-put-1" {
		t.Fatalf("head output = %+v", head)
	}
	if head.ContentSha256 != hex.EncodeToString(bodySum[:]) {
		t.Fatalf("head content sha = %q, want hex of stored body", head.ContentSha256)
	}
	if head.RetainUntilUnix != time.Unix(1700000000, 0).UTC().Add(48*time.Hour).Unix() {
		t.Fatalf("head retain until = %d", head.RetainUntilUnix)
	}
}

func makeTestSignedCheckpoint(t *testing.T) *anchor.SignedCheckpoint {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_ = pub
	cp := &anchor.Checkpoint{
		ChainID:        "chain-1",
		Height:         2,
		HeadRecordHash: strings.Repeat("a", 64),
		ExportSha256:   strings.Repeat("b", 64),
		TimestampUnix:  time.Unix(1700000000, 0).UTC().Unix(),
	}
	sc, err := anchor.SignCheckpoint(priv, "anchor-op-1", cp)
	if err != nil {
		t.Fatal(err)
	}
	return sc
}

func TestHardenedClientWormSinkEndToEnd(t *testing.T) {
	var lockMode atomic.Value
	lockMode.Store("COMPLIANCE")
	bodies := map[string][]byte{}
	versions := map[string]string{}
	retains := map[string]string{}
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		key := strings.TrimPrefix(r.URL.Path, "/worm-bucket/")
		if r.Method == http.MethodPut {
			raw := make([]byte, r.ContentLength)
			if _, err := io.ReadFull(r.Body, raw); err != nil {
				t.Errorf("read put body: %v", err)
			}
			bodies[key] = raw
			versions[key] = fmt.Sprintf("v-%d", len(versions)+1)
			retains[key] = r.Header.Get("x-amz-object-lock-retain-until-date")
			w.Header().Set("x-amz-version-id", versions[key])
			w.WriteHeader(http.StatusOK)
			return
		}
		versionID := versions[key]
		if versionID == "" || r.URL.Query().Get("versionId") != versionID {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		sum := sha256.Sum256(bodies[key])
		w.Header().Set("x-amz-version-id", versionID)
		w.Header().Set("x-amz-object-lock-mode", lockMode.Load().(string))
		w.Header().Set("x-amz-object-lock-retain-until-date", retains[key])
		w.Header().Set("x-amz-checksum-sha256", base64.StdEncoding.EncodeToString(sum[:]))
		w.WriteHeader(http.StatusOK)
	}))
	defer ts.Close()

	cfg := hardenTestTLSConfig(t, ts)
	cfg.Now = time.Now
	client, err := newHardenedS3ObjectLockClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	sink, err := anchor.NewS3WormSink(client, "worm-bucket", "prefix/")
	if err != nil {
		t.Fatal(err)
	}
	sc := makeTestSignedCheckpoint(t)
	receipt, err := sink.Put(context.Background(), sc, 24*time.Hour)
	if err != nil {
		t.Fatalf("sink put: %v", err)
	}
	if err := sink.VerifyInclusion(context.Background(), receipt, sc); err != nil {
		t.Fatalf("sink verify: %v", err)
	}

	lockMode.Store("GOVERNANCE")
	if err := sink.VerifyInclusion(context.Background(), receipt, sc); err == nil {
		t.Fatal("downgraded retention mode on readback must fail closed")
	}
	lockMode.Store("COMPLIANCE")
	if err := sink.VerifyInclusion(context.Background(), receipt, sc); err != nil {
		t.Fatalf("restored verify: %v", err)
	}
}

func TestHardenedClientPutFailsClosed(t *testing.T) {
	redirectHit := false
	cases := []struct {
		name    string
		handler http.HandlerFunc
		wantErr string
	}{
		{
			name: "missing version id",
			handler: func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusOK)
			},
			wantErr: "missing x-amz-version-id",
		},
		{
			name: "http 500",
			handler: func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusInternalServerError)
			},
			wantErr: "HTTP 500",
		},
		{
			name: "redirect not followed",
			handler: func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodPut {
					w.Header().Set("Location", "/redirected")
					w.WriteHeader(http.StatusTemporaryRedirect)
					return
				}
				redirectHit = true
				w.WriteHeader(http.StatusOK)
			},
			wantErr: "HTTP 307",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ts := httptest.NewTLSServer(tc.handler)
			defer ts.Close()
			client, err := newHardenedS3ObjectLockClient(hardenTestTLSConfig(t, ts))
			if err != nil {
				t.Fatal(err)
			}
			if _, err := client.PutObject(context.Background(), testPutInput([]byte(`{"k":1}`))); err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("PutObject error = %v, want containing %q", err, tc.wantErr)
			}
		})
	}
	if redirectHit {
		t.Fatal("redirect target must never be contacted")
	}
}

func TestHardenedClientHeadFailsClosed(t *testing.T) {
	wrongSum := sha256.Sum256([]byte("other"))
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Query().Get("versionId") {
		case "v-good":
			w.Header().Set("x-amz-version-id", "v-good")
			w.Header().Set("x-amz-object-lock-mode", "GOVERNANCE")
			w.Header().Set("x-amz-checksum-sha256", base64.StdEncoding.EncodeToString(wrongSum[:]))
			w.WriteHeader(http.StatusOK)
		case "v-absent":
			w.WriteHeader(http.StatusNotFound)
		default:
			w.Header().Set("x-amz-version-id", "v-other")
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer ts.Close()

	client, err := newHardenedS3ObjectLockClient(hardenTestTLSConfig(t, ts))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.HeadObject(context.Background(), "worm-bucket", "k.json", "v-quiet"); err == nil || !strings.Contains(err.Error(), "does not match pinned") {
		t.Fatalf("mismatched version must fail closed, got %v", err)
	}
	if _, err := client.HeadObject(context.Background(), "worm-bucket", "k.json", "v-absent"); err == nil || !strings.Contains(err.Error(), "not found") {
		t.Fatalf("missing object must fail closed, got %v", err)
	}
	head, err := client.HeadObject(context.Background(), "worm-bucket", "k.json", "v-good")
	if err != nil {
		t.Fatalf("head: %v", err)
	}
	if head.Mode != anchor.ObjectLockGovernance {
		t.Fatalf("head mode = %q, want GOVERNANCE reported verbatim for the sink to reject", head.Mode)
	}
}

func TestHardenedClientBlocksPrivateAddrsByDefault(t *testing.T) {
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("x-amz-version-id", "v-1")
		w.WriteHeader(http.StatusOK)
	}))
	defer ts.Close()

	cfg := hardenTestTLSConfig(t, ts)
	cfg.AllowPrivateAddrs = false
	if _, err := newHardenedS3ObjectLockClient(cfg); err == nil {
		t.Fatal("endpoint validation must reject a loopback endpoint without AllowPrivateAddrs")
	}
}

func TestHardenedClientRejectsBadInputs(t *testing.T) {
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("x-amz-version-id", "v-1")
		w.WriteHeader(http.StatusOK)
	}))
	defer ts.Close()

	cfg := hardenTestTLSConfig(t, ts)
	client, err := newHardenedS3ObjectLockClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.PutObject(context.Background(), testPutInput([]byte(`{}`))); err != nil {
		t.Fatalf("sanity put: %v", err)
	}

	bad := []struct {
		name string
		in   *anchor.PutObjectInput
	}{
		{"nil input", nil},
		{"dotdot key", &anchor.PutObjectInput{Bucket: "worm-bucket", Key: "../escape", Body: []byte(`{}`), Mode: anchor.ObjectLockCompliance, RetainUntilUnix: time.Unix(1700000000, 0).Add(3600).Unix()}},
		{"governance mode", &anchor.PutObjectInput{Bucket: "worm-bucket", Key: "k.json", Body: []byte(`{}`), Mode: anchor.ObjectLockGovernance, RetainUntilUnix: time.Unix(1700000000, 0).Add(3600).Unix()}},
		{"expired retention", &anchor.PutObjectInput{Bucket: "worm-bucket", Key: "k.json", Body: []byte(`{}`), Mode: anchor.ObjectLockCompliance, RetainUntilUnix: 1}},
		{"empty body", &anchor.PutObjectInput{Bucket: "worm-bucket", Key: "k.json", Body: nil, Mode: anchor.ObjectLockCompliance, RetainUntilUnix: time.Unix(1700000000, 0).Add(3600).Unix()}},
	}
	for _, tc := range bad {
		if _, err := client.PutObject(context.Background(), tc.in); err == nil {
			t.Fatalf("%s: put must fail closed", tc.name)
		}
	}

	cfgNoCreds := cfg
	cfgNoCreds.AccessKeyID = ""
	if _, err := newHardenedS3ObjectLockClient(cfgNoCreds); err == nil {
		t.Fatal("missing credentials must fail closed")
	}
	cfgNoRegion := cfg
	cfgNoRegion.Region = ""
	if _, err := newHardenedS3ObjectLockClient(cfgNoRegion); err == nil {
		t.Fatal("missing region must fail closed")
	}
	cfgNoBucket := cfg
	cfgNoBucket.Bucket = ""
	if _, err := newHardenedS3ObjectLockClient(cfgNoBucket); err == nil {
		t.Fatal("missing bucket must fail closed")
	}
	cfgBadEndpoint := cfg
	cfgBadEndpoint.Endpoint = "http://s3.example.com"
	if _, err := newHardenedS3ObjectLockClient(cfgBadEndpoint); err == nil {
		t.Fatal("non-HTTPS endpoint must fail closed")
	}
	if _, err := client.HeadObject(context.Background(), "worm-bucket", "k.json", ""); err == nil {
		t.Fatal("head without a pinned version must fail closed")
	}
	var cancelled context.CancelFunc
	var ctx context.Context
	ctx, cancelled = context.WithCancel(context.Background())
	cancelled()
	if _, err := client.PutObject(ctx, testPutInput([]byte(`{}`))); err == nil {
		t.Fatal("cancelled context must fail closed")
	}
}

func TestSigV4SignerKnownVector(t *testing.T) {
	req, err := http.NewRequest(http.MethodGet, "https://iam.amazonaws.com/?Action=ListUsers&Version=2010-05-08", nil)
	if err != nil {
		t.Fatal(err)
	}
	now := func() time.Time { return time.Date(2015, 8, 30, 12, 36, 0, 0, time.UTC) }
	signer := sigV4Signer("AKIDEXAMPLE", "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY", "us-east-1", "iam", now)
	emptySum := sha256.Sum256(nil)
	if err := signer(context.Background(), req, hex.EncodeToString(emptySum[:])); err != nil {
		t.Fatal(err)
	}
	wantSig := "b2e4af44cfad96d9ffa3c5653674a927b9b0995c33de22e1f843745ce37c1d5e"
	want := "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/iam/aws4_request, SignedHeaders=host;x-amz-date, Signature=" + wantSig
	if got := req.Header.Get("Authorization"); got != want {
		t.Fatalf("authorization =\n%s\nwant\n%s", got, want)
	}
	if got := req.Header.Get("x-amz-date"); got != "20150830T123600Z" {
		t.Fatalf("x-amz-date = %q", got)
	}
}
