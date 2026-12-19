package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"ares/anchor"
)

const (
	s3EndpointEnv = "ARES_ANCHOR_S3_ENDPOINT"
	s3RegionEnv   = "ARES_ANCHOR_S3_REGION"
	s3KeyEnv      = "ARES_ANCHOR_S3_ACCESS_KEY_ID"
	s3SecretEnv   = "ARES_ANCHOR_S3_SECRET_ACCESS_KEY"
)

// s3AdapterConfig configures the transport-hardened S3 Object Lock client.
// AllowPrivateAddrs exists only for local test harnesses (httptest listens on
// loopback); no CLI flag or environment variable sets it.
type s3AdapterConfig struct {
	Endpoint          string
	Region            string
	Bucket            string
	AccessKeyID       string
	SecretAccessKey   string
	RootCAs           *x509.CertPool
	AllowPrivateAddrs bool
	Now               func() time.Time
}

// hardenedS3ObjectLockClient implements anchor.ObjectLockClient over raw
// HTTPS with SigV4: TLS 1.3 only, no proxy, no redirects, an explicit
// allowlisted endpoint, SSRF guards on both the endpoint literal and every
// resolved IP (DNS rebinding cannot pivot to internal targets), bounded
// response reads, and fail-closed VersionID handling.
type hardenedS3ObjectLockClient struct {
	cfg    s3AdapterConfig
	client *http.Client
}

func newHardenedS3ObjectLockClient(cfg s3AdapterConfig) (*hardenedS3ObjectLockClient, error) {
	if strings.TrimSpace(cfg.Bucket) == "" {
		return nil, errors.New("s3worm adapter: bucket is required")
	}
	if strings.TrimSpace(cfg.Region) == "" {
		return nil, errors.New("s3worm adapter: region is required")
	}
	if strings.TrimSpace(cfg.AccessKeyID) == "" || strings.TrimSpace(cfg.SecretAccessKey) == "" {
		return nil, errors.New("s3worm adapter: credentials are required")
	}
	if _, err := validateEndpointURL(cfg.Endpoint, cfg.AllowPrivateAddrs); err != nil {
		return nil, err
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	cfg.Now = nowFn
	cfg.Endpoint = strings.TrimRight(strings.TrimSpace(cfg.Endpoint), "/")

	dialer := &net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}
	transport := &http.Transport{
		Proxy: nil,
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS13,
			MaxVersion: tls.VersionTLS13,
			ServerName: serverNameOf(cfg.Endpoint),
			RootCAs:    cfg.RootCAs,
		},
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          16,
		IdleConnTimeout:       60 * time.Second,
		TLSHandshakeTimeout:   5 * time.Second,
		ResponseHeaderTimeout: 10 * time.Second,
		ExpectContinueTimeout: 2 * time.Second,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, fmt.Errorf("s3worm dial address: %w", err)
			}
			ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
			if err != nil {
				return nil, fmt.Errorf("s3worm dns lookup: %w", err)
			}
			if len(ips) == 0 {
				return nil, errors.New("s3worm dns lookup returned no addresses")
			}
			if !cfg.AllowPrivateAddrs {
				for _, ipAddr := range ips {
					if isBlockedIP(ipAddr.IP) {
						return nil, fmt.Errorf("s3worm ssrf guard: resolved IP %s is blocked", ipAddr.IP)
					}
				}
			}
			var lastErr error
			for _, ipAddr := range ips {
				conn, err := dialer.DialContext(ctx, network, net.JoinHostPort(ipAddr.IP.String(), port))
				if err == nil {
					return conn, nil
				}
				lastErr = err
			}
			if lastErr != nil {
				return nil, lastErr
			}
			return nil, errors.New("s3worm dial failed")
		},
	}

	return &hardenedS3ObjectLockClient{
		cfg: cfg,
		client: &http.Client{
			Transport: transport,
			Timeout:   30 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}, nil
}

// PutObject stores the body under a COMPLIANCE Object Lock and fails closed
// unless the store echoes a non-empty x-amz-version-id on a 2xx response.
func (c *hardenedS3ObjectLockClient) PutObject(ctx context.Context, in *anchor.PutObjectInput) (*anchor.PutObjectOutput, error) {
	if in == nil {
		return nil, errors.New("s3worm: put input is required")
	}
	if strings.TrimSpace(in.Key) == "" || strings.Contains(in.Key, "..") {
		return nil, errors.New("s3worm: invalid object key")
	}
	if in.Mode != anchor.ObjectLockCompliance {
		return nil, fmt.Errorf("s3worm: refusing to put with retention mode %q, want COMPLIANCE", in.Mode)
	}
	if in.RetainUntilUnix <= c.cfg.Now().UTC().Unix() {
		return nil, errors.New("s3worm: retention window already expired")
	}
	if len(in.Body) == 0 {
		return nil, errors.New("s3worm: refusing to put an empty body")
	}
	bodySum := sha256.Sum256(in.Body)
	bodySHAHex := hex.EncodeToString(bodySum[:])
	retainUntil := time.Unix(in.RetainUntilUnix, 0).UTC().Format(time.RFC3339)
	checksum := base64.StdEncoding.EncodeToString(bodySum[:])

	target := fmt.Sprintf("%s/%s/%s", c.cfg.Endpoint, url.PathEscape(in.Bucket), escapeS3Key(in.Key))
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, target, bytes.NewReader(in.Body))
	if err != nil {
		return nil, fmt.Errorf("s3worm put request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("x-amz-content-sha256", bodySHAHex)
	req.Header.Set("x-amz-checksum-sha256", checksum)
	req.Header.Set("x-amz-object-lock-mode", string(anchor.ObjectLockCompliance))
	req.Header.Set("x-amz-object-lock-retain-until-date", retainUntil)
	if err := c.sign(ctx, req, bodySHAHex); err != nil {
		return nil, fmt.Errorf("s3worm sign put: %w", err)
	}

	resp, err := c.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("s3worm put failed: %w", err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("s3worm put rejected with HTTP %d", resp.StatusCode)
	}
	versionID := strings.TrimSpace(resp.Header.Get("x-amz-version-id"))
	if versionID == "" {
		return nil, errors.New("s3worm: missing x-amz-version-id on put (is bucket versioning enabled?)")
	}
	return &anchor.PutObjectOutput{Bucket: in.Bucket, Key: in.Key, VersionID: versionID}, nil
}

// HeadObject reads the Object Lock state of one stored version. The adapter
// reports only what the store returns; S3WormSink fails closed on any
// degraded mode, retention, version, or digest condition.
func (c *hardenedS3ObjectLockClient) HeadObject(ctx context.Context, bucket, key, versionID string) (*anchor.HeadObjectOutput, error) {
	if strings.TrimSpace(bucket) == "" || strings.TrimSpace(key) == "" || strings.Contains(key, "..") {
		return nil, errors.New("s3worm: invalid head arguments")
	}
	if strings.TrimSpace(versionID) == "" {
		return nil, errors.New("s3worm: head requires a pinned versionId")
	}
	target := fmt.Sprintf("%s/%s/%s?versionId=%s", c.cfg.Endpoint, url.PathEscape(bucket), escapeS3Key(key), url.QueryEscape(versionID))
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, target, nil)
	if err != nil {
		return nil, fmt.Errorf("s3worm head request: %w", err)
	}
	bodySum := sha256.Sum256(nil)
	if err := c.sign(ctx, req, hex.EncodeToString(bodySum[:])); err != nil {
		return nil, fmt.Errorf("s3worm sign head: %w", err)
	}

	resp, err := c.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("s3worm head failed: %w", err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode == http.StatusNotFound {
		return nil, errors.New("s3worm: anchored object not found under the pinned version")
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("s3worm head rejected with HTTP %d", resp.StatusCode)
	}
	headVersion := strings.TrimSpace(resp.Header.Get("x-amz-version-id"))
	if headVersion == "" || headVersion != versionID {
		return nil, fmt.Errorf("s3worm: stored VersionID %q does not match pinned %q", headVersion, versionID)
	}
	mode := anchor.ObjectLockMode(strings.TrimSpace(resp.Header.Get("x-amz-object-lock-mode")))
	retainUntil := int64(0)
	if raw := strings.TrimSpace(resp.Header.Get("x-amz-object-lock-retain-until-date")); raw != "" {
		parsed, perr := time.Parse(time.RFC3339, raw)
		if perr != nil {
			return nil, fmt.Errorf("s3worm: unparseable retention timestamp %q", raw)
		}
		retainUntil = parsed.UTC().Unix()
	}
	contentSHA := ""
	if raw := strings.TrimSpace(resp.Header.Get("x-amz-checksum-sha256")); raw != "" {
		decoded, derr := base64.StdEncoding.DecodeString(raw)
		if derr != nil {
			return nil, fmt.Errorf("s3worm: unparseable content checksum: %v", derr)
		}
		contentSHA = hex.EncodeToString(decoded)
	}
	return &anchor.HeadObjectOutput{
		Mode:            mode,
		RetainUntilUnix: retainUntil,
		VersionID:       headVersion,
		ContentSha256:   contentSHA,
	}, nil
}

func (c *hardenedS3ObjectLockClient) sign(ctx context.Context, req *http.Request, payloadSHAHex string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return sigV4Signer(c.cfg.AccessKeyID, c.cfg.SecretAccessKey, c.cfg.Region, "s3", c.cfg.Now)(ctx, req, payloadSHAHex)
}

// sigV4Signer returns an AWS SigV4 request signer (AWS Signature Version 4,
// verified against the AWS ListUsers documentation vector in tests). It
// never logs or embeds the secret key beyond the HMAC computation.
func sigV4Signer(accessKeyID, secretAccessKey, region, service string, now func() time.Time) func(context.Context, *http.Request, string) error {
	return func(_ context.Context, req *http.Request, payloadSHAHex string) error {
		t := now().UTC()
		amzDate := t.Format("20060102T150405Z")
		dateStamp := t.Format("20060102")
		req.Header.Set("x-amz-date", amzDate)

		names := []string{"host"}
		values := map[string]string{"host": req.URL.Host}
		if ct := req.Header.Get("Content-Type"); ct != "" {
			names = append(names, "content-type")
			values["content-type"] = ct
		}
		for name := range req.Header {
			lower := strings.ToLower(name)
			if !strings.HasPrefix(lower, "x-amz-") {
				continue
			}
			if _, seen := values[lower]; !seen {
				names = append(names, lower)
			}
			values[lower] = strings.TrimSpace(req.Header.Get(name))
		}
		sort.Strings(names)
		var canonicalHeaders strings.Builder
		for _, n := range names {
			canonicalHeaders.WriteString(n)
			canonicalHeaders.WriteString(":")
			canonicalHeaders.WriteString(values[n])
			canonicalHeaders.WriteString("\n")
		}
		signedHeaders := strings.Join(names, ";")

		canonicalURI := req.URL.EscapedPath()
		if canonicalURI == "" {
			canonicalURI = "/"
		}
		canonicalRequest := strings.Join([]string{
			req.Method,
			canonicalURI,
			req.URL.Query().Encode(),
			canonicalHeaders.String(),
			signedHeaders,
			payloadSHAHex,
		}, "\n")

		scope := dateStamp + "/" + region + "/" + service + "/aws4_request"
		crSum := sha256.Sum256([]byte(canonicalRequest))
		stringToSign := strings.Join([]string{
			"AWS4-HMAC-SHA256",
			amzDate,
			scope,
			hex.EncodeToString(crSum[:]),
		}, "\n")

		key := hmacSHA256([]byte("AWS4"+secretAccessKey), []byte(dateStamp))
		key = hmacSHA256(key, []byte(region))
		key = hmacSHA256(key, []byte(service))
		key = hmacSHA256(key, []byte("aws4_request"))
		signature := hex.EncodeToString(hmacSHA256(key, []byte(stringToSign)))

		req.Header.Set("Authorization", fmt.Sprintf(
			"AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s",
			accessKeyID, scope, signedHeaders, signature,
		))
		return nil
	}
}

func hmacSHA256(key, data []byte) []byte {
	m := hmac.New(sha256.New, key)
	m.Write(data)
	return m.Sum(nil)
}

// validateEndpointURL allowlists the pinned S3 endpoint before any DNS or
// dial: HTTPS only, no userinfo, no path or query, a non-empty host that is
// neither localhost nor a blocked IP literal.
func validateEndpointURL(raw string, allowPrivateAddrs bool) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return nil, fmt.Errorf("invalid s3 endpoint: %w", err)
	}
	if u.Scheme != "https" {
		return nil, fmt.Errorf("s3 endpoint must use https, got %q", u.Scheme)
	}
	if u.User != nil {
		return nil, errors.New("s3 endpoint must not contain userinfo")
	}
	if (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("s3 endpoint must be a bare host origin")
	}
	host := u.Hostname()
	if host == "" || strings.EqualFold(host, "localhost") {
		return nil, fmt.Errorf("s3 endpoint host %q is not allowed", host)
	}
	if ip := net.ParseIP(host); ip != nil && !allowPrivateAddrs && isBlockedIP(ip) {
		return nil, fmt.Errorf("s3 endpoint IP %s is blocked", ip)
	}
	return u, nil
}

func serverNameOf(endpoint string) string {
	u, err := url.Parse(strings.TrimSpace(endpoint))
	if err != nil {
		return ""
	}
	return u.Hostname()
}

// isBlockedIP rejects loopback, RFC1918 private, CGNAT (100.64.0.0/10),
// link-local (including the 169.254.169.254 metadata address), multicast,
// unspecified, and IPv6 unique-local (fc00::/7) addresses.
func isBlockedIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
		return true
	}
	if v4 := ip.To4(); v4 != nil {
		return v4[0] == 100 && (v4[1]&0xc0) == 64
	}
	return len(ip) == net.IPv6len && ip[0]&0xfe == 0xfc
}

func escapeS3Key(key string) string {
	parts := strings.Split(key, "/")
	for i, p := range parts {
		parts[i] = url.PathEscape(p)
	}
	return strings.Join(parts, "/")
}
