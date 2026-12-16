package edge

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	edgev1 "ares/proto/ares/edge/v1"
)

// HTTPExecutor executes CAP_RECON_HTTP. Strictly typed: no shell path, GET
// or HEAD only, http/https only, bounded redirects and body reads, and an
// injectable RoundTripper for deterministic tests.
type HTTPExecutor struct {
	// RoundTripper overrides the HTTP transport (tests); nil builds a
	// bounded default transport.
	RoundTripper http.RoundTripper
	// Timeout bounds one request (<= 0 → 5s).
	Timeout time.Duration
	// MaxRedirects caps redirect following (<= 0 → 3).
	MaxRedirects int
	// MaxBodyBytes caps the body read (<= 0 → 64KiB).
	MaxBodyBytes int64
}

var httpMethods = map[string]bool{"GET": true, "HEAD": true}

// Execute runs the HTTP recon request and returns a bounded summary.
func (e *HTTPExecutor) Execute(ctx context.Context, intent *edgev1.Intent) (string, error) {
	req := intent.GetHttp()
	if req == nil {
		return "", errNoRequest
	}
	method := strings.ToUpper(strings.TrimSpace(req.GetMethod()))
	if method == "" {
		method = "GET"
	}
	if !httpMethods[method] {
		return "", fmt.Errorf("edge: unsupported HTTP method %q (GET/HEAD only)", req.GetMethod())
	}
	parsed, err := url.Parse(strings.TrimSpace(req.GetUrl()))
	if err != nil {
		return "", fmt.Errorf("edge: invalid URL: %w", err)
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return "", fmt.Errorf("edge: URL scheme %q not allowed (http/https only)", parsed.Scheme)
	}
	if parsed.Host == "" {
		return "", errors.New("edge: URL host must not be empty")
	}

	timeout := e.Timeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	maxRedirects := e.MaxRedirects
	if maxRedirects <= 0 {
		maxRedirects = 3
	}
	maxBody := e.MaxBodyBytes
	if maxBody <= 0 {
		maxBody = 64 * 1024
	}

	request, err := http.NewRequestWithContext(ctx, method, parsed.String(), nil)
	if err != nil {
		return "", fmt.Errorf("edge: build request: %w", err)
	}
	headerCount := 0
	for key, value := range req.GetHeaders() {
		if headerCount >= 16 {
			break
		}
		request.Header.Set(key, value)
		headerCount++
	}

	client := &http.Client{
		Transport: e.transport(),
		CheckRedirect: func(_ *http.Request, via []*http.Request) error {
			if len(via) > maxRedirects {
				return fmt.Errorf("edge: exceeded %d redirects", maxRedirects)
			}
			return nil
		},
	}
	requestCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	response, err := client.Do(request.WithContext(requestCtx))
	if err != nil {
		return "", fmt.Errorf("edge: http request: %w", err)
	}
	defer response.Body.Close()

	body, readErr := io.ReadAll(io.LimitReader(response.Body, maxBody))
	truncated := readErr == nil && int64(len(body)) == maxBody
	summary := fmt.Sprintf("http method=%s url=%s status=%d bytes=%d truncated=%t",
		method, response.Request.URL.String(), response.StatusCode, len(body), truncated)
	return summary, nil
}

func (e *HTTPExecutor) transport() http.RoundTripper {
	if e.RoundTripper != nil {
		return e.RoundTripper
	}
	return &http.Transport{
		MaxIdleConns:          4,
		IdleConnTimeout:       10 * time.Second,
		ResponseHeaderTimeout: 5 * time.Second,
		DisableKeepAlives:     true,
	}
}
