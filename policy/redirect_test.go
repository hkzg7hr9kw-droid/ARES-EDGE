package policy

import (
	"net/http"
	"testing"
)

func redirectReq(t *testing.T, rawURL string) *http.Request {
	t.Helper()
	req, err := http.NewRequest("GET", rawURL, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer secret")
	req.Header.Set("Cookie", "session=secret")
	req.Header.Set("Proxy-Authorization", "Basic secret")
	req.Header.Set("X-Api-Key", "secret")
	req.Header.Set("Api-Key", "secret")
	req.Header.Set("X-Auth-Token", "secret")
	req.Header.Set("X-Access-Token", "secret")
	req.Header.Set("X-Session-Token", "secret")
	req.Header.Set("X-Custom", "keep")
	return req
}

func TestCheckRedirectHopMatrix(t *testing.T) {
	cases := []struct {
		name       string
		prev, next string
		wantErr    bool
		wantStrip  bool
	}{
		{"same origin", "https://example.com/a", "https://example.com/b", false, false},
		{"same origin explicit default port", "https://example.com/a", "https://example.com:443/b", false, false},
		{"downgrade same host", "https://example.com/a", "http://example.com/b", true, false},
		{"downgrade explicit ports", "https://example.com:443/a", "http://example.com:80/b", true, false},
		{"upgrade same host", "http://example.com/a", "https://example.com/b", false, true},
		{"host change", "https://example.com/a", "https://mirror.example.com/b", false, true},
		{"port change", "http://example.com:8080/a", "http://example.com:9090/b", false, true},
		{"case and trailing dot same origin", "https://EXAMPLE.com./a", "https://example.com/b", false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			prev := redirectReq(t, tc.prev)
			next := redirectReq(t, tc.next)
			err := CheckRedirectHop(next, prev)
			if (err != nil) != tc.wantErr {
				t.Fatalf("CheckRedirectHop err=%v wantErr=%v", err, tc.wantErr)
			}
			if tc.wantErr {
				return
			}
			for _, h := range SensitiveRedirectHeaders {
				got := next.Header.Get(h)
				if tc.wantStrip && got != "" {
					t.Errorf("header %s crossed origin: %q", h, got)
				}
				if !tc.wantStrip && got == "" {
					t.Errorf("header %s stripped on same origin", h)
				}
			}
			if next.Header.Get("X-Custom") != "keep" {
				t.Error("non-sensitive header must survive")
			}
		})
	}
}
