package upstream

import (
	"net/url"
	"testing"
)

func TestBuildUpstreamURI(t *testing.T) {
	u, err := BuildUpstreamURI("https://api.stripe.com/", "/v1/charges", "?limit=10")
	if err != nil {
		t.Fatalf("BuildUpstreamURI failed: %v", err)
	}
	if u.Scheme != "https" || u.Host != "api.stripe.com" || u.Path != "/v1/charges" || u.RawQuery != "limit=10" {
		t.Fatalf("unexpected parsed URI: %+v", u)
	}
}

func TestFormatUpstreamHost(t *testing.T) {
	cases := []struct {
		raw  string
		want string
	}{
		{"https://s3.amazonaws.com:443/bucket", "s3.amazonaws.com"},
		{"http://example.com:80/path", "example.com"},
		{"http://127.0.0.1:9000/bucket", "127.0.0.1:9000"},
		{"https://[::1]:443/bucket", "[::1]"},
	}
	for _, tc := range cases {
		u, err := url.Parse(tc.raw)
		if err != nil {
			t.Fatalf("url.Parse(%q) failed: %v", tc.raw, err)
		}
		got, err := FormatUpstreamHost(u)
		if err != nil || got != tc.want {
			t.Fatalf("FormatUpstreamHost(%q) = %q, %v; want %q", tc.raw, got, err, tc.want)
		}
	}
}
