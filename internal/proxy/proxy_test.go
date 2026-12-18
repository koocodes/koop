package proxy

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/koocodes/koop/internal/approval"
	"github.com/koocodes/koop/internal/audit"
	"github.com/koocodes/koop/internal/auth"
	"github.com/koocodes/koop/internal/config"
	"github.com/koocodes/koop/internal/sigv4"
)

func mapEnvLookup(m map[string]string) config.EnvLookup {
	return func(k string) (string, bool) {
		v, ok := m[k]
		return v, ok
	}
}

func sendRawHTTPRequest(t *testing.T, addr string, rawReq string) string {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial %s failed: %v", addr, err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

	if _, err := io.WriteString(conn, rawReq); err != nil {
		t.Fatalf("write raw request failed: %v", err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatalf("ReadResponse failed: %v", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read response body failed: %v", err)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s %s\r\n", resp.Proto, resp.Status)
	for k, vals := range resp.Header {
		for _, v := range vals {
			fmt.Fprintf(&b, "%s: %s\r\n", strings.ToLower(k), v)
		}
	}
	if resp.Close {
		b.WriteString("connection: close\r\n")
	}
	b.WriteString("\r\n")
	b.Write(body)
	return b.String()
}

func TestProxyRoutingPolicyHeaderAuthOAuth2AndSigV4(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "hs_state.json")

	mockUpstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		authVal := r.Header.Get("Authorization")
		if authVal == "" {
			authVal = r.Header.Get("X-Api-Key")
		}
		amzDate := r.Header.Get("X-Amz-Date")
		amzSha := r.Header.Get("X-Amz-Content-Sha256")
		amzTarget := r.Header.Get("X-Amz-Target")
		hasSecTok := r.Header.Get("X-Amz-Security-Token") != ""
		body, _ := io.ReadAll(r.Body)

		w.Header().Set("Content-Type", "text/plain")
		if amzDate != "" {
			fmt.Fprintf(w, "%s|%s|%s|%s|%s|%s|%v", r.URL.RequestURI(), authVal, string(body), amzDate, amzSha, amzTarget, hasSecTok)
		} else {
			fmt.Fprintf(w, "%s|%s|%s", r.URL.RequestURI(), authVal, string(body))
		}
	}))
	defer mockUpstream.Close()

	mockToken := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"access_token":"hs_fresh_token","expires_in":3600,"refresh_token":"rt_hs_2"}`))
	}))
	defer mockToken.Close()

	// Reserve and close a local listener for unreachable upstream 502 testing.
	closedLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen failed: %v", err)
	}
	closedAddr := closedLn.Addr().String()
	_ = closedLn.Close()

	cfgJSON := fmt.Sprintf(`{
	  "services": [
	    {
	      "name": "stripe",
	      "upstream": "%s/",
	      "auth": {
	        "type": "static_header",
	        "header": "Authorization",
	        "prefix": "Bearer ",
	        "secret_env": "REAL_STRIPE_KEY"
	      },
	      "rules": [
	        { "method": "GET", "path": "/v1/*", "action": "allow" },
	        { "method": "POST", "path": "/v1/refunds", "action": "approve" },
	        { "method": "POST", "path": "/v1/*", "action": "allow" },
	        { "method": "DELETE", "path": "/*", "action": "deny" }
	      ]
	    },
	    {
	      "name": "custom",
	      "upstream": "%s",
	      "auth": {
	        "type": "static_header",
	        "header": "X-Api-Key",
	        "secret_env": "CUSTOM_KEY"
	      },
	      "rules": [
	        { "method": "GET", "path": "/*", "action": "allow" }
	      ]
	    },
	    {
	      "name": "hubspot",
	      "upstream": "%s",
	      "auth": {
	        "type": "oauth2_refresh",
	        "token_url": "%s/oauth/v1/token",
	        "client_id_env": "HUBSPOT_CLIENT_ID",
	        "client_secret_env": "HUBSPOT_CLIENT_SECRET",
	        "refresh_token_env": "HUBSPOT_REFRESH_TOKEN",
	        "state_file": %q
	      },
	      "rules": [
	        { "method": "*", "path": "/*", "action": "allow" }
	      ]
	    },
	    {
	      "name": "s3",
	      "upstream": "%s",
	      "auth": {
	        "type": "aws_sigv4",
	        "region": "us-east-1",
	        "service": "s3",
	        "access_key_env": "AWS_AK",
	        "secret_key_env": "AWS_SK"
	      },
	      "rules": [
	        { "method": "*", "path": "/*", "action": "allow" }
	      ]
	    },
	    {
	      "name": "down",
	      "upstream": "http://%s",
	      "auth": {
	        "type": "static_header",
	        "header": "Authorization",
	        "secret_env": "REAL_STRIPE_KEY"
	      },
	      "rules": [
	        { "method": "*", "path": "/*", "action": "allow" }
	      ]
	    }
	  ]
	}`, mockUpstream.URL, mockUpstream.URL, mockUpstream.URL, mockToken.URL, statePath, mockUpstream.URL, closedAddr)

	env := mapEnvLookup(map[string]string{
		"REAL_STRIPE_KEY":       "sk_real_999",
		"CUSTOM_KEY":            "xak_real_42",
		"HUBSPOT_CLIENT_ID":     "cid",
		"HUBSPOT_CLIENT_SECRET": "csec",
		"HUBSPOT_REFRESH_TOKEN": "rtok",
		"AWS_AK":                "AKIA",
		"AWS_SK":                "SECRET",
	})

	cfg, err := config.ParseBytes([]byte(cfgJSON))
	if err != nil {
		t.Fatalf("ParseBytes failed: %v", err)
	}

	p, err := NewWithOptions(cfg, InitOptions{AuditMode: audit.ModeDisabled, EnvLookup: env})
	if err != nil {
		t.Fatalf("NewWithOptions failed: %v", err)
	}
	defer p.Close()

	// 1. Service lookup and ResolveRoute checks
	if p.FindService("stripe") != p.services[0] {
		t.Fatal("FindService mismatch")
	}
	if r := p.ResolveRoute("/stripe/v1/x"); r.Kind != RouteService || r.Service.Service != p.services[0] {
		t.Fatalf("unexpected ResolveRoute /stripe/v1/x: %+v", r)
	}
	if p.ResolveRoute("/healthz").Kind != RouteHealthz || p.ResolveRoute("/healthz?check=1").Kind != RouteHealthz {
		t.Fatal("expected healthz route")
	}
	if p.ResolveRoute("/").Kind != RouteNotFound || p.ResolveRoute("/unknown/v1/x").Kind != RouteNotFound {
		t.Fatal("expected not_found routes")
	}

	rRoot := p.ResolveRoute("/stripe?foo=1")
	if rRoot.Service.UpstreamPath != "/" || rRoot.Service.Query != "?foo=1" {
		t.Fatalf("unexpected /stripe?foo=1 route: %+v", rRoot)
	}
	rFrag := p.ResolveRoute("/stripe/v1/charges?a=1#frag")
	if rFrag.Service.UpstreamPath != "/v1/charges" || rFrag.Service.Query != "?a=1" {
		t.Fatalf("unexpected fragment route: %+v", rFrag)
	}

	for _, bad := range []string{
		"/stripe/v1/public/../admin/secrets",
		"/stripe/v1/%2e%2e/admin",
		"/stripe/v1/.%2E/admin",
		"/stripe/v1/%2e./admin",
		"/stripe/v1/a%2f..%2fb",
		"/stripe/v1/a\\b",
		"/../healthz",
	} {
		if got := p.ResolveRoute(bad); got.Kind != RouteBadRequest {
			t.Fatalf("expected RouteBadRequest for %q, got %+v", bad, got)
		}
	}

	if got := p.ResolveRoute("/stripe/v1/foo..bar").Service.UpstreamPath; got != "/v1/foo..bar" {
		t.Fatalf("benign double-dot path mismatch: %q", got)
	}
	if got := p.ResolveRoute("/stripe/v1.2/items").Service.UpstreamPath; got != "/v1.2/items" {
		t.Fatalf("version path mismatch: %q", got)
	}

	cbApp := p.ResolveRoute("/_koop/approvals/abc123/approve")
	if cbApp.Kind != RouteApprovalCallback || cbApp.ApprovalCallback.ID != "abc123" || cbApp.ApprovalCallback.Action != approval.ActionApprove {
		t.Fatalf("unexpected approve callback route: %+v", cbApp)
	}
	cbDeny := p.ResolveRoute("/_koop/approvals/abc123/deny")
	if cbDeny.Kind != RouteApprovalCallback || cbDeny.ApprovalCallback.ID != "abc123" || cbDeny.ApprovalCallback.Action != approval.ActionDeny {
		t.Fatalf("unexpected deny callback route: %+v", cbDeny)
	}
	if p.ResolveRoute("/_koop/slack/interact").Kind != RouteSlackInteract {
		t.Fatal("expected slack interact route")
	}
	if p.ResolveRoute("/_koop").Kind != RouteNotFound || p.ResolveRoute("/_koop/approvals/abc123/unknown").Kind != RouteNotFound {
		t.Fatal("expected not_found on malformed _koop path")
	}
	if p.ResolveRoute("/_koop/approvals/../approve").Kind != RouteBadRequest {
		t.Fatal("expected bad_request on _koop traversal")
	}

	// Spin up real HTTP server over TCP so raw RequestURI, Connection: close, and 100-continue suppression are tested end-to-end.
	proxySrv := httptest.NewServer(p)
	defer proxySrv.Close()
	proxyAddr := strings.TrimPrefix(proxySrv.URL, "http://")

	// 2. Traversal handleRequest -> 400 Bad Request (keep-alive preserved)
	resp := sendRawHTTPRequest(t, proxyAddr, "GET /stripe/v1/public/../admin/secrets HTTP/1.1\r\nHost: localhost\r\n\r\n")
	if !strings.HasPrefix(resp, "HTTP/1.1 400 Bad Request\r\n") ||
		!strings.Contains(resp, "content-type: application/json\r\n") ||
		!strings.HasSuffix(resp, "{\"error\":\"bad_request\"}\n") {
		t.Fatalf("unexpected 400 response:\n%s", resp)
	}
	if strings.Contains(resp, "connection: close\r\n") {
		t.Fatalf("bodiless 400 should not force connection close:\n%s", resp)
	}

	// 3. /healthz with query param
	resp = sendRawHTTPRequest(t, proxyAddr, "GET /healthz?check=1 HTTP/1.1\r\nHost: localhost\r\n\r\n")
	if !strings.HasPrefix(resp, "HTTP/1.1 200 OK\r\n") || !strings.HasSuffix(resp, "{\"status\":\"ok\"}\n") {
		t.Fatalf("unexpected /healthz response:\n%s", resp)
	}

	// 4. Bodiless deny and unreachable 502 keep-alive
	resp = sendRawHTTPRequest(t, proxyAddr, "DELETE /stripe/v1/charges HTTP/1.1\r\nHost: localhost\r\n\r\n")
	if !strings.HasPrefix(resp, "HTTP/1.1 403 Forbidden\r\n") || !strings.HasSuffix(resp, "{\"error\":\"blocked_by_koop_policy\"}\n") {
		t.Fatalf("unexpected 403 response:\n%s", resp)
	}
	resp = sendRawHTTPRequest(t, proxyAddr, "GET /down/ping HTTP/1.1\r\nHost: localhost\r\n\r\n")
	if !strings.HasPrefix(resp, "HTTP/1.1 502 Bad Gateway\r\n") {
		t.Fatalf("unexpected 502 response:\n%s", resp)
	}

	// 5. Early rejections WITH a request body force Connection: close and suppress 100 Continue
	bodyRejectCases := []struct {
		rawReq     string
		statusLine string
	}{
		{"POST /stripe/v1/../admin HTTP/1.1\r\nHost: localhost\r\nContent-Length: 4\r\n\r\nbody", "HTTP/1.1 400 Bad Request\r\n"},
		{"DELETE /stripe/v1/charges HTTP/1.1\r\nHost: localhost\r\nExpect: 100-continue\r\nContent-Length: 4\r\n\r\nbody", "HTTP/1.1 403 Forbidden\r\n"},
		{"DELETE /stripe/v1/charges HTTP/1.1\r\nHost: localhost\r\nContent-Length: 4\r\n\r\nbody", "HTTP/1.1 403 Forbidden\r\n"},
		{"POST /unknown/v1/x HTTP/1.1\r\nHost: localhost\r\nContent-Length: 4\r\n\r\nbody", "HTTP/1.1 404 Not Found\r\n"},
		{"POST /down/ping HTTP/1.1\r\nHost: localhost\r\nContent-Length: 4\r\n\r\nbody", "HTTP/1.1 502 Bad Gateway\r\n"},
	}
	for _, tc := range bodyRejectCases {
		conn, err := net.DialTimeout("tcp", proxyAddr, 2*time.Second)
		if err != nil {
			t.Fatalf("dial failed: %v", err)
		}
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		if _, err := io.WriteString(conn, tc.rawReq); err != nil {
			conn.Close()
			t.Fatalf("write failed: %v", err)
		}
		rawBytes, _ := io.ReadAll(conn)
		conn.Close()
		out := string(rawBytes)
		if !strings.HasPrefix(out, tc.statusLine) {
			t.Fatalf("expected status %q, got:\n%s", tc.statusLine, out)
		}
		if !strings.Contains(strings.ToLower(out), "connection: close\r\n") {
			t.Fatalf("expected Connection: close header, got:\n%s", out)
		}
		if strings.Contains(out, "100 Continue") {
			t.Fatalf("100 Continue must be suppressed, got:\n%s", out)
		}
	}

	// 6. Allowed GET forwards to upstream with rewritten URI and replaced Authorization
	resp = sendRawHTTPRequest(t, proxyAddr, "GET /stripe/v1/charges?limit=5#sec HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer dummy_key\r\n\r\n")
	if !strings.HasPrefix(resp, "HTTP/1.1 200 OK\r\n") || !strings.HasSuffix(resp, "/v1/charges?limit=5|Bearer sk_real_999|") {
		t.Fatalf("unexpected GET forward response:\n%s", resp)
	}

	// 7. Allowed POST forwards JSON body and replaced Authorization
	resp = sendRawHTTPRequest(t, proxyAddr,
		"POST /stripe/v1/charges HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer dummy_key\r\nContent-Type: application/json\r\nContent-Length: 16\r\n\r\n{\"hello\":\"koop\"}")
	if !strings.HasPrefix(resp, "HTTP/1.1 200 OK\r\n") || !strings.HasSuffix(resp, `/v1/charges|Bearer sk_real_999|{"hello":"koop"}`) {
		t.Fatalf("unexpected POST forward response:\n%s", resp)
	}

	// 8. Custom header replacement (X-Api-Key)
	resp = sendRawHTTPRequest(t, proxyAddr, "GET /custom/items HTTP/1.1\r\nHost: localhost\r\nX-Api-Key: dummy_xak\r\n\r\n")
	if !strings.HasSuffix(resp, "/items|xak_real_42|") {
		t.Fatalf("unexpected custom header response:\n%s", resp)
	}

	// 9. OAuth2 refresh injects refreshed Bearer token and persists rotated refresh token
	resp = sendRawHTTPRequest(t, proxyAddr, "GET /hubspot/crm/v3/objects HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer dummy_hs\r\n\r\n")
	if !strings.HasPrefix(resp, "HTTP/1.1 200 OK\r\n") || !strings.HasSuffix(resp, "/crm/v3/objects|Bearer hs_fresh_token|") {
		t.Fatalf("unexpected hubspot response:\n%s", resp)
	}
	if got := p.FindService("hubspot").Auth.RefreshToken(); got != "rt_hs_2" {
		t.Fatalf("expected rotated refresh token rt_hs_2, got %q", got)
	}

	// 10. AWS SigV4 GET strips dummy AWS headers, preserves x-amz-target, signs with empty_payload_hash
	resp = sendRawHTTPRequest(t, proxyAddr,
		"GET /s3/my-bucket/key?list-type=2 HTTP/1.1\r\n"+
			"Host: localhost\r\n"+
			"Authorization: AWS4-HMAC-SHA256 Credential=DUMMY/20200101/us-east-1/s3/aws4_request\r\n"+
			"X-Amz-Date: 20200101T000000Z\r\n"+
			"X-Amz-Content-Sha256: deadbeef\r\n"+
			"X-Amz-Security-Token: dummy_tok\r\n"+
			"X-Amz-Target: DynamoDB_20120810.GetItem\r\n\r\n")
	if !strings.HasPrefix(resp, "HTTP/1.1 200 OK\r\n") {
		t.Fatalf("unexpected SigV4 GET response:\n%s", resp)
	}
	_, body, _ := strings.Cut(resp, "\r\n\r\n")
	if !strings.HasPrefix(body, "/my-bucket/key?list-type=2|AWS4-HMAC-SHA256 Credential=AKIA/") ||
		!strings.Contains(body, "/us-east-1/s3/aws4_request") ||
		!strings.Contains(body, sigv4.EmptyPayloadHash) ||
		!strings.Contains(body, "|DynamoDB_20120810.GetItem|false") ||
		strings.Contains(body, "DUMMY") {
		t.Fatalf("unexpected SigV4 GET forwarded body: %q", body)
	}

	// 11. AWS SigV4 PUT buffers & hashes body and signs content-type
	payload := `{"hello":"sigv4"}`
	expectedHash := sigv4.HashPayloadHex([]byte(payload))
	resp = sendRawHTTPRequest(t, proxyAddr,
		fmt.Sprintf("PUT /s3/my-bucket/obj HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s", len(payload), payload))
	_, putBody, _ := strings.Cut(resp, "\r\n\r\n")
	if !strings.HasPrefix(putBody, "/my-bucket/obj|AWS4-HMAC-SHA256 Credential=AKIA/") ||
		!strings.Contains(putBody, "|"+payload+"|") ||
		!strings.Contains(putBody, expectedHash) {
		t.Fatalf("unexpected SigV4 PUT forwarded body: %q", putBody)
	}
}

func TestProxyHITLApprovalFlowCallbackAuthSlackDenyAndTimeout(t *testing.T) {
	var upstreamCount atomic.Int32
	mockUpstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamCount.Add(1)
		body, _ := io.ReadAll(r.Body)
		authVal := r.Header.Get("Authorization")
		shaVal := r.Header.Get("X-Amz-Content-Sha256")
		w.Header().Set("Content-Type", "text/plain")
		if shaVal != "" {
			fmt.Fprintf(w, "%s|%s|%s|%s", r.URL.RequestURI(), authVal, string(body), shaVal)
		} else {
			fmt.Fprintf(w, "%s|%s|%s", r.URL.RequestURI(), authVal, string(body))
		}
	}))
	defer mockUpstream.Close()

	var slackMu sync.Mutex
	var firstSlackPayload string
	mockSlack := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		slackMu.Lock()
		if firstSlackPayload == "" {
			firstSlackPayload = string(b)
		}
		slackMu.Unlock()
		_, _ = w.Write([]byte("ok"))
	}))
	defer mockSlack.Close()

	cfgJSON := fmt.Sprintf(`{
	  "approval_timeout_sec": 5,
	  "slack_webhook_env": "KOOP_SLACK_WEBHOOK",
	  "services": [
	    {
	      "name": "stripe",
	      "upstream": "%s",
	      "auth": {
	        "type": "static_header",
	        "header": "Authorization",
	        "prefix": "Bearer ",
	        "secret_env": "REAL_STRIPE_KEY"
	      },
	      "rules": [
	        { "method": "POST", "path": "/v1/refunds", "action": "approve" }
	      ]
	    },
	    {
	      "name": "s3",
	      "upstream": "%s",
	      "auth": {
	        "type": "aws_sigv4",
	        "region": "us-east-1",
	        "service": "s3",
	        "access_key_env": "AWS_AK",
	        "secret_key_env": "AWS_SK"
	      },
	      "rules": [
	        { "method": "PUT", "path": "/sensitive/*", "action": "approve" }
	      ]
	    }
	  ]
	}`, mockUpstream.URL, mockUpstream.URL)

	env := mapEnvLookup(map[string]string{
		"REAL_STRIPE_KEY":           "sk_real_hitl",
		"AWS_AK":                    "AKIA",
		"AWS_SK":                    "SECRET",
		"KOOP_ADMIN_TOKEN":          "real_admin_token",
		"KOOP_SLACK_SIGNING_SECRET": "slack_test_secret",
		"KOOP_SLACK_WEBHOOK":        mockSlack.URL + "/hook",
	})

	cfg, err := config.ParseBytes([]byte(cfgJSON))
	if err != nil {
		t.Fatalf("ParseBytes failed: %v", err)
	}
	p, err := NewWithOptions(cfg, InitOptions{AuditMode: audit.ModeDisabled, EnvLookup: env})
	if err != nil {
		t.Fatalf("NewWithOptions failed: %v", err)
	}
	defer p.Close()
	p.ApprovalEmitStderr = false

	idCh := make(chan string, 8)
	p.OnApprovalCreated = func(id string) {
		idCh <- id
	}

	proxySrv := httptest.NewServer(p)
	defer proxySrv.Close()
	proxyAddr := strings.TrimPrefix(proxySrv.URL, "http://")

	// 1. static_header POST approve -> Slack webhook + callback auth lockdown + approve
	{
		type res struct {
			resp *http.Response
			body string
			err  error
		}
		doneCh := make(chan res, 1)
		go func() {
			req, _ := http.NewRequest(http.MethodPost, proxySrv.URL+"/stripe/v1/refunds", strings.NewReader(`{"amount":50000,"charge":"ch_123"}`))
			req.Header.Set("Authorization", "Bearer dummy_key")
			req.Header.Set("Content-Type", "application/json")
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				doneCh <- res{err: err}
				return
			}
			b, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			doneCh <- res{resp: resp, body: string(b)}
		}()

		var id string
		select {
		case id = <-idCh:
		case got := <-doneCh:
			t.Fatalf("request returned before approval created: %+v", got)
		}

		// Wrong HTTP method -> 405
		r405, err := http.Get(fmt.Sprintf("%s/_koop/approvals/%s/approve", proxySrv.URL, id))
		if err != nil || r405.StatusCode != http.StatusMethodNotAllowed {
			t.Fatalf("expected 405, got %v / %v", r405, err)
		}
		r405.Body.Close()

		// Unauthenticated POST -> 401
		r401, err := http.Post(fmt.Sprintf("%s/_koop/approvals/%s/approve", proxySrv.URL, id), "", nil)
		if err != nil || r401.StatusCode != http.StatusUnauthorized {
			t.Fatalf("expected 401, got %v / %v", r401, err)
		}
		r401.Body.Close()

		// Admin bearer approve -> 200
		cbReq, _ := http.NewRequest(http.MethodPost, fmt.Sprintf("%s/_koop/approvals/%s/approve", proxySrv.URL, id), nil)
		cbReq.Header.Set("Authorization", "Bearer real_admin_token")
		r200, err := http.DefaultClient.Do(cbReq)
		if err != nil || r200.StatusCode != http.StatusOK {
			t.Fatalf("expected 200 callback, got %v / %v", r200, err)
		}
		cbBody, _ := io.ReadAll(r200.Body)
		r200.Body.Close()
		if string(cbBody) != "{\"status\":\"approved\"}\n" {
			t.Fatalf("unexpected callback body: %q", cbBody)
		}

		// Duplicate resolve -> 404
		cbReq2, _ := http.NewRequest(http.MethodPost, fmt.Sprintf("%s/_koop/approvals/%s/approve", proxySrv.URL, id), nil)
		cbReq2.Header.Set("Authorization", "Bearer real_admin_token")
		r404, err := http.DefaultClient.Do(cbReq2)
		if err != nil || r404.StatusCode != http.StatusNotFound {
			t.Fatalf("expected 404 duplicate resolve, got %v / %v", r404, err)
		}
		r404.Body.Close()

		got := <-doneCh
		if got.err != nil || got.resp.StatusCode != http.StatusOK ||
			got.body != `/v1/refunds|Bearer sk_real_hitl|{"amount":50000,"charge":"ch_123"}` {
			t.Fatalf("unexpected approved forward result: %+v", got)
		}
	}

	// 2. AWS SigV4 PUT approve + Slack Interactivity /_koop/slack/interact
	{
		payload := `{"sigv4":"approved"}`
		expectedHash := sigv4.HashPayloadHex([]byte(payload))
		doneCh := make(chan string, 1)
		go func() {
			req, _ := http.NewRequest(http.MethodPut, proxySrv.URL+"/s3/sensitive/doc.json", strings.NewReader(payload))
			req.Header.Set("Content-Type", "application/json")
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				doneCh <- err.Error()
				return
			}
			b, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			doneCh <- fmt.Sprintf("%d|%s", resp.StatusCode, string(b))
		}()

		var id string
		select {
		case id = <-idCh:
		case early := <-doneCh:
			t.Fatalf("SigV4 request returned before approval created: %s", early)
		}
		tsStr := strconv.FormatInt(time.Now().Unix(), 10)
		cbBody := fmt.Sprintf(`payload=%%7B%%22type%%22%%3A%%22block_actions%%22%%2C%%22actions%%22%%3A%%5B%%7B%%22action_id%%22%%3A%%22koop_approve%%22%%2C%%22value%%22%%3A%%22%s%%22%%7D%%5D%%7D`, id)

		// GET on Slack interact -> 405
		r405, err := http.Get(proxySrv.URL + "/_koop/slack/interact")
		if err != nil || r405.StatusCode != http.StatusMethodNotAllowed {
			t.Fatalf("expected 405, got %v / %v", r405, err)
		}
		r405.Body.Close()

		// Tampered Slack signature -> 401
		badSigReq, _ := http.NewRequest(http.MethodPost, proxySrv.URL+"/_koop/slack/interact", strings.NewReader(cbBody))
		badSigReq.Header.Set("X-Slack-Request-Timestamp", tsStr)
		badSigReq.Header.Set("X-Slack-Signature", "v0=0000000000000000000000000000000000000000000000000000000000000000")
		r401, err := http.DefaultClient.Do(badSigReq)
		if err != nil || r401.StatusCode != http.StatusUnauthorized {
			t.Fatalf("expected 401, got %v / %v", r401, err)
		}
		r401.Body.Close()

		signSlack := func(body string) string {
			mac := hmac.New(sha256.New, []byte("slack_test_secret"))
			_, _ = mac.Write([]byte("v0:" + tsStr + ":" + body))
			return "v0=" + hex.EncodeToString(mac.Sum(nil))
		}

		// Signed invalid Slack payload -> 400
		badForm := "not_payload=1"
		badFormReq, _ := http.NewRequest(http.MethodPost, proxySrv.URL+"/_koop/slack/interact", strings.NewReader(badForm))
		badFormReq.Header.Set("X-Slack-Request-Timestamp", tsStr)
		badFormReq.Header.Set("X-Slack-Signature", signSlack(badForm))
		r400, err := http.DefaultClient.Do(badFormReq)
		if err != nil || r400.StatusCode != http.StatusBadRequest {
			t.Fatalf("expected 400, got %v / %v", r400, err)
		}
		r400.Body.Close()

		// Valid Slack HMAC-SHA256 signed block_actions payload -> 200 approved
		okReq, _ := http.NewRequest(http.MethodPost, proxySrv.URL+"/_koop/slack/interact", strings.NewReader(cbBody))
		okReq.Header.Set("X-Slack-Request-Timestamp", tsStr)
		okReq.Header.Set("X-Slack-Signature", signSlack(cbBody))
		r200, err := http.DefaultClient.Do(okReq)
		if err != nil || r200.StatusCode != http.StatusOK {
			t.Fatalf("expected 200, got %v / %v", r200, err)
		}
		okBody, _ := io.ReadAll(r200.Body)
		r200.Body.Close()
		if string(okBody) != "{\"status\":\"approved\",\"text\":\"Approved via koop\"}\n" {
			t.Fatalf("unexpected slack interact response: %q", okBody)
		}

		fwd := <-doneCh
		if !strings.HasPrefix(fwd, "200|/sensitive/doc.json|AWS4-HMAC-SHA256 Credential=AKIA/") ||
			!strings.Contains(fwd, "|"+payload+"|"+expectedHash) {
			t.Fatalf("unexpected SigV4 approved forward: %q", fwd)
		}
	}

	// 3. Denied by approver -> 403 {"error":"denied_by_approver"}, upstream not hit
	{
		before := upstreamCount.Load()
		doneCh := make(chan string, 1)
		go func() {
			req, _ := http.NewRequest(http.MethodPost, proxySrv.URL+"/stripe/v1/refunds", strings.NewReader(`{"amount":999}`))
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				doneCh <- err.Error()
				return
			}
			b, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			doneCh <- fmt.Sprintf("%d|%s", resp.StatusCode, string(b))
		}()

		var id string
		select {
		case id = <-idCh:
		case early := <-doneCh:
			t.Fatalf("denied request returned before approval created: %s", early)
		}
		cbReq, _ := http.NewRequest(http.MethodPost, fmt.Sprintf("%s/_koop/approvals/%s/deny", proxySrv.URL, id), nil)
		cbReq.Header.Set("Authorization", "Bearer real_admin_token")
		cbResp, err := http.DefaultClient.Do(cbReq)
		if err != nil || cbResp.StatusCode != http.StatusOK {
			t.Fatalf("expected 200 deny callback, got %v / %v", cbResp, err)
		}
		cbResp.Body.Close()

		fwd := <-doneCh
		if fwd != "403|{\"error\":\"denied_by_approver\"}\n" {
			t.Fatalf("expected 403 denied_by_approver, got %q", fwd)
		}
		if upstreamCount.Load() != before {
			t.Fatal("upstream must not be hit when denied")
		}
	}

	// 4. Approval timeout -> 504 {"error":"approval_timed_out"}, pending map cleaned up
	{
		before := upstreamCount.Load()
		p.ApprovalTimeout = 40 * time.Millisecond
		resp := sendRawHTTPRequest(t, proxyAddr,
			"POST /stripe/v1/refunds HTTP/1.1\r\nHost: localhost\r\nContent-Length: 13\r\n\r\n{\"amount\":42}")
		<-idCh
		if !strings.HasPrefix(resp, "HTTP/1.1 504 Gateway Timeout\r\n") ||
			!strings.HasSuffix(resp, "{\"error\":\"approval_timed_out\"}\n") {
			t.Fatalf("unexpected timeout response:\n%s", resp)
		}
		if upstreamCount.Load() != before {
			t.Fatal("upstream must not be hit on timeout")
		}
		if p.ApprovalStore.PendingCount() != 0 {
			t.Fatalf("expected 0 pending approvals, got %d", p.ApprovalStore.PendingCount())
		}
	}

	if upstreamCount.Load() != 2 {
		t.Fatalf("expected exactly 2 upstream hits, got %d", upstreamCount.Load())
	}
	slackMu.Lock()
	defer slackMu.Unlock()
	if !strings.Contains(firstSlackPayload, "Koop Approval Required") ||
		!strings.Contains(firstSlackPayload, "/v1/refunds") ||
		!strings.Contains(firstSlackPayload, "ch_123") ||
		!strings.Contains(firstSlackPayload, `"koop_approve"`) ||
		!strings.Contains(firstSlackPayload, `"koop_deny"`) ||
		strings.Contains(firstSlackPayload, `"url"`) {
		t.Fatalf("unexpected first Slack payload: %s", firstSlackPayload)
	}
}

func TestProxyCircuitBreakerAuditRedactionAndGzipPassthrough(t *testing.T) {
	auditPath := filepath.Join(t.TempDir(), "proxy_audit.jsonl")

	var gzBuf bytes.Buffer
	gzw := gzip.NewWriter(&gzBuf)
	_, _ = gzw.Write([]byte("hello-gzip\n"))
	_ = gzw.Close()
	gzipSample := gzBuf.Bytes()

	mockUpstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		if strings.HasPrefix(r.URL.Path, "/gzip") {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Content-Encoding", "gzip")
			_, _ = w.Write(gzipSample)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte("{\"ok\":true}\n"))
	}))
	defer mockUpstream.Close()

	cfgJSON := fmt.Sprintf(`{
	  "audit_log": %q,
	  "breaker": { "window_sec": 60, "max_duplicates": 5, "max_requests": 8 },
	  "services": [
	    {
	      "name": "stripe",
	      "upstream": "%s",
	      "auth": {
	        "type": "static_header",
	        "header": "Authorization",
	        "prefix": "Bearer ",
	        "secret_env": "REAL_STRIPE_KEY"
	      },
	      "rules": [
	        { "method": "GET", "path": "/v1/*", "action": "allow" },
	        { "method": "POST", "path": "/v1/refunds", "action": "approve" },
	        { "method": "POST", "path": "/v1/*", "action": "allow" },
	        { "method": "DELETE", "path": "/*", "action": "deny" }
	      ]
	    },
	    {
	      "name": "gz",
	      "upstream": "%s",
	      "auth": {
	        "type": "static_header",
	        "header": "Authorization",
	        "secret_env": "REAL_STRIPE_KEY"
	      },
	      "rules": [
	        { "method": "GET", "path": "/*", "action": "allow" }
	      ]
	    }
	  ]
	}`, auditPath, mockUpstream.URL, mockUpstream.URL)

	env := mapEnvLookup(map[string]string{
		"REAL_STRIPE_KEY":  "sk_real_secret_never_log",
		"KOOP_ADMIN_TOKEN": "admin_secret_never_log",
	})

	cfg, err := config.ParseBytes([]byte(cfgJSON))
	if err != nil {
		t.Fatalf("ParseBytes failed: %v", err)
	}
	p, err := NewWithOptions(cfg, InitOptions{AuditMode: audit.ModeConfigured, EnvLookup: env})
	if err != nil {
		t.Fatalf("NewWithOptions failed: %v", err)
	}
	defer p.Close()
	p.ApprovalEmitStderr = false

	idCh := make(chan string, 4)
	p.OnApprovalCreated = func(id string) {
		idCh <- id
	}

	proxySrv := httptest.NewServer(p)
	defer proxySrv.Close()

	client := &http.Client{
		Transport: &http.Transport{DisableCompression: true},
	}

	secretBody := `{"card":"tok_secret_body_never_log"}`

	// 1. 5 identical mutating POSTs succeed; 6th trips duplicate_mutating_request
	for i := 0; i < 5; i++ {
		req, _ := http.NewRequest(http.MethodPost, proxySrv.URL+"/stripe/v1/charges?api_key=secret_query_never_log", strings.NewReader(secretBody))
		req.Header.Set("Authorization", "Bearer dummy_hdr_secret")
		resp, err := client.Do(req)
		if err != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("POST %d failed: %v / %v", i, resp, err)
		}
		resp.Body.Close()
	}
	{
		req, _ := http.NewRequest(http.MethodPost, proxySrv.URL+"/stripe/v1/charges?api_key=secret_query_never_log", strings.NewReader(secretBody))
		resp, err := client.Do(req)
		if err != nil || resp.StatusCode != http.StatusTooManyRequests {
			t.Fatalf("expected 429 on 6th POST, got %v / %v", resp, err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.Header.Get("Retry-After") == "" || string(b) != "{\"error\":\"circuit_breaker_tripped\",\"reason\":\"duplicate_mutating_request\"}\n" {
			t.Fatalf("unexpected 429 duplicate response: hdr=%q body=%q", resp.Header.Get("Retry-After"), b)
		}
	}

	// 2. Identical GETs pass (exempt from duplicate cap)
	for i := 0; i < 2; i++ {
		resp, err := client.Get(proxySrv.URL + "/stripe/v1/charges?api_key=secret_query_never_log")
		if err != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("GET %d failed: %v / %v", i, resp, err)
		}
		resp.Body.Close()
	}

	// 3. Policy deny
	{
		req, _ := http.NewRequest(http.MethodDelete, proxySrv.URL+"/stripe/v1/charges", nil)
		resp, err := client.Do(req)
		if err != nil || resp.StatusCode != http.StatusForbidden {
			t.Fatalf("expected 403 deny, got %v / %v", resp, err)
		}
		resp.Body.Close()
	}

	// 4. Approved refund uses 8th breaker slot; 9th trips rate_limit_exceeded
	{
		doneCh := make(chan int, 1)
		go func() {
			resp, err := client.Post(proxySrv.URL+"/stripe/v1/refunds", "application/json", strings.NewReader(`{"amt":12345}`))
			if err != nil {
				doneCh <- 0
				return
			}
			resp.Body.Close()
			doneCh <- resp.StatusCode
		}()
		var id string
		select {
		case id = <-idCh:
		case code := <-doneCh:
			t.Fatalf("refund request returned (%d) before approval created", code)
		}
		cbReq, _ := http.NewRequest(http.MethodPost, fmt.Sprintf("%s/_koop/approvals/%s/approve", proxySrv.URL, id), nil)
		cbReq.Header.Set("Authorization", "Bearer admin_secret_never_log")
		cbResp, err := client.Do(cbReq)
		if err != nil || cbResp.StatusCode != http.StatusOK {
			t.Fatalf("approve callback failed: %v / %v", cbResp, err)
		}
		cbResp.Body.Close()
		if code := <-doneCh; code != http.StatusOK {
			t.Fatalf("expected 200 for approved refund, got %d", code)
		}

		rateResp, err := client.Get(proxySrv.URL + "/stripe/v1/customers")
		if err != nil || rateResp.StatusCode != http.StatusTooManyRequests {
			t.Fatalf("expected 429 rate limit, got %v / %v", rateResp, err)
		}
		b, _ := io.ReadAll(rateResp.Body)
		rateResp.Body.Close()
		if string(b) != "{\"error\":\"circuit_breaker_tripped\",\"reason\":\"rate_limit_exceeded\"}\n" {
			t.Fatalf("unexpected rate limit body: %q", b)
		}
	}

	// 5. Gzip Content-Encoding passthrough preserves raw compressed bytes
	{
		resp, err := client.Get(proxySrv.URL + "/gz/gzip")
		if err != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("gzip request failed: %v / %v", resp, err)
		}
		gotGZ, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.Header.Get("Content-Encoding") != "gzip" || !bytes.Equal(gotGZ, gzipSample) {
			t.Fatalf("gzip passthrough mismatch: enc=%q got=%x want=%x", resp.Header.Get("Content-Encoding"), gotGZ, gzipSample)
		}
	}

	p.AuditLogger.Flush()

	// 6. Verify JSONL audit log contents and strict secret/query/body redaction
	logBytes, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatalf("ReadFile audit log failed: %v", err)
	}
	logStr := string(logBytes)
	for _, forbidden := range []string{
		"sk_real_secret_never_log",
		"admin_secret_never_log",
		"dummy_hdr_secret",
		"secret_query_never_log",
		"tok_secret_body_never_log",
		"amt",
	} {
		if strings.Contains(logStr, forbidden) {
			t.Fatalf("audit log leaked forbidden string %q:\n%s", forbidden, logStr)
		}
	}

	lines := strings.Split(strings.TrimSpace(logStr), "\n")
	if len(lines) != 13 {
		t.Fatalf("expected 13 audit lines, got %d:\n%s", len(lines), logStr)
	}

	var sawAllow, sawBreaker, sawDeny, sawApproveOK bool
	for _, line := range lines {
		var rec audit.Record
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("invalid audit JSON %q: %v", line, err)
		}
		switch rec.Outcome {
		case "allow":
			sawAllow = true
		case "breaker_tripped":
			sawBreaker = true
		case "deny":
			sawDeny = true
		case "approve_ok":
			sawApproveOK = true
		}
	}
	if !sawAllow || !sawBreaker || !sawDeny || !sawApproveOK {
		t.Fatalf("missing expected audit outcomes: allow=%v breaker=%v deny=%v approve_ok=%v",
			sawAllow, sawBreaker, sawDeny, sawApproveOK)
	}
}

func FuzzResolveRoute(f *testing.F) {
	p := &Proxy{
		serviceByName: map[string]*auth.ResolvedService{
			"stripe": {
				Service: config.Service{
					Name:     "stripe",
					Upstream: "https://api.stripe.com",
				},
				UpstreamBase: "https://api.stripe.com",
			},
		},
	}

	f.Add("/stripe/v1/charges?a=1#frag")
	f.Add("/stripe/v1/../admin")
	f.Add("/_koop/approvals/abc123/approve")
	f.Add("/healthz")

	f.Fuzz(func(t *testing.T, target string) {
		route := p.ResolveRoute(target)
		switch route.Kind {
		case RouteApprovalCallback:
			id := route.ApprovalCallback.ID
			if len(id) == 0 || len(id) > 64 {
				t.Fatalf("invalid callback id length: %q", id)
			}
			if HasPathTraversal(id) {
				t.Fatalf("callback id contains traversal: %q", id)
			}
		case RouteService:
			up := route.Service.UpstreamPath
			if len(up) == 0 || up[0] != '/' {
				t.Fatalf("invalid upstream_path: %q", up)
			}
			if strings.ContainsAny(up, "?#\\") {
				t.Fatalf("upstream_path contains forbidden chars: %q", up)
			}
			if HasPathTraversal(up) {
				t.Fatalf("upstream_path contains traversal: %q", up)
			}
			q := route.Service.Query
			if len(q) > 0 && q[0] != '?' {
				t.Fatalf("query must start with '?': %q", q)
			}
			if strings.ContainsRune(q, '#') {
				t.Fatalf("query contains '#': %q", q)
			}
		}
	})
}
