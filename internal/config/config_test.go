package config

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

const sampleJSON = `{
  "listen_host": "127.0.0.1",
  "listen_port": 8080,
  "approval_timeout_sec": 300,
  "slack_webhook_env": "KOOP_SLACK_WEBHOOK",
  "services": [
    {
      "name": "stripe",
      "upstream": "https://api.stripe.com",
      "auth": {
        "type": "static_header",
        "header": "Authorization",
        "prefix": "Bearer ",
        "secret_env": "REAL_STRIPE_KEY"
      },
      "rules": [
        { "method": "GET", "path": "/v1/*", "action": "allow" },
        { "method": "POST", "path": "/v1/refunds", "action": "approve" },
        { "method": "DELETE", "path": "/*", "action": "deny" }
      ]
    },
    {
      "name": "hubspot",
      "upstream": "https://api.hubapi.com",
      "auth": {
        "type": "oauth2_refresh",
        "token_url": "https://api.hubapi.com/oauth/v1/token",
        "client_id_env": "HUBSPOT_CLIENT_ID",
        "client_secret_env": "HUBSPOT_CLIENT_SECRET",
        "refresh_token_env": "HUBSPOT_REFRESH_TOKEN"
      },
      "rules": [
        { "method": "GET", "path": "/crm/v3/*", "action": "allow" },
        { "method": "PATCH", "path": "/crm/v3/objects/deals/*", "action": "approve" }
      ]
    },
    {
      "name": "aws_s3",
      "upstream": "https://s3.us-east-1.amazonaws.com",
      "auth": {
        "type": "aws_sigv4",
        "region": "us-east-1",
        "service": "s3",
        "access_key_env": "REAL_AWS_ACCESS_KEY_ID",
        "secret_key_env": "REAL_AWS_SECRET_ACCESS_KEY"
      },
      "rules": [
        { "method": "GET", "path": "/*", "action": "allow" },
        { "method": "DELETE", "path": "/*", "action": "deny" }
      ]
    }
  ]
}`

func TestParseBytesFullSchema(t *testing.T) {
	cfg, err := ParseBytes([]byte(sampleJSON))
	if err != nil {
		t.Fatalf("ParseBytes failed: %v", err)
	}

	if cfg.ListenHost != "127.0.0.1" || cfg.ListenPort != 8080 || cfg.ApprovalTimeoutSec != 300 {
		t.Fatalf("unexpected server defaults/fields: %+v", cfg)
	}
	if cfg.SlackWebhookEnv == nil || *cfg.SlackWebhookEnv != "KOOP_SLACK_WEBHOOK" {
		t.Fatalf("expected slack_webhook_env=KOOP_SLACK_WEBHOOK, got %v", cfg.SlackWebhookEnv)
	}
	acfg, ok := cfg.ApprovalConfig()
	if !ok || acfg.SlackWebhookEnv != "KOOP_SLACK_WEBHOOK" || acfg.TimeoutSec != 300 {
		t.Fatalf("unexpected ApprovalConfig: %+v, ok=%v", acfg, ok)
	}
	if len(cfg.Services) != 3 {
		t.Fatalf("expected 3 services, got %d", len(cfg.Services))
	}

	stripe := cfg.Services[0]
	if stripe.Name != "stripe" || stripe.Upstream != "https://api.stripe.com" {
		t.Fatalf("unexpected stripe service: %+v", stripe)
	}
	if stripe.Auth.Type != AuthStaticHeader || stripe.Auth.StaticHeader.Header != "Authorization" ||
		stripe.Auth.StaticHeader.Prefix != "Bearer " || stripe.Auth.StaticHeader.SecretEnv != "REAL_STRIPE_KEY" {
		t.Fatalf("unexpected stripe auth: %+v", stripe.Auth)
	}
	if len(stripe.Rules) != 3 || stripe.Rules[1].Action != ActionApprove {
		t.Fatalf("unexpected stripe rules: %+v", stripe.Rules)
	}

	hubspot := cfg.Services[1]
	if hubspot.Auth.Type != AuthOAuth2Refresh ||
		hubspot.Auth.OAuth2Refresh.TokenURL != "https://api.hubapi.com/oauth/v1/token" ||
		hubspot.Auth.OAuth2Refresh.RefreshTokenEnv != "HUBSPOT_REFRESH_TOKEN" {
		t.Fatalf("unexpected hubspot auth: %+v", hubspot.Auth)
	}
	if len(hubspot.Rules) != 2 || hubspot.Rules[1].Method.Exact != "PATCH" {
		t.Fatalf("unexpected hubspot rules: %+v", hubspot.Rules)
	}

	s3 := cfg.Services[2]
	if s3.Auth.Type != AuthAwsSigV4 || s3.Auth.AwsSigV4.Region != "us-east-1" || s3.Auth.AwsSigV4.Service != "s3" {
		t.Fatalf("unexpected s3 auth: %+v", s3.Auth)
	}
	if s3.Rules[1].Action != ActionDeny {
		t.Fatalf("unexpected s3 rule[1]: %+v", s3.Rules[1])
	}
}

func TestLoadDefaultHomeAndLoadSource(t *testing.T) {
	home := t.TempDir()
	koopDir := filepath.Join(home, ".koop")
	if err := os.MkdirAll(koopDir, 0o755); err != nil {
		t.Fatalf("mkdir failed: %v", err)
	}
	if err := os.WriteFile(filepath.Join(koopDir, "koop.json"), []byte(sampleJSON), 0o600); err != nil {
		t.Fatalf("write failed: %v", err)
	}

	envLookup := func(k string) (string, bool) {
		if k == "HOME" {
			return home, true
		}
		return "", false
	}

	cfg, err := LoadSource(envLookup, ConfigSource{DefaultHome: true})
	if err != nil {
		t.Fatalf("LoadSource failed: %v", err)
	}
	if len(cfg.Services) != 3 || cfg.Services[0].Name != "stripe" {
		t.Fatalf("unexpected loaded config: %+v", cfg)
	}
}

func TestParseBytesRejectionsAndOptionalFields(t *testing.T) {
	cases := []struct {
		name    string
		json    string
		wantErr error
	}{
		{
			name:    "unknown auth type",
			json:    `{ "services": [{ "name": "bad", "upstream": "https://example.com", "auth": { "type": "unknown_auth" } }] }`,
			wantErr: ErrInvalidEnumTag,
		},
		{
			name: "bad method",
			json: `{
			  "services": [{
			    "name": "s",
			    "upstream": "https://example.com",
			    "auth": { "type": "static_header", "header": "Authorization", "secret_env": "K" },
			    "rules": [{ "method": "DELET", "path": "/*", "action": "deny" }]
			  }]
			}`,
			wantErr: ErrInvalidEnumTag,
		},
		{
			name: "bad upstream scheme",
			json: `{
			  "services": [{
			    "name": "s",
			    "upstream": "ftp://example.com",
			    "auth": { "type": "static_header", "header": "Authorization", "secret_env": "K" }
			  }]
			}`,
			wantErr: ErrInvalidUpstreamURI,
		},
		{
			name: "reserved healthz",
			json: `{
			  "services": [{
			    "name": "healthz",
			    "upstream": "https://example.com",
			    "auth": { "type": "static_header", "header": "Authorization", "secret_env": "K" }
			  }]
			}`,
			wantErr: ErrReservedServiceName,
		},
		{
			name: "reserved _koop",
			json: `{
			  "services": [{
			    "name": "_koop",
			    "upstream": "https://example.com",
			    "auth": { "type": "static_header", "header": "Authorization", "secret_env": "K" }
			  }]
			}`,
			wantErr: ErrReservedServiceName,
		},
		{
			name:    "bad callback_base_url",
			json:    `{ "callback_base_url": "ftp://localhost:8080" }`,
			wantErr: ErrInvalidCallbackBaseURL,
		},
		{
			name:    "breaker window zero",
			json:    `{ "breaker": { "window_sec": 0, "max_duplicates": 5, "max_requests": 10 } }`,
			wantErr: ErrInvalidBreakerConfig,
		},
		{
			name:    "breaker both limits zero",
			json:    `{ "breaker": { "window_sec": 60, "max_duplicates": 0, "max_requests": 0 } }`,
			wantErr: ErrInvalidBreakerConfig,
		},
		{
			name: "duplicate service name",
			json: `{
			  "services": [
			    { "name": "dup", "upstream": "https://a.example.com", "auth": { "type": "static_header", "header": "Authorization", "secret_env": "K" } },
			    { "name": "dup", "upstream": "https://b.example.com", "auth": { "type": "static_header", "header": "Authorization", "secret_env": "K" } }
			  ]
			}`,
			wantErr: ErrDuplicateServiceName,
		},
		{
			name: "empty header",
			json: `{
			  "services": [{
			    "name": "s",
			    "upstream": "https://example.com",
			    "auth": { "type": "static_header", "header": "", "secret_env": "K" }
			  }]
			}`,
			wantErr: ErrInvalidAuthHeader,
		},
		{
			name: "bad token_url",
			json: `{
			  "services": [{
			    "name": "s",
			    "upstream": "https://example.com",
			    "auth": {
			      "type": "oauth2_refresh",
			      "token_url": "ftp://example.com/token",
			      "client_id_env": "CID",
			      "client_secret_env": "CSEC",
			      "refresh_token_env": "RTOK"
			    }
			  }]
			}`,
			wantErr: ErrInvalidTokenURI,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseBytes([]byte(tc.json))
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("expected error %v, got %v", tc.wantErr, err)
			}
		})
	}

	cfg, err := ParseBytes([]byte(`{
	  "admin_token_env": "MY_ADMIN",
	  "slack_signing_secret_env": "MY_SLACK_SIG",
	  "callback_base_url": "https://proxy.example.com",
	  "audit_log": "~/.koop/audit.jsonl",
	  "breaker": { "window_sec": 30, "max_duplicates": 3, "max_requests": 50 },
	  "services": [{
	    "name": "s",
	    "upstream": "https://example.com",
	    "auth": { "type": "static_header", "header": "Authorization", "secret_env": "K" },
	    "breaker": { "window_sec": 60, "max_duplicates": 2, "max_requests": 10 }
	  }]
	}`))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if *cfg.AdminTokenEnv != "MY_ADMIN" || *cfg.SlackSigningSecretEnv != "MY_SLACK_SIG" ||
		*cfg.CallbackBaseURL != "https://proxy.example.com" || *cfg.AuditLog != "~/.koop/audit.jsonl" {
		t.Fatalf("unexpected optional fields: %+v", cfg)
	}
	if cfg.Breaker.WindowSec != 30 || cfg.Breaker.MaxDuplicates != 3 || cfg.Breaker.MaxRequests != 50 {
		t.Fatalf("unexpected global breaker: %+v", cfg.Breaker)
	}
	if cfg.Services[0].Breaker.MaxDuplicates != 2 {
		t.Fatalf("unexpected service breaker: %+v", cfg.Services[0].Breaker)
	}

	stateCfg, err := ParseBytes([]byte(`{
	  "services": [{
	    "name": "hs",
	    "upstream": "https://api.hubapi.com",
	    "auth": {
	      "type": "oauth2_refresh",
	      "token_url": "https://api.hubapi.com/oauth/v1/token",
	      "client_id_env": "CID",
	      "client_secret_env": "CSEC",
	      "refresh_token_env": "RTOK",
	      "state_file": "~/.koop/hubspot.json"
	    }
	  }]
	}`))
	if err != nil {
		t.Fatalf("unexpected state_file parse error: %v", err)
	}
	if *stateCfg.Services[0].Auth.OAuth2Refresh.StateFile != "~/.koop/hubspot.json" {
		t.Fatalf("unexpected state_file: %q", *stateCfg.Services[0].Auth.OAuth2Refresh.StateFile)
	}
}
