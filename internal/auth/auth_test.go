package auth

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/koocodes/koop/internal/config"
)

func mapEnvLookup(m map[string]string) config.EnvLookup {
	return func(k string) (string, bool) {
		v, ok := m[k]
		return v, ok
	}
}

func TestResolveServicesVariantsAndRedactedString(t *testing.T) {
	raw := `{
	  "services": [
	    {
	      "name": "stripe",
	      "upstream": "https://api.stripe.com/",
	      "auth": {
	        "type": "static_header",
	        "header": "Authorization",
	        "prefix": "Bearer ",
	        "secret_env": "REAL_STRIPE_KEY"
	      }
	    },
	    {
	      "name": "custom_api",
	      "upstream": "https://api.example.com",
	      "auth": {
	        "type": "static_header",
	        "header": "X-Api-Key",
	        "secret_env": "CUSTOM_KEY"
	      }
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
	      }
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
	      }
	    }
	  ]
	}`

	cfg, err := config.ParseBytes([]byte(raw))
	if err != nil {
		t.Fatalf("ParseBytes failed: %v", err)
	}

	env := mapEnvLookup(map[string]string{
		"REAL_STRIPE_KEY":            "sk_live_secret",
		"CUSTOM_KEY":                 "k_custom_1",
		"HUBSPOT_CLIENT_ID":          "hs_cid",
		"HUBSPOT_CLIENT_SECRET":      "hs_csecret",
		"HUBSPOT_REFRESH_TOKEN":      "hs_rtoken",
		"REAL_AWS_ACCESS_KEY_ID":     "AKIAEXAMPLE",
		"REAL_AWS_SECRET_ACCESS_KEY": "aws_secret_example",
	})

	resolved, err := ResolveServices(env, cfg.Services, cfg.Breaker)
	if err != nil {
		t.Fatalf("ResolveServices failed: %v", err)
	}
	defer CloseServices(resolved)

	if len(resolved) != 4 {
		t.Fatalf("expected 4 services, got %d", len(resolved))
	}
	if resolved[0].UpstreamBase != "https://api.stripe.com" {
		t.Fatalf("unexpected upstream base: %q", resolved[0].UpstreamBase)
	}

	httpClient := &http.Client{}
	ctx := context.Background()

	stripeAct, err := resolved[0].Auth.ResolveAction(ctx, httpClient)
	if err != nil {
		t.Fatalf("stripe ResolveAction failed: %v", err)
	}
	if stripeAct.Inject.Value != "Bearer sk_live_secret" || stripeAct.Inject.HeaderName() != "authorization" {
		t.Fatalf("unexpected stripe action: %+v", stripeAct)
	}

	customAct, err := resolved[1].Auth.ResolveAction(ctx, httpClient)
	if err != nil {
		t.Fatalf("custom ResolveAction failed: %v", err)
	}
	if customAct.Inject.Name != "X-Api-Key" || customAct.Inject.Value != "k_custom_1" {
		t.Fatalf("unexpected custom action: %+v", customAct)
	}

	awsAct, err := resolved[3].Auth.ResolveAction(ctx, httpClient)
	if err != nil {
		t.Fatalf("aws ResolveAction failed: %v", err)
	}
	if !awsAct.IsAwsSigV4 || awsAct.AwsSigV4.Region != "us-east-1" ||
		awsAct.AwsSigV4.Service != "s3" || awsAct.AwsSigV4.AccessKey != "AKIAEXAMPLE" ||
		awsAct.AwsSigV4.SecretKey != "aws_secret_example" {
		t.Fatalf("unexpected aws action: %+v", awsAct)
	}

	if got := resolved[0].Auth.String(); got != "static_header(header=Authorization, value=[REDACTED])" {
		t.Fatalf("unexpected redacted format: %q", got)
	}
}

func TestResolveServicesFailures(t *testing.T) {
	raw := `{
	  "services": [
	    {
	      "name": "stripe",
	      "upstream": "https://api.stripe.com",
	      "auth": {
	        "type": "static_header",
	        "header": "Authorization",
	        "prefix": "Bearer ",
	        "secret_env": "REAL_STRIPE_KEY"
	      }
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
	      }
	    }
	  ]
	}`
	cfg, err := config.ParseBytes([]byte(raw))
	if err != nil {
		t.Fatalf("ParseBytes failed: %v", err)
	}

	env := mapEnvLookup(map[string]string{
		"REAL_STRIPE_KEY":        "sk_live_secret",
		"REAL_AWS_ACCESS_KEY_ID": "",
	})
	if _, err := ResolveServices(env, cfg.Services, nil); !errors.Is(err, ErrEmptyEnvironmentVariable) {
		t.Fatalf("expected ErrEmptyEnvironmentVariable, got %v", err)
	}

	if _, err := ResolveAuth(env, config.Auth{
		Type: config.AuthStaticHeader,
		StaticHeader: &config.StaticHeaderAuth{
			Header:    "",
			SecretEnv: "REAL_STRIPE_KEY",
		},
	}); !errors.Is(err, ErrInvalidAuthHeader) {
		t.Fatalf("expected ErrInvalidAuthHeader, got %v", err)
	}
}

func TestOAuth2RefreshCachesSkewPersistsAndReloads(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "oauth_state.json")

	var postCount atomic.Int32
	var mu sync.Mutex
	var bodies []string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		bodies = append(bodies, string(body))
		mu.Unlock()
		n := postCount.Add(1)

		w.Header().Set("Content-Type", "application/json")
		if n == 1 {
			_, _ = w.Write([]byte(`{"access_token":"tok_1","expires_in":30,"refresh_token":"rt_rotated_2"}`))
		} else {
			_, _ = w.Write([]byte(`{"access_token":"tok_2","expires_in":3600,"refresh_token":"rt_rotated_3"}`))
		}
	}))
	defer srv.Close()

	env := mapEnvLookup(map[string]string{
		"CID":  "cid+1",
		"CSEC": "sec&2",
		"RTOK": "rt_initial_1",
	})
	cfgAuth := config.Auth{
		Type: config.AuthOAuth2Refresh,
		OAuth2Refresh: &config.OAuth2RefreshAuth{
			TokenURL:        srv.URL + "/oauth/token",
			ClientIDEnv:     "CID",
			ClientSecretEnv: "CSEC",
			RefreshTokenEnv: "RTOK",
			StateFile:       &statePath,
		},
	}

	resolved, err := ResolveAuth(env, cfgAuth)
	if err != nil {
		t.Fatalf("ResolveAuth failed: %v", err)
	}
	defer resolved.Close()

	httpClient := &http.Client{}
	ctx := context.Background()

	// 1. First call gets tok_1 with expires_in=30 (within 60s skew) and rotates rt_rotated_2.
	act1, err := resolved.ResolveAction(ctx, httpClient)
	if err != nil {
		t.Fatalf("ResolveAction 1 failed: %v", err)
	}
	if act1.Inject.Value != "Bearer tok_1" {
		t.Fatalf("expected Bearer tok_1, got %q", act1.Inject.Value)
	}
	if postCount.Load() != 1 {
		t.Fatalf("expected 1 POST, got %d", postCount.Load())
	}

	// 2. Proactive refresh because 30s < 60s skew.
	act2, err := resolved.ResolveAction(ctx, httpClient)
	if err != nil {
		t.Fatalf("ResolveAction 2 failed: %v", err)
	}
	if act2.Inject.Value != "Bearer tok_2" {
		t.Fatalf("expected Bearer tok_2, got %q", act2.Inject.Value)
	}
	if postCount.Load() != 2 {
		t.Fatalf("expected 2 POSTs, got %d", postCount.Load())
	}

	mu.Lock()
	if bodies[0] != "grant_type=refresh_token&client_id=cid%2B1&client_secret=sec%262&refresh_token=rt_initial_1" {
		t.Fatalf("unexpected first refresh body: %q", bodies[0])
	}
	if bodies[1] != "grant_type=refresh_token&client_id=cid%2B1&client_secret=sec%262&refresh_token=rt_rotated_2" {
		t.Fatalf("unexpected second refresh body: %q", bodies[1])
	}
	mu.Unlock()

	// 3. Cached call with expires_in=3600 hits fast path without another token POST.
	act3, err := resolved.ResolveAction(ctx, httpClient)
	if err != nil {
		t.Fatalf("ResolveAction 3 failed: %v", err)
	}
	if act3.Inject.Value != "Bearer tok_2" || postCount.Load() != 2 {
		t.Fatalf("expected cached tok_2 with 2 POSTs, got %q / %d", act3.Inject.Value, postCount.Load())
	}

	// 4. Verify state file permissions (0600 on POSIX) and restart reload.
	if runtime.GOOS != "windows" {
		st, err := os.Stat(statePath)
		if err != nil {
			t.Fatalf("stat state file failed: %v", err)
		}
		if st.Mode().Perm() != 0o600 {
			t.Fatalf("expected 0600 permissions, got %o", st.Mode().Perm())
		}
	}

	reloaded, err := ResolveAuth(env, cfgAuth)
	if err != nil {
		t.Fatalf("reload ResolveAuth failed: %v", err)
	}
	defer reloaded.Close()
	if reloaded.RefreshToken() != "rt_rotated_3" {
		t.Fatalf("expected persisted refresh token rt_rotated_3, got %q", reloaded.RefreshToken())
	}
}

func TestOAuth2RefreshSingleflightAcross8ConcurrentWorkers(t *testing.T) {
	var postCount atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		postCount.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"access_token":"shared_tok_99","expires_in":3600}`))
	}))
	defer srv.Close()

	env := mapEnvLookup(map[string]string{
		"CID":  "cid",
		"CSEC": "csec",
		"RTOK": "rt_init",
	})
	resolved, err := ResolveAuth(env, config.Auth{
		Type: config.AuthOAuth2Refresh,
		OAuth2Refresh: &config.OAuth2RefreshAuth{
			TokenURL:        srv.URL + "/oauth/token",
			ClientIDEnv:     "CID",
			ClientSecretEnv: "CSEC",
			RefreshTokenEnv: "RTOK",
		},
	})
	if err != nil {
		t.Fatalf("ResolveAuth failed: %v", err)
	}
	defer resolved.Close()

	httpClient := &http.Client{}
	results := make([]string, 8)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			act, err := resolved.ResolveAction(context.Background(), httpClient)
			if err != nil {
				t.Errorf("worker %d failed: %v", idx, err)
				return
			}
			results[idx] = act.Inject.Value
		}(i)
	}
	wg.Wait()

	if postCount.Load() != 1 {
		t.Fatalf("expected exactly 1 singleflight POST, got %d", postCount.Load())
	}
	for i, res := range results {
		if res != "Bearer shared_tok_99" {
			t.Fatalf("worker %d got %q", i, res)
		}
	}
}
