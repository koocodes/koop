// Package auth resolves service credentials and performs singleflight OAuth2 refreshes.
package auth

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/koocodes/koop/internal/breaker"
	"github.com/koocodes/koop/internal/config"
)

const (
	// RefreshSkewSec triggers proactive OAuth2 token refresh 60 seconds before expiry.
	RefreshSkewSec int64 = 60

	defaultExpiresInSec   int64 = 3600
	maxTokenResponseBytes       = 64 * 1024
	maxStateFileBytes           = 16 * 1024
	stateFilePerms              = 0o600
)

var (
	ErrEnvironmentVariableMissing = errors.New("environment variable missing")
	ErrEmptyEnvironmentVariable   = errors.New("empty environment variable")
	ErrInvalidAuthHeader          = errors.New("invalid auth header")
	ErrInvalidStateFile           = errors.New("invalid oauth state file")
	ErrStateFileReadFailed        = errors.New("failed to read oauth state file")
	ErrTokenRefreshFailed         = errors.New("oauth2 token refresh failed")
	ErrStatePersistFailed         = errors.New("failed to persist rotated refresh token")
)

// HeaderCredential holds an HTTP header credential to inject on upstream requests.
type HeaderCredential struct {
	IsAuthorization bool
	Name            string
	Value           string
}

// HeaderName returns the lowercase "authorization" or the custom header name.
func (h HeaderCredential) HeaderName() string {
	if h.IsAuthorization {
		return "authorization"
	}
	return h.Name
}

// AwsSigV4Creds holds resolved AWS credentials and signing scope.
type AwsSigV4Creds struct {
	Region    string
	Service   string
	AccessKey string
	SecretKey string
}

// AuthAction describes the credential injection action for one upstream request.
type AuthAction struct {
	IsAwsSigV4 bool
	Inject     HeaderCredential
	AwsSigV4   AwsSigV4Creds
}

// ResolvedAuth stores resolved runtime secrets and OAuth2 token state for a service.
type ResolvedAuth struct {
	authType config.AuthType

	// static_header
	header      string
	headerValue []byte

	// oauth2_refresh
	tokenURL      string
	clientID      []byte
	clientSecret  []byte
	refreshToken  []byte
	stateFilePath string
	mu            sync.RWMutex
	accessToken   []byte
	expiresAtSec  int64
	hasToken      bool

	// aws_sigv4
	region    string
	service   string
	accessKey []byte
	secretKey []byte
}

// ResolveAuth resolves credentials for auth using envLookup (or os.LookupEnv if nil).
func ResolveAuth(envLookup config.EnvLookup, a config.Auth) (*ResolvedAuth, error) {
	if envLookup == nil {
		envLookup = os.LookupEnv
	}

	switch a.Type {
	case config.AuthStaticHeader:
		sh := a.StaticHeader
		if sh == nil || sh.Header == "" || strings.ContainsAny(sh.Header, ":\r\n") {
			return nil, ErrInvalidAuthHeader
		}
		secret, err := requireEnv(envLookup, sh.SecretEnv)
		if err != nil {
			return nil, err
		}
		val := make([]byte, len(sh.Prefix)+len(secret))
		copy(val, sh.Prefix)
		copy(val[len(sh.Prefix):], secret)
		return &ResolvedAuth{
			authType:    config.AuthStaticHeader,
			header:      sh.Header,
			headerValue: val,
		}, nil

	case config.AuthOAuth2Refresh:
		oa := a.OAuth2Refresh
		if oa == nil {
			return nil, ErrInvalidAuthHeader
		}
		cid, err := requireEnvBytes(envLookup, oa.ClientIDEnv)
		if err != nil {
			return nil, err
		}
		csec, err := requireEnvBytes(envLookup, oa.ClientSecretEnv)
		if err != nil {
			clear(cid)
			return nil, err
		}

		var statePath string
		if oa.StateFile != nil {
			statePath, err = expandStateFilePath(envLookup, *oa.StateFile)
			if err != nil {
				clear(cid)
				clear(csec)
				return nil, err
			}
		}

		var rt []byte
		if statePath != "" {
			rt, err = loadPersistedRefreshToken(statePath)
			if err != nil {
				clear(cid)
				clear(csec)
				return nil, err
			}
		}
		if rt == nil {
			rt, err = requireEnvBytes(envLookup, oa.RefreshTokenEnv)
			if err != nil {
				clear(cid)
				clear(csec)
				return nil, err
			}
		}

		return &ResolvedAuth{
			authType:      config.AuthOAuth2Refresh,
			tokenURL:      oa.TokenURL,
			clientID:      cid,
			clientSecret:  csec,
			refreshToken:  rt,
			stateFilePath: statePath,
		}, nil

	case config.AuthAwsSigV4:
		aws := a.AwsSigV4
		if aws == nil {
			return nil, ErrInvalidAuthHeader
		}
		ak, err := requireEnvBytes(envLookup, aws.AccessKeyEnv)
		if err != nil {
			return nil, err
		}
		sk, err := requireEnvBytes(envLookup, aws.SecretKeyEnv)
		if err != nil {
			clear(ak)
			return nil, err
		}
		return &ResolvedAuth{
			authType:  config.AuthAwsSigV4,
			region:    aws.Region,
			service:   aws.Service,
			accessKey: ak,
			secretKey: sk,
		}, nil

	default:
		return nil, ErrInvalidAuthHeader
	}
}

// ResolveAction returns the credential action to apply to an upstream request.
// OAuth2 tokens use double-checked RWMutex locking with a 60s proactive refresh window.
func (r *ResolvedAuth) ResolveAction(ctx context.Context, httpClient *http.Client) (AuthAction, error) {
	switch r.authType {
	case config.AuthStaticHeader:
		return AuthAction{
			Inject: HeaderCredential{
				IsAuthorization: strings.EqualFold(r.header, "authorization"),
				Name:            r.header,
				Value:           string(r.headerValue),
			},
		}, nil

	case config.AuthOAuth2Refresh:
		nowSec := time.Now().Unix()
		r.mu.RLock()
		if tokenValid(r.hasToken, r.expiresAtSec, nowSec) {
			val := "Bearer " + string(r.accessToken)
			r.mu.RUnlock()
			return AuthAction{
				Inject: HeaderCredential{
					IsAuthorization: true,
					Value:           val,
				},
			}, nil
		}
		r.mu.RUnlock()

		r.mu.Lock()
		defer r.mu.Unlock()

		recheckNow := time.Now().Unix()
		if !tokenValid(r.hasToken, r.expiresAtSec, recheckNow) {
			if err := r.refreshOAuth2TokenLocked(ctx, httpClient, recheckNow); err != nil {
				return AuthAction{}, err
			}
		}

		return AuthAction{
			Inject: HeaderCredential{
				IsAuthorization: true,
				Value:           "Bearer " + string(r.accessToken),
			},
		}, nil

	case config.AuthAwsSigV4:
		return AuthAction{
			IsAwsSigV4: true,
			AwsSigV4: AwsSigV4Creds{
				Region:    r.region,
				Service:   r.service,
				AccessKey: string(r.accessKey),
				SecretKey: string(r.secretKey),
			},
		}, nil

	default:
		return AuthAction{}, ErrInvalidAuthHeader
	}
}

// RefreshToken returns the current OAuth2 refresh token (for testing/inspection).
func (r *ResolvedAuth) RefreshToken() string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return string(r.refreshToken)
}

// Close clears sensitive byte buffers held by ResolvedAuth.
func (r *ResolvedAuth) Close() {
	if r == nil {
		return
	}
	clear(r.headerValue)
	r.headerValue = nil

	r.mu.Lock()
	clear(r.accessToken)
	r.accessToken = nil
	r.hasToken = false
	clear(r.clientID)
	r.clientID = nil
	clear(r.clientSecret)
	r.clientSecret = nil
	clear(r.refreshToken)
	r.refreshToken = nil
	r.mu.Unlock()

	clear(r.accessKey)
	r.accessKey = nil
	clear(r.secretKey)
	r.secretKey = nil
}

// String formats ResolvedAuth without exposing secret values.
func (r *ResolvedAuth) String() string {
	switch r.authType {
	case config.AuthStaticHeader:
		return fmt.Sprintf("static_header(header=%s, value=[REDACTED])", r.header)
	case config.AuthOAuth2Refresh:
		return fmt.Sprintf("oauth2_refresh(token_url=%s, credentials=[REDACTED])", r.tokenURL)
	case config.AuthAwsSigV4:
		return fmt.Sprintf("aws_sigv4(region=%s, service=%s, credentials=[REDACTED])", r.region, r.service)
	default:
		return "unknown_auth(credentials=[REDACTED])"
	}
}

// ResolvedService bundles a configured service with its resolved credentials and breaker.
type ResolvedService struct {
	Service      config.Service
	UpstreamBase string
	Auth         *ResolvedAuth
	Breaker      *breaker.Breaker
}

// ResolveServices resolves credentials and circuit breakers for all configured services.
func ResolveServices(
	envLookup config.EnvLookup,
	services []config.Service,
	defaultBreaker *breaker.Config,
) ([]*ResolvedService, error) {
	resolved := make([]*ResolvedService, 0, len(services))
	cleanup := func() {
		CloseServices(resolved)
	}

	for _, svc := range services {
		auth, err := ResolveAuth(envLookup, svc.Auth)
		if err != nil {
			cleanup()
			return nil, err
		}

		var br *breaker.Breaker
		if svc.Breaker != nil {
			br = breaker.New(*svc.Breaker)
		} else if defaultBreaker != nil {
			br = breaker.New(*defaultBreaker)
		}

		resolved = append(resolved, &ResolvedService{
			Service:      svc,
			UpstreamBase: strings.TrimRight(svc.Upstream, "/"),
			Auth:         auth,
			Breaker:      br,
		})
	}

	return resolved, nil
}

// CloseServices clears secrets across all resolved services.
func CloseServices(services []*ResolvedService) {
	for _, svc := range services {
		if svc != nil && svc.Auth != nil {
			svc.Auth.Close()
		}
	}
}

func tokenValid(hasToken bool, expiresAtSec, nowSec int64) bool {
	if !hasToken {
		return false
	}
	return nowSec < expiresAtSec-RefreshSkewSec
}

func (r *ResolvedAuth) refreshOAuth2TokenLocked(ctx context.Context, httpClient *http.Client, nowSec int64) error {
	var bodyBuf bytes.Buffer
	defer func() { clear(bodyBuf.Bytes()) }()

	bodyBuf.WriteString("grant_type=refresh_token&client_id=")
	writeFormEncoded(&bodyBuf, r.clientID)
	bodyBuf.WriteString("&client_secret=")
	writeFormEncoded(&bodyBuf, r.clientSecret)
	bodyBuf.WriteString("&refresh_token=")
	writeFormEncoded(&bodyBuf, r.refreshToken)

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, r.tokenURL, bytes.NewReader(bodyBuf.Bytes()))
	if err != nil {
		return ErrTokenRefreshFailed
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	req.Header["Accept-Encoding"] = nil

	resp, err := httpClient.Do(req)
	if err != nil {
		if errors.Is(err, context.Canceled) {
			return err
		}
		return ErrTokenRefreshFailed
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return ErrTokenRefreshFailed
	}

	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, maxTokenResponseBytes+1))
	defer clear(respBytes)
	if err != nil || len(respBytes) > maxTokenResponseBytes {
		return ErrTokenRefreshFailed
	}

	var parsed struct {
		AccessToken  string `json:"access_token"`
		ExpiresIn    *int64 `json:"expires_in"`
		RefreshToken string `json:"refresh_token"`
	}
	if err := json.Unmarshal(respBytes, &parsed); err != nil {
		return ErrTokenRefreshFailed
	}
	if parsed.AccessToken == "" {
		return ErrTokenRefreshFailed
	}

	expiresIn := defaultExpiresInSec
	if parsed.ExpiresIn != nil && *parsed.ExpiresIn > 0 {
		expiresIn = *parsed.ExpiresIn
	}
	expiresAtSec := nowSec + expiresIn

	newAccessToken := []byte(parsed.AccessToken)
	clear(r.accessToken)
	r.accessToken = newAccessToken
	r.expiresAtSec = expiresAtSec
	r.hasToken = true

	if parsed.RefreshToken != "" && !bytes.Equal([]byte(parsed.RefreshToken), r.refreshToken) {
		newRefreshToken := []byte(parsed.RefreshToken)
		clear(r.refreshToken)
		r.refreshToken = newRefreshToken

		if r.stateFilePath != "" {
			if err := persistRefreshTokenAtomic(r.stateFilePath, r.refreshToken); err != nil {
				return ErrStatePersistFailed
			}
		}
	}

	return nil
}

func persistRefreshTokenAtomic(statePath string, refreshToken []byte) error {
	dir := filepath.Dir(statePath)
	if dir != "" && dir != "." && dir != "/" {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}

	var buf bytes.Buffer
	defer func() { clear(buf.Bytes()) }()
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(struct {
		RefreshToken string `json:"refresh_token"`
	}{
		RefreshToken: string(refreshToken),
	}); err != nil {
		return err
	}

	tmp, err := os.CreateTemp(dir, ".koop-oauth-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = tmp.Close()
			_ = os.Remove(tmpName)
		}
	}()

	if err := tmp.Chmod(stateFilePerms); err != nil {
		return err
	}
	if _, err := tmp.Write(buf.Bytes()); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	cleanupTmp = false

	if err := os.Rename(tmpName, statePath); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	return nil
}

func expandStateFilePath(envLookup config.EnvLookup, rawPath string) (string, error) {
	if strings.HasPrefix(rawPath, "~/") {
		home, err := requireEnv(envLookup, "HOME")
		if err != nil {
			return "", err
		}
		return filepath.Join(home, rawPath[2:]), nil
	}
	return rawPath, nil
}

func loadPersistedRefreshToken(statePath string) ([]byte, error) {
	f, err := os.Open(statePath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, ErrStateFileReadFailed
	}
	defer f.Close()

	rawBytes, err := io.ReadAll(io.LimitReader(f, maxStateFileBytes+1))
	defer clear(rawBytes)
	if err != nil {
		return nil, ErrStateFileReadFailed
	}
	if len(rawBytes) > maxStateFileBytes {
		return nil, ErrInvalidStateFile
	}

	var parsed struct {
		RefreshToken string `json:"refresh_token"`
	}
	if err := json.Unmarshal(rawBytes, &parsed); err != nil || parsed.RefreshToken == "" {
		return nil, ErrInvalidStateFile
	}
	return []byte(parsed.RefreshToken), nil
}

func writeFormEncoded(buf *bytes.Buffer, val []byte) {
	const hexDigits = "0123456789ABCDEF"
	for _, b := range val {
		if (b >= 'A' && b <= 'Z') ||
			(b >= 'a' && b <= 'z') ||
			(b >= '0' && b <= '9') ||
			b == '-' || b == '_' || b == '.' || b == '~' {
			buf.WriteByte(b)
		} else {
			buf.WriteByte('%')
			buf.WriteByte(hexDigits[b>>4])
			buf.WriteByte(hexDigits[b&0x0F])
		}
	}
}

func requireEnv(envLookup config.EnvLookup, name string) (string, error) {
	val, ok := envLookup(name)
	if !ok {
		return "", fmt.Errorf("%w: %s", ErrEnvironmentVariableMissing, name)
	}
	if val == "" {
		return "", fmt.Errorf("%w: %s", ErrEmptyEnvironmentVariable, name)
	}
	return val, nil
}

func requireEnvBytes(envLookup config.EnvLookup, name string) ([]byte, error) {
	val, err := requireEnv(envLookup, name)
	if err != nil {
		return nil, err
	}
	return []byte(val), nil
}
