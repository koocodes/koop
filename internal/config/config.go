// Package config loads and validates koop JSON configuration files.
package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/koocodes/koop/internal/breaker"
)

// MaxConfigBytes limits the maximum koop.json size read from disk.
const MaxConfigBytes = 1024 * 1024

var (
	ErrEmptyServiceName       = errors.New("empty service name")
	ErrReservedServiceName    = errors.New("reserved service name")
	ErrDuplicateServiceName   = errors.New("duplicate service name")
	ErrInvalidUpstreamURI     = errors.New("invalid upstream uri")
	ErrInvalidTokenURI        = errors.New("invalid token uri")
	ErrInvalidAuthHeader      = errors.New("invalid auth header")
	ErrInvalidCallbackBaseURL = errors.New("invalid callback base url")
	ErrInvalidBreakerConfig   = errors.New("invalid breaker config")
	ErrInvalidEnumTag         = errors.New("invalid enum tag")
	ErrMissingField           = errors.New("missing required field")
	ErrConfigTooLarge         = errors.New("config file exceeds maximum allowed size")
	ErrMissingHomeEnv         = errors.New("HOME environment variable missing")
)

// Action is the policy decision for a matched rule.
type Action string

const (
	ActionAllow   Action = "allow"
	ActionApprove Action = "approve"
	ActionDeny    Action = "deny"
)

// UnmarshalJSON validates Action enum tags.
func (a *Action) UnmarshalJSON(data []byte) error {
	var s string
	if err := json.Unmarshal(data, &s); err != nil {
		return err
	}
	switch Action(s) {
	case ActionAllow, ActionApprove, ActionDeny:
		*a = Action(s)
		return nil
	default:
		return fmt.Errorf("%w: action %q", ErrInvalidEnumTag, s)
	}
}

// MethodMatcher matches either any HTTP method ("*") or an exact method name.
type MethodMatcher struct {
	Any   bool
	Exact string
}

// ParseMethodMatcher parses "*" or a standard HTTP method string.
func ParseMethodMatcher(s string) (MethodMatcher, error) {
	if s == "*" {
		return MethodMatcher{Any: true}, nil
	}
	if len(s) == 0 || len(s) > 16 {
		return MethodMatcher{}, fmt.Errorf("%w: method %q", ErrInvalidEnumTag, s)
	}
	upper := strings.ToUpper(s)
	switch upper {
	case http.MethodGet,
		http.MethodHead,
		http.MethodPost,
		http.MethodPut,
		http.MethodDelete,
		http.MethodConnect,
		http.MethodOptions,
		http.MethodTrace,
		http.MethodPatch:
		return MethodMatcher{Exact: upper}, nil
	default:
		return MethodMatcher{}, fmt.Errorf("%w: method %q", ErrInvalidEnumTag, s)
	}
}

// UnmarshalJSON decodes a MethodMatcher from a JSON string.
func (m *MethodMatcher) UnmarshalJSON(data []byte) error {
	var s string
	if err := json.Unmarshal(data, &s); err != nil {
		return err
	}
	parsed, err := ParseMethodMatcher(s)
	if err != nil {
		return err
	}
	*m = parsed
	return nil
}

// Rule defines a policy rule matching method and path glob.
type Rule struct {
	Method MethodMatcher `json:"method"`
	Path   string        `json:"path"`
	Action Action        `json:"action"`
}

// UnmarshalJSON decodes Rule while rejecting missing or unknown fields.
func (r *Rule) UnmarshalJSON(data []byte) error {
	type rawRule struct {
		Method *MethodMatcher `json:"method"`
		Path   *string        `json:"path"`
		Action *Action        `json:"action"`
	}
	var raw rawRule
	if err := decodeStrict(data, &raw); err != nil {
		return err
	}
	if raw.Method == nil || raw.Path == nil || raw.Action == nil {
		return fmt.Errorf("%w: rule requires method, path, and action", ErrMissingField)
	}
	*r = Rule{
		Method: *raw.Method,
		Path:   *raw.Path,
		Action: *raw.Action,
	}
	return nil
}

// AuthType selects the credential injection strategy for a service.
type AuthType string

const (
	AuthStaticHeader  AuthType = "static_header"
	AuthOAuth2Refresh AuthType = "oauth2_refresh"
	AuthAwsSigV4      AuthType = "aws_sigv4"
)

// StaticHeaderAuth injects a static header sourced from an env var.
type StaticHeaderAuth struct {
	Header    string `json:"header"`
	Prefix    string `json:"prefix"`
	SecretEnv string `json:"secret_env"`
}

// OAuth2RefreshAuth refreshes and caches an OAuth 2.0 bearer token.
type OAuth2RefreshAuth struct {
	TokenURL        string  `json:"token_url"`
	ClientIDEnv     string  `json:"client_id_env"`
	ClientSecretEnv string  `json:"client_secret_env"`
	RefreshTokenEnv string  `json:"refresh_token_env"`
	StateFile       *string `json:"state_file"`
}

// AwsSigV4Auth re-signs requests using AWS Signature Version 4.
type AwsSigV4Auth struct {
	Region       string `json:"region"`
	Service      string `json:"service"`
	AccessKeyEnv string `json:"access_key_env"`
	SecretKeyEnv string `json:"secret_key_env"`
}

// Auth is a tagged union over the supported credential injection schemes.
type Auth struct {
	Type          AuthType
	StaticHeader  *StaticHeaderAuth
	OAuth2Refresh *OAuth2RefreshAuth
	AwsSigV4      *AwsSigV4Auth
}

// UnmarshalJSON decodes the tagged Auth object strictly.
func (a *Auth) UnmarshalJSON(data []byte) error {
	var rawMap map[string]json.RawMessage
	if err := json.Unmarshal(data, &rawMap); err != nil {
		return err
	}
	if rawMap == nil {
		return fmt.Errorf("%w: auth must be an object", ErrMissingField)
	}
	typeRaw, ok := rawMap["type"]
	if !ok {
		return fmt.Errorf("%w: auth.type", ErrMissingField)
	}
	var authTypeStr string
	if err := json.Unmarshal(typeRaw, &authTypeStr); err != nil {
		return err
	}

	delete(rawMap, "type")
	filteredBytes, err := json.Marshal(rawMap)
	if err != nil {
		return err
	}

	switch AuthType(authTypeStr) {
	case AuthStaticHeader:
		var raw struct {
			Header    *string `json:"header"`
			Prefix    string  `json:"prefix"`
			SecretEnv *string `json:"secret_env"`
		}
		if err := decodeStrict(filteredBytes, &raw); err != nil {
			return err
		}
		if raw.Header == nil || raw.SecretEnv == nil {
			return fmt.Errorf("%w: static_header requires header and secret_env", ErrMissingField)
		}
		*a = Auth{
			Type: AuthStaticHeader,
			StaticHeader: &StaticHeaderAuth{
				Header:    *raw.Header,
				Prefix:    raw.Prefix,
				SecretEnv: *raw.SecretEnv,
			},
		}
		return nil

	case AuthOAuth2Refresh:
		var raw struct {
			TokenURL        *string `json:"token_url"`
			ClientIDEnv     *string `json:"client_id_env"`
			ClientSecretEnv *string `json:"client_secret_env"`
			RefreshTokenEnv *string `json:"refresh_token_env"`
			StateFile       *string `json:"state_file"`
		}
		if err := decodeStrict(filteredBytes, &raw); err != nil {
			return err
		}
		if raw.TokenURL == nil || raw.ClientIDEnv == nil || raw.ClientSecretEnv == nil || raw.RefreshTokenEnv == nil {
			return fmt.Errorf("%w: oauth2_refresh missing required fields", ErrMissingField)
		}
		*a = Auth{
			Type: AuthOAuth2Refresh,
			OAuth2Refresh: &OAuth2RefreshAuth{
				TokenURL:        *raw.TokenURL,
				ClientIDEnv:     *raw.ClientIDEnv,
				ClientSecretEnv: *raw.ClientSecretEnv,
				RefreshTokenEnv: *raw.RefreshTokenEnv,
				StateFile:       raw.StateFile,
			},
		}
		return nil

	case AuthAwsSigV4:
		var raw struct {
			Region       *string `json:"region"`
			Service      *string `json:"service"`
			AccessKeyEnv *string `json:"access_key_env"`
			SecretKeyEnv *string `json:"secret_key_env"`
		}
		if err := decodeStrict(filteredBytes, &raw); err != nil {
			return err
		}
		if raw.Region == nil || raw.Service == nil || raw.AccessKeyEnv == nil || raw.SecretKeyEnv == nil {
			return fmt.Errorf("%w: aws_sigv4 missing required fields", ErrMissingField)
		}
		*a = Auth{
			Type: AuthAwsSigV4,
			AwsSigV4: &AwsSigV4Auth{
				Region:       *raw.Region,
				Service:      *raw.Service,
				AccessKeyEnv: *raw.AccessKeyEnv,
				SecretKeyEnv: *raw.SecretKeyEnv,
			},
		}
		return nil

	default:
		return fmt.Errorf("%w: auth type %q", ErrInvalidEnumTag, authTypeStr)
	}
}

// Service describes one proxied upstream API service.
type Service struct {
	Name     string          `json:"name"`
	Upstream string          `json:"upstream"`
	Auth     Auth            `json:"auth"`
	Rules    []Rule          `json:"rules"`
	Breaker  *breaker.Config `json:"breaker"`
}

// UnmarshalJSON decodes Service while enforcing required fields.
func (s *Service) UnmarshalJSON(data []byte) error {
	type rawService struct {
		Name     *string         `json:"name"`
		Upstream *string         `json:"upstream"`
		Auth     *Auth           `json:"auth"`
		Rules    []Rule          `json:"rules"`
		Breaker  *breaker.Config `json:"breaker"`
	}
	var raw rawService
	if err := decodeStrict(data, &raw); err != nil {
		return err
	}
	if raw.Name == nil || raw.Upstream == nil || raw.Auth == nil {
		return fmt.Errorf("%w: service requires name, upstream, and auth", ErrMissingField)
	}
	*s = Service{
		Name:     *raw.Name,
		Upstream: *raw.Upstream,
		Auth:     *raw.Auth,
		Rules:    raw.Rules,
		Breaker:  raw.Breaker,
	}
	return nil
}

// ApprovalConfig holds Slack webhook notification settings when enabled.
type ApprovalConfig struct {
	SlackWebhookEnv string
	TimeoutSec      uint32
}

// Config is the root configuration loaded from koop.json.
type Config struct {
	ListenHost            string          `json:"listen_host"`
	ListenPort            uint16          `json:"listen_port"`
	ApprovalTimeoutSec    uint32          `json:"approval_timeout_sec"`
	SlackWebhookEnv       *string         `json:"slack_webhook_env"`
	AdminTokenEnv         *string         `json:"admin_token_env"`
	SlackSigningSecretEnv *string         `json:"slack_signing_secret_env"`
	CallbackBaseURL       *string         `json:"callback_base_url"`
	AuditLog              *string         `json:"audit_log"`
	Breaker               *breaker.Config `json:"breaker"`
	Services              []Service       `json:"services"`
}

// DefaultConfig returns a Config initialized with standard defaults.
func DefaultConfig() Config {
	return Config{
		ListenHost:         "127.0.0.1",
		ListenPort:         8080,
		ApprovalTimeoutSec: 300,
	}
}

// ApprovalConfig returns the Slack approval config if slack_webhook_env is configured.
func (c Config) ApprovalConfig() (ApprovalConfig, bool) {
	if c.SlackWebhookEnv == nil {
		return ApprovalConfig{}, false
	}
	return ApprovalConfig{
		SlackWebhookEnv: *c.SlackWebhookEnv,
		TimeoutSec:      c.ApprovalTimeoutSec,
	}, true
}

// ConfigSource specifies where koop.json is loaded from.
type ConfigSource struct {
	DefaultHome bool
	Path        string
}

// EnvLookup resolves environment variables by name.
type EnvLookup func(string) (string, bool)

// ValidateHTTPURI reports whether raw is an HTTP or HTTPS URI with a non-empty host.
func ValidateHTTPURI(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	if !strings.EqualFold(u.Scheme, "http") && !strings.EqualFold(u.Scheme, "https") {
		return false
	}
	return u.Host != "" && u.Hostname() != ""
}

func validateBreakerConfig(bc breaker.Config) error {
	if bc.WindowSec == 0 {
		return ErrInvalidBreakerConfig
	}
	if bc.MaxDuplicates == 0 && bc.MaxRequests == 0 {
		return ErrInvalidBreakerConfig
	}
	if bc.MaxDuplicates > breaker.MaxRingCapacity || bc.MaxRequests > breaker.MaxRingCapacity {
		return ErrInvalidBreakerConfig
	}
	return nil
}

// Validate checks static invariants across services, URIs, headers, and breakers.
func Validate(cfg Config) error {
	if cfg.CallbackBaseURL != nil {
		if !ValidateHTTPURI(*cfg.CallbackBaseURL) {
			return ErrInvalidCallbackBaseURL
		}
	}
	if cfg.Breaker != nil {
		if err := validateBreakerConfig(*cfg.Breaker); err != nil {
			return err
		}
	}

	seen := make(map[string]struct{}, len(cfg.Services))
	for _, svc := range cfg.Services {
		if svc.Name == "" {
			return ErrEmptyServiceName
		}
		if svc.Name == "healthz" || svc.Name == "_koop" {
			return ErrReservedServiceName
		}
		if _, dup := seen[svc.Name]; dup {
			return ErrDuplicateServiceName
		}
		seen[svc.Name] = struct{}{}

		if !ValidateHTTPURI(svc.Upstream) {
			return ErrInvalidUpstreamURI
		}
		if svc.Breaker != nil {
			if err := validateBreakerConfig(*svc.Breaker); err != nil {
				return err
			}
		}

		switch svc.Auth.Type {
		case AuthStaticHeader:
			sh := svc.Auth.StaticHeader
			if sh == nil || sh.Header == "" || strings.ContainsAny(sh.Header, ":\r\n") {
				return ErrInvalidAuthHeader
			}
		case AuthOAuth2Refresh:
			oa := svc.Auth.OAuth2Refresh
			if oa == nil || !ValidateHTTPURI(oa.TokenURL) {
				return ErrInvalidTokenURI
			}
		case AuthAwsSigV4:
		}
	}

	return nil
}

// LoadSource loads Config from either ~/.koop/koop.json or an explicit path.
func LoadSource(envLookup EnvLookup, source ConfigSource) (Config, error) {
	if !source.DefaultHome {
		return LoadFromPath(source.Path)
	}
	return LoadDefaultHome(envLookup)
}

// LoadDefaultHome loads Config from $HOME/.koop/koop.json.
func LoadDefaultHome(envLookup EnvLookup) (Config, error) {
	if envLookup == nil {
		envLookup = os.LookupEnv
	}
	home, ok := envLookup("HOME")
	if !ok || home == "" {
		return Config{}, ErrMissingHomeEnv
	}
	path := filepath.Join(home, ".koop", "koop.json")
	return LoadFromPath(path)
}

// LoadFromPath reads and parses a koop.json file from disk.
func LoadFromPath(path string) (Config, error) {
	f, err := os.Open(path)
	if err != nil {
		return Config{}, err
	}
	defer f.Close()

	data, err := io.ReadAll(io.LimitReader(f, MaxConfigBytes+1))
	if err != nil {
		return Config{}, err
	}
	if len(data) > MaxConfigBytes {
		return Config{}, ErrConfigTooLarge
	}
	return ParseBytes(data)
}

// ParseBytes parses and validates a koop.json byte slice.
func ParseBytes(data []byte) (Config, error) {
	cfg := DefaultConfig()
	if err := decodeStrict(data, &cfg); err != nil {
		return Config{}, err
	}
	if err := Validate(cfg); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

func decodeStrict(data []byte, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	if dec.More() {
		return &json.SyntaxError{Offset: dec.InputOffset()}
	}
	// Ensure no trailing non-whitespace tokens exist.
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		if err == nil {
			return &json.SyntaxError{Offset: dec.InputOffset()}
		}
		return err
	}
	return nil
}
