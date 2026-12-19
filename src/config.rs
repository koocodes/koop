use std::collections::HashSet;
use std::env;
use std::fmt;
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer, de};
use thiserror::Error;

use crate::APPLICATION_NAME;

/// Maximum `koop.toml` size read from disk.
pub const MAX_CONFIG_BYTES: usize = 1024 * 1024;
const HOME_ENV_VARIABLE: &'static str = "HOME";
const DEFAULT_LISTEN_HOST: &str = "127.0.0.1";
const DEFAULT_LISTEN_PORT: u16 = 8080;
const DEFAULT_APPROVAL_TIMEOUT_SEC: u32 = 300;
const DEFAULT_BREAKER_WINDOW_SEC: u32 = 60;
const DEFAULT_BREAKER_MAX_DUPLICATES: u32 = 5;
const DEFAULT_BREAKER_MAX_REQUESTS: u32 = 120;
const MAX_RING_CAPACITY: u32 = 65536;
const DEFAULT_CONFIG_DIRECTORY: &'static str = ".koop";
const DEFUALT_CONFIG_FILE: &'static str = "koop.toml";
const RESERVED_SERVICE_NAMES: &[&str] = &[APPLICATION_NAME];
/// Policy decision for a matched rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Action {
    Allow,
    Approve,
    Deny,
}

/// Matches either any HTTP method (`"*"`) or an exact standard HTTP method name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MethodMatcher {
    Any,
    Exact(String),
}

impl FromStr for MethodMatcher {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if s == "*" {
            return Ok(Self::Any);
        }
        if s.is_empty() || s.len() > 16 {
            return Err(format!("invalid enum tag: method {s:?}"));
        }
        let upper = s.to_ascii_uppercase();
        match upper.as_str() {
            "GET" | "HEAD" | "POST" | "PUT" | "DELETE" | "CONNECT" | "OPTIONS" | "TRACE"
            | "PATCH" => Ok(Self::Exact(upper)),
            _ => Err(format!("invalid enum tag: method {s:?}")),
        }
    }
}

impl fmt::Display for MethodMatcher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Any => f.write_str("*"),
            Self::Exact(method) => f.write_str(method),
        }
    }
}

impl Serialize for MethodMatcher {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for MethodMatcher {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        s.parse().map_err(de::Error::custom)
    }
}

/// Policy rule matching an HTTP method and path glob.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    pub method: MethodMatcher,
    pub path: String,
    pub action: Action,
}

/// Injects a static header sourced from an environment variable.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StaticHeaderAuth {
    pub header: String,
    #[serde(default)]
    pub prefix: String,
    pub secret_env: String,
}

/// Refreshes and caches an OAuth 2.0 bearer token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OAuth2RefreshAuth {
    pub token_url: String,
    pub client_id_env: String,
    pub client_secret_env: String,
    pub refresh_token_env: String,
    pub state_file: Option<String>,
}

/// Re-signs requests using AWS Signature Version 4.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AwsSigV4Auth {
    pub region: String,
    pub service: String,
    pub access_key_env: String,
    pub secret_key_env: String,
}

/// Tagged union over the supported credential injection schemes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum Auth {
    #[serde(rename = "static_header")]
    StaticHeader(StaticHeaderAuth),
    #[serde(rename = "oauth2_refresh")]
    OAuth2Refresh(OAuth2RefreshAuth),
    #[serde(rename = "aws_sigv4")]
    AwsSigV4(AwsSigV4Auth),
}

/// Sliding-window circuit breaker configuration (ported from `breaker.Config`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct BreakerConfig {
    pub window_sec: u32,
    pub max_duplicates: u32,
    pub max_requests: u32,
}

impl Default for BreakerConfig {
    fn default() -> Self {
        Self {
            window_sec: DEFAULT_BREAKER_WINDOW_SEC,
            max_duplicates: DEFAULT_BREAKER_MAX_DUPLICATES,
            max_requests: DEFAULT_BREAKER_MAX_REQUESTS,
        }
    }
}

/// Describes one proxied upstream API service.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Service {
    pub name: String,
    pub upstream: String,
    pub auth: Auth,
    #[serde(default)]
    pub rules: Vec<Rule>,
    pub breaker: Option<BreakerConfig>,
}

/// Slack webhook notification settings when approval workflow is enabled.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalConfig {
    pub slack_webhook_env: String,
    pub timeout_sec: u32,
}

/// Root configuration loaded for koop.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub listen_host: String,
    pub listen_port: u16,
    pub approval_timeout_sec: u32,
    pub slack_webhook_env: Option<String>,
    pub admin_token_env: Option<String>,
    pub slack_signing_secret_env: Option<String>,
    pub callback_base_url: Option<String>,
    pub audit_log: Option<String>,
    pub breaker: Option<BreakerConfig>,
    pub services: Vec<Service>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            listen_host: DEFAULT_LISTEN_HOST.to_string(),
            listen_port: DEFAULT_LISTEN_PORT,
            approval_timeout_sec: DEFAULT_APPROVAL_TIMEOUT_SEC,
            slack_webhook_env: None,
            admin_token_env: None,
            slack_signing_secret_env: None,
            callback_base_url: None,
            audit_log: None,
            breaker: None,
            services: Vec::new(),
        }
    }
}

impl Config {
    /// Returns Slack approval settings if `slack_webhook_env` is configured.
    pub fn approval_config(&self) -> Option<ApprovalConfig> {
        self.slack_webhook_env
            .as_ref()
            .map(|env| ApprovalConfig {
                slack_webhook_env: env.clone(),
                timeout_sec: self.approval_timeout_sec,
            })
    }

}

/// Errors returned when loading or parsing configuration.
#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("HOME environment variable missing")]
    MissingHomeEnv,
    #[error("config file exceeds maximum allowed size")]
    ConfigTooLarge,
    #[error("empty service name")]
    EmptyServiceName,
    #[error("reserved service name")]
    ReservedServiceName,
    #[error("duplicate service name")]
    DuplicateServiceName,
    #[error("invalid upstream uri")]
    InvalidUpstreamUri,
    #[error("invalid token uri")]
    InvalidTokenUri,
    #[error("invalid auth header")]
    InvalidAuthHeader,
    #[error("invalid callback base url")]
    InvalidCallbackBaseUrl,
    #[error("invalid breaker config")]
    InvalidBreakerConfig,
    #[error("empty config field: {0}")]
    EmptyField(&'static str),
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error("config file is not valid UTF-8: {0}")]
    Utf8(#[from] std::str::Utf8Error),
    #[error(transparent)]
    Parse(#[from] toml::de::Error),
}

/// Specifies where `koop.toml` is loaded from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigSource {
    DefaultHome,
    Path(PathBuf),
}

/// Loads `Config` from either `~/.koop/koop.toml` or an explicit path.
pub fn load(
    source: &ConfigSource,
) -> Result<Config, ConfigError> {
    match source {
        ConfigSource::DefaultHome => load_default_home(),
        ConfigSource::Path(path) => load_from_path(path),
    }
}

/// Loads `Config` from `$HOME/.koop/koop.toml`.
fn load_default_home() -> Result<Config, ConfigError> {

    let home =  env::var(HOME_ENV_VARIABLE)
        .ok()
        .filter(|h| !h.is_empty())
        .ok_or(ConfigError::MissingHomeEnv)?;

    let path = Path::new(&home)
        .join(DEFAULT_CONFIG_DIRECTORY)
        .join(DEFUALT_CONFIG_FILE);
    
    load_from_path(&path)
}

/// Reads and parses a `koop.toml` file from disk.
fn load_from_path(path: impl AsRef<Path>) -> Result<Config, ConfigError> {
    let file = File::open(path)?;
    let mut data = Vec::new();
    file.take((MAX_CONFIG_BYTES + 1) as u64)
        .read_to_end(&mut data)?;
    if data.len() > MAX_CONFIG_BYTES {
        return Err(ConfigError::ConfigTooLarge);
    }
    parse_bytes(&data)
}

/// Reports whether `raw` is an HTTP or HTTPS URI with a non-empty host.
pub fn validate_http_uri(raw: &str) -> bool {
    let Ok(url) = reqwest::Url::parse(raw) else {
        return false;
    };
    matches!(url.scheme(), "http" | "https") && url.host_str().is_some_and(|h| !h.is_empty())
}

fn validate_breaker_config(bc: &BreakerConfig) -> Result<(), ConfigError> {
    if bc.window_sec == 0 {
        return Err(ConfigError::InvalidBreakerConfig);
    }
    if bc.max_duplicates == 0 && bc.max_requests == 0 {
        return Err(ConfigError::InvalidBreakerConfig);
    }
    if bc.max_duplicates > MAX_RING_CAPACITY || bc.max_requests > MAX_RING_CAPACITY {
        return Err(ConfigError::InvalidBreakerConfig);
    }
    Ok(())
}

fn require_non_empty(value: &str, field: &'static str) -> Result<(), ConfigError> {
    if value.trim().is_empty() {
        return Err(ConfigError::EmptyField(field));
    }
    Ok(())
}

/// Checks static invariants across services, URIs, headers, and breakers.
pub fn validate(cfg: &Config) -> Result<(), ConfigError> {
    if let Some(callback_base_url) = &cfg.callback_base_url
        && !validate_http_uri(callback_base_url)
    {
        return Err(ConfigError::InvalidCallbackBaseUrl);
    }
    if let Some(breaker) = &cfg.breaker {
        validate_breaker_config(breaker)?;
    }

    let mut seen = HashSet::with_capacity(cfg.services.len());
    for svc in &cfg.services {
        if svc.name.is_empty() {
            return Err(ConfigError::EmptyServiceName);
        }
        if RESERVED_SERVICE_NAMES.contains(&svc.name.as_str()) {
            return Err(ConfigError::ReservedServiceName);
        }
        if !seen.insert(svc.name.as_str()) {
            return Err(ConfigError::DuplicateServiceName);
        }

        if !validate_http_uri(&svc.upstream) {
            return Err(ConfigError::InvalidUpstreamUri);
        }
        if let Some(breaker) = &svc.breaker {
            validate_breaker_config(breaker)?;
        }

        match &svc.auth {
            Auth::StaticHeader(sh) => {
                if sh.header.is_empty() || sh.header.contains([':', '\r', '\n']) {
                    return Err(ConfigError::InvalidAuthHeader);
                }
                require_non_empty(&sh.secret_env, "auth.secret_env")?;
            }
            Auth::OAuth2Refresh(oa) => {
                if !validate_http_uri(&oa.token_url) {
                    return Err(ConfigError::InvalidTokenUri);
                }
                require_non_empty(&oa.client_id_env, "auth.client_id_env")?;
                require_non_empty(&oa.client_secret_env, "auth.client_secret_env")?;
                require_non_empty(&oa.refresh_token_env, "auth.refresh_token_env")?;
            }
            Auth::AwsSigV4(aws) => {
                require_non_empty(&aws.region, "auth.region")?;
                require_non_empty(&aws.service, "auth.service")?;
                require_non_empty(&aws.access_key_env, "auth.access_key_env")?;
                require_non_empty(&aws.secret_key_env, "auth.secret_key_env")?;
            }
        }
    }

    Ok(())
}

/// Parses and validates a `koop.toml` byte slice.
pub fn parse_bytes(data: &[u8]) -> Result<Config, ConfigError> {
    let text = std::str::from_utf8(data)?;
    let cfg: Config = toml::from_str(text)?;
    validate(&cfg)?;
    Ok(cfg)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::{OsStr, OsString};
    use std::fs;
    use std::sync::Mutex;
    use std::time::{SystemTime, UNIX_EPOCH};

    static HOME_LOCK: Mutex<()> = Mutex::new(());

    struct HomeGuard(Option<OsString>);

    impl HomeGuard {
        fn set(value: &OsStr) -> Self {
            let prev = env::var_os("HOME");
            // SAFETY: callers hold `HOME_LOCK` for the lifetime of this guard.
            unsafe { env::set_var("HOME", value) };
            Self(prev)
        }

        fn remove() -> Self {
            let prev = env::var_os("HOME");
            // SAFETY: callers hold `HOME_LOCK` for the lifetime of this guard.
            unsafe { env::remove_var("HOME") };
            Self(prev)
        }
    }

    impl Drop for HomeGuard {
        fn drop(&mut self) {
            // SAFETY: callers hold `HOME_LOCK` for the lifetime of this guard.
            unsafe {
                match &self.0 {
                    Some(prev) => env::set_var("HOME", prev),
                    None => env::remove_var("HOME"),
                }
            }
        }
    }

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(label: &str) -> Self {
            let unique = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("clock")
                .as_nanos();
            let path = env::temp_dir().join(format!("koop-{label}-{}-{unique}", std::process::id()));
            fs::create_dir_all(&path).expect("create temp dir");
            Self(path)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn parses_toml_config_with_all_auth_variants_and_defaults() {
        let input = r#"
slack_webhook_env = "KOOP_SLACK_WEBHOOK"

[breaker]
window_sec = 0

[[services]]
name = "stripe"
upstream = "https://api.stripe.com"
auth = { type = "static_header", header = "Authorization", prefix = "Bearer ", secret_env = "REAL_STRIPE_KEY" }
rules = [
    { method = "get", path = "/v1/*", action = "allow" },
    { method = "*", path = "/v1/refunds", action = "approve" },
]

[[services]]
name = "hubspot"
upstream = "https://api.hubapi.com"
auth = { type = "oauth2_refresh", token_url = "https://api.hubapi.com/oauth/v1/token", client_id_env = "CID", client_secret_env = "CSEC", refresh_token_env = "RTOK", state_file = "~/.koop/hubspot.json" }

[[services]]
name = "aws_s3"
upstream = "https://s3.us-east-1.amazonaws.com"
auth = { type = "aws_sigv4", region = "us-east-1", service = "s3", access_key_env = "AK", secret_key_env = "SK" }
rules = [{ method = "DELETE", path = "/*", action = "deny" }]
"#;

        let cfg: Config = toml::from_str(input).expect("config should parse");
        assert_eq!(cfg.listen_host, "127.0.0.1");
        assert_eq!(cfg.listen_port, 8080);
        assert_eq!(cfg.approval_timeout_sec, 300);
        assert_eq!(
            cfg.approval_config(),
            Some(ApprovalConfig {
                slack_webhook_env: "KOOP_SLACK_WEBHOOK".to_string(),
                timeout_sec: 300,
            })
        );
        assert_eq!(
            cfg.breaker,
            Some(BreakerConfig {
                window_sec: 0,
                max_duplicates: 5,
                max_requests: 120,
            })
        );
        assert_eq!(cfg.services.len(), 3);
        assert_eq!(
            cfg.services[0].rules[0].method,
            MethodMatcher::Exact("GET".to_string())
        );
        assert_eq!(cfg.services[0].rules[1].method, MethodMatcher::Any);
        assert!(matches!(cfg.services[0].auth, Auth::StaticHeader(_)));
        assert!(matches!(cfg.services[1].auth, Auth::OAuth2Refresh(_)));
        assert!(matches!(cfg.services[2].auth, Auth::AwsSigV4(_)));
    }

    #[test]
    fn rejects_unknown_fields_and_bad_method() {
        let unknown = r#"extra_field = true"#;
        assert!(toml::from_str::<Config>(unknown).is_err());

        let unknown_auth_field = r#"
[[services]]
name = "s"
upstream = "https://example.com"
auth = { type = "static_header", header = "Authorization", secret_env = "K", bogus = 1 }
"#;
        assert!(toml::from_str::<Config>(unknown_auth_field).is_err());

        let bad_method = r#"
[[services]]
name = "s"
upstream = "https://example.com"
auth = { type = "static_header", header = "Authorization", secret_env = "K" }
rules = [{ method = "DELET", path = "/*", action = "deny" }]
"#;
        assert!(toml::from_str::<Config>(bad_method).is_err());
    }

    #[test]
    fn loads_default_home_and_explicit_path() {
        let home = TempDir::new("load-home");
        let koop_dir = home.0.join(".koop");
        fs::create_dir_all(&koop_dir).expect("create .koop dir");
        let cfg_path = koop_dir.join("koop.toml");
        fs::write(
            &cfg_path,
            r#"
[[services]]
name = "stripe"
upstream = "https://api.stripe.com"
auth = { type = "static_header", header = "Authorization", secret_env = "REAL_STRIPE_KEY" }
"#,
        )
        .expect("write koop.toml");

        let _lock = HOME_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _home = HomeGuard::set(home.0.as_os_str());
        let cfg = load(&ConfigSource::DefaultHome).expect("load default home");
        assert_eq!(cfg.services.len(), 1);
        assert_eq!(cfg.services[0].name, "stripe");

        let cfg_from_path = load(&ConfigSource::Path(cfg_path)).expect("load explicit path");
        assert_eq!(cfg_from_path, cfg);
    }

    #[test]
    fn rejects_missing_home_and_oversized_file() {
        {
            let _lock = HOME_LOCK.lock().unwrap_or_else(|e| e.into_inner());
            let _home = HomeGuard::set(OsStr::new(""));
            assert!(matches!(
                load(&ConfigSource::DefaultHome),
                Err(ConfigError::MissingHomeEnv)
            ));

            drop(_home);
            let _home = HomeGuard::remove();
            assert!(matches!(
                load_default_home(),
                Err(ConfigError::MissingHomeEnv)
            ));
        }

        let dir = TempDir::new("oversized");
        let path = dir.0.join("koop.toml");
        fs::write(&path, vec![b' '; MAX_CONFIG_BYTES + 1]).expect("write oversized file");
        assert!(matches!(
            load_from_path(&path),
            Err(ConfigError::ConfigTooLarge)
        ));
    }

    #[test]
    fn validates_config_invariants() {
        let cases: Vec<(&str, fn(&ConfigError) -> bool)> = vec![
            (
                r#"callback_base_url = "ftp://localhost:8080""#,
                |e| matches!(e, ConfigError::InvalidCallbackBaseUrl),
            ),
            (
                r#"
[breaker]
window_sec = 0
max_duplicates = 5
max_requests = 10
"#,
                |e| matches!(e, ConfigError::InvalidBreakerConfig),
            ),
            (
                r#"
[breaker]
window_sec = 60
max_duplicates = 0
max_requests = 0
"#,
                |e| matches!(e, ConfigError::InvalidBreakerConfig),
            ),
            (
                r#"
[breaker]
window_sec = 60
max_duplicates = 65537
max_requests = 10
"#,
                |e| matches!(e, ConfigError::InvalidBreakerConfig),
            ),
            (
                r#"
[[services]]
name = ""
upstream = "https://example.com"
auth = { type = "static_header", header = "Authorization", secret_env = "K" }
"#,
                |e| matches!(e, ConfigError::EmptyServiceName),
            ),
            (
                r#"
[[services]]
name = "_koop"
upstream = "https://example.com"
auth = { type = "static_header", header = "Authorization", secret_env = "K" }
"#,
                |e| matches!(e, ConfigError::ReservedServiceName),
            ),
            (
                r#"
[[services]]
name = "dup"
upstream = "https://a.example.com"
auth = { type = "static_header", header = "Authorization", secret_env = "K" }

[[services]]
name = "dup"
upstream = "https://b.example.com"
auth = { type = "static_header", header = "Authorization", secret_env = "K" }
"#,
                |e| matches!(e, ConfigError::DuplicateServiceName),
            ),
            (
                r#"
[[services]]
name = "s"
upstream = "ftp://example.com"
auth = { type = "static_header", header = "Authorization", secret_env = "K" }
"#,
                |e| matches!(e, ConfigError::InvalidUpstreamUri),
            ),
            (
                r#"
[[services]]
name = "s"
upstream = "https://example.com"
auth = { type = "static_header", header = "", secret_env = "K" }
"#,
                |e| matches!(e, ConfigError::InvalidAuthHeader),
            ),
            (
                r#"
[[services]]
name = "s"
upstream = "https://example.com"
auth = { type = "static_header", header = "Bad:Header", secret_env = "K" }
"#,
                |e| matches!(e, ConfigError::InvalidAuthHeader),
            ),
            (
                r#"
[[services]]
name = "s"
upstream = "https://example.com"
auth = { type = "oauth2_refresh", token_url = "ftp://example.com/token", client_id_env = "CID", client_secret_env = "CSEC", refresh_token_env = "RTOK" }
"#,
                |e| matches!(e, ConfigError::InvalidTokenUri),
            ),
            (
                r#"
[[services]]
name = "s"
upstream = "https://example.com"
auth = { type = "static_header", header = "Authorization", secret_env = "   " }
"#,
                |e| matches!(e, ConfigError::EmptyField("auth.secret_env")),
            ),
            (
                r#"
[[services]]
name = "s"
upstream = "https://example.com"
auth = { type = "oauth2_refresh", token_url = "https://example.com/token", client_id_env = "", client_secret_env = "CSEC", refresh_token_env = "RTOK" }
"#,
                |e| matches!(e, ConfigError::EmptyField("auth.client_id_env")),
            ),
            (
                r#"
[[services]]
name = "s"
upstream = "https://example.com"
auth = { type = "oauth2_refresh", token_url = "https://example.com/token", client_id_env = "CID", client_secret_env = "", refresh_token_env = "RTOK" }
"#,
                |e| matches!(e, ConfigError::EmptyField("auth.client_secret_env")),
            ),
            (
                r#"
[[services]]
name = "s"
upstream = "https://example.com"
auth = { type = "oauth2_refresh", token_url = "https://example.com/token", client_id_env = "CID", client_secret_env = "CSEC", refresh_token_env = " " }
"#,
                |e| matches!(e, ConfigError::EmptyField("auth.refresh_token_env")),
            ),
            (
                r#"
[[services]]
name = "s"
upstream = "https://example.com"
auth = { type = "aws_sigv4", region = "", service = "s3", access_key_env = "AK", secret_key_env = "SK" }
"#,
                |e| matches!(e, ConfigError::EmptyField("auth.region")),
            ),
            (
                r#"
[[services]]
name = "s"
upstream = "https://example.com"
auth = { type = "aws_sigv4", region = "us-east-1", service = " ", access_key_env = "AK", secret_key_env = "SK" }
"#,
                |e| matches!(e, ConfigError::EmptyField("auth.service")),
            ),
            (
                r#"
[[services]]
name = "s"
upstream = "https://example.com"
auth = { type = "aws_sigv4", region = "us-east-1", service = "s3", access_key_env = "", secret_key_env = "SK" }
"#,
                |e| matches!(e, ConfigError::EmptyField("auth.access_key_env")),
            ),
            (
                r#"
[[services]]
name = "s"
upstream = "https://example.com"
auth = { type = "aws_sigv4", region = "us-east-1", service = "s3", access_key_env = "AK", secret_key_env = "" }
"#,
                |e| matches!(e, ConfigError::EmptyField("auth.secret_key_env")),
            ),
        ];

        for (input, pred) in cases {
            let err = parse_bytes(input.as_bytes()).expect_err("expected validation error");
            assert!(pred(&err), "unexpected error {err:?} for input:\n{input}");
        }

        let valid = r#"
callback_base_url = "https://proxy.example.com"

[breaker]
window_sec = 30
max_duplicates = 3
max_requests = 50

[[services]]
name = "s"
upstream = "https://example.com"
auth = { type = "aws_sigv4", region = "us-east-1", service = "s3", access_key_env = "AK", secret_key_env = "SK" }
breaker = { window_sec = 60, max_duplicates = 2, max_requests = 10 }
"#;
        assert!(parse_bytes(valid.as_bytes()).is_ok());
    }
}
