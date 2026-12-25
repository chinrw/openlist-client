//! Client settings. Defaults suit OpenList in front of providers like 115.

use std::time::Duration;

use reqwest::header::HeaderValue;
use tokio::sync::Semaphore;
use url::Url;

const MIN_RATE: f64 = 0.001;

/// Settings for one [`crate::Client`].
#[derive(Clone)]
pub struct Config {
    pub url: Url,
    pub auth: Auth,
    pub user_agent: String,
    pub list_concurrency: usize, pub max_api_requests: usize, pub max_transfers: usize,
    pub link_rate: f64, pub mutate_rate: f64,
    pub per_page: u32, pub max_response_bytes: usize,
    pub request_timeout: Duration, pub refresh_timeout: Duration,
    pub cooldown_budget: Duration, pub retry_delay: Duration,
    pub listing_ttl: Duration, pub listing_cache_capacity: usize, pub stat_recheck_age: Duration,
    pub link_ttl: Duration, pub link_cache_capacity: usize, pub max_pending_links: usize,
    pub local_links: bool,
}

/// How the client authenticates to OpenList.
#[derive(Clone)]
#[non_exhaustive]
pub enum Auth {
    Password { username: String, password: String },
    Token(String),
    Anonymous,
}

impl std::fmt::Debug for Auth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Password { username, .. } => f.debug_struct("Password").field("username", username).field("password", &"<redacted>").finish(),
            Self::Token(_) => f.debug_tuple("Token").field(&"<redacted>").finish(),
            Self::Anonymous => f.write_str("Anonymous"),
        }
    }
}

impl Config {
    pub fn new(url: Url, username: impl Into<String>, password: impl Into<String>) -> Self {
        Self::with_auth(url, Auth::Password { username: username.into(), password: password.into() })
    }
    pub fn with_token(url: Url, token: impl Into<String>) -> Self { Self::with_auth(url, Auth::Token(token.into())) }
    pub fn anonymous(url: Url) -> Self { Self::with_auth(url, Auth::Anonymous) }

    fn with_auth(url: Url, auth: Auth) -> Self {
        Self {
            url, auth,
            user_agent: concat!("openlist-client/", env!("CARGO_PKG_VERSION")).to_owned(),
            list_concurrency: 4, max_api_requests: 8, max_transfers: 16,
            link_rate: 1.0, mutate_rate: 1.0,
            per_page: 0, max_response_bytes: 64 * 1024 * 1024,
            request_timeout: Duration::from_secs(30), refresh_timeout: Duration::from_secs(300),
            cooldown_budget: Duration::from_secs(120), retry_delay: Duration::from_millis(500),
            listing_ttl: Duration::from_secs(300), listing_cache_capacity: 4096, stat_recheck_age: Duration::from_secs(5),
            link_ttl: Duration::from_secs(600), link_cache_capacity: 1024, max_pending_links: 32,
            local_links: false,
        }
    }

    pub(crate) fn check(&self) -> Result<(), ConfigError> {
        let checks = [
            (!matches!(self.url.scheme(), "http" | "https"), "url must be http or https"),
            (self.url.cannot_be_a_base(), "url cannot be a base URL"),
            (!self.url.username().is_empty() || self.url.password().is_some(), "put credentials in username and password, not in the url"),
            (HeaderValue::from_str(&self.user_agent).is_err(), "user_agent is not a valid HTTP header value"),
            (matches!(&self.auth, Auth::Password { username, .. } if username.is_empty()), "username is empty"),
            (matches!(&self.auth, Auth::Token(t) if t.is_empty()), "token is empty"),
            (matches!(&self.auth, Auth::Token(t) if HeaderValue::from_str(t).is_err()), "token is not a valid HTTP header value"),
            (!(self.link_rate >= MIN_RATE && self.mutate_rate >= MIN_RATE), "link_rate and mutate_rate must be at least 0.001 per second"),
            (self.list_concurrency == 0 || self.max_api_requests == 0 || self.max_transfers == 0
                || self.listing_cache_capacity == 0 || self.link_cache_capacity == 0 || self.max_pending_links == 0, "limits and capacities must be at least 1"),
            (self.max_api_requests > Semaphore::MAX_PERMITS || self.max_transfers > Semaphore::MAX_PERMITS, "concurrency limits exceed maximum semaphore permits"),
        ];
        for (bad, msg) in checks { if bad { return Err(ConfigError(msg.to_owned())); } }
        Ok(())
    }
}

impl std::fmt::Debug for Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Config")
            .field("url", &crate::types::redact_url(self.url.as_str()).as_ref())
            .field("auth", &self.auth).field("user_agent", &self.user_agent)
            .field("list_concurrency", &self.list_concurrency).field("link_rate", &self.link_rate)
            .field("mutate_rate", &self.mutate_rate).field("max_api_requests", &self.max_api_requests)
            .field("max_transfers", &self.max_transfers).field("per_page", &self.per_page)
            .field("listing_ttl", &self.listing_ttl).field("link_ttl", &self.link_ttl)
            .finish_non_exhaustive()
    }
}

/// A setting that cannot work.
#[derive(Debug, Clone, thiserror::Error)]
#[error("invalid OpenList client config: {0}")]
pub struct ConfigError(pub(crate) String);
