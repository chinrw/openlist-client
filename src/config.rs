//! Client settings. Defaults suit OpenList in front of providers like 115.

use std::time::Duration;
use url::Url;

#[derive(Clone)]
pub struct Config {
    pub url: Url,
    pub auth: Auth,
    pub user_agent: String,
    pub list_concurrency: usize,
    pub link_rate: f64,
    pub mutate_rate: f64,
    pub max_api_requests: usize,
    pub max_transfers: usize,
    pub per_page: u32,
    pub max_response_bytes: usize,
    pub request_timeout: Duration,
    pub refresh_timeout: Duration,
    pub cooldown_budget: Duration,
    pub retry_delay: Duration,
    pub listing_ttl: Duration,
    pub listing_cache_capacity: usize,
    pub stat_recheck_age: Duration,
    pub link_ttl: Duration,
    pub link_cache_capacity: usize,
    pub max_pending_links: usize,
    pub local_links: bool,
}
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
            Self::Password { username: u, .. } => write!(f, "Password({u:?}, \"<redacted>\")"),
            Self::Token(_) => f.write_str("Token(\"<redacted>\")"),
            Self::Anonymous => f.write_str("Anonymous"),
        }
    }
}
impl Config {
    pub fn new(url: Url, u: impl Into<String>, p: impl Into<String>) -> Self {
        let (username, password) = (u.into(), p.into());
        Self::base(url, Auth::Password { username, password })
    }
    pub fn with_token(url: Url, token: impl Into<String>) -> Self {
        Self::base(url, Auth::Token(token.into()))
    }
    pub fn anonymous(url: Url) -> Self {
        Self::base(url, Auth::Anonymous)
    }
    fn base(url: Url, auth: Auth) -> Self {
        let s = Duration::from_secs;
        Self {
            url,
            auth,
            user_agent: concat!("openlist-client/", env!("CARGO_PKG_VERSION")).into(),
            list_concurrency: 4,
            link_rate: 1.0,
            mutate_rate: 1.0,
            max_api_requests: 8,
            max_transfers: 16,
            per_page: 0,
            max_response_bytes: 64 * 1024 * 1024,
            request_timeout: s(30),
            refresh_timeout: s(300),
            cooldown_budget: s(120),
            retry_delay: Duration::from_millis(500),
            listing_ttl: s(300),
            listing_cache_capacity: 4096,
            stat_recheck_age: s(5),
            link_ttl: s(600),
            link_cache_capacity: 1024,
            max_pending_links: 32,
            local_links: false,
        }
    }
    pub(crate) fn check(&self) -> Result<(), ConfigError> {
        let u = &self.url;
        let h = |s: &str| reqwest::header::HeaderValue::from_str(s).is_ok();
        let auth = match &self.auth {
            Auth::Password { username, .. } => !username.is_empty(),
            Auth::Token(t) => !t.is_empty() && h(t),
            Auth::Anonymous => true,
        };
        let ok = matches!(u.scheme(), "http" | "https")
            && !u.cannot_be_a_base()
            && u.username().is_empty()
            && u.password().is_none()
            && h(&self.user_agent)
            && auth
            && self.link_rate >= 0.001
            && self.mutate_rate >= 0.001
            && self.list_concurrency > 0
            && self.max_api_requests > 0
            && self.max_transfers > 0
            && self.listing_cache_capacity > 0
            && self.link_cache_capacity > 0
            && self.max_pending_links > 0
            && self.max_api_requests.max(self.max_transfers) <= tokio::sync::Semaphore::MAX_PERMITS;
        ok.then_some(())
            .ok_or_else(|| ConfigError("invalid client settings".into()))
    }
}
impl std::fmt::Debug for Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let u = crate::types::redact_url(self.url.as_str());
        write!(f, "Config({u:?}, {:?})", self.auth)
    }
}
#[derive(Debug, Clone, thiserror::Error)]
#[error("invalid OpenList client config: {0}")]
pub struct ConfigError(pub(crate) String);
