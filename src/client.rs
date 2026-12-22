//! The client: login, the retry loop and the API calls.

use std::{
    collections::{HashSet, VecDeque},
    sync::{
        Arc, Mutex, MutexGuard, OnceLock,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant, SystemTime},
};

use futures_util::stream::{FuturesUnordered, StreamExt};
use reqwest::{
    StatusCode,
    header::{
        AUTHORIZATION, COOKIE, HeaderMap, HeaderValue, LOCATION, PROXY_AUTHORIZATION, RETRY_AFTER,
    },
};
use serde::{Serialize, de::DeserializeOwned};
use tokio::sync::{Mutex as AsyncMutex, Semaphore};
use tracing::{debug, warn};
use url::Url;

use crate::{
    Auth, Config, ConfigError, Entry, Error, FileInfo, Link, Listing, PartialWalk, Transfer,
    WalkEntry,
    admission::{Admission, Limits, Permit, WaitBudget, retry_after},
    cache::Cache,
    error::{NOT_FOUND_MARKER, clean_body, error_prefix},
    guard::Guard,
    limit::RequestClass,
    path,
    types::{
        Envelope, ListRequest, LoginData, LoginRequest, PathRequest, RemoveRequest, WireFileInfo,
        WireLink, WireListing,
    },
};

/// Total attempts for a retryable request, the first one included.
const MAX_ATTEMPTS: u32 = 3;
/// Pause after a business code 429, which carries no Retry-After.
const ENVELOPE_429_PAUSE: Duration = Duration::from_secs(60);
const MAX_RETRY_DELAY: Duration = Duration::from_secs(10);
/// Redirects followed below OpenList before giving up, as reqwest's default.
const MAX_REDIRECTS: usize = 10;

/// An OpenList client. Clones share one connection pool, one set of rate
/// limits and one set of caches, so create one per OpenList server.
#[derive(Clone)]
pub struct Client {
    inner: Arc<Inner>,
}

/// Cached listing paired with a lazily built sorted index for `Client::stat`
/// lookups on large directories.
struct CachedListing {
    listing: Arc<Listing>,
    stat_hits: AtomicUsize,
    /// Indices into `listing.entries` sorted by `(&entry.name, idx)`, so
    /// binary search always finds the first matching entry.
    index: OnceLock<Box<[u32]>>,
}

impl CachedListing {
    fn new(listing: Listing) -> Arc<Self> {
        Arc::new(Self {
            listing: Arc::new(listing),
            stat_hits: AtomicUsize::new(0),
            index: OnceLock::new(),
        })
    }

    fn find(&self, name: &str) -> Option<&Entry> {
        const INDEX_THRESHOLD: usize = 64;
        let entries = &self.listing.entries;
        if entries.len() < INDEX_THRESHOLD {
            return self.listing.find(name);
        }
        let Ok(len) = u32::try_from(entries.len()) else {
            return self.listing.find(name);
        };
        if let Some(index) = self.index.get() {
            return lookup_indexed(entries, index, name);
        }
        if self.stat_hits.fetch_add(1, Ordering::Relaxed) == 0 {
            return self.listing.find(name);
        }
        let index = self.index.get_or_init(|| {
            let mut order: Vec<u32> = (0..len).collect();
            order.sort_unstable_by(|&a, &b| {
                entries[a as usize]
                    .name
                    .cmp(&entries[b as usize].name)
                    .then_with(|| a.cmp(&b))
            });
            order.into_boxed_slice()
        });
        lookup_indexed(entries, index, name)
    }
}

fn lookup_indexed<'a>(entries: &'a [Entry], index: &[u32], name: &str) -> Option<&'a Entry> {
    let pos = index.partition_point(|&i| entries[i as usize].name.as_str() < name);
    let &idx = index.get(pos)?;
    let entry = &entries[idx as usize];
    (entry.name == name).then_some(entry)
}

struct Inner {
    config: Config,
    /// `config.url` with a trailing slash, so endpoints join below it.
    base: Url,
    api: reqwest::Client,
    transfer: reqwest::Client,
    /// Like `transfer`, but returns redirects, so `open_url` can admit each
    /// hop to OpenList and give its API slot back before the next one.
    first_hop: reqwest::Client,
    /// Refuses transfers to local IP literals that are not OpenList's.
    guard: Guard,
    admission: Arc<Admission>,
    transfers: Arc<Semaphore>,
    token: Mutex<TokenState>,
    /// Lets one task log in while the others wait for its token.
    login_lock: AsyncMutex<()>,
    listings: Arc<Cache<Arc<CachedListing>>>,
    links: Arc<Cache<Link>>,
}

#[derive(Default)]
struct TokenState {
    value: Option<String>,
    /// Bumped on every login, so a task holding a rejected token can tell
    /// whether someone already replaced it.
    generation: u64,
}

struct CallSpec<'a> {
    class: RequestClass,
    endpoint: &'static str,
    /// For error messages and logs.
    path: &'a str,
    timeout: Duration,
    retry: bool,
}

impl Client {
    /// # Errors
    /// Returns an error when a setting cannot work or the TLS backend fails
    /// to start.
    pub fn new(config: Config) -> Result<Self, ConfigError> {
        config.check()?;
        let mut base = config.url.clone();
        if !base.path().ends_with('/') {
            base.set_path(&format!("{}/", base.path()));
        }
        let build_error = |error: reqwest::Error| ConfigError(error.without_url().to_string());
        // API calls never follow redirects, so the token cannot leak to
        // another host, and never retry inside reqwest, so every attempt
        // passes through admission.
        let api = reqwest::Client::builder()
            .user_agent(&config.user_agent)
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .build()
            .map_err(build_error)?;
        // Transfers have no total timeout because a player reads at its own
        // pace. A stalled read still fails after `request_timeout`.
        let guard = Guard::new(&config.url, config.local_links);
        let transfer_client = |redirect| {
            let builder = reqwest::Client::builder()
                .user_agent(&config.user_agent)
                .redirect(redirect)
                .no_proxy()
                .connect_timeout(config.request_timeout)
                .read_timeout(config.request_timeout);
            match guard.resolver() {
                Some(resolver) => builder.dns_resolver(Arc::new(resolver)),
                None => builder,
            }
            .build()
            .map_err(build_error)
        };
        let hops = guard.clone();
        let transfer = transfer_client(reqwest::redirect::Policy::custom(move |attempt| {
            if attempt.previous().len() >= MAX_REDIRECTS {
                attempt.error("too many redirects")
            } else if hops.allows(attempt.url()) {
                attempt.follow()
            } else {
                attempt.error("a redirect points at a local address")
            }
        }))?;
        let first_hop = transfer_client(reqwest::redirect::Policy::none())?;
        Ok(Self {
            inner: Arc::new(Inner {
                admission: Arc::new(Admission::new(
                    config.max_api_requests,
                    config.list_concurrency,
                    config.link_rate,
                    config.mutate_rate,
                )),
                transfers: Arc::new(Semaphore::new(config.max_transfers)),
                listings: Cache::new(config.listing_cache_capacity, usize::MAX),
                links: Cache::new(config.link_cache_capacity, config.max_pending_links),
                token: Mutex::new(TokenState {
                    value: match &config.auth {
                        Auth::Token(token) => Some(token.clone()),
                        Auth::Password { .. } | Auth::Anonymous => None,
                    },
                    generation: 0,
                }),
                login_lock: AsyncMutex::new(()),
                base,
                api,
                transfer,
                first_hop,
                guard,
                config,
            }),
        })
    }

    pub fn config(&self) -> &Config {
        &self.inner.config
    }

    /// The current adaptive limits.
    pub fn limits(&self) -> Limits {
        self.inner.admission.limits()
    }

    /// Lists a directory, from memory when a listing younger than
    /// `listing_ttl` is cached. Concurrent calls for one directory share a
    /// single request.
    ///
    /// All pages are read. If any page fails, or the pages do not add up to
    /// the reported total, the whole call fails, so a caller never sees a
    /// partial directory.
    ///
    /// # Errors
    /// [`Error::NotFound`] when OpenList says the directory does not exist,
    /// and any other request failure.
    pub async fn list(&self, path: &str) -> Result<Arc<Listing>, Error> {
        let path = path::normalize_cow(path)?;
        self.list_normalized(&path).await
    }

    async fn list_cached_normalized(&self, path: &str) -> Result<Arc<CachedListing>, Error> {
        let inner = &self.inner;
        inner
            .listings
            .get_or_fetch(path, || {
                let inner = Arc::clone(inner);
                let key = path.to_owned();
                let ttl = inner.config.listing_ttl;
                async move {
                    let listing = inner.fetch_listing(&key, false).await?;
                    Ok((CachedListing::new(listing), ttl))
                }
            })
            .await
    }

    async fn list_normalized(&self, path: &str) -> Result<Arc<Listing>, Error> {
        let cached = self.list_cached_normalized(path).await?;
        Ok(match Arc::try_unwrap(cached) {
            Ok(owned) => owned.listing,
            Err(shared) => Arc::clone(&shared.listing),
        })
    }

    /// Makes OpenList list the directory from the provider again, and
    /// caches the result. The request is sent once, never retried, because
    /// each attempt costs a provider call.
    ///
    /// # Errors
    /// As [`Client::list`]. OpenList also refuses a refresh with code 403
    /// when the account lacks write permission there.
    pub async fn refresh(&self, path: &str) -> Result<Arc<Listing>, Error> {
        let path = path::normalize_cow(path)?;
        let inner = &self.inner;
        // Through the cache, so an invalidation while the refresh runs keeps
        // its result from being stored.
        let cached = inner
            .listings
            .fetch_fresh(&path, || {
                let inner = Arc::clone(inner);
                let key = path.as_ref().to_owned();
                let ttl = inner.config.listing_ttl;
                async move {
                    let listing = inner.fetch_listing(&key, true).await?;
                    Ok((CachedListing::new(listing), ttl))
                }
            })
            .await?;
        Ok(match Arc::try_unwrap(cached) {
            Ok(owned) => owned.listing,
            Err(shared) => Arc::clone(&shared.listing),
        })
    }

    /// Looks an object up in its parent's listing instead of calling
    /// `fs/get`, which asks the provider for a link.
    ///
    /// A miss in a listing older than `stat_recheck_age` is checked once against
    /// a fresh listing, so a file added since the listing was cached is
    /// still found, while a burst of misses costs at most one relist.
    ///
    /// # Errors
    /// [`Error::NotFound`] when neither the parent nor the name exists.
    pub async fn stat(&self, path: &str) -> Result<Entry, Error> {
        let path = path::normalize_cow(path)?;
        let Some((parent, name)) = path::split(&path) else {
            return Ok(Entry {
                name: String::new(),
                is_dir: true,
                size: 0,
                modified: None,
                sign: String::new(),
                hashes: Default::default(),
            });
        };
        let cached = self.list_cached_normalized(parent).await?;
        if let Some(entry) = cached.find(name) {
            return Ok(entry.clone());
        }
        if cached.listing.fetched_at.elapsed() >= self.inner.config.stat_recheck_age {
            // Only this listing is dropped, so a newer one or a fetch in
            // flight from another caller is kept and shared.
            self.inner
                .listings
                .remove_if(parent, |other| Arc::ptr_eq(&other.listing, &cached.listing));
            if let Some(entry) = self.list_cached_normalized(parent).await?.find(name) {
                return Ok(entry.clone());
            }
        }
        Err(Error::NotFound {
            path: path.into_owned(),
        })
    }

    /// Calls `fs/get`. Paced like [`Client::link`], because OpenList asks the
    /// provider for a download URL. Prefer [`Client::stat`] for metadata.
    ///
    /// # Errors
    /// [`Error::NotFound`] when the object does not exist, and any other
    /// request failure.
    pub async fn get(&self, path: &str) -> Result<FileInfo, Error> {
        let path = path::normalize_cow(path)?;
        let spec = self
            .inner
            .spec(RequestClass::Link, "api/fs/get", &path, true);
        let body = PathRequest {
            path: &path,
            password: "",
        };
        let wire: WireFileInfo = self.inner.call(&spec, &body).await?;
        Ok(FileInfo {
            entry: wire.entry.into_file_entry(&path)?,
            raw_url: wire.raw_url,
        })
    }

    /// Returns a direct link, from memory while it is younger than both
    /// `link_ttl` and the provider's own expiry. Concurrent calls for one
    /// file share a single request.
    ///
    /// `fs/link` needs an admin account. It ignores the account's base path,
    /// so the account's base path must be `/` for paths to agree with
    /// `fs/list`.
    ///
    /// # Errors
    /// [`Error::NotFound`] when the file does not exist, and any other
    /// request failure.
    pub async fn link(&self, path: &str) -> Result<Link, Error> {
        let path = path::normalize_cow(path)?;
        let inner = &self.inner;
        inner
            .links
            .get_or_fetch(&path, || {
                let inner = Arc::clone(inner);
                let key = path.as_ref().to_owned();
                async move {
                    let link = inner.fetch_link(&key).await?;
                    let mut ttl = inner.config.link_ttl;
                    if let Some(expires_at) = link.expires_at {
                        ttl = ttl.min(expires_at.saturating_duration_since(Instant::now()));
                    }
                    Ok((link, ttl))
                }
            })
            .await
    }

    /// Uploads one in-memory file synchronously, requesting no overwrite.
    /// Shares the mutation budget with removals. No retry, including on a
    /// lost response: reconcile against the provider before proceeding.
    ///
    /// # Errors
    /// Invalid destination, admission failure or a failed OpenList request.
    /// Success acknowledges the PUT, not the provider's final content.
    pub async fn put_bytes(&self, path: &str, data: bytes::Bytes) -> Result<(), Error> {
        let path = path::normalize_cow(path)?;
        let (dir, name) = path::split(&path).ok_or_else(|| Error::InvalidPath {
            path: path.as_ref().to_owned(),
        })?;
        let inner = &self.inner;
        let spec = inner.spec(RequestClass::Mutate, "api/fs/put", &path, false);
        let endpoint = inner.endpoint(&spec)?;
        let encoded =
            percent_encoding::utf8_percent_encode(&path, percent_encoding::NON_ALPHANUMERIC)
                .to_string();
        let mut budget = WaitBudget::new(inner.config.cooldown_budget);
        let _invalidate = InvalidateOnDrop {
            inner,
            dir,
            names: std::slice::from_ref(&name),
        };
        let mut logged_in_again = false;
        let mut throttled = false;
        loop {
            let (token, generation) = inner.token(&mut budget).await?;
            let request = inner
                .api
                .put(endpoint.clone())
                .header("Content-Type", "application/octet-stream")
                .header("File-Path", &encoded)
                .header("As-Task", "false")
                .header("Overwrite", "false")
                .body(data.clone());
            let error = match inner
                .exchange::<serde::de::IgnoredAny>(&spec, token.as_deref(), request, &mut budget)
                .await
            {
                Ok(_) => {
                    inner.admission.on_success(spec.class);
                    return Ok(());
                }
                Err(error) => error,
            };
            if !throttled && error.signals_throttle(spec.class) {
                throttled = true;
                inner.admission.on_throttle(spec.class);
                warn!(
                    path = spec.path,
                    endpoint = spec.endpoint,
                    limits = ?inner.admission.limits(),
                    "provider is throttling, slowing down"
                );
            }
            // A rejected token means OpenList never ran the PUT, so re-login
            // once under Auth::Password (or fail with Error::Login for fixed
            // token / guest), matching `remove()`.
            if error.is_auth_expired() && !logged_in_again {
                logged_in_again = true;
                inner.login_again(generation, &mut budget).await?;
                continue;
            }
            if !budget.covers(inner.admission.cooldown_left()) {
                return Err(Error::RateLimited);
            }
            return Err(error);
        }
    }

    /// Deletes `names` from the directory `dir` with one `fs/remove` call.
    ///
    /// The request is paced on its own budget (`mutate_rate`) and sent once,
    /// never retried, because a timeout leaves it unknown whether the
    /// provider deleted anything. Cached listings and links for `dir` and
    /// everything below the removed names are dropped whatever the outcome,
    /// since even a rejected request may have deleted some entries.
    ///
    /// # Errors
    /// [`Error::InvalidPath`] for a name that cannot be sent. Otherwise
    /// [`Error::Transport`] means the outcome is unknown, and an
    /// [`Error::Api`] or [`Error::Http`] rejection may still have had partial
    /// effects.
    pub async fn remove(&self, dir: &str, names: &[String]) -> Result<(), Error> {
        let dir = path::normalize_cow(dir)?;
        for name in names {
            path::validate_child(&dir, name)?;
        }
        if names.is_empty() {
            return Ok(());
        }
        let spec = self
            .inner
            .spec(RequestClass::Mutate, "api/fs/remove", &dir, false);
        let body = RemoveRequest { dir: &dir, names };
        // Runs on drop, so a caller that times out or cancels after the
        // request reached OpenList cannot leave deleted entries cached.
        let _invalidate = InvalidateOnDrop {
            inner: &self.inner,
            dir: &dir,
            names,
        };
        self.inner
            .call::<_, serde::de::IgnoredAny>(&spec, &body)
            .await
            .map(drop)
    }

    /// Forgets a cached link, for example after the provider rejected it.
    pub fn invalidate_link(&self, path: &str) {
        if let Ok(path) = path::normalize_cow(path) {
            self.inner.links.invalidate(&path);
        }
    }

    /// Forgets a cached listing, for example after a write.
    pub fn invalidate_listing(&self, path: &str) {
        if let Ok(path) = path::normalize_cow(path) {
            self.inner.listings.invalidate(&path);
        }
    }

    pub fn clear_caches(&self) {
        self.inner.listings.clear();
        self.inner.links.clear();
    }

    /// Lists everything below `root`, with up to `list_concurrency` listings
    /// in flight. Fails as a whole if any directory fails.
    ///
    /// # Errors
    /// As [`Client::list`], for the root and every directory below it.
    pub async fn walk(&self, root: &str) -> Result<Vec<WalkEntry>, Error> {
        let listing = self.list(root).await?;
        self.walk_from(listing).await
    }

    /// Like [`Client::walk`], starting from a root listing the caller already
    /// has, such as the one it just compared digests on.
    ///
    /// # Errors
    /// As [`Client::list`], for every directory below the root.
    pub async fn walk_from(&self, root: Arc<Listing>) -> Result<Vec<WalkEntry>, Error> {
        let walk = self
            .walk_until(root.path.clone(), Some(root), |_| {}, false)
            .await?;
        Ok(walk.entries)
    }

    /// Like [`Client::walk`], but a directory that cannot be listed goes into
    /// [`PartialWalk::failed`] and the walk goes on, so one bad directory
    /// does not hide the rest of the tree. A name that repeats in its
    /// directory goes into [`PartialWalk::ambiguous`] and is not walked.
    /// `on_listing` sees every listing as it arrives, for progress.
    ///
    /// # Errors
    /// [`Error::RateLimited`] and [`Error::Login`] end the walk, because
    /// every remaining listing would fail the same way. [`Error::InvalidPath`]
    /// for a `root` that cannot be sent.
    pub async fn walk_partial(
        &self,
        root: &str,
        on_listing: impl FnMut(&Listing),
    ) -> Result<PartialWalk, Error> {
        let root = path::normalize(root)?;
        self.walk_until(root, None, on_listing, true).await
    }

    /// Like [`Client::walk_partial`], starting from a root listing the
    /// caller already has, such as one from [`Client::refresh`].
    ///
    /// # Errors
    /// As [`Client::walk_partial`].
    pub async fn walk_partial_from(
        &self,
        root: Arc<Listing>,
        on_listing: impl FnMut(&Listing),
    ) -> Result<PartialWalk, Error> {
        self.walk_until(root.path.clone(), Some(root), on_listing, true)
            .await
    }

    /// Lists `root` and everything below it, with up to `list_concurrency`
    /// listings in flight. Without `partial`, any failure ends the walk and
    /// repeated names are walked like others.
    async fn walk_until(
        &self,
        root: String,
        seed: Option<Arc<Listing>>,
        mut on_listing: impl FnMut(&Listing),
        partial: bool,
    ) -> Result<PartialWalk, Error> {
        let mut queue = VecDeque::new();
        let mut walk = PartialWalk::default();
        // The queue is passed in because the loop below also drains it.
        let mut found =
            |queue: &mut VecDeque<String>, dir: String, listing: Result<Arc<Listing>, Error>| {
                let error = match listing {
                    Ok(listing) => {
                        on_listing(&listing);
                        match collect_into(listing, &mut walk, queue, partial) {
                            Ok(()) => return Ok(()),
                            Err(error) => error,
                        }
                    }
                    Err(error) => error,
                };
                if !partial || ends_walk(&error) {
                    return Err(error);
                }
                walk.failed.push((dir, error));
                Ok(())
            };
        match seed {
            Some(listing) => found(&mut queue, root, Ok(listing))?,
            None => queue.push_back(root),
        }
        let mut in_flight = FuturesUnordered::new();
        loop {
            while in_flight.len() < self.inner.config.list_concurrency {
                let Some(dir) = queue.pop_front() else {
                    break;
                };
                let client = self.clone();
                in_flight.push(async move {
                    let listing = client.list_normalized(&dir).await;
                    (dir, listing)
                });
            }
            let Some((dir, listing)) = in_flight.next().await else {
                break;
            };
            found(&mut queue, dir, listing)?;
        }
        drop(found);
        // Listings finish in any order.
        walk.entries.sort_unstable_by(|a, b| a.path.cmp(&b.path));
        walk.failed.sort_unstable_by(|a, b| a.0.cmp(&b.0));
        walk.ambiguous.sort_unstable();
        Ok(walk)
    }

    /// Opens a file for reading through its direct link, forwarding
    /// `headers` such as `Range` and `If-Range`.
    ///
    /// When the provider answers 401, 403 or 404 the link has probably
    /// expired: the link is fetched again and the file opened once more.
    /// Permanent rejections (blocked content or a missing object) fail at
    /// once without a second `fs/link`. Transfers are not paced. Only
    /// `max_transfers` limits them.
    ///
    /// # Errors
    /// [`Error::Http`] when the provider rejects the transfer permanently or
    /// on the second attempt, and any failure of [`Client::link`] or the
    /// connection.
    pub async fn open(&self, path: &str, headers: &HeaderMap) -> Result<Transfer, Error> {
        let path = path::normalize_cow(path)?;
        let link = self.link(&path).await?;
        let transfer = self.inner.fetch_file(&path, &link, headers).await?;
        if !link_rejected(transfer.status()) {
            return Ok(transfer);
        }
        let error = match transfer.error_for_status().await {
            Err(error) => error,
            Ok(_) => unreachable!("rejected status is never 2xx"),
        };
        // Another request may already have replaced the link.
        self.inner
            .links
            .remove_if(&path, |cached| cached.url == link.url);
        if error.is_blocked()
            || matches!(&error, Error::Http { body, .. } if body.contains(NOT_FOUND_MARKER))
        {
            return Err(error);
        }
        debug!(path = %path, "provider rejected a cached link, fetching a new one");
        let link = self.link(&path).await?;
        let transfer = self.inner.fetch_file(&path, &link, headers).await?;
        if link_rejected(transfer.status()) {
            self.inner
                .links
                .remove_if(&path, |cached| cached.url == link.url);
            return match transfer.error_for_status().await {
                Err(error) => Err(error),
                Ok(_) => unreachable!("rejected status is never 2xx"),
            };
        }
        Ok(transfer)
    }

    /// Opens a URL that did not come from [`Client::link`], such as the
    /// `raw_url` of [`Client::get`] or an OpenList `/d` link built from an
    /// entry's `sign`, forwarding `headers` such as `Range`. Unlike
    /// [`Client::open`] it needs no admin account.
    ///
    /// A URL below OpenList's base URL makes OpenList ask the provider for
    /// the file, so it waits for the link budget like [`Client::link`] and
    /// carries the token. Redirects are followed one hop at a time with the
    /// same rule, and the token is dropped once the chain leaves OpenList.
    /// Any other URL is a plain transfer, limited only by `max_transfers`.
    ///
    /// Nothing is retried. The caller reads the provider's status, including
    /// a 403 from an expired link.
    ///
    /// # Errors
    /// [`Error::Http`] when OpenList itself answers with an error status,
    /// [`Error::RateLimited`] when a pause outlasts the wait budget, also one
    /// the final response asks for, [`Error::InvalidPath`] for a URL that is
    /// not http(s), and connection failures.
    pub async fn open_url(&self, url: &Url, headers: &HeaderMap) -> Result<Transfer, Error> {
        self.inner.open_url(url, headers).await
    }
}

impl std::fmt::Debug for Client {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Client")
            .field("url", &self.inner.config.url.origin().ascii_serialization())
            .finish_non_exhaustive()
    }
}

fn too_large(path: &str, limit: usize) -> Error {
    Error::protocol(path, format!("response is larger than {limit} bytes"))
}

/// Drops the caches a mutation may have made stale.
struct InvalidateOnDrop<'a, S: AsRef<str>> {
    inner: &'a Inner,
    dir: &'a str,
    names: &'a [S],
}

impl<S: AsRef<str>> Drop for InvalidateOnDrop<'_, S> {
    fn drop(&mut self) {
        let dir_prefix = format!("{}/", self.dir.trim_end_matches('/'));
        self.inner
            .listings
            .invalidate_children(Some(self.dir), &dir_prefix, self.names);
        self.inner
            .links
            .invalidate_children(None, &dir_prefix, self.names);
    }
}

/// The absolute target of a redirect response, if it is one with a usable
/// `Location`.
fn redirect_target(response: &reqwest::Response) -> Option<Url> {
    // As reqwest: 304 and 300 carry a Location without asking to follow it.
    if !matches!(response.status().as_u16(), 301 | 302 | 303 | 307 | 308) {
        return None;
    }
    let location = response.headers().get(LOCATION)?.to_str().ok()?;
    let next = response.url().join(location).ok()?;
    matches!(next.scheme(), "http" | "https").then_some(next)
}

/// The start of a failed response's body, kept for logs and classification.
fn local_target(path: &str) -> Error {
    Error::protocol(path, "the link points at a local address")
}

fn link_rejected(status: StatusCode) -> bool {
    matches!(status.as_u16(), 401 | 403 | 404)
}

/// The failures after which a partial walk stops: every remaining listing
/// would fail the same way.
fn ends_walk(error: &Error) -> bool {
    matches!(error, Error::RateLimited | Error::Login { .. })
}

/// Appends a listing's entries into `walk` and queues subdirectories.
/// Nothing is mutated or queued if the listing path or any name is invalid.
///
/// With `skip_repeated`, a name that occurs more than once is recorded in
/// `walk.ambiguous` and not queued: OpenList resolves its path to only one
/// of the copies.
fn collect_into(
    listing: Arc<Listing>,
    walk: &mut PartialWalk,
    queue: &mut VecDeque<String>,
    skip_repeated: bool,
) -> Result<(), Error> {
    if listing.entries.is_empty() {
        return Ok(());
    }
    let dir = path::normalize_cow(&listing.path)?;
    for entry in &listing.entries {
        path::validate_child(&dir, &entry.name)?;
    }
    if skip_repeated {
        let mut seen = HashSet::with_capacity(listing.entries.len());
        let mut repeated: HashSet<&str> = HashSet::new();
        for entry in &listing.entries {
            if !seen.insert(entry.name.as_str()) {
                repeated.insert(entry.name.as_str());
            }
        }
        if !repeated.is_empty() {
            let prefix = dir.trim_end_matches('/');
            walk.ambiguous.reserve(repeated.len());
            for name in &repeated {
                walk.ambiguous
                    .push(path::join_normalized_prefix(prefix, name));
            }
            if repeated.len() * 2 < listing.entries.len() {
                walk.entries
                    .reserve(listing.entries.len() - repeated.len() * 2);
            }
            for entry in &listing.entries {
                if !repeated.contains(entry.name.as_str()) {
                    let path = path::join_normalized_prefix(prefix, &entry.name);
                    if entry.is_dir {
                        queue.push_back(path.clone());
                    }
                    walk.entries.push(WalkEntry {
                        path,
                        entry: entry.clone(),
                    });
                }
            }
            return Ok(());
        }
    }
    // Own the normalized dir so `listing` can be unwrapped and its entries
    // moved without cloning when no cache holds another reference.
    let dir = dir.into_owned();
    let prefix = dir.trim_end_matches('/');
    walk.entries.reserve(listing.entries.len());
    push_entries(listing, prefix, walk, queue, !skip_repeated);
    Ok(())
}

fn push_entries(
    listing: Arc<Listing>,
    prefix: &str,
    walk: &mut PartialWalk,
    queue: &mut VecDeque<String>,
    dedup_dirs: bool,
) {
    let mut queued_dirs = HashSet::new();
    match Arc::try_unwrap(listing) {
        Ok(owned) => {
            for entry in owned.entries {
                let path = path::join_normalized_prefix(prefix, &entry.name);
                if entry.is_dir && (!dedup_dirs || queued_dirs.insert(entry.name.clone())) {
                    queue.push_back(path.clone());
                }
                walk.entries.push(WalkEntry { path, entry });
            }
        }
        Err(shared) => {
            for entry in &shared.entries {
                let path = path::join_normalized_prefix(prefix, &entry.name);
                if entry.is_dir && (!dedup_dirs || queued_dirs.insert(entry.name.clone())) {
                    queue.push_back(path.clone());
                }
                walk.entries.push(WalkEntry {
                    path,
                    entry: entry.clone(),
                });
            }
        }
    }
}

impl Inner {
    fn spec<'a>(
        &self,
        class: RequestClass,
        endpoint: &'static str,
        path: &'a str,
        retry: bool,
    ) -> CallSpec<'a> {
        CallSpec {
            class,
            endpoint,
            path,
            timeout: self.config.request_timeout,
            retry,
        }
    }

    async fn fetch_listing(&self, path: &str, refresh: bool) -> Result<Listing, Error> {
        let per_page = self.config.per_page;
        let first = self.list_page(path, 1, refresh).await?;
        let total = first.total;
        let provider = first.provider;
        let first_content = first.content.unwrap_or_default();
        let mut entries = Vec::with_capacity(first_content.len());
        for wire in first_content {
            entries.push(wire.into_entry(path)?);
        }
        let mut page = 1;
        while per_page > 0 && (entries.len() as u64) < total {
            page += 1;
            // Only the first page refreshes, or every page would make
            // OpenList list the directory from the provider again.
            // Page 1 proved the directory exists, so "object not found" now
            // means it changed underneath the listing, not that it is gone.
            let next = match self.list_page(path, page, false).await {
                Ok(next) => next,
                Err(Error::NotFound { .. }) => {
                    return Err(Error::Incomplete {
                        path: path.to_owned(),
                        got: entries.len(),
                        total,
                    });
                }
                Err(error) => return Err(error),
            };
            let content = next.content.unwrap_or_default();
            if next.total != total || content.is_empty() {
                // The directory changed between pages.
                return Err(Error::Incomplete {
                    path: path.to_owned(),
                    got: entries.len(),
                    total,
                });
            }
            entries.reserve(content.len());
            for wire in content {
                entries.push(wire.into_entry(path)?);
            }
        }
        if entries.len() as u64 != total {
            return Err(Error::Incomplete {
                path: path.to_owned(),
                got: entries.len(),
                total,
            });
        }
        Ok(Listing {
            path: path.to_owned(),
            entries,
            provider,
            fetched_at: Instant::now(),
        })
    }

    async fn list_page(&self, path: &str, page: u32, refresh: bool) -> Result<WireListing, Error> {
        let mut spec = self.spec(RequestClass::List, "api/fs/list", path, !refresh);
        if refresh {
            spec.timeout = self.config.refresh_timeout;
        }
        let body = ListRequest {
            path,
            password: "",
            page,
            per_page: self.config.per_page,
            refresh,
        };
        self.call(&spec, &body).await
    }

    async fn fetch_link(&self, path: &str) -> Result<Link, Error> {
        let spec = self.spec(RequestClass::Link, "api/fs/link", path, true);
        let body = PathRequest { path, password: "" };
        let wire: WireLink = self.call(&spec, &body).await?;
        wire.into_link(path, Instant::now())
    }

    async fn fetch_file(
        &self,
        path: &str,
        link: &Link,
        headers: &HeaderMap,
    ) -> Result<Transfer, Error> {
        if !self.guard.allows(&link.url) {
            return Err(local_target(path));
        }
        let mut budget = WaitBudget::new(self.config.cooldown_budget);
        let permit = self.transfer_slot(&mut budget).await?;
        let mut merged = headers.clone();
        // The provider's headers win, because the link only works with them.
        for name in link.headers.keys() {
            merged.remove(name);
        }
        for (name, value) in &link.headers {
            merged.append(name, value.clone());
        }
        let response = self
            .transfer
            .get(link.url.clone())
            .headers(merged)
            .send()
            .await
            .map_err(|error| Error::transport(path, error))?;
        if let Some(delay) = self.requested_pause(&response) {
            self.admission.extend_transfer_cooldown(delay);
            if !budget.covers(delay.max(self.admission.transfer_cooldown_left())) {
                return Err(Error::RateLimited);
            }
        }
        Ok(Transfer::new(response, permit, path))
    }

    /// Opens a URL that did not come from `fs/link`. See [`Client::open_url`].
    async fn open_url(&self, url: &Url, headers: &HeaderMap) -> Result<Transfer, Error> {
        if !matches!(url.scheme(), "http" | "https") {
            return Err(Error::InvalidPath {
                path: url.path().to_owned(),
            });
        }
        let mut budget = WaitBudget::new(self.config.cooldown_budget);
        // The transfer slot comes first, so a request waiting for one does
        // not hold an API slot that listings need.
        let permit = self.transfer_slot(&mut budget).await?;
        let first_origin = url.origin();
        let mut url = url.clone();
        let mut token = None;
        // Redirects are followed here rather than by reqwest, so every hop
        // below OpenList goes through link admission and feedback and gives
        // its API slot back as soon as OpenList answers. The rules for
        // credentials match reqwest's: the token stops once the chain leaves
        // OpenList, and the caller's credentials once it leaves the host it
        // started on, even if a later hop returns.
        let mut authorized = true;
        let mut credentials = true;
        for _ in 0..=MAX_REDIRECTS {
            if !self.guard.allows(&url) {
                return Err(local_target(url.path()));
            }
            let openlist = self.is_openlist(&url);
            authorized &= openlist;
            credentials &= url.origin() == first_origin;
            let mut hop_headers = headers.clone();
            if !credentials {
                for name in [AUTHORIZATION, COOKIE, PROXY_AUTHORIZATION] {
                    hop_headers.remove(name);
                }
            }
            if authorized {
                let token = match &token {
                    Some(token) => token,
                    None => &*token.insert(self.token(&mut budget).await?.0),
                };
                if let Some(token) = token {
                    let value = HeaderValue::from_str(token).map_err(|_| {
                        Error::protocol(url.path(), "the token is not a valid header")
                    })?;
                    hop_headers.insert(AUTHORIZATION, value);
                }
            }
            let api_permit = if openlist {
                Some(self.admit_link_hop(&mut budget).await?)
            } else {
                None
            };
            let response = self
                .first_hop
                .get(url.clone())
                .headers(hop_headers)
                .send()
                .await
                .map_err(|error| Error::transport(url.path(), error))?;
            drop(api_permit);
            let pause_left = match (self.requested_pause(&response), openlist) {
                // The pause is stored capped, but a request beyond the budget
                // is judged on what the server asked for.
                (Some(delay), true) => {
                    self.admission.extend_cooldown(delay);
                    delay.max(self.admission.cooldown_left())
                }
                (Some(delay), false) => {
                    self.admission.extend_transfer_cooldown(delay);
                    delay.max(self.admission.transfer_cooldown_left())
                }
                (None, _) => Duration::ZERO,
            };
            // The caller would only learn about such a pause from its next
            // request, which may never come, as after a last retry.
            if !budget.covers(pause_left) {
                return Err(Error::RateLimited);
            }
            let mut response = response;
            if openlist {
                self.observe_openlist_answer(&url, &mut response).await?;
            }
            match redirect_target(&response) {
                Some(next) => url = next,
                None => return Ok(Transfer::new(response, permit, url.path())),
            }
        }
        Err(Error::protocol(url.path(), "too many redirects"))
    }

    /// Takes a link grant for a request to OpenList. Any active provider
    /// pause is waited out before taking the link grant, and a pause that
    /// begins while waiting for the grant releases the API slot and loops.
    async fn admit_link_hop(&self, budget: &mut WaitBudget) -> Result<Permit, Error> {
        loop {
            self.admission.wait_transfer_cooldown(budget).await?;
            let permit = self.admission.acquire(RequestClass::Link, budget).await?;
            if self.admission.transfer_cooldown_left().is_zero() {
                return Ok(permit);
            }
            drop(permit);
        }
    }

    /// Feeds an OpenList answer back into the link budget. An error status
    /// becomes [`Error::Http`] with the start of the body, which tells a
    /// missing or blocked file apart from throttling, as for `fs/link`.
    async fn observe_openlist_answer(
        &self,
        url: &Url,
        response: &mut reqwest::Response,
    ) -> Result<(), Error> {
        let status = response.status();
        if status.is_success() || status.is_redirection() {
            self.admission.on_success(RequestClass::Link);
            return Ok(());
        }
        let error = Error::Http {
            status: status.as_u16(),
            path: url.path().to_owned(),
            body: clean_body(&error_prefix(response).await),
        };
        if error.signals_throttle(RequestClass::Link) {
            self.admission.on_throttle(RequestClass::Link);
        }
        Err(error)
    }

    /// Whether `url` is below OpenList's base URL. The path matters too,
    /// because a reverse proxy may serve other applications on the same
    /// origin, and those must not receive the token.
    fn is_openlist(&self, url: &Url) -> bool {
        url.origin() == self.base.origin() && url.path().starts_with(self.base.path())
    }

    /// Waits for a transfer slot. Transfers honour both pauses without
    /// holding a semaphore permit while sleeping out a cooldown.
    async fn transfer_slot(
        &self,
        budget: &mut WaitBudget,
    ) -> Result<tokio::sync::OwnedSemaphorePermit, Error> {
        loop {
            self.admission.wait_transfer_cooldown(budget).await?;
            let Ok(permit) = Arc::clone(&self.transfers).acquire_owned().await else {
                unreachable!("the transfer semaphore is never closed");
            };
            if self.admission.cooldown_left().is_zero()
                && self.admission.transfer_cooldown_left().is_zero()
            {
                return Ok(permit);
            }
            drop(permit);
        }
    }

    /// How long a 429 or 503 response asks the client to pause.
    fn requested_pause(&self, response: &reqwest::Response) -> Option<Duration> {
        if !matches!(response.status().as_u16(), 429 | 503) {
            return None;
        }
        let header = response
            .headers()
            .get(RETRY_AFTER)
            .and_then(|v| v.to_str().ok());
        Some(retry_after(header, SystemTime::now()).unwrap_or(self.config.retry_delay))
    }

    fn token_state(&self) -> MutexGuard<'_, TokenState> {
        self.token.lock().expect("token mutex poisoned")
    }

    /// Sends one API call with retries, logging in first if needed and once
    /// more if OpenList rejects the token.
    async fn call<B: Serialize, T: DeserializeOwned>(
        &self,
        spec: &CallSpec<'_>,
        body: &B,
    ) -> Result<T, Error> {
        let mut budget = WaitBudget::new(self.config.cooldown_budget);
        let attempts = if spec.retry { MAX_ATTEMPTS } else { 1 };
        let mut attempt = 1;
        let mut logged_in_again = false;
        let mut throttled = false;
        loop {
            let (token, generation) = self.token(&mut budget).await?;
            let error = match self.send(spec, token.as_deref(), body, &mut budget).await {
                Ok(value) => {
                    self.admission.on_success(spec.class);
                    return Ok(value);
                }
                Err(error) => error,
            };
            // Once per call: a file that keeps failing with a bare 500 must
            // not cut the rate by half on every attempt.
            if !throttled && error.signals_throttle(spec.class) {
                throttled = true;
                self.admission.on_throttle(spec.class);
                warn!(path = spec.path, endpoint = spec.endpoint, limits = ?self.admission.limits(),
                    "provider is throttling, slowing down");
            }
            // A rejected token means OpenList never ran the request, so even
            // a request that is otherwise sent once can be sent again.
            if error.is_auth_expired() && !logged_in_again {
                logged_in_again = true;
                self.login_again(generation, &mut budget).await?;
                continue;
            }
            if !error.is_retryable() || attempt >= attempts {
                // A 429 or 503 on the last attempt may ask for a pause no
                // later request of this call would notice.
                if !budget.covers(self.admission.cooldown_left()) {
                    return Err(Error::RateLimited);
                }
                return Err(error);
            }
            debug!(path = spec.path, endpoint = spec.endpoint, attempt, %error, "retrying");
            tokio::time::sleep(self.retry_delay(attempt)).await;
            attempt += 1;
        }
    }

    /// The token to send and its generation. A guest sends none, and never
    /// logs in.
    async fn token(&self, budget: &mut WaitBudget) -> Result<(Option<String>, u64), Error> {
        if matches!(self.config.auth, Auth::Anonymous) {
            return Ok((None, 0));
        }
        let current = |state: &TokenState| {
            state
                .value
                .clone()
                .map(|token| (Some(token), state.generation))
        };
        if let Some(found) = current(&self.token_state()) {
            return Ok(found);
        }
        let _login = self.login_lock.lock().await;
        if let Some(found) = current(&self.token_state()) {
            return Ok(found);
        }
        let token = self.login(budget).await?;
        let mut state = self.token_state();
        state.value = Some(token.clone());
        state.generation += 1;
        Ok((Some(token), state.generation))
    }

    async fn login_again(&self, rejected: u64, budget: &mut WaitBudget) -> Result<(), Error> {
        let _login = self.login_lock.lock().await;
        if self.token_state().generation != rejected {
            return Ok(());
        }
        debug!("OpenList rejected the token, logging in again");
        let token = self.login(budget).await?;
        let mut state = self.token_state();
        state.value = Some(token);
        state.generation += 1;
        Ok(())
    }

    async fn login(&self, budget: &mut WaitBudget) -> Result<String, Error> {
        let (username, password) = match &self.config.auth {
            Auth::Password { username, password } => (username, password),
            Auth::Token(_) => {
                return Err(Error::Login {
                    code: 401,
                    message: "OpenList rejected the configured token".to_owned(),
                });
            }
            Auth::Anonymous => {
                return Err(Error::Login {
                    code: 401,
                    message: "OpenList refused the guest user".to_owned(),
                });
            }
        };
        let spec = self.spec(RequestClass::Control, "api/auth/login", "/", true);
        let body = LoginRequest { username, password };
        let mut attempt = 1;
        loop {
            match self.send::<_, LoginData>(&spec, None, &body, budget).await {
                Ok(data) => return Ok(data.token),
                Err(error) if error.is_retryable() && attempt < MAX_ATTEMPTS => {
                    tokio::time::sleep(self.retry_delay(attempt)).await;
                    attempt += 1;
                }
                Err(Error::Api { code, message, .. }) => {
                    return Err(Error::Login { code, message });
                }
                Err(error) => {
                    if !budget.covers(self.admission.cooldown_left()) {
                        return Err(Error::RateLimited);
                    }
                    return Err(error);
                }
            }
        }
    }

    /// One HTTP exchange through admission. Parses the envelope and turns a
    /// non-200 `code` into an error.
    async fn send<B: Serialize, T: DeserializeOwned>(
        &self,
        spec: &CallSpec<'_>,
        token: Option<&str>,
        body: &B,
        budget: &mut WaitBudget,
    ) -> Result<T, Error> {
        let request = self.api.post(self.endpoint(spec)?).json(body);
        self.exchange(spec, token, request, budget).await
    }

    fn endpoint(&self, spec: &CallSpec<'_>) -> Result<Url, Error> {
        self.base
            .join(spec.endpoint)
            .map_err(|_| Error::protocol(spec.path, "cannot build the endpoint URL"))
    }

    async fn exchange<T: DeserializeOwned>(
        &self,
        spec: &CallSpec<'_>,
        token: Option<&str>,
        request: reqwest::RequestBuilder,
        budget: &mut WaitBudget,
    ) -> Result<T, Error> {
        enum ResponseBody {
            Empty,
            Single(bytes::Bytes),
            Multi(Vec<u8>),
        }

        impl ResponseBody {
            fn as_slice(&self) -> &[u8] {
                match self {
                    Self::Empty => &[],
                    Self::Single(chunk) => chunk,
                    Self::Multi(bytes) => bytes,
                }
            }
        }

        let path = spec.path;
        let permit = self.admission.acquire(spec.class, budget).await?;
        let mut request = request.timeout(spec.timeout);
        if let Some(token) = token {
            request = request.header(AUTHORIZATION, token);
        }
        let mut response = request
            .send()
            .await
            .map_err(|error| Error::transport(path, error))?;
        let status = response.status();
        if let Some(delay) = self.requested_pause(&response) {
            self.admission.extend_cooldown(delay);
        }
        if !status.is_success() {
            return Err(Error::Http {
                status: status.as_u16(),
                path: path.to_owned(),
                body: clean_body(&error_prefix(&mut response).await),
            });
        }
        // A misbehaving server or proxy must not be able to exhaust memory
        // with one endless response.
        let limit = self.config.max_response_bytes;
        if response
            .content_length()
            .is_some_and(|length| length > limit as u64)
        {
            return Err(too_large(path, limit));
        }
        let body = match response
            .chunk()
            .await
            .map_err(|error| Error::transport(path, error))?
        {
            None => ResponseBody::Empty,
            Some(first) => {
                if first.len() > limit {
                    return Err(too_large(path, limit));
                }
                match response
                    .chunk()
                    .await
                    .map_err(|error| Error::transport(path, error))?
                {
                    None => ResponseBody::Single(first),
                    Some(second) => {
                        if second.len() > limit - first.len() {
                            return Err(too_large(path, limit));
                        }
                        let min_cap = first.len() + second.len();
                        let cap = response
                            .content_length()
                            .and_then(|len| usize::try_from(len).ok())
                            .map_or(min_cap, |len| len.clamp(min_cap, limit));
                        let mut bytes = Vec::with_capacity(cap);
                        bytes.extend_from_slice(&first);
                        bytes.extend_from_slice(&second);
                        while let Some(chunk) = response
                            .chunk()
                            .await
                            .map_err(|error| Error::transport(path, error))?
                        {
                            if chunk.len() > limit - bytes.len() {
                                return Err(too_large(path, limit));
                            }
                            bytes.extend_from_slice(&chunk);
                        }
                        ResponseBody::Multi(bytes)
                    }
                }
            }
        };
        drop(permit);
        let envelope: Envelope<T> = serde_json::from_slice(body.as_slice()).map_err(|error| {
            // The message can quote the body, so only its position is kept.
            Error::protocol(
                path,
                format!(
                    "bad JSON at line {} column {}",
                    error.line(),
                    error.column()
                ),
            )
        })?;
        if envelope.code == 429 {
            // OpenList answers a login lockout inside a 200 response and
            // gives no Retry-After. Further attempts only prolong the
            // lockout, so the whole client pauses as for an HTTP 429.
            self.admission.extend_cooldown(ENVELOPE_429_PAUSE);
            return Err(Error::RateLimited);
        }
        if envelope.code != 200 {
            if envelope.message.contains(NOT_FOUND_MARKER) {
                return Err(Error::NotFound {
                    path: path.to_owned(),
                });
            }
            return Err(Error::Api {
                code: envelope.code,
                path: path.to_owned(),
                message: clean_body(envelope.message.as_bytes()),
            });
        }
        match envelope.data {
            Some(data) => Ok(data),
            // `fs/remove` and other writes answer `data: null`, which only a
            // `T` such as `IgnoredAny` accepts.
            None => serde_json::from_value(serde_json::Value::Null)
                .map_err(|_| Error::protocol(path, "response has no data")),
        }
    }

    /// Exponential backoff with full jitter, so concurrent failures do not
    /// retry in lockstep.
    fn retry_delay(&self, attempt: u32) -> Duration {
        let ceiling = self
            .config
            .retry_delay
            .saturating_mul(1 << attempt.saturating_sub(1).min(16))
            .min(MAX_RETRY_DELAY);
        let entropy = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map(|d| u64::from(d.subsec_nanos()))
            .unwrap_or(0);
        let ceiling_micros = u64::try_from(ceiling.as_micros()).unwrap_or(u64::MAX);
        Duration::from_micros(entropy % ceiling_micros.saturating_add(1))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn collect_handles_many_repeated_names_in_linear_time() {
        // 115 allows repeated names, and a listing may hold 200 000 entries.
        let pairs = 50_000;
        let entries = (0..pairs)
            .flat_map(|i| {
                let entry = Entry {
                    name: format!("{i:06}.mp3"),
                    is_dir: false,
                    size: 1,
                    modified: None,
                    sign: String::new(),
                    hashes: Default::default(),
                };
                [entry.clone(), entry]
            })
            .collect();
        let listing = Arc::new(Listing {
            path: "/big".into(),
            entries,
            provider: "test".into(),
            fetched_at: Instant::now(),
        });
        let started = Instant::now();
        let mut walk = PartialWalk::default();
        collect_into(listing, &mut walk, &mut VecDeque::new(), true).unwrap();
        assert!(walk.entries.is_empty());
        assert_eq!(walk.ambiguous.len(), pairs);
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "{:?}",
            started.elapsed()
        );
    }

    #[test]
    fn cached_listing_builds_index_lazily_and_returns_first_duplicate() {
        let mut entries: Vec<Entry> = (0..100u64)
            .rev()
            .map(|i| Entry {
                name: format!("track-{i:03}.mp3"),
                is_dir: false,
                size: i,
                modified: None,
                sign: String::new(),
                hashes: Default::default(),
            })
            .collect();
        // Add a second copy of `track-042.mp3` with a different size after the
        // first one; both linear and indexed lookups must return the first.
        entries.push(Entry {
            name: "track-042.mp3".into(),
            is_dir: false,
            size: 9999,
            modified: None,
            sign: String::new(),
            hashes: Default::default(),
        });
        let cached = CachedListing::new(Listing {
            path: "/album".into(),
            entries,
            provider: "test".into(),
            fetched_at: Instant::now(),
        });
        // First lookup uses the linear scan without allocating the index.
        assert_eq!(cached.find("track-042.mp3").unwrap().size, 42);
        assert!(cached.index.get().is_none());
        // Second lookup builds the sorted index and preserves first-match semantics.
        assert_eq!(cached.find("track-042.mp3").unwrap().size, 42);
        assert!(cached.index.get().is_some());
        assert_eq!(cached.find("track-000.mp3").unwrap().size, 0);
        assert_eq!(cached.find("track-099.mp3").unwrap().size, 99);
        assert_eq!(cached.find("missing.mp3"), None);
    }
}
