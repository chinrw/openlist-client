//! The OpenList client: authentication, retries, caching, walk, and API calls.

use std::{collections::{HashMap, HashSet, VecDeque, hash_map::Entry as MapEntry}, hash::{BuildHasherDefault, Hasher}, sync::{Arc, OnceLock, RwLock, atomic::{AtomicUsize, Ordering}}, time::{Duration, Instant, SystemTime}};
use bytes::Bytes;
use futures_util::stream::{FuturesUnordered, StreamExt};
use reqwest::header::{AUTHORIZATION, CONTENT_TYPE, HeaderMap, HeaderName, HeaderValue};
use serde::{Serialize, de::DeserializeOwned};
use tokio::sync::Mutex as AsyncMutex;
use tracing::{debug, warn};
use url::Url;
use crate::{Auth, Config, ConfigError, Entry, Error, FileInfo, Link, Listing, PartialWalk, Transfer, WalkEntry, admission::{Admission, Limits, RequestClass, WaitBudget}, cache::Cache, error::{NOT_FOUND_MARKER, clean_body, error_prefix}, path, transfer::{TransferEngine, local_target, requested_pause}, types::{Envelope, ListRequest, LoginData, LoginRequest, PathRequest, RemoveRequest, WireFileInfo, WireLink, WireListing}};

const MAX_ATTEMPTS: u32 = 3;
const ENVELOPE_429_PAUSE: Duration = Duration::from_secs(60);
const MAX_RETRY_DELAY: Duration = Duration::from_secs(10);
const EP_PATHS: [&str; 6] = ["api/fs/list", "api/fs/get", "api/fs/link", "api/fs/put", "api/fs/remove", "api/auth/login"];

#[derive(Clone, Copy)] enum Ep { List = 0, Get, Link, Put, Remove, Login }
#[derive(Default)] struct FxHasher(u64);
impl Hasher for FxHasher {
    #[inline] fn write(&mut self, mut b: &[u8]) {
        let step = |h: u64, w: u64| (h.rotate_left(5) ^ w).wrapping_mul(0x517c_c1b7_2722_0a95);
        while b.len() >= 8 { self.0 = step(self.0, u64::from_ne_bytes(b[..8].try_into().unwrap())); b = &b[8..]; }
        if b.len() >= 4 { self.0 = step(self.0, u64::from(u32::from_ne_bytes(b[..4].try_into().unwrap()))); b = &b[4..]; }
        for &x in b { self.0 = step(self.0, u64::from(x)); }
    }
    #[inline] fn finish(&self) -> u64 { self.0 }
}
type FxMap<K, V> = HashMap<K, V, BuildHasherDefault<FxHasher>>;
type FxSet<K> = HashSet<K, BuildHasherDefault<FxHasher>>;

/// An OpenList client. Clones share one connection pool, rate limits, and caches.
#[derive(Clone)] pub struct Client { inner: Arc<Inner> }

struct CachedListing { listing: Arc<Listing>, stat_hits: AtomicUsize, index: OnceLock<Box<[u32]>> }
impl CachedListing {
    fn new(listing: Listing) -> Arc<Self> { Arc::new(Self { listing: Arc::new(listing), stat_hits: AtomicUsize::new(0), index: OnceLock::new() }) }
    fn find(&self, name: &str) -> Option<&Entry> {
        let es = &self.listing.entries;
        if es.len() < 64 || es.len() >= u32::MAX as usize { return self.listing.find(name); }
        let table = match self.index.get() {
            Some(t) => t,
            None if self.stat_hits.fetch_add(1, Ordering::Relaxed) == 0 => return self.listing.find(name),
            None => {
                let Some(cap) = es.len().checked_mul(2).and_then(usize::checked_next_power_of_two) else { return self.listing.find(name); };
                self.index.get_or_init(|| {
                    let mut t = vec![u32::MAX; cap].into_boxed_slice();
                    for (i, e) in es.iter().enumerate() { let s = probe(es, &t, &e.name); if t[s] == u32::MAX { t[s] = i as u32; } }
                    t
                })
            }
        };
        let idx = table[probe(es, table, name)];
        (idx != u32::MAX).then(|| &es[idx as usize])
    }
}
#[inline]
fn probe(es: &[Entry], t: &[u32], name: &str) -> usize {
    let mut h = FxHasher(0); h.write(name.as_bytes());
    let (mask, mut s) = (t.len() - 1, ((h.0 ^ (h.0 >> 26)) as usize) & (t.len() - 1));
    while t[s] != u32::MAX && es[t[s] as usize].name != name { s = (s + 1) & mask; }
    s
}

enum TokenStore { Anonymous, Fixed(HeaderValue), Dynamic(RwLock<(Option<HeaderValue>, u64)>) }
struct CallSpec<'a> { class: RequestClass, ep: Ep, path: &'a str, timeout: Duration, retry: bool }
struct Inner {
    config: Config, endpoints: [Url; 6], api: reqwest::Client, transfers: TransferEngine,
    admission: Arc<Admission>, token: TokenStore, login_lock: AsyncMutex<()>,
    listings: Arc<Cache<Arc<CachedListing>>>, links: Arc<Cache<Arc<Link>>>,
}

impl Client {
    /// Builds a client after validating `config` and initializing the API TLS stack.
    pub fn new(config: Config) -> Result<Self, ConfigError> {
        config.check()?;
        let mut base = config.url.clone();
        if !base.path().ends_with('/') { base.set_path(&format!("{}/", base.path())); }
        let mut endpoints = std::array::from_fn(|_| base.clone());
        for (dst, ep) in endpoints.iter_mut().zip(EP_PATHS) { *dst = base.join(ep).map_err(|e| ConfigError(e.to_string()))?; }
        let api = reqwest::Client::builder().user_agent(&config.user_agent).redirect(reqwest::redirect::Policy::none())
            .no_proxy().build().map_err(|e| ConfigError(e.without_url().to_string()))?;
        let token = match &config.auth {
            Auth::Anonymous => TokenStore::Anonymous,
            Auth::Token(t) => TokenStore::Fixed(HeaderValue::from_str(t).expect("checked in Config::check")),
            Auth::Password { .. } => TokenStore::Dynamic(RwLock::new((None, 0))),
        };
        let admission = Arc::new(Admission::new(config.max_api_requests, config.list_concurrency, config.link_rate, config.mutate_rate));
        let (transfers, listings, links) = (TransferEngine::new(&config, base), Cache::new(config.listing_cache_capacity, usize::MAX), Cache::new(config.link_cache_capacity, config.max_pending_links));
        Ok(Self { inner: Arc::new(Inner { config, endpoints, api, transfers, admission, token, login_lock: AsyncMutex::new(()), listings, links }) })
    }

    pub fn config(&self) -> &Config { &self.inner.config }
    pub fn limits(&self) -> Limits { self.inner.admission.limits() }
    pub async fn list(&self, path: &str) -> Result<Arc<Listing>, Error> { Ok(unwrap_listing(self.list_cached(&path::normalize_cow(path)?, false).await?)) }
    pub async fn refresh(&self, path: &str) -> Result<Arc<Listing>, Error> { Ok(unwrap_listing(self.list_cached(&path::normalize_cow(path)?, true).await?)) }

    async fn list_cached(&self, path: &str, fresh: bool) -> Result<Arc<CachedListing>, Error> {
        if !fresh {
            if let Some(c) = self.inner.listings.get_cached(path) { return Ok(c); }
            self.inner.admission.check_cooldown_budget(&WaitBudget::new(self.inner.config.cooldown_budget))?;
        }
        let inner = &self.inner;
        let make = || { let (i, k, ttl) = (Arc::clone(inner), path.to_owned(), inner.config.listing_ttl); async move { Ok((CachedListing::new(i.fetch_listing(&k, fresh).await?), ttl)) } };
        if fresh { inner.listings.fetch_fresh(path, make).await } else { inner.listings.get_or_fetch(path, make).await }
    }

    pub async fn stat(&self, path: &str) -> Result<Entry, Error> {
        let path = path::normalize_cow(path)?;
        let Some((parent, name)) = path::split(&path) else {
            return Ok(Entry { name: String::new(), is_dir: true, size: 0, modified: None, sign: String::new(), hashes: Default::default() });
        };
        let (started, cached) = (Instant::now(), self.list_cached(parent, false).await?);
        if let Some(e) = cached.find(name) { return Ok(e.clone()); }
        if cached.listing.fetched_at < started && cached.listing.fetched_at.elapsed() >= self.inner.config.stat_recheck_age {
            self.inner.listings.remove_if(parent, |other| Arc::ptr_eq(&other.listing, &cached.listing));
            if let Some(e) = self.list_cached(parent, false).await?.find(name) { return Ok(e.clone()); }
        }
        Err(Error::NotFound { path: path.into_owned() })
    }

    pub async fn get(&self, path: &str) -> Result<FileInfo, Error> {
        let path = path::normalize_cow(path)?;
        let w: WireFileInfo = self.inner.call_post(&self.inner.spec(RequestClass::Link, Ep::Get, &path, true), &PathRequest { path: &path, password: "" }).await?;
        Ok(FileInfo { entry: w.entry.into_file_entry(&path)?, raw_url: w.raw_url })
    }

    pub async fn link(&self, path: &str) -> Result<Link, Error> {
        let arc = self.link_arc(&path::normalize_cow(path)?).await?;
        Ok(Arc::try_unwrap(arc).unwrap_or_else(|a| (*a).clone()))
    }

    async fn link_arc(&self, path: &str) -> Result<Arc<Link>, Error> {
        if let Some(link) = self.inner.links.get_cached(path) { return Ok(link); }
        self.inner.admission.check_cooldown_budget(&WaitBudget::new(self.inner.config.cooldown_budget))?;
        let inner = &self.inner;
        inner.links.get_or_fetch(path, || {
            let (i, k) = (Arc::clone(inner), path.to_owned());
            async move {
                let w: WireLink = i.call_post(&i.spec(RequestClass::Link, Ep::Link, &k, true), &PathRequest { path: &k, password: "" }).await?;
                let link = w.into_link(&k, Instant::now())?;
                let ttl = link.expires_at.map_or(i.config.link_ttl, |e| i.config.link_ttl.min(e.saturating_duration_since(Instant::now())));
                Ok((Arc::new(link), ttl))
            }
        }).await
    }

    pub async fn put_bytes(&self, path: &str, data: Bytes) -> Result<(), Error> {
        let path = path::normalize_cow(path)?;
        let (dir, name) = path::split(&path).ok_or_else(|| Error::InvalidPath { path: path.as_ref().to_owned() })?;
        let (inner, encoded) = (&self.inner, encode_file_path(&path));
        let _inv = InvalidateOnDrop { inner, dir, names: std::slice::from_ref(&name) };
        inner.call_request::<serde::de::IgnoredAny>(&inner.spec(RequestClass::Mutate, Ep::Put, &path, false), || {
            inner.api.put(inner.endpoints[Ep::Put as usize].clone())
                .header(CONTENT_TYPE, const { HeaderValue::from_static("application/octet-stream") })
                .header(const { HeaderName::from_static("file-path") }, encoded.clone())
                .header(const { HeaderName::from_static("as-task") }, const { HeaderValue::from_static("false") })
                .header(const { HeaderName::from_static("overwrite") }, const { HeaderValue::from_static("false") }).body(data.clone())
        }).await.map(drop)
    }

    pub async fn remove(&self, dir: &str, names: &[String]) -> Result<(), Error> {
        let dir = path::normalize_cow(dir)?;
        for name in names { path::validate_child(&dir, name)?; }
        if names.is_empty() { return Ok(()); }
        let _inv = InvalidateOnDrop { inner: &self.inner, dir: &dir, names };
        self.inner.call_post::<_, serde::de::IgnoredAny>(&self.inner.spec(RequestClass::Mutate, Ep::Remove, &dir, false), &RemoveRequest { dir: &dir, names }).await.map(drop)
    }

    pub fn invalidate_link(&self, path: &str) { if let Ok(p) = path::normalize_cow(path) { self.inner.links.invalidate(&p); } }
    pub fn invalidate_listing(&self, path: &str) { if let Ok(p) = path::normalize_cow(path) { self.inner.listings.invalidate(&p); } }
    pub fn clear_caches(&self) { self.inner.listings.clear(); self.inner.links.clear(); }

    pub async fn walk(&self, root: &str) -> Result<Vec<WalkEntry>, Error> { self.walk_from(self.list(root).await?).await }
    pub async fn walk_from(&self, root: Arc<Listing>) -> Result<Vec<WalkEntry>, Error> { Ok(self.walk_until(path::normalize(&root.path)?, Some(root), |_| {}, false).await?.entries) }
    pub async fn walk_partial(&self, root: &str, on_listing: impl FnMut(&Listing)) -> Result<PartialWalk, Error> { self.walk_until(path::normalize(root)?, None, on_listing, true).await }
    pub async fn walk_partial_from(&self, root: Arc<Listing>, on_listing: impl FnMut(&Listing)) -> Result<PartialWalk, Error> { self.walk_until(path::normalize(&root.path)?, Some(root), on_listing, true).await }

    async fn walk_until(&self, root: String, seed: Option<Arc<Listing>>, mut on_listing: impl FnMut(&Listing), partial: bool) -> Result<PartialWalk, Error> {
        let (mut queue, mut walk, mut in_flight) = (VecDeque::new(), PartialWalk::default(), FuturesUnordered::new());
        let mut found = |q: &mut VecDeque<String>, dir: String, res: Result<Arc<Listing>, Error>| {
            let err = match res { Ok(l) => { on_listing(&l); match collect_into(l, &mut walk, q, partial) { Ok(()) => return Ok(()), Err(e) => e } } Err(e) => e };
            if !partial || matches!(err, Error::RateLimited | Error::Login { .. }) { return Err(err); }
            walk.failed.push((dir, err)); Ok(())
        };
        match seed { Some(l) => found(&mut queue, root, Ok(l))?, None => queue.push_back(root) }
        loop {
            while in_flight.len() < self.inner.config.list_concurrency {
                let Some(dir) = queue.pop_front() else { break };
                if let Some(c) = self.inner.listings.get_cached(&dir) { found(&mut queue, dir, Ok(Arc::clone(&c.listing)))?; continue; }
                let client = self.clone();
                in_flight.push(async move { let r = client.list_cached(&dir, false).await.map(unwrap_listing); (dir, r) });
            }
            let Some((dir, res)) = in_flight.next().await else { break };
            found(&mut queue, dir, res)?;
        }
        drop(found);
        walk.entries.sort_unstable_by(|a, b| a.path.cmp(&b.path));
        walk.failed.sort_unstable_by(|a, b| a.0.cmp(&b.0));
        walk.ambiguous.sort_unstable();
        Ok(walk)
    }

    pub async fn open(&self, path: &str, headers: &HeaderMap) -> Result<Transfer, Error> {
        let path = path::normalize_cow(path)?;
        for attempt in 0..2 {
            let link = self.link_arc(&path).await?;
            let t = self.inner.fetch_file(&path, &link, headers).await?;
            if !matches!(t.status().as_u16(), 401 | 403 | 404) { return Ok(t); }
            let err = t.error_for_status().await.unwrap_err();
            self.inner.links.remove_if(&path, |c| Arc::ptr_eq(c, &link));
            if attempt == 1 || err.is_blocked() || matches!(&err, Error::Http { body, .. } if body.contains(NOT_FOUND_MARKER)) { return Err(err); }
            debug!(path = %path, "provider rejected a cached link, fetching a new one");
        }
        unreachable!()
    }

    pub async fn open_url(&self, url: &Url, headers: &HeaderMap) -> Result<Transfer, Error> {
        if !matches!(url.scheme(), "http" | "https") { return Err(Error::InvalidPath { path: url.path().to_owned() }); }
        if !self.inner.transfers.guard.allows(url) { return Err(local_target(url.path())); }
        let mut budget = WaitBudget::new(self.inner.config.cooldown_budget);
        let permit = self.inner.transfers.slot(&self.inner.admission, &mut budget).await?;
        let token = if self.inner.transfers.guard.is_openlist(url) { self.inner.token(&mut budget).await?.0 } else { None };
        self.inner.transfers.fetch(&self.inner.admission, &mut budget, permit, url, headers, None, token, self.inner.config.retry_delay).await
    }
}

impl std::fmt::Debug for Client {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { f.debug_struct("Client").field("url", &self.inner.config.url.origin().ascii_serialization()).finish_non_exhaustive() }
}

fn unwrap_listing(c: Arc<CachedListing>) -> Arc<Listing> { Arc::try_unwrap(c).map_or_else(|s| Arc::clone(&s.listing), |o| o.listing) }
fn too_large(path: &str, limit: usize) -> Error { Error::protocol(path, format!("response is larger than {limit} bytes")) }

fn encode_file_path(path: &str) -> HeaderValue {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = Vec::with_capacity(path.len() * 3);
    for &b in path.as_bytes() {
        if b.is_ascii_alphanumeric() { out.push(b); } else { out.extend_from_slice(&[b'%', HEX[(b >> 4) as usize], HEX[(b & 0x0f) as usize]]); }
    }
    HeaderValue::from_bytes(&out).expect("ascii percent-encoded")
}

struct InvalidateOnDrop<'a, S: AsRef<str>> { inner: &'a Inner, dir: &'a str, names: &'a [S] }
impl<S: AsRef<str>> Drop for InvalidateOnDrop<'_, S> {
    fn drop(&mut self) {
        let (mut stack, owned) = ([0u8; 256], if self.dir.len() >= 256 { format!("{}/", self.dir) } else { String::new() });
        let pfx = if self.dir == "/" { "/" } else if owned.is_empty() {
            let n = self.dir.len(); stack[..n].copy_from_slice(self.dir.as_bytes()); stack[n] = b'/';
            std::str::from_utf8(&stack[..=n]).expect("valid utf8")
        } else { &owned };
        self.inner.listings.invalidate_children(Some(self.dir), pfx, self.names);
        self.inner.links.invalidate_children(None, pfx, self.names);
    }
}

fn collect_into(listing: Arc<Listing>, walk: &mut PartialWalk, queue: &mut VecDeque<String>, skip_repeated: bool) -> Result<(), Error> {
    let dir = path::normalize_cow(&listing.path)?;
    if listing.entries.is_empty() { return Ok(()); }
    for entry in &listing.entries { path::validate_child(&dir, &entry.name)?; }
    let (dir, mut queued_dirs) = (dir.into_owned(), FxSet::<String>::default());
    let prefix = dir.trim_end_matches('/');
    let mut push = |e: Entry, dedup: bool| {
        let p = path::join_normalized_prefix(prefix, &e.name);
        if e.is_dir && (!dedup || queued_dirs.insert(e.name.clone())) { queue.push_back(p.clone()); }
        walk.entries.push(WalkEntry { path: p, entry: e });
    };
    if skip_repeated {
        let (mut seen, mut dups) = (FxMap::with_capacity_and_hasher(listing.entries.len(), Default::default()), 0usize);
        for e in &listing.entries {
            match seen.entry(e.name.as_str()) {
                MapEntry::Vacant(v) => { v.insert(false); }
                MapEntry::Occupied(mut o) => if !*o.get() { *o.get_mut() = true; dups += 1; }
            }
        }
        if dups > 0 {
            walk.ambiguous.reserve(dups);
            for (n, &dup) in &seen { if dup { walk.ambiguous.push(path::join_normalized_prefix(prefix, n)); } }
            for e in listing.entries.iter().filter(|e| !seen[e.name.as_str()]) { push(e.clone(), false); }
            return Ok(());
        }
    }
    match Arc::try_unwrap(listing) { Ok(o) => o.entries.into_iter().for_each(|e| push(e, !skip_repeated)), Err(s) => s.entries.iter().cloned().for_each(|e| push(e, !skip_repeated)) }
    Ok(())
}

impl Inner {
    fn spec<'a>(&self, class: RequestClass, ep: Ep, path: &'a str, retry: bool) -> CallSpec<'a> { CallSpec { class, ep, path, timeout: self.config.request_timeout, retry } }

    async fn fetch_listing(&self, path: &str, refresh: bool) -> Result<Listing, Error> {
        let (mut entries, mut page, mut expected, mut provider) = (Vec::new(), 1u32, None::<u64>, String::new());
        loop {
            let rf = refresh && page == 1;
            let mut spec = self.spec(RequestClass::List, Ep::List, path, !rf);
            if rf { spec.timeout = self.config.refresh_timeout; }
            let next = match self.call_post::<_, WireListing>(&spec, &ListRequest { path, password: "", page, per_page: self.config.per_page, refresh: rf }).await {
                Ok(n) => n,
                Err(Error::NotFound { .. }) if page > 1 => return Err(Error::Incomplete { path: path.to_owned(), got: entries.len(), total: expected.unwrap() }),
                Err(e) => return Err(e),
            };
            let content = next.content.unwrap_or_default();
            let total = *expected.get_or_insert_with(|| { provider = next.provider; next.total });
            if page > 1 && (next.total != total || content.is_empty()) { return Err(Error::Incomplete { path: path.to_owned(), got: entries.len(), total }); }
            entries.reserve(content.len());
            for w in content { entries.push(w.into_entry(path)?); }
            if self.config.per_page == 0 || (entries.len() as u64) >= total {
                return if entries.len() as u64 == total { Ok(Listing { path: path.to_owned(), entries, provider, fetched_at: Instant::now() }) }
                    else { Err(Error::Incomplete { path: path.to_owned(), got: entries.len(), total }) };
            }
            page += 1;
        }
    }

    async fn fetch_file(&self, path: &str, link: &Link, headers: &HeaderMap) -> Result<Transfer, Error> {
        if !self.transfers.guard.allows(&link.url) { return Err(local_target(path)); }
        let mut budget = WaitBudget::new(self.config.cooldown_budget);
        let permit = self.transfers.slot(&self.admission, &mut budget).await?;
        let mut merged = headers.clone();
        for name in link.headers.keys() { merged.remove(name); }
        for (name, value) in &link.headers { merged.append(name, value.clone()); }
        self.transfers.fetch(&self.admission, &mut budget, permit, &link.url, &merged, Some(path), None, self.config.retry_delay).await
    }

    async fn call_post<B: Serialize, T: DeserializeOwned>(&self, spec: &CallSpec<'_>, body: &B) -> Result<T, Error> {
        self.call_request(spec, || self.api.post(self.endpoints[spec.ep as usize].clone()).json(body)).await
    }

    async fn call_request<T: DeserializeOwned>(&self, spec: &CallSpec<'_>, make_req: impl Fn() -> reqwest::RequestBuilder) -> Result<T, Error> {
        let mut budget = WaitBudget::new(self.config.cooldown_budget);
        self.admission.check_cooldown_budget(&budget)?;
        let (attempts, mut attempt, mut relogged, mut throttled) = (if spec.retry { MAX_ATTEMPTS } else { 1 }, 1, false, false);
        loop {
            let (token, generation) = self.token(&mut budget).await?;
            let err = match self.exchange(spec, token.as_ref(), &make_req, &mut budget).await { Ok(v) => { self.admission.on_success(spec.class); return Ok(v); } Err(e) => e };
            if !throttled && err.signals_throttle(spec.class) {
                throttled = true; self.admission.on_throttle(spec.class);
                warn!(path = spec.path, endpoint = EP_PATHS[spec.ep as usize], limits = ?self.admission.limits(), "provider is throttling, slowing down");
            }
            if err.is_auth_expired() && !relogged {
                relogged = true;
                match &self.token {
                    TokenStore::Fixed(_) => return Err(Error::Login { code: 401, message: "OpenList rejected the configured token".into() }),
                    TokenStore::Anonymous => return Err(Error::Login { code: 401, message: "OpenList refused the guest user".into() }),
                    TokenStore::Dynamic(lock) => { self.ensure_token(lock, Some(generation), &mut budget).await?; continue; }
                }
            }
            self.admission.check_cooldown_budget(&budget)?;
            if !err.is_retryable() || attempt >= attempts { return Err(err); }
            debug!(path = spec.path, endpoint = EP_PATHS[spec.ep as usize], attempt, error = %err, "retrying");
            tokio::time::sleep(self.retry_delay(attempt)).await; attempt += 1;
        }
    }

    async fn token(&self, budget: &mut WaitBudget) -> Result<(Option<HeaderValue>, u64), Error> {
        match &self.token {
            TokenStore::Anonymous => Ok((None, 0)),
            TokenStore::Fixed(v) => Ok((Some(v.clone()), 0)),
            TokenStore::Dynamic(lock) => {
                if let (Some(v), g) = &*lock.read().expect("token") { return Ok((Some(v.clone()), *g)); }
                self.ensure_token(lock, None, budget).await.map(|(v, g)| (Some(v), g))
            }
        }
    }

    async fn ensure_token(&self, lock: &RwLock<(Option<HeaderValue>, u64)>, rejected: Option<u64>, budget: &mut WaitBudget) -> Result<(HeaderValue, u64), Error> {
        let _login = self.login_lock.lock().await;
        if let (Some(v), g) = &*lock.read().expect("token") && rejected.is_none_or(|r| *g != r) { return Ok((v.clone(), *g)); }
        if rejected.is_some() { debug!("OpenList rejected the token, logging in again"); }
        let Auth::Password { username, password } = &self.config.auth else { unreachable!() };
        let (spec, body, mut attempt) = (self.spec(RequestClass::Control, Ep::Login, "/", true), LoginRequest { username, password }, 1);
        let make = || self.api.post(self.endpoints[Ep::Login as usize].clone()).json(&body);
        let val = loop {
            match self.exchange::<LoginData>(&spec, None, &make, budget).await {
                Ok(data) => break HeaderValue::from_str(&data.token).map_err(|_| Error::protocol("/", "the token is not a valid header"))?,
                Err(err) => {
                    self.admission.check_cooldown_budget(budget)?;
                    if err.is_retryable() && attempt < MAX_ATTEMPTS { tokio::time::sleep(self.retry_delay(attempt)).await; attempt += 1; continue; }
                    return Err(match err { Error::Api { code, message, .. } => Error::Login { code, message }, Error::NotFound { .. } => Error::Login { code: 400, message: NOT_FOUND_MARKER.to_owned() }, other => other });
                }
            }
        };
        let mut s = lock.write().expect("token"); s.0 = Some(val.clone()); s.1 += 1; Ok((val, s.1))
    }

    async fn exchange<T: DeserializeOwned>(&self, spec: &CallSpec<'_>, token: Option<&HeaderValue>, make_req: &impl Fn() -> reqwest::RequestBuilder, budget: &mut WaitBudget) -> Result<T, Error> {
        let (path, permit) = (spec.path, self.admission.acquire(spec.class, budget).await?);
        let mut req = make_req().timeout(spec.timeout);
        if let Some(val) = token { req = req.header(AUTHORIZATION, val.clone()); }
        let mut resp = req.send().await.map_err(|e| Error::transport(path, e))?;
        let status = resp.status();
        if let Some(delay) = requested_pause(&resp, self.config.retry_delay) {
            self.admission.extend_cooldown(delay);
            if !budget.covers(delay.max(self.admission.cooldown_left())) { return Err(Error::RateLimited); }
        }
        if !status.is_success() { return Err(Error::Http { status: status.as_u16(), path: path.to_owned(), body: clean_body(&error_prefix(&mut resp).await) }); }
        let limit = self.config.max_response_bytes;
        if resp.content_length().is_some_and(|n| n > limit as u64) { return Err(too_large(path, limit)); }
        let (mut first, mut buf) = (None::<Bytes>, Vec::new());
        while let Some(chunk) = resp.chunk().await.map_err(|e| Error::transport(path, e))? {
            if chunk.len() > limit - first.as_ref().map_or(buf.len(), Bytes::len) { return Err(too_large(path, limit)); }
            if first.is_none() && buf.is_empty() { first = Some(chunk); continue; }
            if let Some(prev) = first.take() {
                buf.reserve(resp.content_length().and_then(|n| usize::try_from(n).ok()).map_or(prev.len() + chunk.len(), |n| n.clamp(prev.len() + chunk.len(), limit)));
                buf.extend_from_slice(&prev);
            }
            buf.extend_from_slice(&chunk);
        }
        drop(permit);
        let env: Envelope<T> = serde_json::from_slice(first.as_deref().unwrap_or(&buf)).map_err(|e| Error::protocol(path, format!("bad JSON at line {} column {}", e.line(), e.column())))?;
        if env.code == 429 { self.admission.extend_cooldown(ENVELOPE_429_PAUSE); return Err(Error::RateLimited); }
        if env.code != 200 {
            let message = clean_body(env.message.as_bytes());
            return Err(if message.contains(NOT_FOUND_MARKER) { Error::NotFound { path: path.to_owned() } } else { Error::Api { code: env.code, path: path.to_owned(), message } });
        }
        match env.data { Some(d) => Ok(d), None => serde_json::from_value(serde_json::Value::Null).map_err(|_| Error::protocol(path, "response has no data")) }
    }

    fn retry_delay(&self, attempt: u32) -> Duration {
        let ceiling = self.config.retry_delay.saturating_mul(1 << attempt.saturating_sub(1).min(16)).min(MAX_RETRY_DELAY);
        let entropy = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).map_or(0, |d| u64::from(d.subsec_nanos()));
        Duration::from_micros(entropy % u64::try_from(ceiling.as_micros()).unwrap_or(u64::MAX).saturating_add(1))
    }
}
