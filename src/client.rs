//! The OpenList client: authentication, retries, caching, walk, and API calls.
use crate::admission::{Admission, Limits, RequestClass, WaitBudget};
use crate::cache::Cache;
use crate::error::{NOT_FOUND_MARKER, clean_body, error_prefix};
use crate::transfer::{TransferEngine, local_target, requested_pause};
use crate::types::{
    Envelope, ListRequest, LoginData, LoginRequest, MkdirRequest, MoveRequest, PathRequest,
    RemoveRequest, RenameRequest, WireFileInfo, WireLink, WireListing, parse_move_outcome,
};
use crate::{
    Auth, Config, ConfigError, Entry, Error, FileInfo, Link, Listing, MoveOutcome, PartialWalk,
    Transfer, WalkEntry, path,
};
use bytes::Bytes;
use futures_util::stream::{FuturesUnordered, StreamExt};
use reqwest::header::{AUTHORIZATION, CONTENT_TYPE, HeaderMap, HeaderName, HeaderValue};
use serde::{Serialize, de::DeserializeOwned};
use std::collections::{HashMap, HashSet, VecDeque, hash_map::Entry as MapEntry};
use std::hash::{BuildHasherDefault, Hasher};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock, RwLock};
use std::time::{Duration, Instant, SystemTime};
use tokio::sync::Mutex as AsyncMutex;
use tracing::{debug, warn};
use url::Url;

const DEFAULT_UA: &str = concat!("openlist-client/", env!("CARGO_PKG_VERSION"));
const EPS: [&str; 9] = [
    "api/fs/list",
    "api/fs/get",
    "api/fs/link",
    "api/fs/put",
    "api/fs/remove",
    "api/auth/login",
    "api/fs/mkdir",
    "api/fs/move",
    "api/fs/rename",
];

#[derive(Default)]
struct Fx(u64);
impl Hasher for Fx {
    fn write(&mut self, b: &[u8]) {
        self.0 = b.iter().fold(self.0, |h, &x| {
            (h.rotate_left(5) ^ u64::from(x)).wrapping_mul(0x517c_c1b7_2722_0a95)
        });
    }
    fn finish(&self) -> u64 {
        self.0
    }
}
type DynTok = RwLock<(Option<HeaderValue>, u64)>;

/// An OpenList client. Clones share one connection pool, rate limits, and caches.
#[derive(Clone)]
pub struct Client {
    inner: Arc<Inner>,
}

struct CachedListing(Arc<Listing>, AtomicUsize, OnceLock<Box<[u32]>>);
impl CachedListing {
    fn find(&self, name: &str) -> Option<&Entry> {
        let es = &self.0.entries;
        if es.len() < 64 || es.len() >= u32::MAX as usize {
            return self.0.find(name);
        }
        let tbl = match self.2.get() {
            Some(t) => t,
            None if self.1.fetch_add(1, Ordering::Relaxed) == 0 => return self.0.find(name),
            None => {
                let Some(cap) = es
                    .len()
                    .checked_mul(2)
                    .and_then(usize::checked_next_power_of_two)
                else {
                    return self.0.find(name);
                };
                self.2.get_or_init(|| {
                    let mut t = vec![u32::MAX; cap].into_boxed_slice();
                    for (i, e) in es.iter().enumerate() {
                        let s = probe(es, &t, &e.name);
                        if t[s] == u32::MAX {
                            t[s] = i as u32;
                        }
                    }
                    t
                })
            }
        };
        let i = tbl[probe(es, tbl, name)];
        (i != u32::MAX).then(|| &es[i as usize])
    }
}
fn probe(es: &[Entry], t: &[u32], name: &str) -> usize {
    let mut h = Fx(0);
    h.write(name.as_bytes());
    let (m, mut s) = (t.len() - 1, ((h.0 ^ (h.0 >> 26)) as usize) & (t.len() - 1));
    while t[s] != u32::MAX && es[t[s] as usize].name != name {
        s = (s + 1) & m;
    }
    s
}

enum TokenStore {
    Anon,
    Fixed(HeaderValue),
    Dyn(DynTok),
}
struct Inner {
    cfg: Config,
    eps: [Url; 9],
    api: reqwest::Client,
    xfer: TransferEngine,
    adm: Arc<Admission>,
    tok: TokenStore,
    login_lk: AsyncMutex<()>,
    lists: Arc<Cache<Arc<CachedListing>>>,
    links: Arc<Cache<Arc<Link>>>,
}

impl Client {
    /// Builds a client after validating `config` and initializing the API TLS stack.
    pub fn new(cfg: Config) -> Result<Self, ConfigError> {
        static DEF_API: OnceLock<reqwest::Client> = OnceLock::new();
        cfg.check()?;
        let mut base = cfg.url.clone();
        if !base.path().ends_with('/') {
            base.set_path(&format!("{}/", base.path()));
        }
        let mut eps = std::array::from_fn(|_| base.clone());
        for (d, p) in eps.iter_mut().zip(EPS) {
            *d = base.join(p).map_err(|e| ConfigError(e.to_string()))?;
        }
        let def = cfg.user_agent == DEFAULT_UA;
        let api = match def.then(|| DEF_API.get()).flatten() {
            Some(c) => c.clone(),
            None => {
                let c = reqwest::Client::builder()
                    .user_agent(&cfg.user_agent)
                    .redirect(reqwest::redirect::Policy::none())
                    .no_proxy()
                    .build()
                    .map_err(|e| ConfigError(e.without_url().to_string()))?;
                if def {
                    let _ = DEF_API.set(c.clone());
                }
                c
            }
        };
        let tok = match &cfg.auth {
            Auth::Anonymous => TokenStore::Anon,
            Auth::Token(t) => TokenStore::Fixed(HeaderValue::from_str(t).expect("ok")),
            Auth::Password { .. } => TokenStore::Dyn(RwLock::new((None, 0))),
        };
        let adm = Arc::new(Admission::new(
            cfg.max_api_requests,
            cfg.list_concurrency,
            cfg.link_rate,
            cfg.mutate_rate,
        ));
        let (xfer, lists, links) = (
            TransferEngine::new(&cfg, base),
            Cache::new(cfg.listing_cache_capacity, usize::MAX),
            Cache::new(cfg.link_cache_capacity, cfg.max_pending_links),
        );
        Ok(Self {
            inner: Arc::new(Inner {
                cfg,
                eps,
                api,
                xfer,
                adm,
                tok,
                login_lk: AsyncMutex::new(()),
                lists,
                links,
            }),
        })
    }
    pub fn config(&self) -> &Config {
        &self.inner.cfg
    }
    pub fn limits(&self) -> Limits {
        self.inner.adm.limits()
    }
    pub async fn list(&self, p: &str) -> Result<Arc<Listing>, Error> {
        Ok(unwrap_l(
            self.list_cached(&path::normalize_cow(p)?, false).await?.0,
        ))
    }
    pub async fn refresh(&self, p: &str) -> Result<Arc<Listing>, Error> {
        Ok(unwrap_l(
            self.list_cached(&path::normalize_cow(p)?, true).await?.0,
        ))
    }
    async fn list_cached(&self, p: &str, fresh: bool) -> Result<(Arc<CachedListing>, bool), Error> {
        let i = &self.inner;
        if !fresh {
            if let Some(c) = i.lists.get_cached(p) {
                return Ok((c, true));
            }
            i.adm
                .check_cooldown_budget(&WaitBudget::new(i.cfg.cooldown_budget))?;
        }
        let mk = || {
            let (i, k, ttl) = (Arc::clone(i), p.to_owned(), i.cfg.listing_ttl);
            async move {
                Ok((
                    Arc::new(CachedListing(
                        Arc::new(i.fetch_listing(&k, fresh).await?),
                        AtomicUsize::new(0),
                        OnceLock::new(),
                    )),
                    ttl,
                ))
            }
        };
        Ok((
            if fresh {
                i.lists.fetch_fresh(p, mk).await?
            } else {
                i.lists.get_or_fetch(p, mk).await?
            },
            false,
        ))
    }
    pub async fn stat(&self, p: &str) -> Result<Entry, Error> {
        let p = path::normalize_cow(p)?;
        let Some((par, name)) = path::split(&p) else {
            return Ok(Entry {
                name: String::new(),
                is_dir: true,
                size: 0,
                modified: None,
                sign: String::new(),
                hashes: Default::default(),
            });
        };
        let (c, hit) = self.list_cached(par, false).await?;
        if let Some(e) = c.find(name) {
            return Ok(e.clone());
        }
        if hit && c.0.fetched_at.elapsed() >= self.inner.cfg.stat_recheck_age {
            self.inner.lists.remove_if(par, |o| Arc::ptr_eq(&o.0, &c.0));
            if let Some(e) = self.list_cached(par, false).await?.0.find(name) {
                return Ok(e.clone());
            }
        }
        Err(Error::NotFound {
            path: p.into_owned(),
        })
    }
    pub async fn get(&self, p: &str) -> Result<FileInfo, Error> {
        let p = path::normalize_cow(p)?;
        let w: WireFileInfo = self
            .inner
            .post(
                RequestClass::Link,
                1,
                &p,
                true,
                &PathRequest {
                    path: &p,
                    password: "",
                },
            )
            .await?;
        Ok(FileInfo {
            entry: w.entry.into_file_entry(&p)?,
            raw_url: w.raw_url,
        })
    }
    pub async fn link(&self, p: &str) -> Result<Link, Error> {
        let a = self.link_arc(&path::normalize_cow(p)?).await?;
        Ok(Arc::try_unwrap(a).unwrap_or_else(|x| (*x).clone()))
    }
    async fn link_arc(&self, p: &str) -> Result<Arc<Link>, Error> {
        let i = &self.inner;
        if let Some(l) = i.links.get_cached(p) {
            return Ok(l);
        }
        i.adm
            .check_cooldown_budget(&WaitBudget::new(i.cfg.cooldown_budget))?;
        i.links
            .get_or_fetch(p, || {
                let (i, k) = (Arc::clone(i), p.to_owned());
                async move {
                    let w: WireLink = i
                        .post(
                            RequestClass::Link,
                            2,
                            &k,
                            true,
                            &PathRequest {
                                path: &k,
                                password: "",
                            },
                        )
                        .await?;
                    let l = w.into_link(&k, Instant::now())?;
                    Ok((
                        Arc::new(l.clone()),
                        l.expires_at.map_or(i.cfg.link_ttl, |e| {
                            i.cfg
                                .link_ttl
                                .min(e.saturating_duration_since(Instant::now()))
                        }),
                    ))
                }
            })
            .await
    }
    pub async fn put_bytes(&self, p: &str, data: Bytes) -> Result<(), Error> {
        let p = path::normalize_cow(p)?;
        let (dir, name) = path::split(&p).ok_or_else(|| Error::InvalidPath {
            path: p.as_ref().into(),
        })?;
        let (i, enc) = (&self.inner, encode_path(&p));
        let _inv = InvalidateOnDrop(i, dir, std::slice::from_ref(&name));
        i.call::<serde::de::IgnoredAny>(RequestClass::Mutate, 3, &p, false, || {
            i.api
                .put(i.eps[3].clone())
                .header(
                    CONTENT_TYPE,
                    const { HeaderValue::from_static("application/octet-stream") },
                )
                .header(const { HeaderName::from_static("file-path") }, enc.clone())
                .header(
                    const { HeaderName::from_static("as-task") },
                    const { HeaderValue::from_static("false") },
                )
                .header(
                    const { HeaderName::from_static("overwrite") },
                    const { HeaderValue::from_static("false") },
                )
                .body(data.clone())
        })
        .await
        .map(drop)
    }
    pub async fn remove(&self, dir: &str, names: &[String]) -> Result<(), Error> {
        let d = path::normalize_cow(dir)?;
        for n in names {
            path::validate_child(&d, n)?;
        }
        if names.is_empty() {
            return Ok(());
        }
        let _inv = InvalidateOnDrop(&self.inner, &d, names);
        self.inner
            .post::<_, serde::de::IgnoredAny>(
                RequestClass::Mutate,
                4,
                &d,
                false,
                &RemoveRequest { dir: &d, names },
            )
            .await
            .map(drop)
    }
    /// Creates a directory at `path` with one `fs/mkdir` call.
    ///
    /// Shares the mutation budget (`mutate_rate`) with [`Client::remove`] and
    /// is never retried after sending (except once on an expired envelope-401
    /// token with password auth). Cached listings for `path` and all ancestor
    /// directories up to `"/"` are dropped on completion or cancellation.
    ///
    /// Business errors containing `object not found` remain [`Error::Api`]
    /// rather than becoming [`Error::NotFound`], because the missing component
    /// is ambiguous.
    pub async fn mkdir(&self, p: &str) -> Result<(), Error> {
        let p = path::normalize_cow(p)?;
        let (dir, name) = path::split(&p).ok_or_else(|| Error::InvalidPath {
            path: p.as_ref().into(),
        })?;
        let _inv_anc = InvalidateAncestors(&self.inner, dir);
        let _inv = InvalidateOnDrop(&self.inner, dir, std::slice::from_ref(&name));
        self.inner
            .post::<_, serde::de::IgnoredAny>(
                RequestClass::Mutate,
                6,
                &p,
                false,
                &MkdirRequest { path: &p },
            )
            .await
            .map(drop)
    }
    /// Moves `names` from `src_dir` into `dst_dir` with one `fs/move` call.
    ///
    /// Shares the mutation budget (`mutate_rate`) with [`Client::remove`] and
    /// is never retried after sending (except once on an expired envelope-401
    /// token with password auth). Returns [`MoveOutcome::Immediate`] when
    /// OpenList completes the move synchronously, or [`MoveOutcome::Queued`]
    /// when OpenList enqueues background tasks.
    ///
    /// Calling with an empty `names` slice or `src_dir == dst_dir` (after path
    /// normalization and entry-name validation) is a client-side no-op that
    /// sends no request and proves neither existence nor permissions.
    ///
    /// Business errors containing `object not found` remain [`Error::Api`]
    /// rather than becoming [`Error::NotFound`], because whether the source,
    /// destination, or an upstream lookup failed is ambiguous.
    pub async fn move_entries(
        &self,
        src_dir: &str,
        dst_dir: &str,
        names: &[String],
    ) -> Result<MoveOutcome, Error> {
        let (src, dst) = (path::normalize_cow(src_dir)?, path::normalize_cow(dst_dir)?);
        let mut seen = HashSet::<&str, BuildHasherDefault<Fx>>::with_capacity_and_hasher(
            names.len(),
            Default::default(),
        );
        for n in names {
            path::validate_child(&src, n)?;
            let target = path::join(&src, n)?;
            if !seen.insert(n.as_str()) {
                return Err(Error::InvalidPath { path: target });
            }
            if src != dst && is_self_or_descendant(&dst, &target) {
                return Err(Error::InvalidPath {
                    path: dst.into_owned(),
                });
            }
        }
        if names.is_empty() || src == dst {
            return Ok(MoveOutcome::Immediate);
        }
        let _inv_src = InvalidateOnDrop(&self.inner, &src, names);
        let _inv_dst = InvalidateOnDrop(&self.inner, &dst, names);
        let data: serde_json::Value = self
            .inner
            .post(
                RequestClass::Mutate,
                7,
                &src,
                false,
                &MoveRequest {
                    src_dir: &src,
                    dst_dir: &dst,
                    names,
                },
            )
            .await?;
        parse_move_outcome(&src, data)
    }
    /// Renames the entry at `path` to `name` within the same parent directory
    /// with one `fs/rename` call.
    ///
    /// Shares the mutation budget (`mutate_rate`) with [`Client::remove`] and
    /// is never retried after sending (except once on an expired envelope-401
    /// token with password auth). Calling with `name` equal to the existing
    /// basename is a client-side no-op that sends no request and proves neither
    /// existence nor permissions.
    ///
    /// Business errors containing `object not found` remain [`Error::Api`]
    /// rather than becoming [`Error::NotFound`].
    pub async fn rename(&self, p: &str, name: &str) -> Result<(), Error> {
        let p = path::normalize_cow(p)?;
        let (dir, old) = path::split(&p).ok_or_else(|| Error::InvalidPath {
            path: p.as_ref().into(),
        })?;
        path::validate_child(dir, name)?;
        if old == name {
            return Ok(());
        }
        let names = [old, name];
        let _inv = InvalidateOnDrop(&self.inner, dir, &names);
        self.inner
            .post::<_, serde::de::IgnoredAny>(
                RequestClass::Mutate,
                8,
                &p,
                false,
                &RenameRequest { path: &p, name },
            )
            .await
            .map(drop)
    }
    pub fn invalidate_link(&self, p: &str) {
        if let Ok(p) = path::normalize_cow(p) {
            self.inner.links.invalidate(&p);
        }
    }
    pub fn invalidate_listing(&self, p: &str) {
        if let Ok(p) = path::normalize_cow(p) {
            self.inner.lists.invalidate(&p);
        }
    }
    pub fn clear_caches(&self) {
        self.inner.lists.clear();
        self.inner.links.clear();
    }
    pub async fn walk(&self, root: &str) -> Result<Vec<WalkEntry>, Error> {
        self.walk_from(self.list(root).await?).await
    }
    pub async fn walk_from(&self, root: Arc<Listing>) -> Result<Vec<WalkEntry>, Error> {
        Ok(self
            .walk_core(
                path::normalize(&root.path)?,
                Some(root),
                None::<fn(&Listing)>,
                false,
            )
            .await?
            .entries)
    }
    pub async fn walk_partial(
        &self,
        root: &str,
        cb: impl FnMut(&Listing),
    ) -> Result<PartialWalk, Error> {
        self.walk_core(path::normalize(root)?, None, Some(cb), true)
            .await
    }
    pub async fn walk_partial_from(
        &self,
        root: Arc<Listing>,
        cb: impl FnMut(&Listing),
    ) -> Result<PartialWalk, Error> {
        self.walk_core(path::normalize(&root.path)?, Some(root), Some(cb), true)
            .await
    }
    async fn walk_core(
        &self,
        root: String,
        seed: Option<Arc<Listing>>,
        mut cb: Option<impl FnMut(&Listing)>,
        partial: bool,
    ) -> Result<PartialWalk, Error> {
        let (mut q, mut w, mut inf) = (
            VecDeque::new(),
            PartialWalk::default(),
            FuturesUnordered::new(),
        );
        let mut on = |q: &mut VecDeque<String>,
                      d: String,
                      r: Result<Arc<Listing>, Error>|
         -> Result<(), Error> {
            let e = match r {
                Ok(l) => {
                    if let Some(f) = &mut cb {
                        f(&l);
                    }
                    match collect(l, &mut w, q, partial) {
                        Ok(()) => return Ok(()),
                        Err(e) => e,
                    }
                }
                Err(e) => e,
            };
            if !partial || matches!(e, Error::RateLimited | Error::Login { .. }) {
                return Err(e);
            }
            w.failed.push((d, e));
            Ok(())
        };
        match seed {
            Some(l) => on(&mut q, root, Ok(l))?,
            None => q.push_back(root),
        }
        loop {
            while inf.len() < self.inner.cfg.list_concurrency {
                let Some(d) = q.pop_front() else { break };
                if let Some(c) = self.inner.lists.get_cached(&d) {
                    on(&mut q, d, Ok(Arc::clone(&c.0)))?;
                    continue;
                }
                let c = self.clone();
                inf.push(async move {
                    (
                        d.clone(),
                        c.list_cached(&d, false).await.map(|(x, _)| unwrap_l(x)),
                    )
                });
            }
            let Some((d, r)) = inf.next().await else {
                break;
            };
            on(&mut q, d, r)?;
        }
        drop(on);
        w.entries.sort_unstable_by(|a, b| a.path.cmp(&b.path));
        w.failed.sort_unstable_by(|a, b| a.0.cmp(&b.0));
        w.ambiguous.sort_unstable();
        Ok(w)
    }
    pub async fn open(&self, p: &str, hdrs: &HeaderMap) -> Result<Transfer, Error> {
        let p = path::normalize_cow(p)?;
        for att in 0..2 {
            let l = self.link_arc(&p).await?;
            let t = self
                .inner
                .open_one(&l.url, hdrs, Some((&p, &l.headers)))
                .await?;
            if !matches!(t.status().as_u16(), 401 | 403 | 404) {
                return Ok(t);
            }
            let e = t.error_for_status().await.unwrap_err();
            self.inner.links.remove_if(&p, |c| Arc::ptr_eq(c, &l));
            if att == 1
                || e.is_blocked()
                || matches!(&e, Error::Http { body, .. } if body.contains(NOT_FOUND_MARKER))
            {
                return Err(e);
            }
            debug!(path = %p, "provider rejected a cached link, fetching a new one");
        }
        unreachable!()
    }
    pub async fn open_url(&self, url: &Url, hdrs: &HeaderMap) -> Result<Transfer, Error> {
        if !matches!(url.scheme(), "http" | "https") {
            return Err(Error::InvalidPath {
                path: url.path().into(),
            });
        }
        self.inner.open_one(url, hdrs, None).await
    }
}
impl std::fmt::Debug for Client {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Client")
            .field("url", &self.inner.cfg.url.origin().ascii_serialization())
            .finish_non_exhaustive()
    }
}

fn unwrap_l(c: Arc<CachedListing>) -> Arc<Listing> {
    Arc::try_unwrap(c).map_or_else(|s| Arc::clone(&s.0), |o| o.0)
}
fn encode_path(p: &str) -> HeaderValue {
    let mut out = Vec::with_capacity(p.len() * 3);
    for &b in p.as_bytes() {
        if b.is_ascii_alphanumeric() {
            out.push(b);
        } else {
            out.extend_from_slice(&[
                b'%',
                b"0123456789ABCDEF"[(b >> 4) as usize],
                b"0123456789ABCDEF"[(b & 15) as usize],
            ]);
        }
    }
    HeaderValue::from_bytes(&out).expect("ascii")
}
fn collect(
    l: Arc<Listing>,
    w: &mut PartialWalk,
    q: &mut VecDeque<String>,
    skip: bool,
) -> Result<(), Error> {
    let dir = path::normalize_cow(&l.path)?;
    if l.entries.is_empty() {
        return Ok(());
    }
    for e in &l.entries {
        path::validate_child(&dir, &e.name)?;
    }
    let (dir, mut qd) = (
        dir.into_owned(),
        HashSet::<String, BuildHasherDefault<Fx>>::default(),
    );
    let pfx = dir.trim_end_matches('/');
    w.entries.reserve(l.entries.len());
    let mut push = |e: Entry, dd: bool| {
        let p = path::join_normalized_prefix(pfx, &e.name);
        if e.is_dir && (!dd || qd.insert(e.name.clone())) {
            q.push_back(p.clone());
        }
        w.entries.push(WalkEntry { path: p, entry: e });
    };
    if skip {
        let (mut seen, mut dups) = (
            HashMap::<&str, bool, BuildHasherDefault<Fx>>::with_capacity_and_hasher(
                l.entries.len(),
                Default::default(),
            ),
            0,
        );
        for e in &l.entries {
            match seen.entry(&e.name) {
                MapEntry::Vacant(v) => {
                    v.insert(false);
                }
                MapEntry::Occupied(mut o) if !*o.get() => {
                    *o.get_mut() = true;
                    dups += 1;
                }
                _ => {}
            }
        }
        if dups > 0 {
            w.ambiguous.reserve(dups);
            w.ambiguous.extend(
                seen.iter()
                    .filter(|x| *x.1)
                    .map(|(n, _)| path::join_normalized_prefix(pfx, n)),
            );
            for e in l.entries.iter().filter(|e| !seen[e.name.as_str()]) {
                push(e.clone(), false);
            }
            return Ok(());
        }
    }
    match Arc::try_unwrap(l) {
        Ok(o) => o.entries.into_iter().for_each(|e| push(e, !skip)),
        Err(s) => s.entries.iter().cloned().for_each(|e| push(e, !skip)),
    }
    Ok(())
}

struct InvalidateOnDrop<'a, S: AsRef<str>>(&'a Inner, &'a str, &'a [S]);
impl<S: AsRef<str>> Drop for InvalidateOnDrop<'_, S> {
    fn drop(&mut self) {
        let (mut buf, owned) = (
            [0u8; 256],
            (self.1.len() >= 256).then(|| format!("{}/", self.1)),
        );
        let pfx = owned.as_deref().unwrap_or_else(|| {
            if self.1 == "/" {
                "/"
            } else {
                let n = self.1.len();
                buf[..n].copy_from_slice(self.1.as_bytes());
                buf[n] = b'/';
                std::str::from_utf8(&buf[..=n]).expect("utf8")
            }
        });
        self.0.lists.invalidate_children(Some(self.1), pfx, self.2);
        self.0.links.invalidate_children(None, pfx, self.2);
    }
}
struct InvalidateAncestors<'a>(&'a Inner, &'a str);
impl Drop for InvalidateAncestors<'_> {
    fn drop(&mut self) {
        let mut cur = self.1;
        while let Some((par, _)) = path::split(cur) {
            self.0.lists.invalidate(par);
            cur = par;
        }
    }
}
fn is_self_or_descendant(candidate: &str, target: &str) -> bool {
    candidate == target
        || candidate
            .strip_prefix(target)
            .is_some_and(|rest| rest.starts_with('/'))
}

impl Inner {
    async fn open_one(
        &self,
        url: &Url,
        hdrs: &HeaderMap,
        link: Option<(&str, &HeaderMap)>,
    ) -> Result<Transfer, Error> {
        let ep = link.map_or_else(|| url.path(), |x| x.0);
        if !self.xfer.guard.allows(url) {
            return Err(local_target(ep));
        }
        let mut b = WaitBudget::new(self.cfg.cooldown_budget);
        let p = self.xfer.slot(&self.adm, &mut b).await?;
        let (merged, tok) = match link {
            Some((_, lh)) => {
                let mut m = hdrs.clone();
                for n in lh.keys() {
                    m.remove(n);
                }
                for (n, v) in lh {
                    m.append(n, v.clone());
                }
                (Some(m), None)
            }
            None => (
                None,
                if self.xfer.guard.is_openlist(url) {
                    self.token(&mut b).await?.0
                } else {
                    None
                },
            ),
        };
        self.xfer
            .fetch(
                &self.adm,
                &mut b,
                p,
                url,
                merged.as_ref().unwrap_or(hdrs),
                link.map(|x| x.0),
                tok,
                self.cfg.retry_delay,
            )
            .await
    }
    async fn fetch_listing(&self, p: &str, refresh: bool) -> Result<Listing, Error> {
        let (mut es, mut pg, mut exp, mut prov) = (Vec::new(), 1u32, None::<u64>, String::new());
        let inc = |g, t| Error::Incomplete {
            path: p.into(),
            got: g,
            total: t,
        };
        loop {
            let rf = refresh && pg == 1;
            let body = ListRequest {
                path: p,
                password: "",
                page: pg,
                per_page: self.cfg.per_page,
                refresh: rf,
            };
            let next: WireListing = match self.post(RequestClass::List, 0, p, !rf, &body).await {
                Ok(n) => n,
                Err(Error::NotFound { .. }) if pg > 1 => return Err(inc(es.len(), exp.unwrap())),
                Err(e) => return Err(e),
            };
            let content = next.content.unwrap_or_default();
            let total = *exp.get_or_insert_with(|| {
                prov = next.provider;
                next.total
            });
            if pg > 1 && (next.total != total || content.is_empty()) {
                return Err(inc(es.len(), total));
            }
            es.reserve(content.len());
            for w in content {
                es.push(w.into_entry(p)?);
            }
            if self.cfg.per_page == 0 || es.len() as u64 >= total {
                return if es.len() as u64 == total {
                    Ok(Listing {
                        path: p.into(),
                        entries: es,
                        provider: prov,
                        fetched_at: Instant::now(),
                    })
                } else {
                    Err(inc(es.len(), total))
                };
            }
            pg += 1;
        }
    }
    async fn post<B: Serialize, T: DeserializeOwned>(
        &self,
        c: RequestClass,
        ep: usize,
        p: &str,
        retry: bool,
        body: &B,
    ) -> Result<T, Error> {
        self.call(c, ep, p, retry, || {
            self.api.post(self.eps[ep].clone()).json(body)
        })
        .await
    }
    async fn call<T: DeserializeOwned>(
        &self,
        c: RequestClass,
        ep: usize,
        p: &str,
        retry: bool,
        mk: impl Fn() -> reqwest::RequestBuilder,
    ) -> Result<T, Error> {
        let mut b = WaitBudget::new(self.cfg.cooldown_budget);
        self.adm.check_cooldown_budget(&b)?;
        let (max, mut att, mut relog, mut th) = (if retry { 3 } else { 1 }, 1, false, false);
        let to = if ep == 0 && !retry {
            self.cfg.refresh_timeout
        } else {
            self.cfg.request_timeout
        };
        loop {
            let (tok, tg) = self.token(&mut b).await?;
            let e = match self
                .exchange(c, p, to, ep < 6, tok.as_ref(), &mk, &mut b)
                .await
            {
                Ok(v) => {
                    self.adm.on_success(c);
                    return Ok(v);
                }
                Err(e) => e,
            };
            if !th && e.signals_throttle(c) {
                th = true;
                self.adm.on_throttle(c);
                warn!(path = p, endpoint = EPS[ep], limits = ?self.adm.limits(), "provider is throttling, slowing down");
            }
            if e.is_auth_expired() && !relog {
                relog = true;
                match &self.tok {
                    TokenStore::Fixed(_) => {
                        return Err(Error::Login {
                            code: 401,
                            message: "OpenList rejected the configured token".into(),
                        });
                    }
                    TokenStore::Anon => {
                        return Err(Error::Login {
                            code: 401,
                            message: "OpenList refused the guest user".into(),
                        });
                    }
                    TokenStore::Dyn(lk) => {
                        self.ensure_token(lk, Some(tg), &mut b).await?;
                        continue;
                    }
                }
            }
            if !self.retry_ok(&e, att, max, &b)? {
                return Err(e);
            }
            debug!(path = p, endpoint = EPS[ep], attempt = att, error = %e, "retrying");
            self.sleep_retry(att).await;
            att += 1;
        }
    }
    fn retry_ok(&self, e: &Error, att: u32, max: u32, b: &WaitBudget) -> Result<bool, Error> {
        self.adm.check_cooldown_budget(b)?;
        Ok(e.is_retryable() && att < max)
    }
    async fn sleep_retry(&self, att: u32) {
        if !self.adm.cooldown_left().is_zero() {
            return;
        }
        let ceil = self
            .cfg
            .retry_delay
            .saturating_mul(1 << att.saturating_sub(1).min(16))
            .min(Duration::from_secs(10));
        let ent = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map_or(0, |d| u64::from(d.subsec_nanos()));
        tokio::time::sleep(Duration::from_micros(
            ent % u64::try_from(ceil.as_micros())
                .unwrap_or(u64::MAX)
                .saturating_add(1),
        ))
        .await;
    }
    async fn token(&self, b: &mut WaitBudget) -> Result<(Option<HeaderValue>, u64), Error> {
        match &self.tok {
            TokenStore::Anon => Ok((None, 0)),
            TokenStore::Fixed(v) => Ok((Some(v.clone()), 0)),
            TokenStore::Dyn(lk) => {
                if let (Some(v), g) = &*lk.read().expect("tok") {
                    return Ok((Some(v.clone()), *g));
                }
                self.ensure_token(lk, None, b)
                    .await
                    .map(|(v, g)| (Some(v), g))
            }
        }
    }
    async fn ensure_token(
        &self,
        lk: &DynTok,
        rej: Option<u64>,
        b: &mut WaitBudget,
    ) -> Result<(HeaderValue, u64), Error> {
        let _g = self.login_lk.lock().await;
        if let (Some(v), g) = &*lk.read().expect("tok")
            && rej.is_none_or(|r| *g != r)
        {
            return Ok((v.clone(), *g));
        }
        if rej.is_some() {
            debug!("OpenList rejected the token, logging in again");
        }
        let Auth::Password { username, password } = &self.cfg.auth else {
            unreachable!()
        };
        let (body, mut att) = (LoginRequest { username, password }, 1);
        let mk = || self.api.post(self.eps[5].clone()).json(&body);
        let val = loop {
            match self
                .exchange::<LoginData>(
                    RequestClass::Control,
                    "/",
                    self.cfg.request_timeout,
                    true,
                    None,
                    &mk,
                    b,
                )
                .await
            {
                Ok(d) => {
                    break HeaderValue::from_str(&d.token)
                        .map_err(|_| Error::protocol("/", "the token is not a valid header"))?;
                }
                Err(e) if self.retry_ok(&e, att, 3, b)? => {
                    self.sleep_retry(att).await;
                    att += 1;
                }
                Err(Error::Api { code, message, .. }) => {
                    return Err(Error::Login { code, message });
                }
                Err(Error::NotFound { .. }) => {
                    return Err(Error::Login {
                        code: 400,
                        message: NOT_FOUND_MARKER.into(),
                    });
                }
                Err(e) => return Err(e),
            }
        };
        let mut s = lk.write().expect("tok");
        (s.0, s.1) = (Some(val.clone()), s.1 + 1);
        Ok((val, s.1))
    }
    #[allow(clippy::too_many_arguments)]
    async fn exchange<T: DeserializeOwned>(
        &self,
        c: RequestClass,
        p: &str,
        to: Duration,
        map_not_found: bool,
        tok: Option<&HeaderValue>,
        mk: &impl Fn() -> reqwest::RequestBuilder,
        b: &mut WaitBudget,
    ) -> Result<T, Error> {
        let permit = self.adm.acquire(c, b).await?;
        let mut req = mk().timeout(to);
        if let Some(v) = tok {
            req = req.header(AUTHORIZATION, v.clone());
        }
        let mut resp = req.send().await.map_err(|e| Error::transport(p, e))?;
        let st = resp.status();
        if let Some(d) = requested_pause(&resp, self.cfg.retry_delay) {
            self.adm.extend_cooldown(d);
            if !b.covers(d.max(self.adm.cooldown_left())) {
                return Err(Error::RateLimited);
            }
        }
        if !st.is_success() {
            return Err(Error::Http {
                status: st.as_u16(),
                path: p.into(),
                body: clean_body(&error_prefix(&mut resp).await),
            });
        }
        let (lim, mut first, mut buf) = (self.cfg.max_response_bytes, None::<Bytes>, Vec::new());
        let big = || Error::protocol(p, format!("response is larger than {lim} bytes"));
        if resp.content_length().is_some_and(|n| n > lim as u64) {
            return Err(big());
        }
        while let Some(ch) = resp.chunk().await.map_err(|e| Error::transport(p, e))? {
            if ch.len() > lim - first.as_ref().map_or(buf.len(), Bytes::len) {
                return Err(big());
            }
            if first.is_none() && buf.is_empty() {
                first = Some(ch);
                continue;
            }
            if let Some(x) = first.take() {
                buf.reserve(
                    resp.content_length()
                        .and_then(|n| usize::try_from(n).ok())
                        .map_or(x.len() + ch.len(), |n| n.clamp(x.len() + ch.len(), lim)),
                );
                buf.extend_from_slice(&x);
            }
            buf.extend_from_slice(&ch);
        }
        drop(permit);
        let env: Envelope<T> =
            serde_json::from_slice(first.as_deref().unwrap_or(&buf)).map_err(|e| {
                Error::protocol(
                    p,
                    format!("bad JSON at line {} column {}", e.line(), e.column()),
                )
            })?;
        if env.code == 429 {
            self.adm.extend_cooldown(Duration::from_secs(60));
            return Err(Error::RateLimited);
        }
        if env.code != 200 {
            let m = clean_body(env.message.as_bytes());
            return Err(if map_not_found && m.contains(NOT_FOUND_MARKER) {
                Error::NotFound { path: p.into() }
            } else {
                Error::Api {
                    code: env.code,
                    path: p.into(),
                    message: m,
                }
            });
        }
        match env.data {
            Some(d) => Ok(d),
            None => serde_json::from_value(serde_json::Value::Null)
                .map_err(|_| Error::protocol(p, "response has no data")),
        }
    }
}
