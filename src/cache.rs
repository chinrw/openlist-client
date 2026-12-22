//! A bounded in-memory cache that also merges concurrent fetches of one key.
//!
//! Every link request costs one provider call, and 115 limits them per
//! minute. Seeking in a player sends many Range requests for one file, and a
//! page of tracks asks about many files in one directory, so most requests
//! repeat a key that is cached or already being fetched.

use std::{
    collections::{HashMap, HashSet},
    future::Future,
    sync::{
        Arc, Mutex, MutexGuard, OnceLock, Weak,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    time::Duration,
};

use futures_util::future::{BoxFuture, FutureExt, Shared};
use tokio::{task::AbortHandle, time::Instant};

use crate::Error;

/// Longer TTLs are cut to this, which also keeps `Instant` from
/// overflowing.
const MAX_TTL: Duration = Duration::from_secs(86_400);

type SharedFetch<V> = Shared<BoxFuture<'static, Result<V, Error>>>;

enum Slot<V> {
    Ready {
        value: V,
        expires_at: Instant,
    },
    Pending {
        id: u64,
        fetch: SharedFetch<V>,
        state: Arc<FetchState>,
    },
}

/// What a fetch's callers share, apart from its slot: an invalidation can
/// drop the slot while callers still wait, and the last of them must still
/// be able to abort it.
struct FetchState {
    key: Arc<str>,
    /// Callers still waiting. Increments and the final 1 -> 0 transition run
    /// under `slots`, so a caller joining and the last one leaving cannot race.
    waiters: AtomicUsize,
    /// Set by `finish` (or panic cleanup) after updating/removing the slot,
    /// before releasing `slots`, so normal completions skip locking on drop.
    finished: AtomicBool,
    abort: OnceLock<AbortHandle>,
}

pub(crate) struct Cache<V> {
    slots: Mutex<HashMap<Arc<str>, Slot<V>>>,
    capacity: usize,
    /// Fetches allowed to be in flight at once.
    max_pending: usize,
    /// Fetches in flight, counted by the fetch tasks themselves. Slots are
    /// not counted, because an invalidation removes a slot while its fetch
    /// keeps running for the callers already waiting.
    outstanding: Arc<AtomicUsize>,
    next_id: AtomicU64,
}

/// Held by a fetch task, so the count drops when it finishes or is aborted.
struct Outstanding(Arc<AtomicUsize>);

impl Drop for Outstanding {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Removes a `Slot::Pending` if the fetch task panics before `finish` runs,
/// so no later caller can join a dead slot.
struct PendingCleanup<V: Clone + Send + Sync + 'static> {
    cache: Weak<Cache<V>>,
    state: Arc<FetchState>,
    id: u64,
    armed: bool,
}

impl<V: Clone + Send + Sync + 'static> Drop for PendingCleanup<V> {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        let removed = self.cache.upgrade().and_then(|cache| {
            let mut slots = cache.slots();
            let key = self.state.key.as_ref();
            let removed = if matches!(slots.get(key), Some(Slot::Pending { id, .. }) if *id == self.id)
            {
                slots.remove(key)
            } else {
                None
            };
            self.state.finished.store(true, Ordering::Release);
            removed
        });
        drop(removed);
    }
}

/// One caller waiting on a fetch. Dropping the last one aborts the fetch,
/// which releases its admission permit: a fetch nobody waits for must not
/// keep a place in the provider's rate-limited queue.
struct Waiter<V: Clone + Send + Sync + 'static> {
    cache: Weak<Cache<V>>,
    id: u64,
    state: Arc<FetchState>,
}

struct StartedFetch<V: Clone + Send + Sync + 'static> {
    shared: SharedFetch<V>,
    waiter: Waiter<V>,
    replaced: Option<Slot<V>>,
}

impl<V: Clone + Send + Sync + 'static> Drop for Waiter<V> {
    fn drop(&mut self) {
        if self.state.finished.load(Ordering::Acquire) {
            return;
        }
        let mut current = self.state.waiters.load(Ordering::Relaxed);
        while current > 1 {
            match self.state.waiters.compare_exchange_weak(
                current,
                current - 1,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => return,
                Err(actual) => current = actual,
            }
        }
        let cache = self.cache.upgrade();
        let mut slots = cache.as_ref().map(|cache| cache.slots());
        if self.state.waiters.fetch_sub(1, Ordering::AcqRel) != 1 {
            return;
        }
        if let Some(abort) = self.state.abort.get() {
            abort.abort();
        }
        let removed = slots.as_mut().and_then(|slots| {
            let key = self.state.key.as_ref();
            if matches!(slots.get(key), Some(Slot::Pending { id, .. }) if *id == self.id) {
                slots.remove(key)
            } else {
                None
            }
        });
        drop(slots);
        drop(removed);
    }
}

impl<V: Clone + Send + Sync + 'static> Cache<V> {
    pub(crate) fn new(capacity: usize, max_pending: usize) -> Arc<Self> {
        Arc::new(Self {
            slots: Mutex::new(HashMap::new()),
            capacity,
            max_pending,
            outstanding: Arc::new(AtomicUsize::new(0)),
            next_id: AtomicU64::new(0),
        })
    }

    fn slots(&self) -> MutexGuard<'_, HashMap<Arc<str>, Slot<V>>> {
        self.slots.lock().expect("cache mutex poisoned")
    }

    /// Returns a cached value that has not expired.
    #[cfg(test)]
    pub(crate) fn get(&self, key: &str) -> Option<V> {
        match self.slots().get(key) {
            Some(Slot::Ready { value, expires_at }) if *expires_at > Instant::now() => {
                Some(value.clone())
            }
            _ => None,
        }
    }

    /// Returns the cached value, joins a fetch already in flight, or starts
    /// `make_fetch()`. The fetch yields the value and how long to keep it.
    ///
    /// All callers waiting on one fetch get the same result, errors
    /// included, so a failure is not retried once per waiter. Errors are
    /// never cached. When every caller has gone, the fetch is aborted.
    ///
    /// # Errors
    /// [`Error::Busy`] when `max_pending` fetches of other keys are in
    /// flight, or the fetch's own error.
    pub(crate) async fn get_or_fetch<F>(
        self: &Arc<Self>,
        key: &str,
        make_fetch: impl FnOnce() -> F,
    ) -> Result<V, Error>
    where
        F: Future<Output = Result<(V, Duration), Error>> + Send + 'static,
    {
        let started = {
            let mut slots = self.slots();
            match slots.get(key) {
                Some(Slot::Ready { value, expires_at }) if *expires_at > Instant::now() => {
                    return Ok(value.clone());
                }
                Some(Slot::Pending { id, fetch, state }) => {
                    state.waiters.fetch_add(1, Ordering::AcqRel);
                    StartedFetch {
                        shared: fetch.clone(),
                        waiter: self.waiter(*id, state),
                        replaced: None,
                    }
                }
                _ => self.start(&mut slots, key, make_fetch)?,
            }
        };
        drop(started.replaced);
        let _waiter = started.waiter;
        started.shared.await
    }

    fn waiter(self: &Arc<Self>, id: u64, state: &Arc<FetchState>) -> Waiter<V> {
        Waiter {
            cache: Arc::downgrade(self),
            id,
            state: Arc::clone(state),
        }
    }

    /// Starts `fetch` even if a value is cached or a fetch is in flight, and
    /// stores its result unless the key is invalidated meanwhile. Later
    /// callers of [`Cache::get_or_fetch`] join it.
    pub(crate) async fn fetch_fresh<F>(
        self: &Arc<Self>,
        key: &str,
        make_fetch: impl FnOnce() -> F,
    ) -> Result<V, Error>
    where
        F: Future<Output = Result<(V, Duration), Error>> + Send + 'static,
    {
        let started = {
            let mut slots = self.slots();
            self.start(&mut slots, key, make_fetch)?
        };
        drop(started.replaced);
        let _waiter = started.waiter;
        started.shared.await
    }

    /// Starts `make_fetch()` as the slot's fetch, with the caller as its first
    /// waiter.
    fn start<F>(
        self: &Arc<Self>,
        slots: &mut HashMap<Arc<str>, Slot<V>>,
        key: &str,
        make_fetch: impl FnOnce() -> F,
    ) -> Result<StartedFetch<V>, Error>
    where
        F: Future<Output = Result<(V, Duration), Error>> + Send + 'static,
    {
        // Checked and taken under the slots lock, so two callers cannot both
        // take the last place.
        if self.outstanding.load(Ordering::Acquire) >= self.max_pending {
            return Err(Error::Busy);
        }
        let fetch = make_fetch();
        self.outstanding.fetch_add(1, Ordering::AcqRel);
        let outstanding = Outstanding(Arc::clone(&self.outstanding));
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let cache = Arc::downgrade(self);
        let shared_key: Arc<str> = Arc::from(key);
        let state = Arc::new(FetchState {
            key: Arc::clone(&shared_key),
            waiters: AtomicUsize::new(1),
            finished: AtomicBool::new(false),
            abort: OnceLock::new(),
        });
        let task_state = Arc::clone(&state);
        // The fetch runs in its own task, so one caller being cancelled does
        // not cancel it for the others. When the last caller goes, the
        // `Waiter` aborts the task, which drops its admission permit; kept
        // in the slot unpolled instead, it would hold the permit forever.
        let task = tokio::spawn(async move {
            let _outstanding = outstanding;
            let mut cleanup = PendingCleanup {
                cache: cache.clone(),
                state: Arc::clone(&task_state),
                id,
                armed: true,
            };
            let result = fetch.await;
            cleanup.armed = false;
            finish(&cache, &task_state, id, &result);
            result.map(|(value, _)| value)
        });
        let _ = state.abort.set(task.abort_handle());
        let panic_key = Arc::clone(&shared_key);
        let shared = async move {
            task.await
                .unwrap_or_else(|_| Err(Error::protocol(&panic_key, "the fetch task panicked")))
        }
        .boxed()
        .shared();
        // A fetch this one replaces (a forced refresh) keeps running for
        // its own callers, and their waiters no longer find its slot.
        let waiter = self.waiter(id, &state);
        let replaced = slots.insert(
            shared_key,
            Slot::Pending {
                id,
                fetch: shared.clone(),
                state,
            },
        );
        Ok(StartedFetch {
            shared,
            waiter,
            replaced,
        })
    }

    /// Drops the key. A fetch in flight still answers its waiters but its
    /// result is not stored, because it may predate the invalidation.
    pub(crate) fn invalidate(&self, key: &str) {
        let removed = self.slots().remove(key);
        drop(removed);
    }

    /// Drops `root` and every key below it, as [`Cache::invalidate`] does
    /// for one key.
    #[cfg(test)]
    pub(crate) fn invalidate_tree(&self, root: &str) {
        let prefix = format!("{}/", root.trim_end_matches('/'));
        let mut removed = Vec::new();
        {
            let mut slots = self.slots();
            let doomed: Vec<Arc<str>> = slots
                .keys()
                .filter(|key| key.as_ref() == root || key.starts_with(&prefix))
                .cloned()
                .collect();
            for key in doomed {
                if let Some(slot) = slots.remove(&key) {
                    removed.push(slot);
                }
            }
        }
        drop(removed);
    }

    /// Drops `parent` (if given) and every key at or below `dir_prefix + name`
    /// for each name in `names`, in a single pass.
    pub(crate) fn invalidate_children<S: AsRef<str>>(
        &self,
        parent: Option<&str>,
        dir_prefix: &str,
        names: &[S],
    ) {
        let set: Option<HashSet<&str>> =
            (names.len() > 1).then(|| names.iter().map(AsRef::as_ref).collect());
        let single = (names.len() == 1).then(|| names[0].as_ref());
        let matches_child = |key: &str| {
            let Some(rest) = key.strip_prefix(dir_prefix) else {
                return false;
            };
            let child = rest.split_once('/').map_or(rest, |(first, _)| first);
            if let Some(set) = &set {
                set.contains(child)
            } else {
                single == Some(child)
            }
        };
        let mut removed = Vec::new();
        {
            let mut slots = self.slots();
            let doomed: Vec<Arc<str>> = slots
                .keys()
                .filter(|key| parent == Some(key.as_ref()) || matches_child(key))
                .cloned()
                .collect();
            for key in doomed {
                if let Some(slot) = slots.remove(&key) {
                    removed.push(slot);
                }
            }
        }
        drop(removed);
    }

    /// Drops the key only if its cached value matches, so a value another
    /// task just stored survives.
    pub(crate) fn remove_if(&self, key: &str, matches: impl FnOnce(&V) -> bool) {
        let removed = {
            let mut slots = self.slots();
            if let Some(Slot::Ready { value, .. }) = slots.get(key)
                && matches(value)
            {
                slots.remove(key)
            } else {
                None
            }
        };
        drop(removed);
    }

    pub(crate) fn clear(&self) {
        let old = std::mem::take(&mut *self.slots());
        drop(old);
    }

    fn evict(&self, slots: &mut HashMap<Arc<str>, Slot<V>>, evicted: &mut Vec<Slot<V>>) {
        if slots.len() <= self.capacity {
            return;
        }
        let ready_count = slots
            .values()
            .filter(|slot| matches!(slot, Slot::Ready { .. }))
            .count();
        if ready_count <= self.capacity {
            return;
        }
        let now = Instant::now();
        let mut expired = Vec::new();
        let mut live_ready = Vec::with_capacity(ready_count);
        for (key, slot) in slots.iter() {
            if let Slot::Ready { expires_at, .. } = slot {
                if *expires_at <= now {
                    expired.push(Arc::clone(key));
                } else {
                    live_ready.push((*expires_at, Arc::clone(key)));
                }
            }
        }
        for key in expired {
            if let Some(slot) = slots.remove(&key) {
                evicted.push(slot);
            }
        }
        if live_ready.len() <= self.capacity {
            return;
        }
        // Dropping an eighth at once keeps eviction off every insert.
        let target = self.capacity - self.capacity / 8;
        let to_drop = live_ready.len() - target;
        if to_drop < live_ready.len() {
            live_ready.select_nth_unstable_by_key(to_drop - 1, |(exp, _)| *exp);
        }
        for (_, key) in live_ready.into_iter().take(to_drop) {
            if let Some(slot) = slots.remove(&key) {
                evicted.push(slot);
            }
        }
    }
}

fn finish<V: Clone + Send + Sync + 'static>(
    cache: &Weak<Cache<V>>,
    state: &FetchState,
    id: u64,
    result: &Result<(V, Duration), Error>,
) {
    let Some(cache) = cache.upgrade() else {
        state.finished.store(true, Ordering::Release);
        return;
    };
    let mut evicted = Vec::new();
    {
        let mut slots = cache.slots();
        let key = state.key.as_ref();
        // Only the fetch that owns the slot may fill it. An invalidation or a
        // forced refresh in the meantime replaced or removed it.
        if matches!(slots.get(key), Some(Slot::Pending { id: current, .. }) if *current == id) {
            match result {
                Ok((value, ttl)) if !ttl.is_zero() => {
                    let expires_at = Instant::now() + (*ttl).min(MAX_TTL);
                    if let Some(slot) = slots.get_mut(key) {
                        *slot = Slot::Ready {
                            value: value.clone(),
                            expires_at,
                        };
                    }
                    cache.evict(&mut slots, &mut evicted);
                }
                _ => {
                    if let Some(old) = slots.remove(key) {
                        evicted.push(old);
                    }
                }
            }
        }
        state.finished.store(true, Ordering::Release);
    }
    drop(evicted);
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicUsize;

    use super::*;

    const TTL: Duration = Duration::from_secs(60);

    fn counted(
        calls: &Arc<AtomicUsize>,
        value: u32,
    ) -> impl Future<Output = Result<(u32, Duration), Error>> + Send + 'static {
        let calls = Arc::clone(calls);
        async move {
            calls.fetch_add(1, Ordering::SeqCst);
            tokio::time::sleep(Duration::from_millis(10)).await;
            Ok((value, TTL))
        }
    }

    #[tokio::test(start_paused = true)]
    async fn concurrent_callers_share_one_fetch() {
        let cache = Cache::new(16, usize::MAX);
        let calls = Arc::new(AtomicUsize::new(0));
        let (a, b, c) = tokio::join!(
            cache.get_or_fetch("k", || counted(&calls, 1)),
            cache.get_or_fetch("k", || counted(&calls, 2)),
            cache.get_or_fetch("k", || counted(&calls, 3)),
        );
        assert_eq!((a.unwrap(), b.unwrap(), c.unwrap()), (1, 1, 1));
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            cache
                .get_or_fetch("k", || counted(&calls, 4))
                .await
                .unwrap(),
            1
        );
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn values_expire_after_their_ttl() {
        let cache = Cache::new(16, usize::MAX);
        let calls = Arc::new(AtomicUsize::new(0));
        cache
            .get_or_fetch("k", || counted(&calls, 1))
            .await
            .unwrap();
        tokio::time::sleep(TTL).await;
        assert_eq!(cache.get("k"), None);
        assert_eq!(
            cache
                .get_or_fetch("k", || counted(&calls, 2))
                .await
                .unwrap(),
            2
        );
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn errors_reach_every_waiter_and_are_not_cached() {
        let cache: Arc<Cache<u32>> = Cache::new(16, usize::MAX);
        let calls = Arc::new(AtomicUsize::new(0));
        let failing = || {
            let calls = Arc::clone(&calls);
            async move {
                calls.fetch_add(1, Ordering::SeqCst);
                tokio::time::sleep(Duration::from_millis(10)).await;
                Err(Error::RateLimited)
            }
        };
        let (a, b) = tokio::join!(
            cache.get_or_fetch("k", failing),
            cache.get_or_fetch("k", failing)
        );
        assert!(matches!(a, Err(Error::RateLimited)));
        assert!(matches!(b, Err(Error::RateLimited)));
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert!(cache.get_or_fetch("k", failing).await.is_err());
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn invalidation_during_a_fetch_discards_its_result() {
        let cache = Cache::new(16, usize::MAX);
        let calls = Arc::new(AtomicUsize::new(0));
        let fetch = {
            let cache = Arc::clone(&cache);
            let calls = Arc::clone(&calls);
            tokio::spawn(async move { cache.get_or_fetch("k", || counted(&calls, 1)).await })
        };
        tokio::time::sleep(Duration::from_millis(1)).await;
        cache.invalidate("k");
        assert_eq!(
            fetch.await.unwrap().unwrap(),
            1,
            "the waiter still gets its answer"
        );
        assert_eq!(cache.get("k"), None);
    }

    async fn fixed(value: u32, ttl: Duration) -> Result<(u32, Duration), Error> {
        Ok((value, ttl))
    }

    #[tokio::test(start_paused = true)]
    async fn eviction_keeps_the_newest_entries_within_capacity() {
        let cache = Cache::new(8, usize::MAX);
        for i in 0..20u32 {
            let ttl = TTL + Duration::from_secs(u64::from(i));
            cache
                .get_or_fetch(&i.to_string(), || fixed(i, ttl))
                .await
                .unwrap();
        }
        let kept: Vec<u32> = (0..20u32)
            .filter_map(|i| cache.get(&i.to_string()))
            .collect();
        assert!(kept.len() <= 8, "{kept:?}");
        assert!(kept.contains(&19));
        assert!(!kept.contains(&0));
    }

    #[tokio::test(start_paused = true)]
    async fn zero_ttl_is_not_stored_and_huge_ttl_does_not_overflow() {
        let cache = Cache::new(8, usize::MAX);
        cache
            .get_or_fetch("k", || fixed(1, Duration::ZERO))
            .await
            .unwrap();
        assert_eq!(cache.get("k"), None);
        cache
            .get_or_fetch("k", || fixed(2, Duration::MAX))
            .await
            .unwrap();
        assert_eq!(cache.get("k"), Some(2));
    }

    #[tokio::test(start_paused = true)]
    async fn a_fetch_abandoned_by_every_caller_is_aborted_and_frees_its_key() {
        let cache = Cache::new(8, usize::MAX);
        let calls = Arc::new(AtomicUsize::new(0));
        let finished = Arc::new(AtomicUsize::new(0));
        let slow = {
            let finished = Arc::clone(&finished);
            async move {
                tokio::time::sleep(Duration::from_millis(10)).await;
                finished.fetch_add(1, Ordering::SeqCst);
                Ok((1, TTL))
            }
        };
        let caller = {
            let cache = Arc::clone(&cache);
            tokio::spawn(async move { cache.get_or_fetch("k", || slow).await })
        };
        tokio::time::sleep(Duration::from_millis(1)).await;
        caller.abort();
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert_eq!(finished.load(Ordering::SeqCst), 0, "the fetch was aborted");
        assert_eq!(cache.get("k"), None);
        // The key is free for the next caller, which starts its own fetch.
        assert_eq!(
            cache
                .get_or_fetch("k", || counted(&calls, 2))
                .await
                .unwrap(),
            2
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_fetch_keeps_running_while_any_caller_waits() {
        let cache = Cache::new(8, usize::MAX);
        let calls = Arc::new(AtomicUsize::new(0));
        let spawn = |value| {
            let cache = Arc::clone(&cache);
            let calls = Arc::clone(&calls);
            tokio::spawn(async move { cache.get_or_fetch("k", || counted(&calls, value)).await })
        };
        let (first, second) = (spawn(1), spawn(2));
        tokio::time::sleep(Duration::from_millis(1)).await;
        first.abort();
        assert_eq!(second.await.unwrap().unwrap(), 1);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn an_invalidated_fetch_still_counts_until_it_ends() {
        let cache = Cache::new(8, 1);
        let calls = Arc::new(AtomicUsize::new(0));
        let first = {
            let cache = Arc::clone(&cache);
            let calls = Arc::clone(&calls);
            tokio::spawn(async move { cache.get_or_fetch("a", || counted(&calls, 1)).await })
        };
        tokio::time::sleep(Duration::from_millis(1)).await;
        cache.invalidate("a");
        assert!(matches!(
            cache.get_or_fetch("b", || counted(&calls, 2)).await,
            Err(Error::Busy)
        ));
        first.await.unwrap().unwrap();
        assert_eq!(
            cache
                .get_or_fetch("b", || counted(&calls, 2))
                .await
                .unwrap(),
            2
        );
    }

    #[tokio::test(start_paused = true)]
    async fn an_invalidated_fetch_is_still_aborted_when_its_callers_go() {
        let cache = Cache::new(8, 1);
        let calls = Arc::new(AtomicUsize::new(0));
        let first = {
            let cache = Arc::clone(&cache);
            let calls = Arc::clone(&calls);
            tokio::spawn(async move { cache.get_or_fetch("a", || counted(&calls, 1)).await })
        };
        tokio::time::sleep(Duration::from_millis(1)).await;
        cache.invalidate("a");
        first.abort();
        tokio::task::yield_now().await;
        // The abandoned fetch gave its place back.
        assert_eq!(
            cache
                .get_or_fetch("b", || counted(&calls, 2))
                .await
                .unwrap(),
            2
        );
    }

    #[tokio::test(start_paused = true)]
    async fn pending_fetches_of_distinct_keys_are_capped() {
        let cache = Cache::new(8, 2);
        let calls = Arc::new(AtomicUsize::new(0));
        let spawn = |key: &'static str| {
            let cache = Arc::clone(&cache);
            let calls = Arc::clone(&calls);
            tokio::spawn(async move { cache.get_or_fetch(key, || counted(&calls, 1)).await })
        };
        let (a, b) = (spawn("a"), spawn("b"));
        tokio::time::sleep(Duration::from_millis(1)).await;
        assert!(matches!(
            cache.get_or_fetch("c", || counted(&calls, 1)).await,
            Err(Error::Busy)
        ));
        let joined = spawn("a");
        a.await.unwrap().unwrap();
        b.await.unwrap().unwrap();
        joined.await.unwrap().unwrap();
        assert!(cache.get_or_fetch("c", || counted(&calls, 1)).await.is_ok());
    }

    #[tokio::test(start_paused = true)]
    async fn a_fresh_fetch_replaces_the_value_unless_invalidated() {
        let cache = Cache::new(8, usize::MAX);
        let calls = Arc::new(AtomicUsize::new(0));
        cache
            .get_or_fetch("k", || counted(&calls, 1))
            .await
            .unwrap();
        assert_eq!(
            cache.fetch_fresh("k", || counted(&calls, 2)).await.unwrap(),
            2
        );
        assert_eq!(cache.get("k"), Some(2));

        let fresh = {
            let cache = Arc::clone(&cache);
            let calls = Arc::clone(&calls);
            tokio::spawn(async move { cache.fetch_fresh("k", || counted(&calls, 3)).await })
        };
        tokio::time::sleep(Duration::from_millis(1)).await;
        cache.invalidate("k");
        assert_eq!(fresh.await.unwrap().unwrap(), 3);
        assert_eq!(
            cache.get("k"),
            None,
            "a write after the refresh started wins"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn invalidate_tree_and_children_respect_prefix_boundaries() {
        let cache = Cache::new(16, usize::MAX);
        for key in ["/", "/a", "/a/1", "/a/b/2", "/ab", "/a_2"] {
            cache.get_or_fetch(key, || fixed(1, TTL)).await.unwrap();
        }
        cache.invalidate_tree("/a");
        assert_eq!(cache.get("/a"), None);
        assert_eq!(cache.get("/a/1"), None);
        assert_eq!(cache.get("/a/b/2"), None);
        assert_eq!(cache.get("/ab"), Some(1));
        assert_eq!(cache.get("/a_2"), Some(1));
        assert_eq!(cache.get("/"), Some(1));

        cache.invalidate_tree("/");
        assert_eq!(cache.get("/"), None);
        assert_eq!(cache.get("/ab"), None);
        assert_eq!(cache.get("/a_2"), None);

        // Single-pass invalidate_children from root and nested dir.
        for key in ["/", "/w", "/w/sub", "/w/sub/c", "/w/sub2", "/w/f"] {
            cache.get_or_fetch(key, || fixed(1, TTL)).await.unwrap();
        }
        cache.invalidate_children(Some("/w"), "/w/", &["sub", "f"]);
        assert_eq!(cache.get("/w"), None);
        assert_eq!(cache.get("/w/sub"), None);
        assert_eq!(cache.get("/w/sub/c"), None);
        assert_eq!(cache.get("/w/f"), None);
        assert_eq!(cache.get("/w/sub2"), Some(1));
        assert_eq!(cache.get("/"), Some(1));

        // Root parent with links semantics (`parent = None`) preserves `"/"`.
        for key in ["/", "/a", "/a/1", "/ab"] {
            cache.get_or_fetch(key, || fixed(1, TTL)).await.unwrap();
        }
        cache.invalidate_children(None, "/", &["a"]);
        assert_eq!(cache.get("/"), Some(1));
        assert_eq!(cache.get("/a"), None);
        assert_eq!(cache.get("/a/1"), None);
        assert_eq!(cache.get("/ab"), Some(1));
    }

    #[tokio::test(start_paused = true)]
    async fn remove_if_matches_only_ready_values() {
        let cache = Cache::new(8, usize::MAX);
        let calls = Arc::new(AtomicUsize::new(0));
        cache.get_or_fetch("k", || fixed(10, TTL)).await.unwrap();
        cache.remove_if("k", |v| *v == 99);
        assert_eq!(cache.get("k"), Some(10));
        cache.remove_if("k", |v| *v == 10);
        assert_eq!(cache.get("k"), None);

        // A Pending slot is untouched by remove_if.
        let pending = {
            let cache = Arc::clone(&cache);
            let calls = Arc::clone(&calls);
            tokio::spawn(async move { cache.get_or_fetch("p", || counted(&calls, 7)).await })
        };
        tokio::time::sleep(Duration::from_millis(1)).await;
        cache.remove_if("p", |_| true);
        assert_eq!(pending.await.unwrap().unwrap(), 7);
        assert_eq!(cache.get("p"), Some(7));
    }

    #[tokio::test(start_paused = true)]
    async fn eviction_ignores_pending_slots_purges_expired_and_handles_capacity_one() {
        // Pending fetches must not evict freshly stored Ready values.
        let cache = Cache::new(1, usize::MAX);
        let slow = |v| async move {
            tokio::time::sleep(Duration::from_secs(10)).await;
            Ok((v, TTL))
        };
        let p1 = {
            let cache = Arc::clone(&cache);
            tokio::spawn(async move { cache.get_or_fetch("p1", || slow(1)).await })
        };
        let p2 = {
            let cache = Arc::clone(&cache);
            tokio::spawn(async move { cache.get_or_fetch("p2", || slow(2)).await })
        };
        tokio::time::sleep(Duration::from_millis(1)).await;
        cache.get_or_fetch("fast", || fixed(42, TTL)).await.unwrap();
        assert_eq!(cache.get("fast"), Some(42));
        p1.abort();
        p2.abort();

        // Capacity 1 replaces older entry with newer without panicking, and
        // expired entries are purged before evicting live entries.
        let cache = Cache::new(2, usize::MAX);
        cache
            .get_or_fetch("short", || fixed(1, Duration::from_secs(5)))
            .await
            .unwrap();
        cache
            .get_or_fetch("live", || fixed(2, Duration::from_secs(60)))
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_secs(6)).await;
        cache
            .get_or_fetch("new", || fixed(3, Duration::from_secs(60)))
            .await
            .unwrap();
        assert_eq!(cache.get("short"), None);
        assert_eq!(cache.get("live"), Some(2));
        assert_eq!(cache.get("new"), Some(3));

        let cap1 = Cache::new(1, usize::MAX);
        cap1.get_or_fetch("a", || fixed(1, Duration::from_secs(10)))
            .await
            .unwrap();
        cap1.get_or_fetch("b", || fixed(2, Duration::from_secs(20)))
            .await
            .unwrap();
        assert_eq!(cap1.get("a"), None);
        assert_eq!(cap1.get("b"), Some(2));
    }

    #[tokio::test(start_paused = true)]
    async fn fetch_fresh_replaces_active_pending_and_failure_does_not_poison() {
        let cache = Cache::new(8, usize::MAX);
        let old = {
            let cache = Arc::clone(&cache);
            tokio::spawn(async move {
                cache
                    .get_or_fetch("k", || async {
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        Ok((1, TTL))
                    })
                    .await
            })
        };
        tokio::time::sleep(Duration::from_millis(1)).await;
        let fresh = {
            let cache = Arc::clone(&cache);
            tokio::spawn(async move {
                cache
                    .fetch_fresh("k", || async {
                        tokio::time::sleep(Duration::from_millis(20)).await;
                        Ok((2, TTL))
                    })
                    .await
            })
        };
        tokio::time::sleep(Duration::from_millis(1)).await;
        let joined = cache
            .get_or_fetch("k", || async { Ok((99, TTL)) })
            .await
            .unwrap();
        assert_eq!(joined, 2, "later callers join the fresh fetch");
        assert_eq!(fresh.await.unwrap().unwrap(), 2);
        assert_eq!(
            old.await.unwrap().unwrap(),
            1,
            "original waiter still gets its answer"
        );
        assert_eq!(
            cache.get("k"),
            Some(2),
            "older fetch finishing later must not overwrite fresh value"
        );

        let err = cache
            .fetch_fresh("k", || async { Err(Error::RateLimited) })
            .await;
        assert!(matches!(err, Err(Error::RateLimited)));
        assert_eq!(
            cache.get("k"),
            None,
            "failed fetch_fresh does not poison slot"
        );
        assert_eq!(cache.get_or_fetch("k", || fixed(3, TTL)).await.unwrap(), 3);
    }

    #[tokio::test(start_paused = true)]
    async fn panicking_fetch_cleans_up_slot_and_outstanding() {
        let cache: Arc<Cache<u32>> = Cache::new(8, 1);
        let err = cache
            .get_or_fetch("k", || async {
                panic!("boom");
            })
            .await
            .unwrap_err();
        assert!(matches!(err, Error::Protocol { .. }), "{err:?}");
        assert_eq!(cache.outstanding.load(Ordering::Acquire), 0);
        assert_eq!(cache.get_or_fetch("k", || fixed(7, TTL)).await.unwrap(), 7);
    }
}
