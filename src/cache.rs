//! Sharded bounded cache with O(log N) earliest-expiry eviction,
//! O(log N + k) subtree invalidation, and zero-dep singleflight coalescing.

use std::{cmp::Reverse, collections::{BTreeSet, BinaryHeap, HashMap}, future::Future, hash::{BuildHasherDefault, Hasher}, ops::Bound};
use std::{sync::{Arc, Mutex, MutexGuard, OnceLock, RwLock, Weak, atomic::{AtomicUsize, Ordering, fence}}, time::Duration};
use tokio::{sync::Notify, task::AbortHandle, time::Instant};
use crate::Error;

const MAX_TTL: Duration = Duration::from_secs(86_400);
const SHARDS: usize = 64;

#[derive(Default)]
struct FxHasher(u64);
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
#[repr(align(64))] struct Shard<V>(RwLock<FxMap<Arc<str>, Slot<V>>>);
enum Slot<V> { Ready { id: u64, value: V, expires_at: Instant }, Pending(Arc<Pending<V>>) }
#[inline] fn shard_idx(key: &str) -> usize { let mut h = FxHasher::default(); h.write(key.as_bytes()); ((h.0 >> 26) as usize) & (SHARDS - 1) }

struct Pending<V> { id: u64, key: Arc<str>, waiters: AtomicUsize, done: Notify, result: OnceLock<Result<V, Error>>, abort: OnceLock<AbortHandle> }
impl<V: Clone> Pending<V> {
    async fn wait(&self) -> Result<V, Error> { loop {
        if let Some(r) = self.result.get() { return r.clone(); }
        let n = self.done.notified(); tokio::pin!(n); n.as_mut().enable(); fence(Ordering::SeqCst);
        if let Some(r) = self.result.get() { return r.clone(); }
        n.await;
    }}
}

#[derive(Default)]
struct WriteIndex { keys: BTreeSet<Arc<str>>, heap: BinaryHeap<Reverse<(Instant, u64, Arc<str>)>>, ready: usize, next_id: u64 }
pub(crate) struct Cache<V> {
    shards: [Shard<V>; SHARDS], index: Mutex<WriteIndex>, total_entries: AtomicUsize,
    capacity: usize, max_pending: usize, outstanding: Arc<AtomicUsize>,
}

struct TaskGuard<V: Clone + Send + Sync + 'static> { cache: Weak<Cache<V>>, outstanding: Option<Arc<AtomicUsize>>, pending: Arc<Pending<V>> }
impl<V: Clone + Send + Sync + 'static> TaskGuard<V> {
    fn finalize(&mut self, outcome: Result<(V, Duration), Error>) {
        let Some(out) = self.outstanding.take() else { return };
        if let Some(c) = self.cache.upgrade() { c.finish(&self.pending, outcome.as_ref().ok().map(|(v, d)| (v, *d))); }
        out.fetch_sub(1, Ordering::AcqRel);
        let _ = self.pending.result.set(outcome.map(|(v, _)| v));
        fence(Ordering::SeqCst); self.pending.done.notify_waiters();
    }
}
impl<V: Clone + Send + Sync + 'static> Drop for TaskGuard<V> {
    fn drop(&mut self) { if self.outstanding.is_some() { self.finalize(Err(Error::protocol(&self.pending.key, "the fetch task panicked"))); } }
}

struct Waiter<V: Clone + Send + Sync + 'static> { cache: Weak<Cache<V>>, pending: Arc<Pending<V>> }
impl<V: Clone + Send + Sync + 'static> Drop for Waiter<V> {
    fn drop(&mut self) {
        if self.pending.result.get().is_some() { return; }
        let mut cur = self.pending.waiters.load(Ordering::Relaxed);
        while cur > 1 { match self.pending.waiters.compare_exchange_weak(cur, cur - 1, Ordering::AcqRel, Ordering::Relaxed) { Ok(_) => return, Err(a) => cur = a } }
        let cache = self.cache.upgrade(); let mut idx = cache.as_ref().map(|c| c.index());
        if self.pending.waiters.fetch_sub(1, Ordering::AcqRel) != 1 { return; }
        if let Some(a) = self.pending.abort.get() { a.abort(); }
        let removed = cache.as_ref().zip(idx.as_mut()).and_then(|(c, i)| c.remove_slot_if(i, &self.pending.key, |s| matches!(s, Slot::Pending(p) if p.id == self.pending.id)));
        drop(idx); drop(removed);
    }
}

impl<V: Clone + Send + Sync + 'static> Cache<V> {
    pub(crate) fn new(capacity: usize, max_pending: usize) -> Arc<Self> {
        Arc::new(Self { shards: std::array::from_fn(|_| Shard(RwLock::new(FxMap::default()))), index: Mutex::new(WriteIndex::default()),
            total_entries: AtomicUsize::new(0), capacity, max_pending, outstanding: Arc::new(AtomicUsize::new(0)) })
    }
    fn index(&self) -> MutexGuard<'_, WriteIndex> { self.index.lock().expect("cache") }
    fn shard(&self, key: &str) -> &RwLock<FxMap<Arc<str>, Slot<V>>> { &self.shards[shard_idx(key)].0 }
    pub(crate) fn get_cached(&self, key: &str) -> Option<V> {
        if self.total_entries.load(Ordering::Acquire) == 0 { return None; }
        match self.shard(key).read().expect("cache").get(key) { Some(Slot::Ready { value, expires_at, .. }) if *expires_at > Instant::now() => Some(value.clone()), _ => None }
    }
    pub(crate) async fn get_or_fetch<F: Future<Output = Result<(V, Duration), Error>> + Send + 'static>(self: &Arc<Self>, key: &str, f: impl FnOnce() -> F) -> Result<V, Error> { self.fetch_inner(key, false, f).await }
    pub(crate) async fn fetch_fresh<F: Future<Output = Result<(V, Duration), Error>> + Send + 'static>(self: &Arc<Self>, key: &str, f: impl FnOnce() -> F) -> Result<V, Error> { self.fetch_inner(key, true, f).await }

    async fn fetch_inner<F: Future<Output = Result<(V, Duration), Error>> + Send + 'static>(self: &Arc<Self>, key: &str, fresh: bool, make_fetch: impl FnOnce() -> F) -> Result<V, Error> {
        if !fresh && let Some(v) = self.get_cached(key) { return Ok(v); }
        let (waiter, replaced) = {
            let mut idx = self.index();
            let joined = if fresh { None } else { match self.shard(key).read().expect("cache").get(key) {
                Some(Slot::Ready { value, expires_at, .. }) if *expires_at > Instant::now() => return Ok(value.clone()),
                Some(Slot::Pending(p)) => { p.waiters.fetch_add(1, Ordering::AcqRel); Some(Waiter { cache: Arc::downgrade(self), pending: Arc::clone(p) }) }
                _ => None,
            }};
            if let Some(w) = joined { (w, None) } else {
                if self.outstanding.load(Ordering::Acquire) >= self.max_pending { return Err(Error::Busy); }
                let fetch = make_fetch(); self.outstanding.fetch_add(1, Ordering::AcqRel);
                let (id, shared_key) = (idx.next_id, Arc::<str>::from(key)); idx.next_id += 1;
                let pending = Arc::new(Pending { id, key: Arc::clone(&shared_key), waiters: AtomicUsize::new(1), done: Notify::new(), result: OnceLock::new(), abort: OnceLock::new() });
                let mut guard = TaskGuard { cache: Arc::downgrade(self), outstanding: Some(Arc::clone(&self.outstanding)), pending: Arc::clone(&pending) };
                let _ = pending.abort.set(tokio::spawn(async move { let out = fetch.await; guard.finalize(out); }).abort_handle());
                let replaced = self.put_slot(&mut idx, shared_key, Slot::Pending(Arc::clone(&pending)));
                (Waiter { cache: Arc::downgrade(self), pending }, replaced)
            }
        };
        drop(replaced); waiter.pending.wait().await
    }

    fn put_slot(&self, idx: &mut WriteIndex, key: Arc<str>, slot: Slot<V>) -> Option<Slot<V>> {
        let is_ready = matches!(slot, Slot::Ready { .. });
        let old = self.shard(&key).write().expect("cache").insert(Arc::clone(&key), slot);
        if matches!(&old, Some(Slot::Ready { .. })) { idx.ready -= 1; } else if old.is_none() { idx.keys.insert(key); self.total_entries.fetch_add(1, Ordering::Release); }
        if is_ready { idx.ready += 1; }
        old
    }
    fn remove_slot_if(&self, idx: &mut WriteIndex, key: &str, pred: impl FnOnce(&Slot<V>) -> bool) -> Option<Slot<V>> {
        let mut shard = self.shard(key).write().expect("cache");
        if !shard.get(key).is_some_and(pred) { return None; }
        let old = shard.remove(key)?; drop(shard); idx.keys.remove(key);
        if matches!(old, Slot::Ready { .. }) { idx.ready -= 1; }
        self.total_entries.fetch_sub(1, Ordering::Release); Some(old)
    }
    fn finish(&self, pending: &Pending<V>, store: Option<(&V, Duration)>) {
        drop({
            let mut evicted = Vec::new(); let mut idx = self.index();
            if matches!(self.shard(&pending.key).read().expect("cache").get(&pending.key), Some(Slot::Pending(p)) if p.id == pending.id) {
                if let Some((v, ttl)) = store.filter(|(_, t)| !t.is_zero()) {
                    let exp = Instant::now() + ttl.min(MAX_TTL);
                    evicted.extend(self.put_slot(&mut idx, Arc::clone(&pending.key), Slot::Ready { id: pending.id, value: v.clone(), expires_at: exp }));
                    idx.heap.push(Reverse((exp, pending.id, Arc::clone(&pending.key))));
                    while idx.ready > self.capacity {
                        let Some(Reverse((_, id, k))) = idx.heap.pop() else { break };
                        evicted.extend(self.remove_slot_if(&mut idx, &k, |s| matches!(s, Slot::Ready { id: c, .. } if *c == id)));
                    }
                    if idx.heap.len() > idx.ready.saturating_mul(4).max(64) {
                        idx.heap.retain(|Reverse((_, id, k))| matches!(self.shard(k).read().expect("cache").get(k), Some(Slot::Ready { id: c, .. }) if c == id));
                    }
                } else { evicted.extend(self.remove_slot_if(&mut idx, &pending.key, |_| true)); }
            }
            evicted
        });
    }
    pub(crate) fn invalidate(&self, key: &str) {
        if self.total_entries.load(Ordering::Acquire) != 0 { drop({ let mut i = self.index(); self.remove_slot_if(&mut i, key, |_| true) }); }
    }
    pub(crate) fn invalidate_children<S: AsRef<str>>(&self, parent: Option<&str>, dir_prefix: &str, names: &[S]) {
        if self.total_entries.load(Ordering::Acquire) == 0 || (parent.is_none() && names.is_empty()) { return; }
        drop({
            let mut removed = Vec::new(); let mut idx = self.index();
            if let Some(p) = parent { removed.extend(self.remove_slot_if(&mut idx, p, |_| true)); }
            let mut buf = String::from(dir_prefix);
            for name in names {
                buf.truncate(dir_prefix.len()); buf.push_str(name.as_ref());
                removed.extend(self.remove_slot_if(&mut idx, &buf, |_| true));
                buf.push('/');
                let doomed: Vec<_> = idx.keys.range::<str, _>((Bound::Included(buf.as_str()), Bound::Unbounded)).take_while(|k| k.starts_with(buf.as_str())).cloned().collect();
                for k in doomed { removed.extend(self.remove_slot_if(&mut idx, &k, |_| true)); }
            }
            removed
        });
    }
    pub(crate) fn remove_if(&self, key: &str, matches: impl FnOnce(&V) -> bool) {
        if self.total_entries.load(Ordering::Acquire) != 0 { drop({ let mut i = self.index(); self.remove_slot_if(&mut i, key, |s| matches!(s, Slot::Ready { value, .. } if matches(value))) }); }
    }
    pub(crate) fn clear(&self) {
        if self.total_entries.load(Ordering::Acquire) == 0 { return; }
        drop({
            let mut drained = Vec::new(); let mut idx = self.index();
            idx.keys.clear(); idx.heap.clear(); idx.ready = 0;
            for s in &self.shards { let mut m = s.0.write().expect("cache"); if !m.is_empty() { drained.push(std::mem::take(&mut *m)); } }
            self.total_entries.store(0, Ordering::Release); drained
        });
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicBool;
    use tokio::sync::oneshot;
    use super::*;

    struct Rng(u64);
    impl Rng {
        fn new() -> (u64, Self) {
            let s = std::env::var("OPENLIST_TEST_SEED").ok().and_then(|v| v.parse().ok()).unwrap_or(0x5EED_0F11_5700_CA01);
            (s, Self(s))
        }
        fn next(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let z = (self.0 ^ (self.0 >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            let z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB); z ^ (z >> 31)
        }
        fn pick(&mut self, n: usize) -> usize { (self.next() as usize) % n }
    }
    enum Out { Ok(u32, Duration), Err, Panic }
    struct Flight { key: &'static str, valid: bool, tx: Option<oneshot::Sender<Out>>, waiters: Vec<tokio::task::JoinHandle<Result<u32, Error>>> }
    struct ActiveDec(Arc<AtomicUsize>);
    impl Drop for ActiveDec { fn drop(&mut self) { self.0.fetch_sub(1, Ordering::SeqCst); } }

    fn spawn_fetch(cache: &Arc<Cache<u32>>, key: &'static str, fresh: bool, active: &Arc<AtomicUsize>, max_p: usize)
        -> (oneshot::Sender<Out>, tokio::task::JoinHandle<Result<u32, Error>>) {
        let ((tx, rx), c, a) = (oneshot::channel(), Arc::clone(cache), Arc::clone(active));
        (tx, tokio::spawn(async move {
            let f = move || { let a2 = Arc::clone(&a); async move {
                assert!(a2.fetch_add(1, Ordering::SeqCst) < max_p);
                let _dec = ActiveDec(a2);
                match rx.await.unwrap() { Out::Ok(v, d) => Ok((v, d)), Out::Err => Err(Error::RateLimited), Out::Panic => panic!("boom") }
            }};
            if fresh { c.fetch_fresh(key, f).await } else { c.get_or_fetch(key, f).await }
        }))
    }
    async fn settle() { for _ in 0..4 { tokio::task::yield_now().await; } }

    #[tokio::test(start_paused = true)]
    async fn cache_stateful_oracle() {
        const KEYS: &[&str] = &["/", "/a", "/a-b", "/a.txt", "/a/1", "/a/b/2", "/ab", "/w", "/w/sub", "/w/sub-2", "/w/sub/c", "/w/sub2", "/w/f"];
        const TTLS: &[Duration] = &[Duration::ZERO, Duration::from_secs(5), Duration::from_secs(20), Duration::from_secs(60), Duration::MAX];
        let (seed, mut rng) = Rng::new();
        for &(cap, max_p) in &[(1, 1), (2, 2), (4, 2), (8, 4)] {
            let (cache, active) = (Cache::<u32>::new(cap, max_p), Arc::new(AtomicUsize::new(0)));
            let (mut model, mut flights): (HashMap<&'static str, (u32, Instant)>, Vec<Flight>) = (HashMap::new(), Vec::new());
            for step in 0..80u32 {
                let (op, key) = (rng.pick(10), KEYS[rng.pick(KEYS.len())]);
                match op {
                    0 | 1 => {
                        let now = Instant::now(); model.retain(|_, (_, e)| *e > now);
                        if let Some(&(v, _)) = model.get(key) {
                            assert_eq!(cache.get_or_fetch(key, || async { Ok((999, Duration::from_secs(10))) }).await.unwrap(), v, "seed={seed} step={step}");
                        } else if let Some(fl) = flights.iter_mut().find(|f| f.key == key && f.valid) {
                            let c = Arc::clone(&cache);
                            fl.waiters.push(tokio::spawn(async move { c.get_or_fetch(key, || async { panic!("must coalesce") }).await }));
                            settle().await;
                        } else if flights.len() >= max_p {
                            assert!(matches!(cache.get_or_fetch(key, || async { Ok((0, Duration::from_secs(5))) }).await, Err(Error::Busy)));
                        } else {
                            let (tx, h) = spawn_fetch(&cache, key, false, &active, max_p);
                            flights.push(Flight { key, valid: true, tx: Some(tx), waiters: vec![h] }); settle().await;
                        }
                    }
                    2 => if flights.len() >= max_p {
                        assert!(matches!(cache.fetch_fresh(key, || async { Ok((0, Duration::from_secs(5))) }).await, Err(Error::Busy)));
                    } else {
                        model.remove(key); for f in &mut flights { if f.key == key { f.valid = false; } }
                        let (tx, h) = spawn_fetch(&cache, key, true, &active, max_p);
                        flights.push(Flight { key, valid: true, tx: Some(tx), waiters: vec![h] }); settle().await;
                    }
                    3 | 4 if !flights.is_empty() => {
                        let mut fl = flights.remove(rng.pick(flights.len()));
                        let (kind, val, ttl) = (rng.pick(5), step + 1, TTLS[rng.pick(TTLS.len())]);
                        let _ = fl.tx.take().unwrap().send(match kind { 0 => Out::Err, 1 => Out::Panic, _ => Out::Ok(val, ttl) });
                        for w in fl.waiters {
                            let r = w.await.unwrap();
                            match kind {
                                0 => assert!(matches!(r, Err(Error::RateLimited)), "seed={seed} step={step}"),
                                1 => assert!(matches!(r, Err(Error::Protocol { .. })), "seed={seed} step={step}"),
                                _ => assert_eq!(r.unwrap(), val, "seed={seed} step={step}"),
                            }
                        }
                        if kind >= 2 && fl.valid && !ttl.is_zero() {
                            let now = Instant::now(); model.insert(fl.key, (val, now + ttl.min(MAX_TTL))); model.retain(|_, (_, e)| *e > now);
                            while model.len() > cap {
                                let min_exp = model.values().map(|(_, e)| *e).min().unwrap();
                                let ev = *model.keys().find(|&&k| cache.get_cached(k).is_none()).expect("must evict");
                                assert_eq!(model[ev].1, min_exp, "seed={seed} cap={cap} step={step}"); model.remove(ev);
                            }
                        }
                    }
                    5 if !flights.is_empty() => {
                        let idx = rng.pick(flights.len()); flights[idx].waiters.pop().unwrap().abort();
                        if flights[idx].waiters.is_empty() { flights.remove(idx); } settle().await;
                    }
                    6 => { cache.invalidate(key); model.remove(key); for f in &mut flights { if f.key == key { f.valid = false; } } }
                    7 => {
                        let (parent, prefix, names): (Option<&str>, &str, &[&str]) = match rng.pick(4) {
                            0 => (None, "/", &["a"]), 1 => (Some("/w"), "/w/", &["sub", "f"]), 2 => (Some("/"), "/", &[]), _ => (None, "/w/", &["sub"]),
                        };
                        cache.invalidate_children(parent, prefix, names);
                        let matched = |k: &str| parent == Some(k) || names.iter().any(|n| k.strip_prefix(prefix).is_some_and(|r| r == *n || r.starts_with(n) && r.as_bytes().get(n.len()) == Some(&b'/')));
                        model.retain(|k, _| !matched(k)); for f in &mut flights { if matched(f.key) { f.valid = false; } }
                    }
                    8 => {
                        let (hit, target) = (rng.pick(2) == 0, model.get(key).map(|&(v, _)| v));
                        cache.remove_if(key, |v| hit && Some(*v) == target);
                        if hit && target.is_some() { model.remove(key); }
                    }
                    _ => if rng.pick(3) == 0 { cache.clear(); model.clear(); for f in &mut flights { f.valid = false; } }
                        else { tokio::time::advance(Duration::from_secs(1 + (rng.next() % 25))).await; }
                }
                let now = Instant::now(); model.retain(|_, (_, e)| *e > now);
                assert!(active.load(Ordering::SeqCst) <= max_p && cache.outstanding.load(Ordering::Acquire) <= max_p, "seed={seed} step={step}");
                for &k in KEYS { assert_eq!(cache.get_cached(k), model.get(k).map(|&(v, _)| v), "seed={seed} cap={cap} step={step} key={k}"); }
            }
            for mut fl in flights { for w in fl.waiters.drain(..) { w.abort(); } } settle().await;
            assert_eq!((active.load(Ordering::SeqCst), cache.outstanding.load(Ordering::Acquire)), (0, 0), "seed={seed} cap={cap}");
        }
        let c = Cache::new(2, 4);
        for i in 0..100u32 { c.fetch_fresh("/hot", move || async move { Ok((i, Duration::from_secs(60))) }).await.unwrap(); }
        assert!(c.index().heap.len() <= 64);
    }

    #[tokio::test(start_paused = true)]
    async fn drop_outside_lock_and_post_cache_drop_abort() {
        #[derive(Clone)]
        struct Reentrant { cache: Arc<Cache<Reentrant>>, armed: Arc<AtomicBool>, hits: Arc<AtomicUsize> }
        impl Drop for Reentrant {
            fn drop(&mut self) { if self.armed.swap(false, Ordering::AcqRel) { let _ = self.cache.get_cached("/probe"); self.cache.invalidate("/probe"); self.hits.fetch_add(1, Ordering::AcqRel); } }
        }
        let (cache, hits) = (Cache::new(1, 4), Arc::new(AtomicUsize::new(0)));
        let mk = |c: &Arc<Cache<Reentrant>>, s| (Reentrant { cache: Arc::clone(c), armed: Arc::new(AtomicBool::new(false)), hits: Arc::clone(&hits) }, Duration::from_secs(s));
        let arm = |v: &Reentrant| v.armed.store(true, Ordering::Release);
        let v = cache.get_or_fetch("/a", || { let r = mk(&cache, 60); async move { Ok(r) } }).await.unwrap(); arm(&v); cache.invalidate("/a");
        let v = cache.get_or_fetch("/w/sub", || { let r = mk(&cache, 60); async move { Ok(r) } }).await.unwrap(); arm(&v); cache.invalidate_children(None, "/w/", &["sub"]);
        let v = cache.get_or_fetch("/r", || { let r = mk(&cache, 60); async move { Ok(r) } }).await.unwrap(); arm(&v); cache.remove_if("/r", |_| true);
        let v = cache.get_or_fetch("/c", || { let r = mk(&cache, 60); async move { Ok(r) } }).await.unwrap(); arm(&v); cache.clear();
        let v = cache.get_or_fetch("/e1", || { let r = mk(&cache, 60); async move { Ok(r) } }).await.unwrap(); arm(&v);
        let v2 = cache.get_or_fetch("/e2", || { let r = mk(&cache, 120); async move { Ok(r) } }).await.unwrap(); arm(&v2);
        let _ = cache.fetch_fresh("/e2", || { let r = mk(&cache, 60); async move { Ok(r) } }).await.unwrap();
        assert_eq!(hits.load(Ordering::Acquire), 6); drop(cache);
        let (c2, dropped) = (Cache::<u32>::new(4, 2), Arc::new(AtomicBool::new(false)));
        struct Flag(Arc<AtomicBool>);
        impl Drop for Flag { fn drop(&mut self) { self.0.store(true, Ordering::SeqCst); } }
        let d2 = Arc::clone(&dropped);
        let h = { let c = Arc::clone(&c2); tokio::spawn(async move { c.get_or_fetch("/z", move || async move { let _f = Flag(d2); tokio::time::sleep(Duration::from_secs(60)).await; Ok((1, Duration::from_secs(10))) }).await }) };
        settle().await; drop(c2); h.abort(); settle().await; assert!(dropped.load(Ordering::SeqCst));
    }
}


