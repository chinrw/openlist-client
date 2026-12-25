use std::collections::{BTreeMap, BTreeSet, BinaryHeap};
use std::future::{Future, poll_fn};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::Ordering::{Acquire, Release, SeqCst};
use std::sync::{Arc, Mutex, RwLock, Weak};
use std::{cmp::Reverse, mem, ops::Bound, pin::Pin, task::Poll, time::Duration};
use tokio::{sync::watch, time::Instant};

use crate::Error;

type Job<V> = (u64, Arc<str>, watch::Sender<Option<Result<V, Error>>>);
type Res<V> = Result<(V, Duration), Error>;
type Fut<V> = Pin<Box<dyn Future<Output = Res<V>> + Send>>;
type Heap = BinaryHeap<Reverse<(Instant, u64, Arc<str>)>>;
type Idx = (BTreeSet<Arc<str>>, Heap, usize, u64, usize);
#[repr(align(64))]
struct Shard<V>(RwLock<BTreeMap<Arc<str>, Slot<V>>>);
enum Slot<V> {
    Ready(u64, V, Instant),
    Pending(Arc<Job<V>>),
}
pub(crate) struct Cache<V> {
    shards: [Shard<V>; 64],
    idx: Mutex<Idx>,
    total: AtomicUsize,
    cap: usize,
    max_p: usize,
}

async fn poll_safe<V>(fut: &mut Fut<V>, k: &str) -> Res<V> {
    poll_fn(|cx| {
        catch_unwind(AssertUnwindSafe(|| fut.as_mut().poll(cx)))
            .unwrap_or_else(|_| Poll::Ready(Err(Error::protocol(k, "fetch panicked"))))
    })
    .await
}
fn notify_err<V: Clone>(j: &Job<V>) {
    if j.2.receiver_count() > 0 {
        let _ = j.2.send(Some(Err(Error::protocol(&j.1, "fetch panicked"))));
    }
}

struct Guard<V: Clone + Send + Sync + 'static>(Weak<Cache<V>>, Arc<Job<V>>, Option<Fut<V>>, bool);
impl<V: Clone + Send + Sync + 'static> Drop for Guard<V> {
    fn drop(&mut self) {
        if self.2.is_none() && !self.3 {
            return;
        }
        let Some(c) = self.0.upgrade() else {
            if self.3 {
                notify_err(&self.1);
            }
            return;
        };
        let (fut, mut idx) = (self.2.take(), c.idx.lock().unwrap());
        if let Some(f) = fut
            && self.1.2.receiver_count() > 0
            && let Ok(rt) = tokio::runtime::Handle::try_current()
        {
            rt.spawn(run_bg(Guard(self.0.clone(), self.1.clone(), None, true), f));
            return;
        }
        notify_err(&self.1);
        let rem = c.abort_job(&mut idx, &self.1);
        drop((idx, rem));
    }
}
async fn run_bg<V: Clone + Send + Sync + 'static>(mut g: Guard<V>, mut f: Fut<V>) {
    loop {
        tokio::select! {
            out = poll_safe(&mut f, &g.1.1) => {
                g.3 = false;
                match g.0.upgrade() {
                    Some(c) => { let _ = c.finish(&g.1, out, true); }
                    None => { let _ = g.1.2.send(Some(out.map(|(v, _)| v))); }
                }
                return;
            }
            () = g.1.2.closed() => {
                if let Some(c) = g.0.upgrade() {
                    let mut idx = c.idx.lock().unwrap();
                    if g.1.2.receiver_count() > 0 { continue; }
                    let rem = c.abort_job(&mut idx, &g.1);
                    drop((idx, rem));
                }
                g.3 = false;
                return;
            }
        }
    }
}

impl<V: Clone + Send + Sync + 'static> Cache<V> {
    pub(crate) fn new(cap: usize, max_p: usize) -> Arc<Self> {
        Arc::new(Self {
            shards: std::array::from_fn(|_| Shard(RwLock::new(BTreeMap::new()))),
            idx: Mutex::default(),
            total: AtomicUsize::new(0),
            cap,
            max_p,
        })
    }
    fn shard(&self, k: &str) -> &RwLock<BTreeMap<Arc<str>, Slot<V>>> {
        &self.shards[k
            .bytes()
            .fold(0usize, |a, b| a.wrapping_mul(31) ^ b as usize)
            & 63]
            .0
    }
    fn take(&self, idx: &mut Idx, k: &str, p: impl FnOnce(&Slot<V>) -> bool) -> Option<Slot<V>> {
        let mut m = self.shard(k).write().unwrap();
        let old = m.get(k).is_some_and(p).then(|| m.remove(k))??;
        drop(m);
        idx.0.remove(k);
        idx.2 -= usize::from(matches!(old, Slot::Ready(..)));
        self.total.fetch_sub(1, Release);
        Some(old)
    }
    fn abort_job(&self, idx: &mut Idx, j: &Job<V>) -> Option<Slot<V>> {
        idx.4 -= 1;
        self.take(idx, &j.1, |s| matches!(s, Slot::Pending(p) if p.0 == j.0))
    }
    pub(crate) fn get_cached(&self, k: &str) -> Option<V> {
        if self.total.load(Acquire) == 0 {
            return None;
        }
        match self.shard(k).read().unwrap().get(k) {
            Some(Slot::Ready(_, v, e)) if *e > Instant::now() => Some(v.clone()),
            _ => None,
        }
    }
    pub(crate) async fn get_or_fetch<F: Future<Output = Res<V>> + Send + 'static>(
        self: &Arc<Self>,
        k: &str,
        f: impl FnOnce() -> F,
    ) -> Result<V, Error> {
        self.fetch(k, false, || Box::pin(f())).await
    }
    pub(crate) async fn fetch_fresh<F: Future<Output = Res<V>> + Send + 'static>(
        self: &Arc<Self>,
        k: &str,
        f: impl FnOnce() -> F,
    ) -> Result<V, Error> {
        self.fetch(k, true, || Box::pin(f())).await
    }
    async fn fetch(
        self: &Arc<Self>,
        k: &str,
        fresh: bool,
        mk: impl FnOnce() -> Fut<V>,
    ) -> Result<V, Error> {
        if !fresh && let Some(v) = self.get_cached(k) {
            return Ok(v);
        }
        let step = {
            let mut idx = self.idx.lock().unwrap();
            let hit = (!fresh)
                .then(|| match self.shard(k).read().unwrap().get(k) {
                    Some(Slot::Ready(_, v, e)) if *e > Instant::now() => Some(Ok(v.clone())),
                    Some(Slot::Pending(j)) => Some(Err(j.2.subscribe())),
                    _ => None,
                })
                .flatten();
            match hit {
                Some(Ok(v)) => return Ok(v),
                Some(Err(rx)) => Err(rx),
                None if idx.4 >= self.max_p => return Err(Error::Busy),
                None => {
                    let (fut, id, sk) = (mk(), idx.3, Arc::<str>::from(k));
                    (idx.3, idx.4) = (id + 1, idx.4 + 1);
                    let j = Arc::new((id, sk.clone(), watch::channel(None).0));
                    let old = self
                        .shard(&sk)
                        .write()
                        .unwrap()
                        .insert(sk.clone(), Slot::Pending(j.clone()));
                    match &old {
                        Some(Slot::Ready(..)) => idx.2 -= 1,
                        None => {
                            idx.0.insert(sk);
                            self.total.fetch_add(1, SeqCst);
                        }
                        _ => {}
                    }
                    drop((idx, old));
                    Ok(Guard(Arc::downgrade(self), j, Some(fut), false))
                }
            }
        };
        match step {
            Err(mut rx) => rx
                .wait_for(Option::is_some)
                .await
                .map(|r| r.as_ref().unwrap().clone())
                .unwrap_or_else(|_| Err(Error::protocol(k, "fetch panicked"))),
            Ok(mut g) => {
                let out = poll_safe(g.2.as_mut().unwrap(), &g.1.1).await;
                drop(g.2.take());
                self.finish(&g.1, out, false)
            }
        }
    }
    fn finish(&self, j: &Job<V>, outcome: Res<V>, pub_all: bool) -> Result<V, Error> {
        let (mut ev, mut idx) = (Vec::new(), self.idx.lock().unwrap());
        idx.4 -= 1;
        let mut m = self.shard(&j.1).write().unwrap();
        if matches!(m.get(&j.1), Some(Slot::Pending(p)) if p.0 == j.0) {
            if let Ok((v, t)) = &outcome
                && !t.is_zero()
                && self.cap > 0
            {
                let exp = Instant::now() + (*t).min(Duration::from_secs(86_400));
                ev.extend(m.insert(j.1.clone(), Slot::Ready(j.0, v.clone(), exp)));
                drop(m);
                idx.2 += 1;
                idx.1.push(Reverse((exp, j.0, j.1.clone())));
                while idx.2 > self.cap
                    && let Some(Reverse((_, eid, ek))) = idx.1.pop()
                {
                    ev.extend(self.take(
                        &mut idx,
                        &ek,
                        |s| matches!(s, Slot::Ready(c, ..) if *c == eid),
                    ));
                }
                if idx.1.len() > idx.2.saturating_mul(4).max(64) {
                    idx.1.retain(|Reverse((_, id, k))| matches!(self.shard(k).read().unwrap().get(k), Some(Slot::Ready(c, ..)) if c == id));
                }
            } else {
                ev.extend(m.remove(&j.1));
                drop(m);
                idx.0.remove(&j.1);
                self.total.fetch_sub(1, Release);
            }
        } else {
            drop(m);
        }
        drop((idx, ev));
        let res = outcome.map(|(v, _)| v);
        if pub_all || j.2.receiver_count() > 0 {
            let _ = j.2.send(Some(res.clone()));
        }
        res
    }
    fn rm(&self, k: &str, p: impl FnOnce(&Slot<V>) -> bool) {
        if self.total.load(Acquire) != 0 {
            let mut idx = self.idx.lock().unwrap();
            let rem = self.take(&mut idx, k, p);
            drop((idx, rem));
        }
    }
    pub(crate) fn invalidate(&self, k: &str) {
        self.rm(k, |_| true);
    }
    pub(crate) fn remove_if(&self, k: &str, m: impl FnOnce(&V) -> bool) {
        self.rm(k, |s| matches!(s, Slot::Ready(_, v, _) if m(v)));
    }
    pub(crate) fn invalidate_children<S: AsRef<str>>(
        &self,
        par: Option<&str>,
        pre: &str,
        ns: &[S],
    ) {
        if self.total.load(Acquire) == 0 || (par.is_none() && ns.is_empty()) {
            return;
        }
        let (mut rem, mut idx) = (Vec::new(), self.idx.lock().unwrap());
        rem.extend(par.and_then(|p| self.take(&mut idx, p, |_| true)));
        let mut buf = String::from(pre);
        for n in ns {
            buf.truncate(pre.len());
            buf.push_str(n.as_ref());
            rem.extend(self.take(&mut idx, &buf, |_| true));
            buf.push('/');
            let b = buf.as_str();
            let ks: Vec<_> = idx
                .0
                .range::<str, _>((Bound::Included(b), Bound::Unbounded))
                .take_while(|k| k.starts_with(b))
                .cloned()
                .collect();
            rem.extend(ks.iter().filter_map(|k| self.take(&mut idx, k, |_| true)));
        }
        drop((idx, rem));
    }
    pub(crate) fn clear(&self) {
        if self.total.load(Acquire) == 0 {
            return;
        }
        let mut idx = self.idx.lock().unwrap();
        let old = (
            mem::take(&mut idx.0),
            mem::take(&mut idx.1),
            self.shards
                .each_ref()
                .map(|s| mem::take(&mut *s.0.write().unwrap())),
        );
        idx.2 = 0;
        self.total.store(0, Release);
        drop((idx, old));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::sync::atomic::AtomicBool;
    use tokio::sync::oneshot;

    struct Rng(u64);
    impl Rng {
        fn new() -> (u64, Self) {
            let s = std::env::var("OPENLIST_TEST_SEED")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(0x5EED_0F11_5700_CA01);
            (s, Self(s))
        }
        fn next(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let z = (self.0 ^ (self.0 >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            let z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^ (z >> 31)
        }
        fn pick(&mut self, n: usize) -> usize {
            (self.next() as usize) % n
        }
    }
    async fn settle() {
        for _ in 0..4 {
            tokio::task::yield_now().await;
        }
    }
    enum Out {
        Ok(u32, Duration),
        Err,
        Panic,
    }
    struct Fl {
        k: &'static str,
        ok: bool,
        tx: Option<oneshot::Sender<Out>>,
        ws: Vec<tokio::task::JoinHandle<Result<u32, Error>>>,
    }
    struct Dec(Arc<AtomicUsize>);
    impl Drop for Dec {
        fn drop(&mut self) {
            self.0.fetch_sub(1, SeqCst);
        }
    }
    fn spawn_f(
        c: &Arc<Cache<u32>>,
        k: &'static str,
        fresh: bool,
        act: &Arc<AtomicUsize>,
        mp: usize,
    ) -> (
        oneshot::Sender<Out>,
        tokio::task::JoinHandle<Result<u32, Error>>,
    ) {
        let ((tx, rx), c, a) = (oneshot::channel(), c.clone(), act.clone());
        (
            tx,
            tokio::spawn(async move {
                let f = move || async move {
                    assert!(a.fetch_add(1, SeqCst) < mp);
                    let _d = Dec(a);
                    match rx.await.unwrap() {
                        Out::Ok(v, d) => Ok((v, d)),
                        Out::Err => Err(Error::RateLimited),
                        Out::Panic => panic!("boom"),
                    }
                };
                if fresh {
                    c.fetch_fresh(k, f).await
                } else {
                    c.get_or_fetch(k, f).await
                }
            }),
        )
    }

    #[tokio::test(start_paused = true)]
    async fn cache_stateful_oracle_and_compaction() {
        const KEYS: &[&str] = &[
            "/", "/a", "/a-b", "/a.txt", "/a/1", "/a/b/2", "/w", "/w/sub", "/w/sub-2", "/w/sub/c",
            "/w/f",
        ];
        const TTLS: &[Duration] = &[
            Duration::ZERO,
            Duration::from_secs(5),
            Duration::from_secs(20),
            Duration::from_secs(60),
            Duration::MAX,
        ];
        let (seed, mut rng) = Rng::new();
        for &(cap, mp) in &[(1, 1), (2, 2), (4, 2), (8, 4)] {
            let (c, act) = (Cache::<u32>::new(cap, mp), Arc::new(AtomicUsize::new(0)));
            let (mut model, mut fls): (HashMap<&str, (u32, Instant)>, Vec<Fl>) =
                (HashMap::new(), Vec::new());
            for step in 0..75u32 {
                let (op, k) = (rng.pick(10), KEYS[rng.pick(KEYS.len())]);
                match op {
                    0 | 1 => {
                        let now = Instant::now();
                        model.retain(|_, (_, e)| *e > now);
                        if let Some(&(v, _)) = model.get(k) {
                            assert_eq!(
                                c.get_or_fetch(k, || async { Ok((999, Duration::from_secs(10))) })
                                    .await
                                    .unwrap(),
                                v
                            );
                        } else if let Some(fl) = fls.iter_mut().find(|f| f.k == k && f.ok) {
                            let cc = c.clone();
                            fl.ws.push(tokio::spawn(async move {
                                cc.get_or_fetch(k, || async { panic!("coalesce") }).await
                            }));
                            settle().await;
                        } else if fls.len() >= mp {
                            assert!(matches!(
                                c.get_or_fetch(k, || async { Ok((0, Duration::from_secs(5))) })
                                    .await,
                                Err(Error::Busy)
                            ));
                        } else {
                            let (tx, h) = spawn_f(&c, k, false, &act, mp);
                            fls.push(Fl {
                                k,
                                ok: true,
                                tx: Some(tx),
                                ws: vec![h],
                            });
                            settle().await;
                        }
                    }
                    2 if fls.len() >= mp => {
                        assert!(matches!(
                            c.fetch_fresh(k, || async { Ok((0, Duration::from_secs(5))) })
                                .await,
                            Err(Error::Busy)
                        ));
                    }
                    2 => {
                        model.remove(k);
                        for f in &mut fls {
                            if f.k == k {
                                f.ok = false;
                            }
                        }
                        let (tx, h) = spawn_f(&c, k, true, &act, mp);
                        fls.push(Fl {
                            k,
                            ok: true,
                            tx: Some(tx),
                            ws: vec![h],
                        });
                        settle().await;
                    }
                    3 | 4 if !fls.is_empty() => {
                        let mut fl = fls.remove(rng.pick(fls.len()));
                        let (kind, val, ttl) = (rng.pick(5), step + 1, TTLS[rng.pick(TTLS.len())]);
                        let _ = fl.tx.take().unwrap().send(match kind {
                            0 => Out::Err,
                            1 => Out::Panic,
                            _ => Out::Ok(val, ttl),
                        });
                        for w in fl.ws {
                            let r = w.await.unwrap();
                            match kind {
                                0 => assert!(matches!(r, Err(Error::RateLimited)), "{seed} {step}"),
                                1 => assert!(
                                    matches!(r, Err(Error::Protocol { .. })),
                                    "{seed} {step}"
                                ),
                                _ => assert_eq!(r.unwrap(), val, "{seed} {step}"),
                            }
                        }
                        if kind >= 2 && fl.ok && !ttl.is_zero() {
                            let now = Instant::now();
                            model.insert(fl.k, (val, now + ttl.min(Duration::from_secs(86_400))));
                            model.retain(|_, (_, e)| *e > now);
                            while model.len() > cap {
                                let me = model.values().map(|(_, e)| *e).min().unwrap();
                                let ev = *model
                                    .keys()
                                    .find(|&&ek| c.get_cached(ek).is_none())
                                    .unwrap();
                                assert_eq!(model[ev].1, me, "{seed} {cap} {step}");
                                model.remove(ev);
                            }
                        }
                    }
                    5 if !fls.is_empty() => {
                        let i = rng.pick(fls.len());
                        fls[i].ws.pop().unwrap().abort();
                        if fls[i].ws.is_empty() {
                            fls.remove(i);
                        }
                        settle().await;
                    }
                    6 => {
                        c.invalidate(k);
                        model.remove(k);
                        for f in &mut fls {
                            if f.k == k {
                                f.ok = false;
                            }
                        }
                    }
                    7 => {
                        let (p, pre, ns): (Option<&str>, &str, &[&str]) = match rng.pick(3) {
                            0 => (None, "/", &["a"]),
                            1 => (Some("/w"), "/w/", &["sub", "f"]),
                            _ => (Some("/"), "/", &[]),
                        };
                        c.invalidate_children(p, pre, ns);
                        let hit = |s: &str| {
                            p == Some(s)
                                || ns.iter().any(|n| {
                                    s.strip_prefix(pre).is_some_and(|r| {
                                        r == *n
                                            || r.starts_with(n)
                                                && r.as_bytes().get(n.len()) == Some(&b'/')
                                    })
                                })
                        };
                        model.retain(|s, _| !hit(s));
                        for f in &mut fls {
                            if hit(f.k) {
                                f.ok = false;
                            }
                        }
                    }
                    8 => {
                        let (hit, tgt) = (rng.pick(2) == 0, model.get(k).map(|&(v, _)| v));
                        c.remove_if(k, |v| hit && Some(*v) == tgt);
                        if hit && tgt.is_some() {
                            model.remove(k);
                        }
                    }
                    _ if rng.pick(3) == 0 => {
                        c.clear();
                        model.clear();
                        for f in &mut fls {
                            f.ok = false;
                        }
                    }
                    _ => tokio::time::advance(Duration::from_secs(1 + rng.next() % 25)).await,
                }
                let now = Instant::now();
                model.retain(|_, (_, e)| *e > now);
                for &ek in KEYS {
                    assert_eq!(
                        c.get_cached(ek),
                        model.get(ek).map(|&(v, _)| v),
                        "{seed} {cap} {step} {ek}"
                    );
                }
            }
            for mut fl in fls {
                for w in fl.ws.drain(..) {
                    w.abort();
                }
            }
            settle().await;
            assert_eq!(
                (act.load(SeqCst), c.idx.lock().unwrap().4),
                (0, 0),
                "{seed}"
            );
        }
        let c = Cache::new(2, 4);
        for i in 0..100u32 {
            c.fetch_fresh(
                "/hot",
                move || async move { Ok((i, Duration::from_secs(60))) },
            )
            .await
            .unwrap();
        }
        assert!(c.idx.lock().unwrap().1.len() <= 64);
    }

    #[tokio::test(start_paused = true)]
    async fn reentrant_drop_handoff_inv35_and_inv36() {
        #[derive(Clone)]
        struct R(Arc<Cache<R>>, Arc<AtomicBool>, Arc<AtomicUsize>);
        impl Drop for R {
            fn drop(&mut self) {
                if self.1.swap(false, Release) {
                    let _ = self.0.get_cached("/p");
                    self.0.invalidate("/p");
                    self.2.fetch_add(1, Release);
                }
            }
        }
        let (c, hits) = (Cache::new(1, 4), Arc::new(AtomicUsize::new(0)));
        let mk = |c: &Arc<Cache<R>>, s| {
            (
                R(c.clone(), Arc::new(AtomicBool::new(false)), hits.clone()),
                Duration::from_secs(s),
            )
        };
        let v = c
            .get_or_fetch("/a", || {
                let r = mk(&c, 60);
                async move { Ok(r) }
            })
            .await
            .unwrap();
        v.1.store(true, Release);
        c.invalidate("/a");
        let v = c
            .get_or_fetch("/w/s", || {
                let r = mk(&c, 60);
                async move { Ok(r) }
            })
            .await
            .unwrap();
        v.1.store(true, Release);
        c.invalidate_children(None, "/w/", &["s"]);
        let v = c
            .get_or_fetch("/r", || {
                let r = mk(&c, 60);
                async move { Ok(r) }
            })
            .await
            .unwrap();
        v.1.store(true, Release);
        c.remove_if("/r", |_| true);
        let v = c
            .get_or_fetch("/c", || {
                let r = mk(&c, 60);
                async move { Ok(r) }
            })
            .await
            .unwrap();
        v.1.store(true, Release);
        c.clear();
        let v = c
            .get_or_fetch("/e1", || {
                let r = mk(&c, 60);
                async move { Ok(r) }
            })
            .await
            .unwrap();
        v.1.store(true, Release);
        let v2 = c
            .get_or_fetch("/e2", || {
                let r = mk(&c, 120);
                async move { Ok(r) }
            })
            .await
            .unwrap();
        v2.1.store(true, Release);
        let _ = c
            .fetch_fresh("/e2", || {
                let r = mk(&c, 60);
                async move { Ok(r) }
            })
            .await
            .unwrap();
        assert_eq!(hits.load(Acquire), 6);

        // INV-35: invalidation right after Pending insertion on empty cache blocks stale commit.
        let c35: Arc<Cache<u32>> = Cache::new(4, 2);
        let cc = c35.clone();
        let v = c35
            .get_or_fetch("/w/f", move || async move {
                cc.invalidate_children(Some("/w"), "/w/", &["f"]);
                Ok((7, Duration::from_secs(60)))
            })
            .await
            .unwrap();
        assert_eq!((v, c35.get_cached("/w/f")), (7, None));

        // Caller #1 drop handoff delivers Ok to Waiter #2; post-Cache drop abort cancels fetch (INV-12c).
        let (ch, (tx, rx)) = (Cache::<u32>::new(4, 2), oneshot::channel());
        let h1 = {
            let c = ch.clone();
            tokio::spawn(async move {
                c.get_or_fetch("/h", || async move { rx.await.unwrap() })
                    .await
            })
        };
        settle().await;
        let h2 = {
            let c = ch.clone();
            tokio::spawn(
                async move { c.get_or_fetch("/h", || async move { panic!("join") }).await },
            )
        };
        settle().await;
        h1.abort();
        settle().await;
        let _ = tx.send(Ok((42, Duration::from_secs(60))));
        assert_eq!(h2.await.unwrap().unwrap(), 42);

        let (c2, dropped) = (Cache::<u32>::new(4, 2), Arc::new(AtomicBool::new(false)));
        struct F(Arc<AtomicBool>);
        impl Drop for F {
            fn drop(&mut self) {
                self.0.store(true, SeqCst);
            }
        }
        let d2 = dropped.clone();
        let h = {
            let c = c2.clone();
            tokio::spawn(async move {
                c.get_or_fetch("/z", move || async move {
                    let _f = F(d2);
                    tokio::time::sleep(Duration::from_secs(60)).await;
                    Ok((1, Duration::from_secs(10)))
                })
                .await
            })
        };
        settle().await;
        let h2 = {
            let c = c2.clone();
            tokio::spawn(
                async move { c.get_or_fetch("/z", || async move { panic!("join") }).await },
            )
        };
        settle().await;
        h.abort();
        settle().await;
        drop(c2);
        h2.abort();
        settle().await;
        assert!(dropped.load(SeqCst));

        // INV-36: dropping Driver outside a Tokio runtime wakes Waiter #2 without deadlocking.
        let c36 = Cache::<u32>::new(4, 1);
        let j: Arc<Job<u32>> = Arc::new((0, Arc::from("/o"), watch::channel(None).0));
        let mut rx = j.2.subscribe();
        c36.idx.lock().unwrap().4 = 1;
        c36.idx.lock().unwrap().0.insert(j.1.clone());
        c36.shard(&j.1)
            .write()
            .unwrap()
            .insert(j.1.clone(), Slot::Pending(j.clone()));
        c36.total.fetch_add(1, SeqCst);
        let g = Guard(
            Arc::downgrade(&c36),
            j,
            Some(Box::pin(std::future::pending())),
            false,
        );
        std::thread::spawn(move || drop(g)).join().unwrap();
        assert!(matches!(
            rx.wait_for(Option::is_some)
                .await
                .unwrap()
                .as_ref()
                .unwrap(),
            Err(Error::Protocol { .. })
        ));
        assert_eq!((c36.idx.lock().unwrap().4, c36.total.load(Acquire)), (0, 0));
    }
}
