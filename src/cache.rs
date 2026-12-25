use crate::Error;
use std::collections::{BTreeSet, BinaryHeap, HashMap};
use std::future::{Future, poll_fn};
use std::hash::{BuildHasherDefault, Hasher};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::Ordering::{Acquire, Release, SeqCst};
use std::sync::{Arc, Mutex, RwLock, Weak};
use std::{cmp::Reverse, mem, ops::Bound, pin::Pin, task::Poll, time::Duration};
use tokio::{sync::watch, time::Instant};

#[derive(Default)]
struct Fx(u64);
impl Hasher for Fx {
    fn write(&mut self, mut b: &[u8]) {
        const K: u64 = 0x517c_c1b7_2722_0a95;
        while let Some((c, r)) = b.split_first_chunk::<8>() {
            self.0 = (self.0.rotate_left(5) ^ u64::from_ne_bytes(*c)).wrapping_mul(K);
            b = r;
        }
        for &x in b {
            self.0 = (self.0.rotate_left(5) ^ x as u64).wrapping_mul(K);
        }
    }
    fn finish(&self) -> u64 {
        self.0
    }
}

type FxMap<V> = HashMap<Arc<str>, Slot<V>, BuildHasherDefault<Fx>>;
type Job<V> = (u64, Arc<str>, watch::Sender<Option<Result<V, Error>>>);
type Res<V> = Result<(V, Duration), Error>;
type Fut<V> = Pin<Box<dyn Future<Output = Res<V>> + Send>>;
type Heap = BinaryHeap<Reverse<(Instant, u64, Arc<str>)>>;
type Idx = (BTreeSet<Arc<str>>, Heap, usize, u64, usize);
#[repr(align(64))]
struct Shard<V>(RwLock<FxMap<V>>);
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
struct Guard<V: Clone + Send + Sync + 'static>(Weak<Cache<V>>, Arc<Job<V>>, Option<Fut<V>>, bool);
impl<V: Clone + Send + Sync + 'static> Drop for Guard<V> {
    fn drop(&mut self) {
        if self.2.is_none() && !self.3 {
            return;
        }
        let Some(c) = self.0.upgrade() else {
            if self.3 && self.1.2.receiver_count() > 0 {
                let _ = self
                    .1
                    .2
                    .send(Some(Err(Error::protocol(&self.1.1, "fetch panicked"))));
            }
            return;
        };
        let (fut, mut idx) = (self.2.take(), c.idx.lock().unwrap());
        if let Some(f) = fut
            && self.1.2.receiver_count() > 0
            && let Ok(rt) = tokio::runtime::Handle::try_current()
        {
            drop(idx); // INV-36: never hold idx across spawn/JoinHandle drop.
            rt.spawn(run_bg(Guard(self.0.clone(), self.1.clone(), None, true), f));
            return;
        }
        if self.1.2.receiver_count() > 0 {
            let _ = self
                .1
                .2
                .send(Some(Err(Error::protocol(&self.1.1, "fetch panicked"))));
        }
        let rem = c.abort(&mut idx, &self.1);
        drop((idx, rem));
    }
}
async fn run_bg<V: Clone + Send + Sync + 'static>(mut g: Guard<V>, mut f: Fut<V>) {
    loop {
        tokio::select! {
            out = poll_safe(&mut f, &g.1.1) => {
                g.3 = false;
                if let Some(c) = g.0.upgrade() { let _ = c.finish(&g.1, out); } else if g.1.2.receiver_count() > 0 { let _ = g.1.2.send(Some(out.map(|(v, _)| v))); }
                return;
            }
            () = g.1.2.closed() => {
                if let Some(c) = g.0.upgrade() {
                    let mut idx = c.idx.lock().unwrap();
                    if g.1.2.receiver_count() > 0 { continue; }
                    let rem = c.abort(&mut idx, &g.1);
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
            shards: std::array::from_fn(|_| Shard(RwLock::new(FxMap::default()))),
            idx: Mutex::default(),
            total: AtomicUsize::new(0),
            cap,
            max_p,
        })
    }
    fn sh(&self, k: &str) -> &RwLock<FxMap<V>> {
        let mut h = Fx::default();
        h.write(k.as_bytes());
        &self.shards[((h.0 >> 26) as usize) & 63].0
    }
    fn take(&self, idx: &mut Idx, k: &str, p: impl FnOnce(&Slot<V>) -> bool) -> Option<Slot<V>> {
        let mut m = self.sh(k).write().unwrap();
        let old = m.get(k).is_some_and(p).then(|| m.remove(k))??;
        drop(m);
        idx.0.remove(k);
        idx.2 -= usize::from(matches!(old, Slot::Ready(..)));
        self.total.fetch_sub(1, Release);
        Some(old)
    }
    fn abort(&self, idx: &mut Idx, j: &Job<V>) -> Option<Slot<V>> {
        idx.4 -= 1;
        self.take(idx, &j.1, |s| matches!(s, Slot::Pending(p) if p.0 == j.0))
    }
    pub(crate) fn get_cached(&self, k: &str) -> Option<V> {
        if self.total.load(Acquire) == 0 {
            return None;
        }
        match self.sh(k).read().unwrap().get(k) {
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
        fr: bool,
        mk: impl FnOnce() -> Fut<V>,
    ) -> Result<V, Error> {
        if !fr && let Some(v) = self.get_cached(k) {
            return Ok(v);
        }
        let mut g = {
            let mut idx = self.idx.lock().unwrap();
            let join = if fr {
                None
            } else {
                let s = self.sh(k).read().unwrap();
                match s.get(k) {
                    Some(Slot::Ready(_, v, e)) if *e > Instant::now() => return Ok(v.clone()),
                    Some(Slot::Pending(j)) => Some(j.2.subscribe()),
                    _ => None,
                }
            };
            if let Some(mut rx) = join {
                drop(idx);
                return rx
                    .wait_for(Option::is_some)
                    .await
                    .map(|r| r.as_ref().unwrap().clone())
                    .unwrap_or_else(|_| Err(Error::protocol(k, "fetch panicked")));
            }
            if idx.4 >= self.max_p {
                return Err(Error::Busy);
            }
            let (fut, id, sk) = (mk(), idx.3, Arc::<str>::from(k));
            (idx.3, idx.4) = (id + 1, idx.4 + 1);
            let j = Arc::new((id, sk.clone(), watch::channel(None).0));
            let old = self
                .sh(&sk)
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
            Guard(Arc::downgrade(self), j, Some(fut), false)
        };
        let out = poll_safe(g.2.as_mut().unwrap(), &g.1.1).await;
        drop(g.2.take());
        self.finish(&g.1, out)
    }
    fn finish(&self, j: &Job<V>, out: Res<V>) -> Result<V, Error> {
        let (mut ev, mut idx) = (Vec::new(), self.idx.lock().unwrap());
        idx.4 -= 1;
        let mut m = self.sh(&j.1).write().unwrap();
        if matches!(m.get(&j.1), Some(Slot::Pending(p)) if p.0 == j.0) {
            if let Ok((v, t)) = &out
                && !t.is_zero()
                && self.cap > 0
            {
                let exp = Instant::now() + (*t).min(Duration::from_secs(86_400));
                ev.extend(m.insert(j.1.clone(), Slot::Ready(j.0, v.clone(), exp)));
                drop(m);
                idx.2 += 1;
                idx.1.push(Reverse((exp, j.0, j.1.clone())));
                while idx.2 > self.cap
                    && let Some(Reverse((_, id, k))) = idx.1.pop()
                {
                    ev.extend(self.take(
                        &mut idx,
                        &k,
                        |s| matches!(s, Slot::Ready(c, ..) if *c == id),
                    ));
                }
                if idx.1.len() > idx.2.saturating_mul(4).max(64) {
                    idx.1.retain(|Reverse((_, id, k))| matches!(self.sh(k).read().unwrap().get(k), Some(Slot::Ready(c, ..)) if c == id));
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
        let res = out.map(|(v, _)| v);
        if j.2.receiver_count() > 0 {
            let _ = j.2.send(Some(res.clone()));
        }
        res
    }
    fn rm(&self, k: &str, p: impl FnOnce(&Slot<V>) -> bool) {
        if self.total.load(Acquire) != 0 {
            let mut idx = self.idx.lock().unwrap();
            let r = self.take(&mut idx, k, p);
            drop((idx, r));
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
    use std::sync::atomic::AtomicBool;
    use tokio::sync::oneshot;

    async fn yld() {
        for _ in 0..4 {
            tokio::task::yield_now().await;
        }
    }
    fn rng(s: &mut u64) -> u64 {
        *s = s.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let z = (*s ^ (*s >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        let z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    #[tokio::test(start_paused = true)]
    async fn cache_oracle_and_compaction() {
        const KS: &[&str] = &[
            "/", "/a", "/a-b", "/a/1", "/w", "/w/sub", "/w/sub-2", "/w/sub/c",
        ];
        const TS: &[Duration] = &[
            Duration::ZERO,
            Duration::from_secs(5),
            Duration::from_secs(20),
            Duration::MAX,
        ];
        struct Dec(Arc<AtomicUsize>);
        impl Drop for Dec {
            fn drop(&mut self) {
                self.0.fetch_sub(1, SeqCst);
            }
        }
        let mut s = std::env::var("OPENLIST_TEST_SEED")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(0x5EED_CA01u64);
        for &(cap, mp) in &[(1, 1), (4, 2)] {
            let (c, act, mut mdl) = (
                Cache::<u32>::new(cap, mp),
                Arc::new(AtomicUsize::new(0)),
                HashMap::<&str, (u32, Instant)>::new(),
            );
            type Flight<'a> = (
                &'a str,
                bool,
                oneshot::Sender<Res<u32>>,
                Vec<tokio::task::JoinHandle<Result<u32, Error>>>,
            );
            let mut fls: Vec<Flight<'_>> = vec![];
            for step in 0..90u32 {
                let (op, k) = (rng(&mut s) % 10, KS[(rng(&mut s) as usize) % KS.len()]);
                mdl.retain(|_, (_, e)| *e > Instant::now());
                match op {
                    0..=2 => {
                        let fr = op == 2;
                        if !fr && let Some(&(v, _)) = mdl.get(k) {
                            assert_eq!(
                                c.get_or_fetch(k, || async { Ok((999, Duration::from_secs(9))) })
                                    .await
                                    .unwrap(),
                                v
                            );
                        } else if !fr && let Some(fl) = fls.iter_mut().find(|f| f.0 == k && f.1) {
                            let cc = c.clone();
                            fl.3.push(tokio::spawn(async move {
                                cc.get_or_fetch(k, || async { panic!() }).await
                            }));
                        } else if fls.len() >= mp {
                            let f = || async { Ok((0, Duration::from_secs(5))) };
                            assert!(matches!(
                                if fr {
                                    c.fetch_fresh(k, f).await
                                } else {
                                    c.get_or_fetch(k, f).await
                                },
                                Err(Error::Busy)
                            ));
                        } else {
                            if fr {
                                mdl.remove(k);
                                fls.iter_mut()
                                    .filter(|f| f.0 == k)
                                    .for_each(|f| f.1 = false);
                            }
                            let ((tx, rx), cc, a) =
                                (oneshot::channel::<Res<u32>>(), c.clone(), act.clone());
                            fls.push((
                                k,
                                true,
                                tx,
                                vec![tokio::spawn(async move {
                                    let f = move || async move {
                                        assert!(a.fetch_add(1, SeqCst) < mp);
                                        let _d = Dec(a);
                                        let r = rx.await.unwrap();
                                        assert!(!matches!(r, Err(Error::Busy)));
                                        r
                                    };
                                    if fr {
                                        cc.fetch_fresh(k, f).await
                                    } else {
                                        cc.get_or_fetch(k, f).await
                                    }
                                })],
                            ));
                        }
                        yld().await;
                    }
                    3 | 4 if !fls.is_empty() => {
                        let (fk, ok, tx, ws) = fls.remove((rng(&mut s) as usize) % fls.len());
                        let (kd, val, ttl) = (
                            rng(&mut s) % 5,
                            step + 1,
                            TS[(rng(&mut s) as usize) % TS.len()],
                        );
                        let _ = tx.send(match kd {
                            0 => Err(Error::RateLimited),
                            1 => Err(Error::Busy),
                            _ => Ok((val, ttl)),
                        });
                        for w in ws {
                            match (kd, w.await.unwrap()) {
                                (0, Err(Error::RateLimited)) | (1, Err(Error::Protocol { .. })) => {
                                }
                                (2.., Ok(v)) if v == val => {}
                                x => panic!("{x:?}"),
                            }
                        }
                        if kd >= 2 && ok && !ttl.is_zero() {
                            mdl.insert(
                                fk,
                                (val, Instant::now() + ttl.min(Duration::from_secs(86_400))),
                            );
                            while mdl.len() > cap {
                                let me = mdl.values().map(|(_, e)| *e).min().unwrap();
                                let ev =
                                    *mdl.keys().find(|&&ek| c.get_cached(ek).is_none()).unwrap();
                                assert_eq!(mdl[ev].1, me);
                                mdl.remove(ev);
                            }
                        }
                    }
                    5 if !fls.is_empty() => {
                        let i = (rng(&mut s) as usize) % fls.len();
                        fls[i].3.pop().unwrap().abort();
                        if fls[i].3.is_empty() {
                            fls.remove(i);
                        }
                        yld().await;
                    }
                    6 => {
                        c.invalidate(k);
                        mdl.remove(k);
                        fls.iter_mut()
                            .filter(|f| f.0 == k)
                            .for_each(|f| f.1 = false);
                    }
                    7 => {
                        let (p, pre, ns): (Option<&str>, &str, &[&str]) = if rng(&mut s) & 1 == 0 {
                            (None, "/", &["a"])
                        } else {
                            (Some("/w"), "/w/", &["sub"])
                        };
                        c.invalidate_children(p, pre, ns);
                        let hit = |x: &str| {
                            p == Some(x)
                                || ns.iter().any(|n| {
                                    x.strip_prefix(pre).is_some_and(|r| {
                                        r == *n
                                            || (r.starts_with(n)
                                                && r.as_bytes().get(n.len()) == Some(&b'/'))
                                    })
                                })
                        };
                        mdl.retain(|x, _| !hit(x));
                        fls.iter_mut()
                            .filter(|f| hit(f.0))
                            .for_each(|f| f.1 = false);
                    }
                    8 => {
                        let (h, t) = (rng(&mut s) & 1 == 0, mdl.get(k).map(|&(v, _)| v));
                        c.remove_if(k, |v| h && Some(*v) == t);
                        if h && t.is_some() {
                            mdl.remove(k);
                        }
                    }
                    _ if rng(&mut s).is_multiple_of(3) => {
                        c.clear();
                        mdl.clear();
                        fls.iter_mut().for_each(|f| f.1 = false);
                    }
                    _ => tokio::time::advance(Duration::from_secs(1 + rng(&mut s) % 25)).await,
                }
                mdl.retain(|_, (_, e)| *e > Instant::now());
                for &ek in KS {
                    assert_eq!(c.get_cached(ek), mdl.get(ek).map(|&(v, _)| v));
                }
            }
            for (_, _, _, ws) in fls {
                ws.into_iter().for_each(|w| w.abort());
            }
            yld().await;
            assert_eq!((act.load(SeqCst), c.idx.lock().unwrap().4), (0, 0));
        }
        let c = Cache::new(2, 4);
        for i in 0..100u32 {
            c.fetch_fresh(
                "/h",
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
        for op in 0..6 {
            let (cc, h, k, t) = (
                c.clone(),
                hits.clone(),
                if op == 4 {
                    "/e1"
                } else if op == 5 {
                    "/e2"
                } else {
                    "/x"
                },
                if op == 5 { 120 } else { 60 },
            );
            c.get_or_fetch(k, move || async move {
                Ok((
                    R(cc, Arc::new(AtomicBool::new(false)), h),
                    Duration::from_secs(t),
                ))
            })
            .await
            .unwrap()
            .1
            .store(true, Release);
            let (cc, h) = (c.clone(), hits.clone());
            match op {
                0 => c.invalidate(k),
                1 => c.invalidate_children(None, "/", &["x"]),
                2 => c.remove_if(k, |_| true),
                3 => c.clear(),
                _ => {
                    let _ = c
                        .fetch_fresh("/e2", move || async move {
                            Ok((
                                R(cc, Arc::new(AtomicBool::new(false)), h),
                                Duration::from_secs(60),
                            ))
                        })
                        .await;
                }
            }
        }
        assert_eq!(hits.load(Acquire), 6);
        let (c35, (ch, (tx, rx))) = (
            Cache::<u32>::new(4, 2),
            (Cache::<u32>::new(4, 2), oneshot::channel()),
        );
        let cc = c35.clone();
        assert_eq!(
            (
                c35.get_or_fetch("/w/f", move || async move {
                    cc.invalidate_children(Some("/w"), "/w/", &["f"]);
                    Ok((7, Duration::from_secs(60)))
                })
                .await
                .unwrap(),
                c35.get_cached("/w/f")
            ),
            (7, None)
        );
        let (a, b) = (ch.clone(), ch.clone());
        let h1 = tokio::spawn(async move {
            a.get_or_fetch("/h", || async move { rx.await.unwrap() })
                .await
        });
        yld().await;
        let h2 =
            tokio::spawn(async move { b.get_or_fetch("/h", || async move { panic!() }).await });
        yld().await;
        h1.abort();
        yld().await;
        let _ = tx.send(Ok((42, Duration::from_secs(60))));
        assert_eq!(h2.await.unwrap().unwrap(), 42);
        let (c2, dropped) = (Cache::<u32>::new(4, 2), Arc::new(AtomicBool::new(false)));
        struct F(Arc<AtomicBool>);
        impl Drop for F {
            fn drop(&mut self) {
                self.0.store(true, SeqCst);
            }
        }
        let (a, b, d2) = (c2.clone(), c2.clone(), dropped.clone());
        let h = tokio::spawn(async move {
            a.get_or_fetch("/z", move || async move {
                let _f = F(d2);
                tokio::time::sleep(Duration::from_secs(60)).await;
                Ok((1, Duration::from_secs(10)))
            })
            .await
        });
        yld().await;
        let h2 =
            tokio::spawn(async move { b.get_or_fetch("/z", || async move { panic!() }).await });
        yld().await;
        h.abort();
        yld().await;
        drop(c2);
        h2.abort();
        yld().await;
        assert!(dropped.load(SeqCst));
        let (c36, j): (_, Arc<Job<u32>>) = (
            Cache::<u32>::new(4, 1),
            Arc::new((0, Arc::from("/o"), watch::channel(None).0)),
        );
        let mut rx = j.2.subscribe();
        {
            let mut i = c36.idx.lock().unwrap();
            i.4 = 1;
            i.0.insert(j.1.clone());
        }
        c36.sh(&j.1)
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
