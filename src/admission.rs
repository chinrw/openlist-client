use std::future::Future;
use std::sync::Mutex;
use std::sync::atomic::Ordering::{AcqRel, Acquire, Release, SeqCst};
use std::sync::atomic::{AtomicU64, fence};
use std::time::{Duration, SystemTime};
use tokio::sync::{Mutex as AsyncMutex, Notify, Semaphore, SemaphorePermit};
use tokio::time::Instant;

use crate::Error;

const M24: u64 = (1 << 24) - 1;
#[repr(align(64))]
#[derive(Default)]
struct Pad<T>(T);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RequestClass {
    List,
    Link,
    Mutate,
    Control,
}
pub(crate) struct WaitBudget(Duration);
impl WaitBudget {
    pub(crate) fn new(d: Duration) -> Self {
        Self(d)
    }
    pub(crate) fn covers(&self, w: Duration) -> bool {
        w <= self.0
    }
}

/// A snapshot of the adaptive limits, for logs and status pages.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Limits {
    /// Current link requests per second.
    pub link_rate: f64,
    /// Current `fs/remove` requests per second.
    pub mutate_rate: f64,
    /// Current number of listings allowed in flight.
    pub list_window: usize,
    /// Time left in a client-wide pause after a 429 or 503.
    pub cooldown: Duration,
}

fn ns(e: Instant) -> u64 {
    Instant::now()
        .saturating_duration_since(e)
        .as_nanos()
        .min(u64::MAX as u128) as u64
}
fn left(e: Instant, u: &AtomicU64) -> Duration {
    let dl = u.load(Acquire);
    if dl == 0 {
        Duration::ZERO
    } else {
        Duration::from_nanos(dl.saturating_sub(ns(e)))
    }
}
fn ext(e: Instant, u: &AtomicU64, d: Duration, cap: u64) -> bool {
    let add = (d.as_nanos().min(u64::MAX as u128) as u64).min(cap * 1_000_000_000);
    let cand = ns(e).saturating_add(add).max(1);
    add != 0 && u.fetch_max(cand, SeqCst) < cand
}
async fn until(n: &Notify, ok: impl Fn() -> bool) {
    while !ok() {
        let f = n.notified();
        tokio::pin!(f);
        f.as_mut().enable();
        fence(SeqCst);
        if !ok() {
            f.await;
        }
    }
}
async fn wait_cd(n: &Notify, b: &mut WaitBudget, rem: impl Fn() -> Duration) -> Result<(), Error> {
    if rem().is_zero() {
        return Ok(());
    }
    loop {
        let f = n.notified();
        tokio::pin!(f);
        f.as_mut().enable();
        fence(SeqCst);
        let w = rem();
        if w.is_zero() {
            return Ok(());
        }
        if !b.covers(w) {
            return Err(Error::RateLimited);
        }
        let t0 = Instant::now();
        tokio::select! { () = tokio::time::sleep(w) => {} () = f => {} }
        b.0 = b.0.saturating_sub(t0.elapsed());
    }
}

struct Pacer(f64, AtomicU64, Mutex<(f64, Instant, u32)>, AsyncMutex<()>);
impl Pacer {
    fn new(r: f64) -> Self {
        Self(
            r,
            AtomicU64::new(r.to_bits()),
            Mutex::new((r, Instant::now(), 0)),
            AsyncMutex::new(()),
        )
    }
    fn reserve(&self, now: Instant, take: bool) -> Duration {
        let mut s = self.2.lock().unwrap();
        let w = s.1.saturating_duration_since(now);
        if take && w.is_zero() {
            s.1 = now + Duration::from_secs_f64(s.0.recip());
        }
        w
    }
    fn adapt(&self, at: Option<Instant>) {
        if self.0.is_infinite() || (at.is_none() && f64::from_bits(self.1.load(Acquire)) >= self.0)
        {
            return;
        }
        let (mut s, fl) = (self.2.lock().unwrap(), 0.1_f64.min(self.0));
        if let Some(now) = at {
            (s.2, s.0) = (0, (s.0 / 2.0).max(fl));
            s.1 = s.1.max(now + Duration::from_secs_f64(s.0.recip()));
        } else if s.0 < self.0 {
            s.2 += 1;
            if s.2 < 20 {
                return;
            }
            (s.2, s.0) = (0, (s.0 + (self.0 / 10.0).max(fl)).min(self.0));
        } else {
            return;
        }
        self.1.store(s.0.to_bits(), Release);
    }
}

pub(crate) struct Admission {
    epoch: Instant,
    slots: Pad<Semaphore>,
    win: Pad<AtomicU64>, // (waiters:16 << 48) | (size:24 << 24) | in_flight:24
    cool: Pad<AtomicU64>,
    xfer: Pad<AtomicU64>,
    cool_n: Notify,
    xfer_n: Notify,
    win_n: Notify,
    win_lim: u32,
    win_st: Mutex<u32>,
    link: Pacer,
    mutate: Pacer,
}
pub(crate) struct Permit<'a> {
    _w: Option<WinGuard<'a>>,
    _s: SemaphorePermit<'a>,
}
struct WinGuard<'a>(&'a Admission, bool);
impl Drop for WinGuard<'_> {
    fn drop(&mut self) {
        if self.1 {
            self.0.win.0.fetch_sub(1u64 << 48, AcqRel);
            return;
        }
        let p = self.0.win.0.fetch_sub(1, SeqCst);
        if (p & M24) - 1 < ((p >> 24) & M24) && (p >> 48) > 0 {
            self.0.win_n.notify_one();
        }
    }
}

impl Admission {
    pub(crate) fn new(slots: usize, list: usize, link: f64, mutate: f64) -> Self {
        let l = list.min(M24 as usize) as u32;
        Self {
            epoch: Instant::now(),
            slots: Pad(Semaphore::new(slots)),
            win: Pad(AtomicU64::new(u64::from(l) << 24)),
            cool: Pad::default(),
            xfer: Pad::default(),
            cool_n: Notify::new(),
            xfer_n: Notify::new(),
            win_n: Notify::new(),
            win_lim: l,
            win_st: Mutex::new(0),
            link: Pacer::new(link),
            mutate: Pacer::new(mutate),
        }
    }
    fn enter(&self) -> bool {
        let mut c = self.win.0.load(Acquire);
        while (c & M24) < ((c >> 24) & M24) {
            match self.win.0.compare_exchange_weak(c, c + 1, AcqRel, Acquire) {
                Ok(_) => return true,
                Err(a) => c = a,
            }
        }
        false
    }
    pub(crate) fn cooldown_left(&self) -> Duration {
        left(self.epoch, &self.cool.0)
    }
    pub(crate) fn transfer_cooldown_left(&self) -> Duration {
        left(self.epoch, &self.xfer.0)
    }
    pub(crate) fn check_cooldown_budget(&self, b: &WaitBudget) -> Result<(), Error> {
        b.covers(self.cooldown_left())
            .then_some(())
            .ok_or(Error::RateLimited)
    }
    pub(crate) fn limits(&self) -> Limits {
        Limits {
            link_rate: f64::from_bits(self.link.1.load(Acquire)),
            mutate_rate: f64::from_bits(self.mutate.1.load(Acquire)),
            list_window: ((self.win.0.load(Acquire) >> 24) & M24) as usize,
            cooldown: self.cooldown_left(),
        }
    }
    async fn race<T>(&self, f: impl Future<Output = T>) -> Option<T> {
        tokio::select! { v = f => Some(v), () = until(&self.cool_n, || !self.cooldown_left().is_zero()) => None }
    }
    async fn slot(&self) -> Option<SemaphorePermit<'_>> {
        if let Ok(s) = self.slots.0.try_acquire() {
            return Some(s);
        }
        self.race(self.slots.0.acquire())
            .await
            .map(|r| r.expect("closed"))
    }
    async fn paced(&self, p: &Pacer) -> Option<SemaphorePermit<'_>> {
        if p.0.is_infinite() {
            return self.slot().await;
        }
        let _g = p.3.lock().await;
        while self.cooldown_left().is_zero() {
            let w = p.reserve(Instant::now(), false);
            if !w.is_zero() {
                self.race(tokio::time::sleep(w)).await?;
                continue;
            }
            let s = self.slot().await?;
            if self.cooldown_left().is_zero() && p.reserve(Instant::now(), true).is_zero() {
                return Some(s);
            }
        }
        None
    }
    pub(crate) async fn acquire(
        &self,
        c: RequestClass,
        b: &mut WaitBudget,
    ) -> Result<Permit<'_>, Error> {
        loop {
            wait_cd(&self.cool_n, b, || self.cooldown_left()).await?;
            let (w, s) = match c {
                RequestClass::Link => (None, self.paced(&self.link).await),
                RequestClass::Mutate => (None, self.paced(&self.mutate).await),
                RequestClass::Control => (None, self.slot().await),
                RequestClass::List => {
                    let wp = if self.enter() {
                        WinGuard(self, false)
                    } else {
                        self.win.0.fetch_add(1u64 << 48, AcqRel);
                        let _g = WinGuard(self, true);
                        if self
                            .race(until(&self.win_n, || self.enter()))
                            .await
                            .is_none()
                        {
                            continue;
                        }
                        WinGuard(self, false)
                    };
                    (Some(wp), self.slot().await)
                }
            };
            if let Some(s) = s
                && self.cooldown_left().is_zero()
            {
                return Ok(Permit { _w: w, _s: s });
            }
        }
    }
    pub(crate) async fn wait_transfer_cooldown(&self, b: &mut WaitBudget) -> Result<(), Error> {
        wait_cd(&self.xfer_n, b, || {
            self.cooldown_left().max(self.transfer_cooldown_left())
        })
        .await
    }
    pub(crate) fn extend_cooldown(&self, d: Duration) {
        if ext(self.epoch, &self.cool.0, d, 86_400) {
            self.cool_n.notify_waiters();
            self.xfer_n.notify_waiters();
        }
    }
    pub(crate) fn extend_transfer_cooldown(&self, d: Duration) {
        if ext(self.epoch, &self.xfer.0, d, 300) {
            self.xfer_n.notify_waiters();
        }
    }
    pub(crate) fn on_success(&self, c: RequestClass) {
        self.fb(c, false);
    }
    pub(crate) fn on_throttle(&self, c: RequestClass) {
        self.fb(c, true);
    }
    fn fb(&self, c: RequestClass, th: bool) {
        match c {
            RequestClass::Link => self.link.adapt(th.then(Instant::now)),
            RequestClass::Mutate => self.mutate.adapt(th.then(Instant::now)),
            RequestClass::List => {
                let sz = || ((self.win.0.load(Acquire) >> 24) & M24) as u32;
                if !th && sz() >= self.win_lim {
                    return;
                }
                let (mut st, old) = (self.win_st.lock().unwrap(), sz());
                if th {
                    *st = 0;
                    let sub = old - (old / 2).max(1);
                    if sub > 0 {
                        self.win.0.fetch_sub(u64::from(sub) << 24, AcqRel);
                    }
                } else if old < self.win_lim {
                    *st += 1;
                    if *st < 20 {
                        return;
                    }
                    *st = 0;
                    let p = self.win.0.fetch_add(1u64 << 24, SeqCst);
                    if (p & M24) < ((p >> 24) & M24) + 1 && (p >> 48) > 0 {
                        self.win_n.notify_one();
                    }
                }
            }
            RequestClass::Control => {}
        }
    }
}

/// Parses `Retry-After` as seconds or an HTTP date.
pub(crate) fn retry_after(v: Option<&str>, now: SystemTime) -> Option<Duration> {
    let s = v?.trim();
    if !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) {
        return Some(Duration::from_secs(s.parse().unwrap_or(u64::MAX)));
    }
    httpdate::parse_http_date(s)
        .ok()
        .map(|d| d.duration_since(now).unwrap_or_default())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use tokio::task::JoinHandle;

    struct Rng(u64);
    impl Rng {
        fn new() -> (u64, Self) {
            let s = std::env::var("OPENLIST_TEST_SEED")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(0x5EED_0F11_5700_AD01);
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
    fn spawn_acq(
        a: &Arc<Admission>,
        cls: RequestClass,
        d: Duration,
    ) -> JoinHandle<(Result<(), Error>, Instant)> {
        let a = a.clone();
        tokio::spawn(async move {
            (
                a.acquire(cls, &mut WaitBudget::new(d)).await.map(|_| ()),
                Instant::now(),
            )
        })
    }
    async fn settle() {
        for _ in 0..4 {
            tokio::task::yield_now().await;
        }
    }
    fn wc(a: &Admission) -> (u64, u64) {
        let v = a.win.0.load(Acquire);
        (v & M24, v >> 48)
    }

    #[tokio::test(start_paused = true)]
    async fn aimd_pacer_and_window_oracle() {
        let (seed, mut rng) = Rng::new();
        for &cfg in &[0.001, 0.05, 0.5, 1.0, 2.5, 100.0, f64::MAX, f64::INFINITY] {
            let (p, mut r, mut st, mut nx) = (Pacer::new(cfg), cfg, 0u32, Instant::now());
            let (fl, step) = (0.1_f64.min(cfg), (cfg / 10.0).max(0.1_f64.min(cfg)));
            for _ in 0..120 {
                let now = Instant::now();
                match rng.pick(5) {
                    0 if !cfg.is_infinite() => {
                        assert_eq!(p.reserve(now, false), nx.saturating_duration_since(now))
                    }
                    1 if !cfg.is_infinite() => {
                        let e = nx.saturating_duration_since(now);
                        if e.is_zero() {
                            nx = now + Duration::from_secs_f64(r.recip());
                        }
                        assert_eq!(p.reserve(now, true), e);
                    }
                    2 => {
                        p.adapt(None);
                        if !cfg.is_infinite() && r < cfg {
                            st += 1;
                            if st == 20 {
                                (st, r) = (0, (r + step).min(cfg));
                            }
                        }
                    }
                    3 => {
                        p.adapt(Some(now));
                        if !cfg.is_infinite() {
                            (st, r) = (0, (r / 2.0).max(fl));
                            nx = nx.max(now + Duration::from_secs_f64(r.recip()));
                        }
                    }
                    _ => tokio::time::advance(Duration::from_millis(1 + rng.next() % 1500)).await,
                }
                assert_eq!(
                    f64::from_bits(p.1.load(Acquire)).to_bits(),
                    r.to_bits(),
                    "{seed}"
                );
            }
            p.adapt(Some(Instant::now()));
            for _ in 0..200 {
                p.adapt(None);
            }
            assert_eq!(f64::from_bits(p.1.load(Acquire)).to_bits(), cfg.to_bits());
        }
        for &lim in &[1usize, 2, 4, 8] {
            let (a, mut sz, mut inf, mut st) = (Admission::new(16, lim, 1.0, 1.0), lim, 0, 0u32);
            for _ in 0..100 {
                match rng.pick(4) {
                    0 => {
                        let ok = a.enter();
                        assert_eq!(ok, inf < sz);
                        inf += usize::from(ok);
                    }
                    1 if inf > 0 => {
                        a.win.0.fetch_sub(1, SeqCst);
                        inf -= 1;
                    }
                    2 => {
                        a.on_success(RequestClass::List);
                        st += u32::from(sz < lim);
                        if st == 20 {
                            (st, sz) = (0, sz + 1);
                        }
                    }
                    _ => {
                        a.on_throttle(RequestClass::List);
                        (st, sz) = (0, (sz / 2).max(1));
                    }
                }
                assert_eq!(a.limits().list_window, sz);
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn cooldown_inv11_bug21_22_24_and_cancel() {
        let (seed, mut rng) = Rng::new();
        let (a, mut z, t0) = (
            Arc::new(Admission::new(2, 2, f64::INFINITY, 1.0)),
            WaitBudget::new(Duration::ZERO),
            Instant::now(),
        );
        let p = (
            a.acquire(RequestClass::Link, &mut z).await.unwrap(),
            a.acquire(RequestClass::Link, &mut z).await.unwrap(),
        );
        assert_eq!(t0.elapsed(), Duration::ZERO);
        drop(p);
        a.on_throttle(RequestClass::Link);
        assert_eq!(a.limits().link_rate, f64::INFINITY);

        for cls in [RequestClass::Link, RequestClass::Mutate] {
            let ad = Arc::new(Admission::new(1, 1, 1.0, 1.0));
            drop(ad.acquire(cls, &mut z).await.unwrap());
            let (s0, w) = (Instant::now(), spawn_acq(&ad, cls, Duration::ZERO));
            tokio::time::sleep(Duration::from_millis(500)).await;
            let t1 = Instant::now();
            drop(ad.acquire(RequestClass::Control, &mut z).await.unwrap());
            assert_eq!(t1.elapsed(), Duration::ZERO);
            ad.on_throttle(cls);
            assert_eq!(
                w.await.unwrap().1.duration_since(s0),
                Duration::from_millis(2500)
            );
            let w2 = spawn_acq(&ad, cls, Duration::ZERO);
            settle().await;
            let ex = Instant::now();
            ad.extend_cooldown(Duration::from_secs(10));
            assert!(matches!(w2.await.unwrap(), (Err(Error::RateLimited), t) if t == ex));
            tokio::time::advance(Duration::from_secs(10)).await;
        }

        let ad = Arc::new(Admission::new(4, 2, 1.0, 1.0));
        ad.on_throttle(RequestClass::List);
        let h = ad.acquire(RequestClass::List, &mut z).await.unwrap();
        let w = spawn_acq(&ad, RequestClass::List, Duration::ZERO);
        settle().await;
        assert!(!w.is_finished());
        let at = Instant::now();
        for _ in 0..20 {
            ad.on_success(RequestClass::List);
        }
        assert!(matches!(w.await.unwrap(), (Ok(()), t) if t == at));
        drop(h);

        let ad = Arc::new(Admission::new(1, 1, 1.0, 1.0));
        let h = ad.acquire(RequestClass::List, &mut z).await.unwrap();
        let (wl, wc_t) = (
            spawn_acq(&ad, RequestClass::List, Duration::from_secs(5)),
            spawn_acq(&ad, RequestClass::Control, Duration::from_secs(5)),
        );
        settle().await;
        let ex = Instant::now();
        ad.extend_cooldown(Duration::from_secs(60));
        assert!(matches!(wl.await.unwrap(), (Err(Error::RateLimited), t) if t == ex));
        assert!(matches!(wc_t.await.unwrap(), (Err(Error::RateLimited), t) if t == ex));
        drop(h);
        assert_eq!(wc(&ad), (0, 0));

        let (ep, ua, ut, mut ma, mut mt) = (
            Instant::now(),
            AtomicU64::new(0),
            AtomicU64::new(0),
            0u64,
            0u64,
        );
        assert!(!ext(ep, &ua, Duration::ZERO, 86_400));
        for _ in 0..80 {
            let d = rng.next() % 10_000_001;
            let (ea, et) = (d.min(86_400), d.min(300));
            assert_eq!(
                ext(ep, &ua, Duration::from_secs(d), 86_400),
                ea > ma,
                "{seed}"
            );
            assert_eq!(ext(ep, &ut, Duration::from_secs(d), 300), et > mt, "{seed}");
            (ma, mt) = (ma.max(ea), mt.max(et));
            assert_eq!(
                (left(ep, &ua), left(ep, &ut)),
                (Duration::from_secs(ma), Duration::from_secs(mt))
            );
        }

        let (ad, mut b, mut slept) = (
            Arc::new(Admission::new(4, 4, 1.0, 1.0)),
            WaitBudget::new(Duration::from_secs(10)),
            Duration::ZERO,
        );
        for _ in 0..12 {
            let d = Duration::from_secs(1 + rng.next() % 5);
            ad.extend_cooldown(d);
            let t = Instant::now();
            match ad.acquire(RequestClass::Control, &mut b).await {
                Ok(_) => slept += t.elapsed(),
                Err(Error::RateLimited) => {
                    assert!(d > Duration::from_secs(10) - slept && t.elapsed().is_zero());
                    break;
                }
                Err(e) => panic!("{e:?}"),
            }
            assert!(slept <= Duration::from_secs(10));
        }

        let (ad, cls, mut ts) = (
            Arc::new(Admission::new(2, 2, 1.0, 1.0)),
            [
                RequestClass::List,
                RequestClass::Link,
                RequestClass::Mutate,
                RequestClass::Control,
            ],
            Vec::new(),
        );
        for _ in 0..32 {
            let (c, k) = (ad.clone(), cls[rng.pick(4)]);
            ts.push(tokio::spawn(async move {
                if c.acquire(k, &mut WaitBudget::new(Duration::from_secs(5)))
                    .await
                    .is_ok()
                {
                    tokio::time::sleep(Duration::from_millis(200)).await;
                }
            }));
            if rng.pick(2) == 0 {
                tokio::time::advance(Duration::from_millis(50)).await;
            }
            if rng.pick(2) == 0 && !ts.is_empty() {
                ts.swap_remove(rng.pick(ts.len())).abort();
            }
        }
        ts.into_iter().for_each(|t| t.abort());
        settle().await;
        assert_eq!(
            (ad.slots.0.available_permits(), wc(&ad)),
            (2, (0, 0)),
            "{seed}"
        );
    }

    #[test]
    fn retry_after_parsing() {
        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000_000);
        let (fut, past) = (
            httpdate::fmt_http_date(now + Duration::from_secs(30)),
            httpdate::fmt_http_date(now - Duration::from_secs(30)),
        );
        for (i, o) in [
            (Some(" 7 "), Some(7)),
            (Some("0"), Some(0)),
            (Some(fut.as_str()), Some(30)),
            (Some(past.as_str()), Some(0)),
            (Some("99999999999999999999999"), Some(u64::MAX)),
            (Some("-5"), None),
            (Some(""), None),
            (Some("soon"), None),
            (None, None),
        ] {
            assert_eq!(retry_after(i, now), o.map(Duration::from_secs), "{i:?}");
        }
    }
}
