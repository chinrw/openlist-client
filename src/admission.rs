use crate::Error;
use std::future::Future;
use std::sync::Mutex;
use std::sync::atomic::Ordering::{AcqRel, Acquire, Release, SeqCst};
use std::sync::atomic::{AtomicU64, AtomicUsize, fence};
use std::time::{Duration, SystemTime};
use tokio::sync::{Mutex as AsyncMutex, Notify, Semaphore, SemaphorePermit};
use tokio::time::Instant;

const M32: u64 = u32::MAX as u64;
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

/// Snapshot of adaptive limits, for logs and status pages.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Limits {
    /// Current link requests per second.
    pub link_rate: f64,
    /// Current `fs/remove` requests per second.
    pub mutate_rate: f64,
    /// Current listings allowed in flight.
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
    let a = (d.as_nanos().min(u64::MAX as u128) as u64).min(cap * 1_000_000_000);
    let c = ns(e).saturating_add(a).max(1);
    a != 0 && u.fetch_max(c, SeqCst) < c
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
    while !rem().is_zero() {
        let f = n.notified();
        tokio::pin!(f);
        f.as_mut().enable();
        fence(SeqCst);
        let w = rem();
        if w.is_zero() {
            break;
        }
        if !b.covers(w) {
            return Err(Error::RateLimited);
        }
        let t = Instant::now();
        tokio::select! { () = tokio::time::sleep(w) => {} () = f => {} }
        b.0 = b.0.saturating_sub(t.elapsed());
    }
    Ok(())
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
    fn rsv(&self, now: Instant, take: bool) -> Duration {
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
        match at {
            Some(now) => {
                (s.2, s.0) = (0, (s.0 / 2.0).max(fl));
                s.1 = s.1.max(now + Duration::from_secs_f64(s.0.recip()));
            }
            None if s.0 < self.0 && {
                s.2 += 1;
                s.2 == 20
            } =>
            {
                (s.2, s.0) = (0, (s.0 + (self.0 / 10.0).max(fl)).min(self.0))
            }
            None => return,
        }
        self.1.store(s.0.to_bits(), Release);
    }
}

pub(crate) struct Admission {
    ep: Instant,
    slots: Pad<Semaphore>,
    win: Pad<AtomicU64>, // (size:32 << 32) | in_flight:32
    waiters: AtomicUsize,
    cd: [Pad<AtomicU64>; 2],
    n: [Notify; 3], // 0=cool, 1=xfer, 2=win
    ws: (u32, Mutex<u32>),
    pc: [Pacer; 2], // 0=link, 1=mutate
}
pub(crate) struct Permit<'a> {
    _w: Option<WinG<'a>>,
    _s: SemaphorePermit<'a>,
}
struct WinG<'a>(&'a Admission, bool); // false = held place, true = waiting
impl Drop for WinG<'_> {
    fn drop(&mut self) {
        if self.1 {
            self.0.waiters.fetch_sub(1, Release);
            return;
        }
        let p = self.0.win.0.fetch_sub(1, SeqCst);
        if (p & M32) - 1 < (p >> 32) && self.0.waiters.load(SeqCst) > 0 {
            self.0.n[2].notify_one();
        }
    }
}

impl Admission {
    pub(crate) fn new(slots: usize, list: usize, link: f64, mutate: f64) -> Self {
        let l = list.min(u32::MAX as usize) as u32;
        Self {
            ep: Instant::now(),
            slots: Pad(Semaphore::new(slots)),
            win: Pad(AtomicU64::new((l as u64) << 32)),
            waiters: AtomicUsize::new(0),
            cd: Default::default(),
            n: Default::default(),
            ws: (l, Mutex::new(0)),
            pc: [Pacer::new(link), Pacer::new(mutate)],
        }
    }
    fn enter(&self) -> bool {
        let mut c = self.win.0.load(Acquire);
        while (c & M32) < (c >> 32) {
            match self.win.0.compare_exchange_weak(c, c + 1, AcqRel, Acquire) {
                Ok(_) => return true,
                Err(a) => c = a,
            }
        }
        false
    }
    pub(crate) fn cooldown_left(&self) -> Duration {
        left(self.ep, &self.cd[0].0)
    }
    pub(crate) fn transfer_cooldown_left(&self) -> Duration {
        left(self.ep, &self.cd[1].0)
    }
    pub(crate) fn check_cooldown_budget(&self, b: &WaitBudget) -> Result<(), Error> {
        b.covers(self.cooldown_left())
            .then_some(())
            .ok_or(Error::RateLimited)
    }
    pub(crate) fn limits(&self) -> Limits {
        let [l, m] = &self.pc;
        Limits {
            link_rate: f64::from_bits(l.1.load(Acquire)),
            mutate_rate: f64::from_bits(m.1.load(Acquire)),
            list_window: (self.win.0.load(Acquire) >> 32) as usize,
            cooldown: self.cooldown_left(),
        }
    }
    async fn race<T>(&self, f: impl Future<Output = T>) -> Option<T> {
        tokio::select! { v = f => Some(v), () = until(&self.n[0], || !self.cooldown_left().is_zero()) => None }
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
            let w = p.rsv(Instant::now(), false);
            if !w.is_zero() {
                self.race(tokio::time::sleep(w)).await?;
                continue;
            }
            let s = self.slot().await?;
            if self.cooldown_left().is_zero() && p.rsv(Instant::now(), true).is_zero() {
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
            wait_cd(&self.n[0], b, || self.cooldown_left()).await?;
            let (w, s) = match c {
                RequestClass::Link | RequestClass::Mutate => (
                    None,
                    self.paced(&self.pc[(c == RequestClass::Mutate) as usize])
                        .await,
                ),
                RequestClass::Control => (None, self.slot().await),
                RequestClass::List => {
                    let wp = if self.enter() {
                        WinG(self, false)
                    } else {
                        self.waiters.fetch_add(1, SeqCst);
                        let _g = WinG(self, true);
                        if self
                            .race(until(&self.n[2], || self.enter()))
                            .await
                            .is_none()
                        {
                            continue;
                        }
                        WinG(self, false)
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
        wait_cd(&self.n[1], b, || {
            self.cooldown_left().max(self.transfer_cooldown_left())
        })
        .await
    }
    pub(crate) fn extend_cooldown(&self, d: Duration) {
        if ext(self.ep, &self.cd[0].0, d, 86_400) {
            self.n[0].notify_waiters();
            self.n[1].notify_waiters();
        }
    }
    pub(crate) fn extend_transfer_cooldown(&self, d: Duration) {
        if ext(self.ep, &self.cd[1].0, d, 300) {
            self.n[1].notify_waiters();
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
            RequestClass::Link | RequestClass::Mutate => {
                self.pc[(c == RequestClass::Mutate) as usize].adapt(th.then(Instant::now))
            }
            RequestClass::List => {
                let sz = (self.win.0.load(Acquire) >> 32) as u32;
                if !th && sz >= self.ws.0 {
                    return;
                }
                let (mut st, old) = (
                    self.ws.1.lock().unwrap(),
                    (self.win.0.load(Acquire) >> 32) as u32,
                );
                if th {
                    *st = 0;
                    if old > 1 {
                        self.win
                            .0
                            .fetch_sub(((old - (old / 2).max(1)) as u64) << 32, AcqRel);
                    }
                } else if old < self.ws.0 && {
                    *st += 1;
                    *st == 20
                } {
                    *st = 0;
                    let p = self.win.0.fetch_add(1 << 32, SeqCst);
                    if (p & M32) < (p >> 32) + 1 && self.waiters.load(SeqCst) > 0 {
                        self.n[2].notify_one();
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

    fn rng(s: &mut u64) -> u64 {
        *s = s.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let z = (*s ^ (*s >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        let z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    fn sp(
        a: &Arc<Admission>,
        c: RequestClass,
        ms: u64,
    ) -> JoinHandle<(Result<(), Error>, Instant)> {
        let a = a.clone();
        tokio::spawn(async move {
            (
                a.acquire(c, &mut WaitBudget::new(Duration::from_millis(ms)))
                    .await
                    .map(|_| ()),
                Instant::now(),
            )
        })
    }
    async fn yld() {
        for _ in 0..4 {
            tokio::task::yield_now().await;
        }
    }
    async fn fail_now(ws: Vec<JoinHandle<(Result<(), Error>, Instant)>>, ad: &Admission) {
        yld().await;
        let ex = Instant::now();
        ad.extend_cooldown(Duration::from_secs(60));
        for w in ws {
            assert!(matches!(w.await.unwrap(), (Err(Error::RateLimited), t) if t == ex));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn aimd_and_window_oracle() {
        let mut s = std::env::var("OPENLIST_TEST_SEED")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(0x5EED_AD01u64);
        for &cfg in &[0.001, 1.0, 2.5, f64::MAX, f64::INFINITY] {
            let (p, mut r, mut st, mut nx, fl) =
                (Pacer::new(cfg), cfg, 0u32, Instant::now(), 0.1_f64.min(cfg));
            let step = (cfg / 10.0).max(fl);
            for _ in 0..100 {
                let (now, op) = (Instant::now(), rng(&mut s) % 5);
                if op < 2 && !cfg.is_infinite() {
                    let e = nx.saturating_duration_since(now);
                    assert_eq!(p.rsv(now, op == 1), e);
                    if op == 1 && e.is_zero() {
                        nx = now + Duration::from_secs_f64(r.recip());
                    }
                } else if op == 2 {
                    p.adapt(None);
                    if !cfg.is_infinite() && r < cfg {
                        st += 1;
                        if st == 20 {
                            (st, r) = (0, (r + step).min(cfg));
                        }
                    }
                } else if op == 3 {
                    p.adapt(Some(now));
                    if !cfg.is_infinite() {
                        (st, r) = (0, (r / 2.0).max(fl));
                        nx = nx.max(now + Duration::from_secs_f64(r.recip()));
                    }
                } else {
                    tokio::time::advance(Duration::from_millis(1 + rng(&mut s) % 1500)).await;
                }
                assert_eq!(f64::from_bits(p.1.load(Acquire)).to_bits(), r.to_bits());
            }
            p.adapt(Some(Instant::now()));
            for _ in 0..200 {
                p.adapt(None);
            }
            assert_eq!(f64::from_bits(p.1.load(Acquire)).to_bits(), cfg.to_bits());
        }
        for &lim in &[1usize, 4, 8] {
            let (a, mut sz, mut inf, mut st) = (Admission::new(16, lim, 1.0, 1.0), lim, 0, 0u32);
            for _ in 0..80 {
                match rng(&mut s) % 4 {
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
    async fn cooldown_inv11_inv44_bug21_22_24_and_cancel() {
        let (mut s, mut z, t0) = (
            0x5EED_AD02u64,
            WaitBudget::new(Duration::ZERO),
            Instant::now(),
        );
        let a = Arc::new(Admission::new(2, 2, f64::INFINITY, 1.0));
        let (_p1, _p2) = (
            a.acquire(RequestClass::Link, &mut z).await.unwrap(),
            a.acquire(RequestClass::Link, &mut z).await.unwrap(),
        );
        assert_eq!(t0.elapsed(), Duration::ZERO);
        a.on_throttle(RequestClass::Link);
        assert_eq!(a.limits().link_rate, f64::INFINITY);
        for cls in [RequestClass::Link, RequestClass::Mutate] {
            let ad = Arc::new(Admission::new(1, 1, 1.0, 1.0));
            drop(ad.acquire(cls, &mut z).await.unwrap());
            let (s0, w) = (Instant::now(), sp(&ad, cls, 0));
            tokio::time::sleep(Duration::from_millis(500)).await;
            let t1 = Instant::now();
            drop(ad.acquire(RequestClass::Control, &mut z).await.unwrap());
            assert_eq!(t1.elapsed(), Duration::ZERO);
            ad.on_throttle(cls);
            assert_eq!(w.await.unwrap().1 - s0, Duration::from_millis(2500));
            fail_now(vec![sp(&ad, cls, 0)], &ad).await;
        }
        // BUG-22 + INV-44 (no u16 waiter wraparound past 65,535) + INV-11/08.
        let ad = Arc::new(Admission::new(4, 2, 1.0, 1.0));
        ad.waiters.store(u16::MAX as usize, SeqCst);
        ad.on_throttle(RequestClass::List);
        let h = ad.acquire(RequestClass::List, &mut z).await.unwrap();
        let w = sp(&ad, RequestClass::List, 0);
        yld().await;
        assert!(!w.is_finished() && ad.waiters.load(Acquire) == u16::MAX as usize + 1);
        let at = Instant::now();
        for _ in 0..20 {
            ad.on_success(RequestClass::List);
        }
        assert!(matches!(w.await.unwrap(), (Ok(()), t) if t == at));
        drop(h);
        assert_eq!(ad.waiters.load(Acquire), u16::MAX as usize);
        let ad = Arc::new(Admission::new(1, 1, 1.0, 1.0));
        let h = ad.acquire(RequestClass::List, &mut z).await.unwrap();
        fail_now(
            vec![
                sp(&ad, RequestClass::List, 5000),
                sp(&ad, RequestClass::Control, 5000),
            ],
            &ad,
        )
        .await;
        drop(h);
        assert_eq!(
            (ad.win.0.load(Acquire) & M32, ad.waiters.load(Acquire)),
            (0, 0)
        );
        // BUG-24/03 ext() bool, monotonicity, caps; BUG-02 cumulative budget; I-24 cancel.
        let (ep, ua, ut, mut ma, mut mt) =
            (Instant::now(), AtomicU64::new(0), AtomicU64::new(0), 0, 0);
        assert!(!ext(ep, &ua, Duration::ZERO, 86_400));
        for _ in 0..60 {
            let d = rng(&mut s) % 10_000_001;
            let (ea, et) = (d.min(86_400), d.min(300));
            assert_eq!(
                (
                    ext(ep, &ua, Duration::from_secs(d), 86_400),
                    ext(ep, &ut, Duration::from_secs(d), 300)
                ),
                (ea > ma, et > mt)
            );
            (ma, mt) = (ma.max(ea), mt.max(et));
            assert_eq!(
                (left(ep, &ua), left(ep, &ut)),
                (Duration::from_secs(ma), Duration::from_secs(mt))
            );
        }
        let (ad, mut b, mut sl) = (
            Arc::new(Admission::new(4, 4, 1.0, 1.0)),
            WaitBudget::new(Duration::from_secs(10)),
            Duration::ZERO,
        );
        for _ in 0..10 {
            let d = Duration::from_secs(1 + rng(&mut s) % 5);
            ad.extend_cooldown(d);
            let t = Instant::now();
            match ad.acquire(RequestClass::Control, &mut b).await {
                Ok(_) => sl += t.elapsed(),
                Err(Error::RateLimited) => {
                    assert!(d > Duration::from_secs(10) - sl && t.elapsed().is_zero());
                    break;
                }
                Err(e) => panic!("{e:?}"),
            }
        }
        assert!(sl <= Duration::from_secs(10));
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
            let (c, k) = (ad.clone(), cls[(rng(&mut s) as usize) % 4]);
            ts.push(tokio::spawn(async move {
                if c.acquire(k, &mut WaitBudget::new(Duration::from_secs(5)))
                    .await
                    .is_ok()
                {
                    tokio::time::sleep(Duration::from_millis(200)).await;
                }
            }));
            if rng(&mut s) & 1 == 0 {
                tokio::time::advance(Duration::from_millis(50)).await;
            }
            if rng(&mut s) & 1 == 0 && !ts.is_empty() {
                ts.swap_remove((rng(&mut s) as usize) % ts.len()).abort();
            }
        }
        ts.into_iter().for_each(|t| t.abort());
        yld().await;
        assert_eq!(
            (
                ad.slots.0.available_permits(),
                ad.win.0.load(Acquire) & M32,
                ad.waiters.load(Acquire)
            ),
            (2, 0, 0)
        );
    }

    #[test]
    fn retry_after_parsing() {
        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000_000);
        let (f, p) = (
            httpdate::fmt_http_date(now + Duration::from_secs(30)),
            httpdate::fmt_http_date(now - Duration::from_secs(30)),
        );
        for (i, o) in [
            (Some(" 7 "), Some(7)),
            (Some("0"), Some(0)),
            (Some(f.as_str()), Some(30)),
            (Some(p.as_str()), Some(0)),
            (Some("99999999999999999999999"), Some(u64::MAX)),
            (Some("-5"), None),
            (Some(""), None),
            (Some("soon"), None),
            (None, None),
        ] {
            assert_eq!(retry_after(i, now), o.map(Duration::from_secs));
        }
    }
}
