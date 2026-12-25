//! Request admission: adaptive per-class budgets, shared API slots, and
//! lock-free client-wide / provider-transfer cooldowns.

use std::{future::Future, sync::{Arc, Mutex, atomic::{AtomicU64, AtomicUsize, Ordering, fence}}, time::{Duration, SystemTime}};
use tokio::{sync::{Mutex as AsyncMutex, Notify, OwnedSemaphorePermit, Semaphore}, time::Instant};
use crate::Error;

const RECOVERY_STREAK: u32 = 20;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RequestClass { List, Link, Mutate, Control }

pub(crate) struct WaitBudget { remaining: Duration }
impl WaitBudget {
    pub(crate) fn new(total: Duration) -> Self { Self { remaining: total } }
    pub(crate) fn covers(&self, wait: Duration) -> bool { wait <= self.remaining }
}

/// A snapshot of the adaptive limits, for logs and status pages.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Limits {
    /// Current link requests per second, below the configured rate while
    /// the provider throttles.
    pub link_rate: f64,
    /// Current `fs/remove` requests per second.
    pub mutate_rate: f64,
    /// Current number of listings allowed in flight.
    pub list_window: usize,
    /// Time left in a client-wide pause after a 429 or 503.
    pub cooldown: Duration,
}

fn now_ns(e: Instant) -> u64 { Instant::now().saturating_duration_since(e).as_nanos().min(u64::MAX as u128) as u64 }

#[derive(Default)]
struct Cooldown { until_ns: AtomicU64, changed: Notify }
impl Cooldown {
    fn left(&self, epoch: Instant) -> Duration {
        let dl = self.until_ns.load(Ordering::Acquire);
        if dl == 0 { return Duration::ZERO; }
        let now = now_ns(epoch);
        if now < dl { return Duration::from_nanos(dl - now); }
        let _ = self.until_ns.compare_exchange(dl, 0, Ordering::Release, Ordering::Relaxed); Duration::ZERO
    }
    fn extend(&self, epoch: Instant, delay: Duration) -> bool {
        if delay.is_zero() { return false; }
        let cand = now_ns(epoch).saturating_add(delay.as_nanos().min(u64::MAX as u128) as u64).max(1);
        if self.until_ns.fetch_max(cand, Ordering::AcqRel) >= cand { return false; }
        fence(Ordering::SeqCst); self.changed.notify_waiters(); true
    }
    async fn wait(&self, b: &mut WaitBudget, left: impl Fn() -> Duration) -> Result<(), Error> {
        loop {
            let w = left();
            if w.is_zero() || !b.covers(w) { return if w.is_zero() { Ok(()) } else { Err(Error::RateLimited) }; }
            let n = self.changed.notified(); tokio::pin!(n); n.as_mut().enable(); fence(Ordering::SeqCst);
            let w = left();
            if w.is_zero() || !b.covers(w) { return if w.is_zero() { Ok(()) } else { Err(Error::RateLimited) }; }
            let t0 = Instant::now();
            tokio::select! { () = tokio::time::sleep(w) => {} () = n => {} }
            b.remaining = b.remaining.saturating_sub(t0.elapsed());
        }
    }
}

struct Pacer { configured: f64, rate_bits: AtomicU64, state: Mutex<(f64, Duration, Instant, u32)>, gate: AsyncMutex<()> }
impl Pacer {
    fn new(rate: f64) -> Self { Self { configured: rate, rate_bits: AtomicU64::new(rate.to_bits()),
        state: Mutex::new((rate, Duration::from_secs_f64(rate.recip()), Instant::now(), 0)), gate: AsyncMutex::new(()) } }
    fn rate(&self) -> f64 { f64::from_bits(self.rate_bits.load(Ordering::Acquire)) }
    fn try_reserve(&self, now: Instant, take: bool) -> Duration {
        if self.configured.is_infinite() { return Duration::ZERO; }
        let mut s = self.state.lock().expect("pacer");
        if now < s.2 { s.2 - now } else { if take { s.2 = now + s.1; } Duration::ZERO }
    }
    fn adapt(&self, throttle_at: Option<Instant>) {
        if self.configured.is_infinite() || (throttle_at.is_none() && self.rate() >= self.configured) { return; }
        let (mut s, floor) = (self.state.lock().expect("pacer"), 0.1_f64.min(self.configured));
        if throttle_at.is_some() { s.3 = 0; s.0 = (s.0 / 2.0).max(floor); }
        else if s.0 >= self.configured || { s.3 += 1; s.3 < RECOVERY_STREAK } { return; }
        else { s.3 = 0; s.0 = (s.0 + (self.configured / 10.0).max(floor)).min(self.configured); }
        s.1 = Duration::from_secs_f64(s.0.recip());
        if let Some(now) = throttle_at { s.2 = s.2.max(now + s.1); }
        self.rate_bits.store(s.0.to_bits(), Ordering::Release);
    }
}

struct Window { limit: u32, state: AtomicU64, waiters: AtomicUsize, adapt: Mutex<u32> }
impl Window {
    fn new(limit: usize) -> Self { let l = u32::try_from(limit).unwrap_or(u32::MAX);
        Self { limit: l, state: AtomicU64::new(u64::from(l) << 32), waiters: AtomicUsize::new(0), adapt: Mutex::new(0) } }
    fn size(&self) -> usize { (self.state.load(Ordering::Acquire) >> 32) as usize }
    fn try_enter(&self) -> bool {
        let mut c = self.state.load(Ordering::Acquire);
        while (c as u32) < (c >> 32) as u32 {
            match self.state.compare_exchange_weak(c, c + 1, Ordering::AcqRel, Ordering::Acquire) { Ok(_) => return true, Err(a) => c = a }
        }
        false
    }
    fn leave(&self) -> bool { let p = self.state.fetch_sub(1, Ordering::SeqCst); (p as u32) - 1 < (p >> 32) as u32 }
    fn adapt(&self, throttle: bool) -> bool {
        if !throttle && self.size() >= self.limit as usize { return false; }
        let (mut streak, old) = (self.adapt.lock().expect("window"), self.size() as u32);
        if throttle {
            *streak = 0; let next = (old / 2).max(1);
            if next < old { self.state.fetch_sub(u64::from(old - next) << 32, Ordering::AcqRel); }
            return false;
        }
        if old >= self.limit || { *streak += 1; *streak < RECOVERY_STREAK } { return false; }
        *streak = 0; let p = self.state.fetch_add(1u64 << 32, Ordering::SeqCst);
        (p as u32) < ((p >> 32) as u32) + 1
    }
}

pub(crate) struct Admission {
    epoch: Instant, slots: Arc<Semaphore>, link: Pacer, mutate: Pacer, list: Window,
    cooldown: Cooldown, transfer_cooldown: Cooldown, window_changed: Notify,
}
pub(crate) struct Permit { _window: Option<WindowPlace>, _slot: OwnedSemaphorePermit }
struct WindowPlace(Arc<Admission>);
struct WaiterCount<'a>(&'a AtomicUsize);
impl Drop for WindowPlace {
    fn drop(&mut self) { if self.0.list.leave() && self.0.list.waiters.load(Ordering::SeqCst) > 0 { self.0.window_changed.notify_one(); } }
}
impl Drop for WaiterCount<'_> { fn drop(&mut self) { self.0.fetch_sub(1, Ordering::AcqRel); } }

impl Admission {
    pub(crate) fn new(slots: usize, list_concurrency: usize, link_rate: f64, mutate_rate: f64) -> Self {
        Self { epoch: Instant::now(), slots: Arc::new(Semaphore::new(slots)), link: Pacer::new(link_rate), mutate: Pacer::new(mutate_rate),
            list: Window::new(list_concurrency), cooldown: Cooldown::default(), transfer_cooldown: Cooldown::default(), window_changed: Notify::new() }
    }
    fn pacer(&self, c: RequestClass) -> &Pacer { if c == RequestClass::Mutate { &self.mutate } else { &self.link } }
    pub(crate) fn cooldown_left(&self) -> Duration { self.cooldown.left(self.epoch) }
    pub(crate) fn transfer_cooldown_left(&self) -> Duration { self.transfer_cooldown.left(self.epoch) }
    pub(crate) fn check_cooldown_budget(&self, b: &WaitBudget) -> Result<(), Error> { let l = self.cooldown_left(); if l.is_zero() || b.covers(l) { Ok(()) } else { Err(Error::RateLimited) } }
    pub(crate) fn limits(&self) -> Limits { Limits { link_rate: self.link.rate(), mutate_rate: self.mutate.rate(), list_window: self.list.size(), cooldown: self.cooldown_left() } }
    pub(crate) async fn acquire(self: &Arc<Self>, class: RequestClass, budget: &mut WaitBudget) -> Result<Permit, Error> {
        loop {
            self.check_cooldown_budget(budget)?;
            self.cooldown.wait(budget, || self.cooldown_left()).await?;
            let (window, slot) = match class {
                RequestClass::Link | RequestClass::Mutate => {
                    let p = self.pacer(class);
                    if p.configured.is_infinite() { (None, self.slot().await) } else {
                        let _g = p.gate.lock().await;
                        (None, loop {
                            if !self.cooldown_left().is_zero() { break None; }
                            let w = p.try_reserve(Instant::now(), false);
                            if !w.is_zero() { if self.race_cooldown(tokio::time::sleep(w)).await.is_none() { break None; } continue; }
                            let Some(s) = self.slot().await else { break None };
                            if !self.cooldown_left().is_zero() { break None; }
                            if p.try_reserve(Instant::now(), true).is_zero() { break Some(s); }
                        })
                    }
                }
                RequestClass::List => { let Some(w) = self.window_place().await else { continue }; (Some(w), self.slot().await) }
                RequestClass::Control => (None, self.slot().await),
            };
            let Some(slot) = slot else { continue };
            let permit = Permit { _window: window, _slot: slot };
            if self.cooldown_left().is_zero() { return Ok(permit); }
        }
    }
    async fn race_cooldown<T>(&self, fut: impl Future<Output = T>) -> Option<T> {
        tokio::pin!(fut);
        loop {
            let c = self.cooldown.changed.notified(); tokio::pin!(c); c.as_mut().enable(); fence(Ordering::SeqCst);
            if !self.cooldown_left().is_zero() { return None; }
            tokio::select! { v = &mut fut => return Some(v), () = c => if !self.cooldown_left().is_zero() { return None; } }
        }
    }
    async fn slot(&self) -> Option<OwnedSemaphorePermit> {
        if let Ok(s) = Arc::clone(&self.slots).try_acquire_owned() { return Some(s); }
        Some(self.race_cooldown(Arc::clone(&self.slots).acquire_owned()).await?.expect("closed"))
    }
    async fn window_place(self: &Arc<Self>) -> Option<WindowPlace> {
        if self.list.try_enter() { return Some(WindowPlace(Arc::clone(self))); }
        self.list.waiters.fetch_add(1, Ordering::SeqCst); let _g = WaiterCount(&self.list.waiters);
        self.race_cooldown(async { loop {
            let ch = self.window_changed.notified(); tokio::pin!(ch); ch.as_mut().enable(); fence(Ordering::SeqCst);
            if self.list.try_enter() { return WindowPlace(Arc::clone(self)); }
            ch.await;
        }}).await
    }
    pub(crate) async fn wait_transfer_cooldown(&self, b: &mut WaitBudget) -> Result<(), Error> { self.transfer_cooldown.wait(b, || self.cooldown_left().max(self.transfer_cooldown_left())).await }
    pub(crate) fn extend_cooldown(&self, d: Duration) { if self.cooldown.extend(self.epoch, d.min(Duration::from_secs(86_400))) { self.transfer_cooldown.changed.notify_waiters(); } }
    pub(crate) fn extend_transfer_cooldown(&self, d: Duration) { self.transfer_cooldown.extend(self.epoch, d.min(Duration::from_secs(300))); }
    pub(crate) fn on_success(&self, c: RequestClass) { self.feedback(c, false); }
    pub(crate) fn on_throttle(&self, c: RequestClass) { self.feedback(c, true); }
    fn feedback(&self, c: RequestClass, throttle: bool) {
        match c {
            RequestClass::Link | RequestClass::Mutate => self.pacer(c).adapt(throttle.then(Instant::now)),
            RequestClass::List if self.list.adapt(throttle) && self.list.waiters.load(Ordering::SeqCst) > 0 => self.window_changed.notify_one(),
            _ => {}
        }
    }
}

/// Parses `Retry-After` as seconds or an HTTP date.
pub(crate) fn retry_after(value: Option<&str>, now: SystemTime) -> Option<Duration> {
    let v = value?.trim();
    if !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()) { return Some(Duration::from_secs(v.parse().unwrap_or(u64::MAX))); }
    httpdate::parse_http_date(v).ok().map(|d| d.duration_since(now).unwrap_or_default())
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Rng(u64);
    impl Rng {
        fn new() -> (u64, Self) {
            let s = std::env::var("OPENLIST_TEST_SEED").ok().and_then(|v| v.parse().ok()).unwrap_or(0x5EED_0F11_5700_AD01);
            (s, Self(s))
        }
        fn next(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let z = (self.0 ^ (self.0 >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            let z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB); z ^ (z >> 31)
        }
        fn pick(&mut self, n: usize) -> usize { (self.next() as usize) % n }
    }
    async fn settle() { for _ in 0..4 { tokio::task::yield_now().await; } }

    #[tokio::test(start_paused = true)]
    async fn aimd_pacer_and_window_oracle() {
        let (seed, mut rng) = Rng::new();
        for &cfg in &[0.001, 0.05, 0.5, 1.0, 2.5, 100.0, f64::MAX, f64::INFINITY] {
            let (pacer, mut rate, mut streak, mut next) = (Pacer::new(cfg), cfg, 0u32, Instant::now());
            let (floor, step) = (0.1_f64.min(cfg), (cfg / 10.0).max(0.1_f64.min(cfg)));
            for i in 0..150u32 {
                let now = Instant::now();
                match rng.pick(5) {
                    0 => assert_eq!(pacer.try_reserve(now, false), if cfg.is_infinite() { Duration::ZERO } else { next.saturating_duration_since(now) }, "seed={seed} cfg={cfg} i={i}"),
                    1 => {
                        let exp = if cfg.is_infinite() { Duration::ZERO } else if now < next { next - now } else { next = now + Duration::from_secs_f64(rate.recip()); Duration::ZERO };
                        assert_eq!(pacer.try_reserve(now, true), exp, "seed={seed} cfg={cfg} i={i}");
                    }
                    2 => { pacer.adapt(None); if !cfg.is_infinite() && rate < cfg { streak += 1; if streak == RECOVERY_STREAK { streak = 0; rate = (rate + step).min(cfg); } } }
                    3 => { pacer.adapt(Some(now)); if !cfg.is_infinite() { streak = 0; rate = (rate / 2.0).max(floor); next = next.max(now + Duration::from_secs_f64(rate.recip())); } }
                    _ => tokio::time::advance(Duration::from_millis(1 + (rng.next() % 1500))).await,
                }
                assert_eq!(pacer.rate().to_bits(), rate.to_bits(), "seed={seed} cfg={cfg} i={i}");
                assert!(pacer.rate() >= floor && pacer.rate() <= cfg);
            }
            pacer.adapt(Some(Instant::now())); for _ in 0..200 { pacer.adapt(None); }
            assert_eq!(pacer.rate().to_bits(), cfg.to_bits());
        }
        for &limit in &[1usize, 2, 4, 8] {
            let (win, mut size, mut in_flight, mut streak) = (Window::new(limit), limit, 0usize, 0u32);
            for i in 0..150u32 {
                match rng.pick(4) {
                    0 => { let ok = win.try_enter(); assert_eq!(ok, in_flight < size, "seed={seed} lim={limit} i={i}"); if ok { in_flight += 1; } }
                    1 if in_flight > 0 => { in_flight -= 1; assert_eq!(win.leave(), in_flight < size, "seed={seed} lim={limit} i={i}"); }
                    2 => {
                        let mut gf = false;
                        if size < limit { streak += 1; if streak == RECOVERY_STREAK { streak = 0; size += 1; gf = in_flight < size; } }
                        assert_eq!(win.adapt(false), gf, "seed={seed} lim={limit} i={i}");
                    }
                    _ => { win.adapt(true); streak = 0; size = (size / 2).max(1); }
                }
                assert_eq!(win.size(), size); assert!(size >= 1 && size <= limit && in_flight <= limit);
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn admission_scheduler_cooldowns_inv11_and_cancellation() {
        let adm = Arc::new(Admission::new(2, 2, f64::INFINITY, 0.5));
        let (mut b, t0) = (WaitBudget::new(Duration::ZERO), Instant::now());
        let (p1, p2) = (adm.acquire(RequestClass::Link, &mut b).await.unwrap(), adm.acquire(RequestClass::Link, &mut b).await.unwrap());
        assert_eq!(t0.elapsed(), Duration::ZERO); drop((p1, p2));
        adm.on_throttle(RequestClass::Link); assert_eq!(adm.limits().link_rate, f64::INFINITY);
        drop(adm.acquire(RequestClass::Mutate, &mut b).await.unwrap()); drop(adm.acquire(RequestClass::Mutate, &mut b).await.unwrap());
        assert_eq!(t0.elapsed(), Duration::from_secs(2));
        adm.on_throttle(RequestClass::Mutate); assert_eq!((adm.limits().mutate_rate, adm.limits().list_window), (0.25, 2));

        // BUG-21: pacer sleep releases API slot & rechecks mid-sleep throttle.
        let adm = Arc::new(Admission::new(1, 1, 1.0, 1.0)); drop(adm.acquire(RequestClass::Link, &mut b).await.unwrap());
        let start = Instant::now();
        let next = { let a = Arc::clone(&adm); tokio::spawn(async move { let mut b = WaitBudget::new(Duration::ZERO); drop(a.acquire(RequestClass::Link, &mut b).await.unwrap()); Instant::now() }) };
        tokio::time::sleep(Duration::from_millis(500)).await;
        let before = Instant::now();
        drop(adm.acquire(RequestClass::List, &mut b).await.unwrap()); drop(adm.acquire(RequestClass::Control, &mut b).await.unwrap());
        assert_eq!(before.elapsed(), Duration::ZERO); adm.on_throttle(RequestClass::Link);
        assert_eq!(next.await.unwrap().duration_since(start), Duration::from_millis(2500));

        // BUG-22: Window recovery wakes parked List waiter immediately.
        let adm = Arc::new(Admission::new(4, 2, 1.0, 1.0)); adm.on_throttle(RequestClass::List);
        let held = adm.acquire(RequestClass::List, &mut b).await.unwrap();
        let w = { let a = Arc::clone(&adm); tokio::spawn(async move { let mut b = WaitBudget::new(Duration::ZERO); a.acquire(RequestClass::List, &mut b).await.map(|_| Instant::now()) }) };
        settle().await; assert!(!w.is_finished());
        let at = Instant::now(); for _ in 0..RECOVERY_STREAK { adm.on_success(RequestClass::List); }
        assert_eq!(w.await.unwrap().unwrap(), at); drop(held);

        // INV-11 + INV-08: queued List (window_place & slot) + Control (slot) fail fast at elapsed=0 on cooldown > budget.
        let adm = Arc::new(Admission::new(2, 1, 1.0, 1.0)); let held = adm.acquire(RequestClass::List, &mut b).await.unwrap();
        let w_win = { let a = Arc::clone(&adm); tokio::spawn(async move { let mut b = WaitBudget::new(Duration::from_secs(5)); (a.acquire(RequestClass::List, &mut b).await.map(|_| ()), Instant::now()) }) };
        settle().await; assert!(!w_win.is_finished());
        let ext_at = Instant::now(); adm.extend_cooldown(Duration::from_secs(60));
        let (res, at) = w_win.await.unwrap(); assert!(matches!(res, Err(Error::RateLimited)) && at == ext_at); drop(held);

        let adm = Arc::new(Admission::new(1, 2, 1.0, 1.0)); let held = adm.acquire(RequestClass::Control, &mut b).await.unwrap();
        let wl = { let a = Arc::clone(&adm); tokio::spawn(async move { let mut b = WaitBudget::new(Duration::from_secs(5)); (a.acquire(RequestClass::List, &mut b).await.map(|_| ()), Instant::now()) }) };
        let wc = { let a = Arc::clone(&adm); tokio::spawn(async move { let mut b = WaitBudget::new(Duration::from_secs(5)); (a.acquire(RequestClass::Control, &mut b).await.map(|_| ()), Instant::now()) }) };
        settle().await; assert_eq!(adm.list.state.load(Ordering::Acquire) as u32, 1);
        let ext_at = Instant::now(); adm.extend_cooldown(Duration::from_secs(60));
        let ((r1, t1), (r2, t2)) = (wl.await.unwrap(), wc.await.unwrap());
        assert!(matches!(r1, Err(Error::RateLimited)) && t1 == ext_at && matches!(r2, Err(Error::RateLimited)) && t2 == ext_at);
        assert_eq!(adm.list.state.load(Ordering::Acquire) as u32, 0); drop(held);

        // BUG-02/03/24 + I-22/23: cumulative budget, monotonicity, caps (86400s/300s), API vs transfer isolation & wakeup.
        let adm = Arc::new(Admission::new(4, 4, 1.0, 1.0));
        assert!(adm.check_cooldown_budget(&WaitBudget::new(Duration::ZERO)).is_ok());
        let mut cum = WaitBudget::new(Duration::from_secs(5));
        adm.extend_cooldown(Duration::from_secs(3)); drop(adm.acquire(RequestClass::Control, &mut cum).await.unwrap());
        adm.extend_cooldown(Duration::from_secs(3)); assert!(matches!(adm.acquire(RequestClass::Control, &mut cum).await, Err(Error::RateLimited)));
        tokio::time::advance(Duration::from_secs(3)).await;
        adm.extend_cooldown(Duration::from_secs(10)); let t_start = Instant::now();
        let api_w = { let a = Arc::clone(&adm); tokio::spawn(async move { let mut b = WaitBudget::new(Duration::from_secs(10)); a.acquire(RequestClass::List, &mut b).await.map(|_| Instant::now()) }) };
        let tr_w = { let a = Arc::clone(&adm); tokio::spawn(async move { let mut b = WaitBudget::new(Duration::from_secs(10)); (a.wait_transfer_cooldown(&mut b).await, Instant::now()) }) };
        tokio::time::sleep(Duration::from_secs(1)).await;
        let ext_at = Instant::now(); adm.extend_transfer_cooldown(Duration::from_secs(86_400));
        assert_eq!(adm.transfer_cooldown_left(), Duration::from_secs(300));
        let (tr, tt) = tr_w.await.unwrap(); assert!(matches!(tr, Err(Error::RateLimited)) && tt == ext_at);
        assert_eq!(api_w.await.unwrap().unwrap().duration_since(t_start), Duration::from_secs(10));
        tokio::time::advance(Duration::from_secs(300)).await;
        adm.extend_cooldown(Duration::from_secs(10)); adm.extend_cooldown(Duration::from_secs(3));
        assert_eq!(adm.cooldown_left(), Duration::from_secs(10));
        assert!(matches!(adm.check_cooldown_budget(&WaitBudget::new(Duration::from_secs(5))), Err(Error::RateLimited)));
        let tw = { let a = Arc::clone(&adm); tokio::spawn(async move { let mut b = WaitBudget::new(Duration::from_secs(12)); (a.wait_transfer_cooldown(&mut b).await, Instant::now()) }) };
        tokio::time::sleep(Duration::from_secs(1)).await;
        let ext_at = Instant::now(); adm.extend_cooldown(Duration::from_secs(100_000));
        assert_eq!(adm.cooldown_left(), Duration::from_secs(86_400));
        let (tr, tt) = tw.await.unwrap(); assert!(matches!(tr, Err(Error::RateLimited)) && tt == ext_at);

        // I-24 / INV-08: randomized 4-class cancellation conserves slots & window places.
        let (seed, mut rng) = Rng::new(); let adm = Arc::new(Admission::new(2, 2, 1.0, 1.0));
        let classes = [RequestClass::List, RequestClass::Link, RequestClass::Mutate, RequestClass::Control];
        let mut tasks = Vec::new();
        for _ in 0..40 {
            let (a, c) = (Arc::clone(&adm), classes[rng.pick(4)]);
            tasks.push(tokio::spawn(async move { let mut b = WaitBudget::new(Duration::from_secs(5)); if let Ok(_p) = a.acquire(c, &mut b).await { tokio::time::sleep(Duration::from_millis(200)).await; } }));
            if rng.pick(2) == 0 { tokio::time::advance(Duration::from_millis(50)).await; }
            if rng.pick(2) == 0 && !tasks.is_empty() { let i = rng.pick(tasks.len()); tasks.swap_remove(i).abort(); }
        }
        for t in tasks { t.abort(); } settle().await;
        assert_eq!((adm.slots.available_permits(), adm.list.state.load(Ordering::Acquire) as u32), (2, 0), "seed={seed}");
    }

    #[test]
    fn retry_after_parsing() {
        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000_000);
        assert_eq!(retry_after(Some(" 7 "), now), Some(Duration::from_secs(7)));
        assert_eq!(retry_after(Some("0"), now), Some(Duration::ZERO));
        assert_eq!(retry_after(Some(&httpdate::fmt_http_date(now + Duration::from_secs(30))), now), Some(Duration::from_secs(30)));
        assert_eq!(retry_after(Some(&httpdate::fmt_http_date(now - Duration::from_secs(30))), now), Some(Duration::ZERO));
        assert_eq!(retry_after(Some("99999999999999999999999"), now), Some(Duration::from_secs(u64::MAX)));
        for bad in [Some("-5"), Some(""), Some("soon"), None] { assert_eq!(retry_after(bad, now), None); }
    }
}


