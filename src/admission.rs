//! Request admission for one client: class budgets, shared slots and the
//! client-wide cooldown that 429 and 503 responses start.

use std::{
    sync::{Arc, Mutex, MutexGuard},
    time::{Duration, SystemTime},
};

use tokio::{
    sync::{Mutex as AsyncMutex, Notify, OwnedSemaphorePermit, Semaphore},
    time::Instant,
};

use crate::{
    Error,
    limit::{Pacer, RequestClass, Window},
};

/// How long one operation, retries included, may spend waiting out
/// cooldowns before it gives up with [`Error::RateLimited`].
pub(crate) struct WaitBudget {
    remaining: Duration,
}

impl WaitBudget {
    pub(crate) fn new(total: Duration) -> Self {
        Self { remaining: total }
    }

    /// Whether a pause of `wait` still fits.
    pub(crate) fn covers(&self, wait: Duration) -> bool {
        wait <= self.remaining
    }
}

pub(crate) struct Admission {
    slots: Arc<Semaphore>,
    link: Mutex<Pacer>,
    /// Serializes link admission, so one link request at a time holds a
    /// slot while it waits for the pacer.
    link_gate: AsyncMutex<()>,
    mutate: Mutex<Pacer>,
    mutate_gate: AsyncMutex<()>,
    list: Mutex<Window>,
    cooldown_until: Mutex<Instant>,
    /// A pause started by the storage provider's own 429 or 503 on a file
    /// transfer. It only holds back transfers, so a provider host cannot
    /// stop OpenList API calls.
    transfer_cooldown_until: Mutex<Instant>,
    /// Wakes API cooldown waiters and sleeping pacers when the client-wide
    /// pause is extended, so a call whose budget no longer covers the pause
    /// fails at once.
    cooldown_changed: Notify,
    /// Wakes transfer cooldown waiters when either the client-wide pause or
    /// the transfer pause is extended.
    transfer_cooldown_changed: Notify,
    /// Wakes list requests waiting for a window place.
    window_changed: Notify,
}

/// Holds one shared slot, and for listings one window place, until dropped.
pub(crate) struct Permit {
    _window: Option<WindowPlace>,
    _slot: OwnedSemaphorePermit,
}

/// A taken window place. Dropping it frees the place even when the acquire
/// is cancelled while waiting for a slot.
struct WindowPlace(Arc<Admission>);

impl Drop for WindowPlace {
    fn drop(&mut self) {
        let has_free = {
            let mut window = self.0.window();
            window.leave();
            window.has_free()
        };
        if has_free {
            self.0.window_changed.notify_one();
        }
    }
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

impl Admission {
    pub(crate) fn new(
        slots: usize,
        list_concurrency: usize,
        link_rate: f64,
        mutate_rate: f64,
    ) -> Self {
        Self {
            slots: Arc::new(Semaphore::new(slots)),
            link: Mutex::new(Pacer::new(link_rate)),
            link_gate: AsyncMutex::new(()),
            mutate: Mutex::new(Pacer::new(mutate_rate)),
            mutate_gate: AsyncMutex::new(()),
            list: Mutex::new(Window::new(list_concurrency)),
            cooldown_until: Mutex::new(Instant::now()),
            transfer_cooldown_until: Mutex::new(Instant::now()),
            cooldown_changed: Notify::new(),
            transfer_cooldown_changed: Notify::new(),
            window_changed: Notify::new(),
        }
    }

    fn window(&self) -> MutexGuard<'_, Window> {
        self.list.lock().expect("window mutex poisoned")
    }

    fn pacer(&self, class: RequestClass) -> MutexGuard<'_, Pacer> {
        let pacer = match class {
            RequestClass::Mutate => &self.mutate,
            _ => &self.link,
        };
        pacer.lock().expect("pacer mutex poisoned")
    }

    pub(crate) fn cooldown_left(&self) -> Duration {
        let until = *self.cooldown_until.lock().expect("cooldown mutex poisoned");
        until.saturating_duration_since(Instant::now())
    }

    pub(crate) fn limits(&self) -> Limits {
        Limits {
            link_rate: self.pacer(RequestClass::Link).rate(),
            mutate_rate: self.pacer(RequestClass::Mutate).rate(),
            list_window: self.window().size(),
            cooldown: self.cooldown_left(),
        }
    }

    /// Waits out any cooldown, then the class budget and a shared slot. A
    /// cooldown that starts while the request is queued sends it back to
    /// wait, so queued requests do not fire into a 429 pause.
    pub(crate) async fn acquire(
        self: &Arc<Self>,
        class: RequestClass,
        budget: &mut WaitBudget,
    ) -> Result<Permit, Error> {
        loop {
            self.wait_cooldown(budget).await?;
            let permit = match class {
                RequestClass::Link | RequestClass::Mutate => {
                    let gate = match class {
                        RequestClass::Mutate => &self.mutate_gate,
                        _ => &self.link_gate,
                    };
                    // Wait out the pacer delay under the gate without holding a
                    // shared API slot, so paced classes do not starve listings
                    // or login while sleeping. Reserve the grant only after the
                    // slot is held (still under the gate), so grants cannot
                    // pile up while slots are full and then fire together.
                    let _gate = gate.lock().await;
                    let slot = loop {
                        let notified = self.cooldown_changed.notified();
                        tokio::pin!(notified);
                        notified.as_mut().enable();
                        if !self.cooldown_left().is_zero() {
                            break None;
                        }
                        let wait = self.pacer(class).delay(Instant::now());
                        if !wait.is_zero() {
                            tokio::select! {
                                () = tokio::time::sleep(wait) => {}
                                () = notified => {}
                            }
                            continue;
                        }
                        let slot = self.slot().await;
                        if !self.cooldown_left().is_zero() {
                            break None;
                        }
                        if self.pacer(class).reserve(Instant::now()).is_ok() {
                            break Some(slot);
                        }
                        drop(slot);
                    };
                    let Some(slot) = slot else {
                        continue;
                    };
                    Permit {
                        _window: None,
                        _slot: slot,
                    }
                }
                RequestClass::List => {
                    let window = self.window_place().await;
                    Permit {
                        _window: Some(window),
                        _slot: self.slot().await,
                    }
                }
                RequestClass::Control => Permit {
                    _window: None,
                    _slot: self.slot().await,
                },
            };
            if self.cooldown_left().is_zero() {
                return Ok(permit);
            }
        }
    }

    async fn slot(&self) -> OwnedSemaphorePermit {
        let Ok(slot) = Arc::clone(&self.slots).acquire_owned().await else {
            unreachable!("the slot semaphore is never closed");
        };
        slot
    }

    async fn window_place(self: &Arc<Self>) -> WindowPlace {
        loop {
            let changed = self.window_changed.notified();
            tokio::pin!(changed);
            // Registered before the check so a release in between is not
            // missed.
            changed.as_mut().enable();
            if self.window().try_enter() {
                return WindowPlace(Arc::clone(self));
            }
            changed.await;
        }
    }

    async fn wait_cooldown(&self, budget: &mut WaitBudget) -> Result<(), Error> {
        wait_out(budget, &self.cooldown_changed, || self.cooldown_left()).await
    }

    /// Time left in a pause a provider host started.
    pub(crate) fn transfer_cooldown_left(&self) -> Duration {
        let until = *self
            .transfer_cooldown_until
            .lock()
            .expect("cooldown mutex poisoned");
        until.saturating_duration_since(Instant::now())
    }

    /// Waits out both the client-wide pause and the transfer pause.
    pub(crate) async fn wait_transfer_cooldown(
        &self,
        budget: &mut WaitBudget,
    ) -> Result<(), Error> {
        wait_out(budget, &self.transfer_cooldown_changed, || {
            self.cooldown_left().max(self.transfer_cooldown_left())
        })
        .await
    }

    /// Pauses every new request of this client for `delay`.
    pub(crate) fn extend_cooldown(&self, delay: Duration) {
        // Anything past a day fails every budget anyway, and the cap keeps
        // the deadline from overflowing `Instant`.
        if extend(&self.cooldown_until, delay.min(Duration::from_secs(86_400))) {
            self.cooldown_changed.notify_waiters();
            self.transfer_cooldown_changed.notify_waiters();
        }
    }

    /// Pauses new transfers for `delay`, at most five minutes, because the
    /// value comes from a provider host rather than from OpenList.
    pub(crate) fn extend_transfer_cooldown(&self, delay: Duration) {
        if extend(&self.transfer_cooldown_until, delay.min(MAX_TRANSFER_PAUSE)) {
            self.transfer_cooldown_changed.notify_waiters();
        }
    }

    pub(crate) fn on_success(&self, class: RequestClass) {
        match class {
            RequestClass::Link | RequestClass::Mutate => self.pacer(class).on_success(),
            RequestClass::List => {
                let grew_free = {
                    let mut window = self.window();
                    window.on_success() && window.has_free()
                };
                if grew_free {
                    self.window_changed.notify_one();
                }
            }
            RequestClass::Control => {}
        }
    }

    pub(crate) fn on_throttle(&self, class: RequestClass) {
        match class {
            RequestClass::Link | RequestClass::Mutate => {
                self.pacer(class).on_throttle(Instant::now());
            }
            RequestClass::List => self.window().on_throttle(),
            RequestClass::Control => {}
        }
    }
}

const MAX_TRANSFER_PAUSE: Duration = Duration::from_secs(300);

async fn wait_out(
    budget: &mut WaitBudget,
    changed: &Notify,
    left: impl Fn() -> Duration,
) -> Result<(), Error> {
    loop {
        let notified = changed.notified();
        tokio::pin!(notified);
        // Registered before reading the deadline so an extension in between
        // still wakes this waiter.
        notified.as_mut().enable();
        let wait = left();
        if wait.is_zero() {
            return Ok(());
        }
        if wait > budget.remaining {
            return Err(Error::RateLimited);
        }
        let started = Instant::now();
        tokio::select! {
            () = tokio::time::sleep(wait) => {}
            () = notified => {}
        }
        budget.remaining = budget.remaining.saturating_sub(started.elapsed());
    }
}

fn extend(until: &Mutex<Instant>, delay: Duration) -> bool {
    let mut until = until.lock().expect("cooldown mutex poisoned");
    let candidate = Instant::now() + delay;
    if candidate > *until {
        *until = candidate;
        true
    } else {
        false
    }
}

/// Parses `Retry-After` as seconds or an HTTP date.
pub(crate) fn retry_after(value: Option<&str>, now: SystemTime) -> Option<Duration> {
    let value = value?.trim();
    if !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit()) {
        // An overflowing number asks for more than any budget, so it must not
        // turn into an early retry.
        return Some(Duration::from_secs(value.parse().unwrap_or(u64::MAX)));
    }
    httpdate::parse_http_date(value)
        .ok()
        .map(|date| date.duration_since(now).unwrap_or_default())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::limit::RECOVERY_STREAK;

    #[tokio::test(start_paused = true)]
    async fn cooldown_beyond_the_budget_fails_without_waiting() {
        let admission = Arc::new(Admission::new(4, 4, 1.0, 1.0));
        admission.extend_cooldown(Duration::from_secs(30));
        let mut budget = WaitBudget::new(Duration::from_secs(10));
        let start = Instant::now();
        let result = admission.acquire(RequestClass::List, &mut budget).await;
        assert!(matches!(result, Err(Error::RateLimited)));
        assert_eq!(start.elapsed(), Duration::ZERO);
    }

    #[tokio::test(start_paused = true)]
    async fn cooldown_within_the_budget_is_waited_out_and_charged() {
        let admission = Arc::new(Admission::new(4, 4, 1.0, 1.0));
        admission.extend_cooldown(Duration::from_secs(3));
        let mut budget = WaitBudget::new(Duration::from_secs(10));
        let start = Instant::now();
        let _permit = admission
            .acquire(RequestClass::Control, &mut budget)
            .await
            .unwrap();
        assert_eq!(start.elapsed(), Duration::from_secs(3));
        assert_eq!(budget.remaining, Duration::from_secs(7));
    }

    #[tokio::test(start_paused = true)]
    async fn wait_budget_is_cumulative_across_cooldowns() {
        let admission = Arc::new(Admission::new(4, 4, 1.0, 1.0));
        let mut budget = WaitBudget::new(Duration::from_secs(5));
        admission.extend_cooldown(Duration::from_secs(3));
        drop(
            admission
                .acquire(RequestClass::Control, &mut budget)
                .await
                .unwrap(),
        );
        assert_eq!(budget.remaining, Duration::from_secs(2));

        admission.extend_cooldown(Duration::from_secs(3));
        let start = Instant::now();
        let result = admission.acquire(RequestClass::Control, &mut budget).await;
        assert!(matches!(result, Err(Error::RateLimited)));
        assert_eq!(start.elapsed(), Duration::ZERO);
    }

    #[tokio::test(start_paused = true)]
    async fn link_grants_follow_the_rate() {
        let admission = Arc::new(Admission::new(8, 4, 2.0, 1.0));
        let mut budget = WaitBudget::new(Duration::ZERO);
        let start = Instant::now();
        for _ in 0..5 {
            drop(
                admission
                    .acquire(RequestClass::Link, &mut budget)
                    .await
                    .unwrap(),
            );
        }
        assert_eq!(start.elapsed(), Duration::from_secs(2));
    }

    #[tokio::test(start_paused = true)]
    async fn pacer_sleep_does_not_hold_api_slot_and_wakes_on_cooldown() {
        // Only 1 shared API slot: a link sleeping 10s for its pacer must not
        // starve a listing or control call.
        let admission = Arc::new(Admission::new(1, 1, 0.1, 1.0));
        let mut budget = WaitBudget::new(Duration::from_secs(5));
        drop(
            admission
                .acquire(RequestClass::Link, &mut budget)
                .await
                .unwrap(),
        );

        let waiting_link = {
            let admission = Arc::clone(&admission);
            tokio::spawn(async move {
                let mut budget = WaitBudget::new(Duration::from_secs(5));
                let result = admission.acquire(RequestClass::Link, &mut budget).await;
                (result.map(|_| ()), Instant::now())
            })
        };
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert!(!waiting_link.is_finished());

        // Control and List still take the sole slot immediately.
        let before = Instant::now();
        drop(
            admission
                .acquire(RequestClass::List, &mut budget)
                .await
                .unwrap(),
        );
        assert_eq!(before.elapsed(), Duration::ZERO);

        // Extending cooldown past the link's budget fails it immediately.
        let extended_at = Instant::now();
        admission.extend_cooldown(Duration::from_secs(60));
        let (result, failed_at) = waiting_link.await.unwrap();
        assert!(matches!(result, Err(Error::RateLimited)));
        assert_eq!(failed_at, extended_at);
    }

    #[tokio::test(start_paused = true)]
    async fn pacer_rechecks_after_mid_sleep_throttle() {
        let admission = Arc::new(Admission::new(4, 4, 1.0, 1.0));
        let mut budget = WaitBudget::new(Duration::ZERO);
        drop(
            admission
                .acquire(RequestClass::Link, &mut budget)
                .await
                .unwrap(),
        );

        let start = Instant::now();
        let next = {
            let admission = Arc::clone(&admission);
            tokio::spawn(async move {
                let mut budget = WaitBudget::new(Duration::ZERO);
                admission
                    .acquire(RequestClass::Link, &mut budget)
                    .await
                    .unwrap();
                Instant::now()
            })
        };
        tokio::time::sleep(Duration::from_millis(500)).await;
        // Halves rate to 0.5/s (interval 2s) from t=0.5s -> next grant at t=2.5s.
        admission.on_throttle(RequestClass::Link);
        let admitted_at = next.await.unwrap();
        assert_eq!(
            admitted_at.duration_since(start),
            Duration::from_millis(2500)
        );
    }

    #[tokio::test(start_paused = true)]
    async fn removals_are_paced_apart_from_links() {
        let admission = Arc::new(Admission::new(8, 4, 1.0, 0.5));
        let mut budget = WaitBudget::new(Duration::ZERO);
        let start = Instant::now();
        for class in [RequestClass::Mutate, RequestClass::Link] {
            drop(admission.acquire(class, &mut budget).await.unwrap());
        }
        assert_eq!(
            start.elapsed(),
            Duration::ZERO,
            "each class has its own grant"
        );
        drop(
            admission
                .acquire(RequestClass::Mutate, &mut budget)
                .await
                .unwrap(),
        );
        assert_eq!(start.elapsed(), Duration::from_secs(2));
        admission.on_throttle(RequestClass::Mutate);
        assert_eq!(admission.limits().mutate_rate, 0.25);
        assert_eq!(admission.limits().link_rate, 1.0);
    }

    #[tokio::test(start_paused = true)]
    async fn list_window_blocks_until_a_place_frees() {
        let admission = Arc::new(Admission::new(8, 2, 1.0, 1.0));
        let mut budget = WaitBudget::new(Duration::ZERO);
        let first = admission
            .acquire(RequestClass::List, &mut budget)
            .await
            .unwrap();
        let _second = admission
            .acquire(RequestClass::List, &mut budget)
            .await
            .unwrap();
        let waiter = {
            let admission = Arc::clone(&admission);
            tokio::spawn(async move {
                let mut budget = WaitBudget::new(Duration::ZERO);
                admission
                    .acquire(RequestClass::List, &mut budget)
                    .await
                    .map(|_| ())
            })
        };
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert!(!waiter.is_finished());
        drop(first);
        waiter.await.unwrap().unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn window_recovery_wakes_waiting_list_request_immediately() {
        let admission = Arc::new(Admission::new(8, 2, 1.0, 1.0));
        admission.on_throttle(RequestClass::List);
        assert_eq!(admission.limits().list_window, 1);

        let mut budget = WaitBudget::new(Duration::ZERO);
        let _first = admission
            .acquire(RequestClass::List, &mut budget)
            .await
            .unwrap();

        let waiter = {
            let admission = Arc::clone(&admission);
            tokio::spawn(async move {
                let mut budget = WaitBudget::new(Duration::ZERO);
                admission
                    .acquire(RequestClass::List, &mut budget)
                    .await
                    .map(|_| Instant::now())
            })
        };
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert!(!waiter.is_finished());

        let recovered_at = Instant::now();
        for _ in 0..RECOVERY_STREAK {
            admission.on_success(RequestClass::List);
        }
        assert_eq!(admission.limits().list_window, 2);
        let admitted_at = waiter.await.unwrap().unwrap();
        assert_eq!(admitted_at, recovered_at);
    }

    #[tokio::test(start_paused = true)]
    async fn a_cooldown_that_starts_while_queued_is_waited_out() {
        let admission = Arc::new(Admission::new(8, 1, 1.0, 1.0));
        let mut budget = WaitBudget::new(Duration::from_secs(60));
        let first = admission
            .acquire(RequestClass::List, &mut budget)
            .await
            .unwrap();
        let queued = {
            let admission = Arc::clone(&admission);
            tokio::spawn(async move {
                let mut budget = WaitBudget::new(Duration::from_secs(60));
                admission
                    .acquire(RequestClass::List, &mut budget)
                    .await
                    .map(|_| Instant::now())
            })
        };
        tokio::time::sleep(Duration::from_secs(1)).await;
        let start = Instant::now();
        admission.extend_cooldown(Duration::from_secs(30));
        drop(first);
        let admitted = queued.await.unwrap().unwrap();
        assert!(admitted >= start + Duration::from_secs(30));
    }

    #[tokio::test(start_paused = true)]
    async fn an_extension_beyond_the_budget_fails_a_waiting_call_at_once() {
        let admission = Arc::new(Admission::new(4, 4, 1.0, 1.0));
        admission.extend_cooldown(Duration::from_secs(119));
        let waiter = {
            let admission = Arc::clone(&admission);
            tokio::spawn(async move {
                let mut budget = WaitBudget::new(Duration::from_secs(120));
                let result = admission.acquire(RequestClass::List, &mut budget).await;
                (result.map(|_| ()), Instant::now())
            })
        };
        tokio::time::sleep(Duration::from_secs(1)).await;
        let extended_at = Instant::now();
        admission.extend_cooldown(Duration::from_secs(3600));
        let (result, failed_at) = waiter.await.unwrap();
        assert!(matches!(result, Err(Error::RateLimited)));
        assert_eq!(failed_at, extended_at);
    }

    #[tokio::test(start_paused = true)]
    async fn a_provider_pause_holds_back_transfers_but_not_api_calls() {
        let admission = Arc::new(Admission::new(4, 4, 1.0, 1.0));
        admission.extend_transfer_cooldown(Duration::from_secs(86_400));
        let mut budget = WaitBudget::new(Duration::from_secs(10));
        admission
            .acquire(RequestClass::List, &mut budget)
            .await
            .unwrap();
        let result = admission.wait_transfer_cooldown(&mut budget).await;
        assert!(matches!(result, Err(Error::RateLimited)));

        let mut budget = WaitBudget::new(Duration::from_secs(600));
        let start = Instant::now();
        admission.wait_transfer_cooldown(&mut budget).await.unwrap();
        assert_eq!(
            start.elapsed(),
            MAX_TRANSFER_PAUSE,
            "capped at five minutes"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn transfer_cooldown_extension_wakes_transfers_without_failing_api_waiters() {
        let admission = Arc::new(Admission::new(4, 4, 1.0, 1.0));
        admission.extend_cooldown(Duration::from_secs(10));
        let start = Instant::now();

        let api_waiter = {
            let admission = Arc::clone(&admission);
            tokio::spawn(async move {
                let mut budget = WaitBudget::new(Duration::from_secs(10));
                admission
                    .acquire(RequestClass::List, &mut budget)
                    .await
                    .map(|_| Instant::now())
            })
        };
        let transfer_waiter = {
            let admission = Arc::clone(&admission);
            tokio::spawn(async move {
                let mut budget = WaitBudget::new(Duration::from_secs(10));
                let result = admission.wait_transfer_cooldown(&mut budget).await;
                (result, Instant::now())
            })
        };

        tokio::time::sleep(Duration::from_secs(1)).await;
        let extended_at = Instant::now();
        admission.extend_transfer_cooldown(Duration::from_secs(60));

        let (transfer_res, transfer_at) = transfer_waiter.await.unwrap();
        assert!(matches!(transfer_res, Err(Error::RateLimited)));
        assert_eq!(transfer_at, extended_at);

        let api_at = api_waiter.await.unwrap().unwrap();
        assert_eq!(api_at.duration_since(start), Duration::from_secs(10));
    }

    #[test]
    fn retry_after_accepts_seconds_and_dates() {
        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000_000);
        assert_eq!(retry_after(Some(" 7 "), now), Some(Duration::from_secs(7)));
        assert_eq!(retry_after(Some("0"), now), Some(Duration::ZERO));
        let date = httpdate::fmt_http_date(now + Duration::from_secs(30));
        assert_eq!(retry_after(Some(&date), now), Some(Duration::from_secs(30)));
        let past = httpdate::fmt_http_date(now - Duration::from_secs(30));
        assert_eq!(retry_after(Some(&past), now), Some(Duration::ZERO));
        assert_eq!(retry_after(Some("-5"), now), None);
        assert_eq!(retry_after(Some(""), now), None);
        assert_eq!(retry_after(Some("soon"), now), None);
        assert_eq!(retry_after(None, now), None);
        assert_eq!(
            retry_after(Some("99999999999999999999999"), now),
            Some(Duration::from_secs(u64::MAX))
        );
    }
}
