//! One provider's pushes, their limits and the provider's delivery health.
//!
//! Every push is a task of its own until it ends. Two limits make sure that a
//! provider that cannot keep up does not use up the server's memory: one on the
//! requests in progress, and one on all pushes, which also counts those that
//! wait for their turn or for another try.
//!
//! A push that fails is sent again until it gets through or is too old. It waits
//! longer each time, and takes up no request while it does.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::{Instant, sleep, sleep_until};
use tokio_util::sync::CancellationToken;
use tokio_util::task::{AbortOnDropHandle, TaskTracker};
use tracing::{debug, trace, warn};
use zeroize::Zeroizing;

#[cfg(test)]
use super::health::DELIVERY_FAILURE_STREAK_THRESHOLD;
use super::health::DeliveryHealth;
#[cfg(test)]
use super::invalid_tokens::INVALID_TOKEN_TTL;
use super::invalid_tokens::InvalidTokenCache;
use crate::crypto::Platform;
use crate::metrics::Metrics;
use crate::push::Provider;
use crate::push::retry::{Backoff, SendAttemptResult};

/// Maximum concurrent outbound push requests per provider.
pub(super) const MAX_CONCURRENT_PUSHES: usize = 100;

/// Maximum number of pushes that the server holds for each provider.
///
/// Each of them takes up memory and holds a decrypted device token, also while
/// it waits for another try (#160). What does not fit is rejected.
const MAX_PUSHES: usize = 10_000;

/// How old a push can get before the lane does not try to send it anymore. That
/// counts from when the lane accepts it, so all its waits are included.
///
/// Google asks senders to "set a maximum interval for dropping requests that are
/// no longer timely". A push only tells an app to look for messages, and the
/// next message sends another one.
const MAX_AGE: Duration = Duration::from_secs(300);

/// How long a push is valid, also counted from when the lane accepts it. If the
/// device is offline, the provider keeps the push for the rest of this time.
///
/// That is long enough for a phone that was off overnight. Without a limit, APNs
/// would keep the push for up to 30 days and FCM for four weeks, and as long as
/// they do, they show that someone wrote to this device.
const LIFETIME: Duration = Duration::from_secs(24 * 60 * 60);

/// How long the log is quiet about a failing provider after a warning.
const WARNING_INTERVAL: Duration = Duration::from_secs(60);

/// How often a lane sweeps expired entries from its negative cache so idle
/// rejections do not linger in memory past their TTL.
const INVALID_TOKEN_CLEANUP_INTERVAL: Duration = Duration::from_secs(60);

/// One provider's part of the dispatcher.
pub(super) struct Lane {
    state: Arc<LaneState>,
    encode_token: fn(&[u8]) -> Option<Zeroizing<String>>,
    /// Starts the task of a push.
    start: Box<dyn Fn(Zeroizing<String>, OwnedSemaphorePermit) + Send + Sync>,
    /// The tasks of all lanes, closed by shutdown.
    tasks: TaskTracker,
    /// Periodic sweeper for [`LaneState::invalid_tokens`]; stops on shutdown or
    /// when the lane is dropped.
    _cleanup: Option<AbortOnDropHandle<()>>,
    /// Whether a warning about the full queue was logged since the queue was
    /// last empty. Anyone can fill it, and would decide how much is logged.
    warned_full: AtomicBool,
}

/// What a lane shares with its pushes.
struct LaneState {
    platform: Platform,
    health: DeliveryHealth,
    /// Short-lived negative cache of tokens recently rejected by this provider.
    invalid_tokens: InvalidTokenCache,
    /// Limits the pushes, each of which holds a permit until it ends.
    places: Arc<Semaphore>,
    /// Limits the requests in progress.
    requests: Semaphore,
    metrics: Metrics,
    last_warning: Mutex<Option<Instant>>,
}

impl Lane {
    /// Create the lane of `provider`, whose pushes run on `tasks`.
    ///
    /// Once `tasks` is closed, the lane takes no more pushes. It still sends
    /// those it has, but once `shutdown` is cancelled, a push that waits before
    /// its next try gives up.
    #[must_use]
    pub(super) fn open<P: Provider>(
        provider: P,
        tasks: &TaskTracker,
        shutdown: &CancellationToken,
        metrics: &Metrics,
    ) -> Self {
        let label = P::PLATFORM.label();
        metrics.set_push_queue_capacity(label, MAX_PUSHES);
        metrics.set_push_concurrency_limit(label, MAX_CONCURRENT_PUSHES);

        let state = Arc::new(LaneState {
            platform: P::PLATFORM,
            health: DeliveryHealth::default(),
            invalid_tokens: InvalidTokenCache::new(),
            places: Arc::new(Semaphore::new(MAX_PUSHES)),
            requests: Semaphore::new(MAX_CONCURRENT_PUSHES),
            metrics: metrics.clone(),
            last_warning: Mutex::new(None),
        });
        let start = {
            let (provider, tasks) = (Arc::new(provider), tasks.clone());
            let (state, shutdown) = (state.clone(), shutdown.clone());
            move |token, place| {
                let (provider, state, shutdown) =
                    (provider.clone(), state.clone(), shutdown.clone());
                let accepted = Instant::now();
                tasks.spawn(send(provider, state, token, place, accepted, shutdown));
            }
        };
        let cleanup = tokio::runtime::Handle::try_current().ok().map(|handle| {
            let state = Arc::clone(&state);
            let shutdown = shutdown.clone();
            AbortOnDropHandle::new(handle.spawn(async move {
                loop {
                    tokio::select! {
                        biased;
                        () = shutdown.cancelled() => break,
                        () = sleep(INVALID_TOKEN_CLEANUP_INTERVAL) => {
                            let removed = state.invalid_tokens.cleanup();
                            if removed > 0 {
                                debug!(
                                    platform = state.platform.label(),
                                    removed,
                                    "Cleaned up invalid-token negative cache"
                                );
                            }
                        }
                    }
                }
            }))
        });
        Self {
            state,
            encode_token: P::encode_token,
            start: Box::new(start),
            tasks: tasks.clone(),
            _cleanup: cleanup,
            warned_full: AtomicBool::new(false),
        }
    }

    #[must_use]
    pub(super) fn platform(&self) -> Platform {
        self.state.platform
    }

    /// See [`DeliveryHealth::is_delivering`].
    #[must_use]
    pub(super) fn is_delivering(&self) -> bool {
        self.state.health.is_delivering()
    }

    /// See [`Provider::encode_token`].
    #[must_use]
    pub(super) fn encode_token(&self, device_token: &[u8]) -> Option<Zeroizing<String>> {
        (self.encode_token)(device_token)
    }

    /// Whether this lane's provider recently rejected `token` as invalid.
    #[must_use]
    pub(super) fn is_recently_invalid(&self, token: &str) -> bool {
        self.state.invalid_tokens.contains(token)
    }

    /// Queue a push to each of `tokens`, or none if there is no room for all.
    ///
    /// Returns whether it queued them.
    #[must_use]
    pub(super) fn queue(&self, tokens: Vec<Zeroizing<String>>) -> bool {
        // Shutdown waits for this as for a push, so it cannot end before the
        // pushes that this accepts have started.
        let _accepting = self.tasks.token();
        let platform = self.platform().label();
        let metrics = &self.state.metrics;
        let Some(mut places) = self.reserve(tokens.len()) else {
            debug!(platform, "Push queue full or closed, dropping pushes");
            metrics.record_push_queue_rejected(tokens.len() as u64);
            return false;
        };
        for token in tokens {
            let place = places.split(1).expect("there is a place for each token");
            (self.start)(token, place);
            metrics.record_push_dispatched(platform);
        }
        true
    }

    /// Take places for `count` pushes, or none if there are not enough or the
    /// server is shutting down.
    fn reserve(&self, count: usize) -> Option<OwnedSemaphorePermit> {
        if self.tasks.is_closed() {
            return None;
        }
        if self.waiting() == 0 {
            self.warned_full.store(false, Ordering::Relaxed);
        }
        let permits = u32::try_from(count).unwrap_or(u32::MAX);
        let places = self.state.places.clone().try_acquire_many_owned(permits);
        if places.is_err() && !self.warned_full.swap(true, Ordering::Relaxed) {
            warn!(
                platform = self.platform().label(),
                "Push queue full, dropping pushes until there is room"
            );
        }
        places.ok()
    }

    /// The size of the queue: how many pushes wait for their turn or for another
    /// try.
    fn waiting(&self) -> usize {
        let pushes = MAX_PUSHES - self.state.places.available_permits();
        let requests = MAX_CONCURRENT_PUSHES - self.state.requests.available_permits();
        pushes.saturating_sub(requests)
    }

    /// Set the gauges for the queue and the permits to their current values.
    pub(super) fn publish_gauges(&self) {
        let platform = self.platform().label();
        let metrics = &self.state.metrics;
        metrics.set_push_queue_size(platform, self.waiting());
        let free_requests = self.state.requests.available_permits();
        metrics.set_push_semaphore_available(platform, free_requests);
    }
}

/// Send a push when its turn comes, and record how it ended.
///
/// It gives back its `_place` when it ends, also after a panic.
async fn send<P: Provider>(
    provider: Arc<P>,
    lane: Arc<LaneState>,
    token: Zeroizing<String>,
    _place: OwnedSemaphorePermit,
    accepted: Instant,
    shutdown: CancellationToken,
) {
    let _panics = CountPanic(&lane.metrics);
    let platform = lane.platform.label();
    let result = lane.deliver(&*provider, &token, accepted, &shutdown).await;
    let duration = accepted.elapsed().as_secs_f64();
    lane.metrics.observe_push_duration(platform, duration);
    match result {
        Ok(()) => {
            trace!(platform, "push notification sent");
            lane.metrics.record_push_success(platform);
        }
        Err(reason) => {
            trace!(platform, reason, "push notification failed");
            lane.metrics.record_push_failed(platform, reason);
        }
    }
}

impl LaneState {
    /// Send a push, and send it again after failures that may pass. No try starts
    /// once it is too old.
    ///
    /// If it does not get through, returns the reason as the metrics name it.
    async fn deliver<P: Provider>(
        &self,
        provider: &P,
        token: &str,
        accepted: Instant,
        shutdown: &CancellationToken,
    ) -> Result<(), &'static str> {
        let platform = self.platform.label();
        let deadline = accepted + MAX_AGE;
        let expires_at = accepted + LIFETIME;
        let mut backoff = Backoff::default();
        let mut signed_in_again = false;
        // The kind of failure that is the reason for another try.
        let mut failed_by = None;
        loop {
            let request = tokio::select! {
                biased;
                () = sleep_until(deadline) => {
                    self.log_failure("too old before its turn came");
                    return Err("expired");
                }
                request = self.requests.acquire() => request,
            };
            let request = request.expect("the semaphore is never closed");
            // Suppress queued copies of a token rejected while waiting for a
            // permit or retrying, without contacting the provider or decaying
            // delivery health (only real provider responses prove liveness).
            if self.invalid_tokens.contains(token) {
                return Err("invalid_token");
            }
            if let Some(kind) = failed_by {
                self.metrics.record_push_retry(platform, kind);
            }
            // Boxed, because thousands of pushes may wait for their turn.
            let result = Box::pin(provider.send(token, expires_at)).await;

            let failure = match result {
                SendAttemptResult::Sent => {
                    self.health.record_processed();
                    return Ok(());
                }
                // The provider let the server in and looked at the push.
                // Record the rejection before releasing `request` so any queued
                // copy woken by the permit handoff skips `provider.send`.
                SendAttemptResult::InvalidToken => {
                    self.invalid_tokens.insert(token);
                    self.health.record_processed();
                    return Err("invalid_token");
                }
                // There is nothing to wait for (#85).
                SendAttemptResult::AuthRejected(error) if !signed_in_again => {
                    drop(request);
                    self.log_failure(&error.to_string());
                    failed_by = Some("provider");
                    signed_in_again = true;
                    continue;
                }
                // This includes credentials the provider does not accept.
                SendAttemptResult::AuthRejected(error) | SendAttemptResult::Permanent(error) => {
                    drop(request);
                    self.health.record_hard_failure();
                    // The URL of an APNs request contains the device token
                    // (#172). The client has removed it already. This makes sure
                    // of it.
                    self.log_failure(&error.redact_transport_url().to_string());
                    return Err("error");
                }
                SendAttemptResult::Retriable(failure) => {
                    drop(request);
                    failure
                }
            };

            self.log_failure(&failure.error);
            let reason = if failure.is_throttled() {
                // The provider is reachable, so this is no outage.
                "throttled"
            } else {
                self.health.record_hard_failure();
                "retries_exhausted"
            };
            let wait = backoff.next(&failure);
            if wait >= deadline.saturating_duration_since(Instant::now()) {
                return Err(reason);
            }
            tokio::select! {
                biased;
                () = shutdown.cancelled() => return Err("shutdown"),
                () = sleep(wait) => {}
            }
            failed_by = Some(failure.status.map_or("transport", |_| "provider"));
        }
    }

    /// Log why a try failed, but only once a minute as a warning. While a
    /// provider fails, every push does, and anyone can cause pushes.
    fn log_failure(&self, error: &str) {
        let platform = self.platform.label();
        if self.may_warn() {
            warn!(
                platform,
                error, "Push failed (at most one such warning a minute)"
            );
        } else {
            debug!(platform, error, "Push failed");
        }
    }

    fn may_warn(&self) -> bool {
        let last_warning = self.last_warning.lock();
        let mut last_warning = last_warning.unwrap_or_else(PoisonError::into_inner);
        let may_warn = last_warning.is_none_or(|last| last.elapsed() >= WARNING_INTERVAL);
        if may_warn {
            *last_warning = Some(Instant::now());
        }
        may_warn
    }
}

/// Counts a panic of the push that holds it.
struct CountPanic<'a>(&'a Metrics);

impl Drop for CountPanic<'_> {
    fn drop(&mut self) {
        if std::thread::panicking() {
            // Aggregate only: never inspect or log the panic payload, which
            // may contain provider URLs or device tokens.
            self.0.record_push_send_task_panic();
        }
    }
}

#[cfg(test)]
impl Lane {
    /// Leave no room in the queue until the result is dropped.
    pub(super) fn fill_queue_for_test(&self) -> impl Sized + '_ {
        let places = &self.state.places;
        let free = places.available_permits().try_into().unwrap();
        places.try_acquire_many(free).unwrap()
    }

    /// Make it look as if the provider had failed for a while.
    pub(super) fn fail_provider_for_test(&self) {
        for _ in 0..DELIVERY_FAILURE_STREAK_THRESHOLD {
            self.state.health.record_hard_failure();
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicU64;

    use reqwest::{ResponseBuilderExt, StatusCode};
    use tokio::sync::{mpsc, oneshot};

    use super::*;
    use crate::error::Error;
    use crate::push::retry::TemporaryFailure;
    use crate::test_metrics::{
        counter_value, gauge_value, has_family, histogram_sample_count, histogram_sample_sum,
    };
    use crate::test_support::LogCapture;

    /// A provider whose requests the test answers. Dropping one makes it panic.
    struct FakeProvider(mpsc::UnboundedSender<Request>);

    struct Request {
        device_token: String,
        expires_at: Instant,
        answer: oneshot::Sender<SendAttemptResult>,
    }

    impl Provider for FakeProvider {
        const PLATFORM: Platform = Platform::Apns;

        fn encode_token(device_token: &[u8]) -> Option<Zeroizing<String>> {
            Some(Zeroizing::new(hex::encode(device_token)))
        }

        async fn send(&self, device_token: &str, expires_at: Instant) -> SendAttemptResult {
            let (answer, result) = oneshot::channel();
            self.0
                .send(Request {
                    device_token: device_token.to_string(),
                    expires_at,
                    answer,
                })
                .unwrap();
            result.await.expect("the test dropped the request")
        }
    }

    fn sent() -> SendAttemptResult {
        SendAttemptResult::Sent
    }

    fn invalid_token() -> SendAttemptResult {
        SendAttemptResult::InvalidToken
    }

    fn try_again(status: StatusCode, retry_after: Option<u64>) -> SendAttemptResult {
        SendAttemptResult::Retriable(TemporaryFailure {
            status: Some(status),
            retry_after: retry_after.map(Duration::from_secs),
            throttled: status == StatusCode::TOO_MANY_REQUESTS,
            error: status.to_string(),
        })
    }

    fn throttled_403_for_an_hour() -> SendAttemptResult {
        SendAttemptResult::Retriable(TemporaryFailure::throttled(
            StatusCode::FORBIDDEN,
            Some(Duration::from_secs(3600)),
            "403 Forbidden: TooManyProviderTokenUpdates".to_string(),
        ))
    }

    fn try_again_in_a_minute() -> SendAttemptResult {
        try_again(StatusCode::SERVICE_UNAVAILABLE, Some(60))
    }

    /// A push is not worth waiting that long, so it is given up.
    fn try_again_in_an_hour() -> SendAttemptResult {
        try_again(StatusCode::SERVICE_UNAVAILABLE, Some(3600))
    }

    fn throttled_for_an_hour() -> SendAttemptResult {
        try_again(StatusCode::TOO_MANY_REQUESTS, Some(3600))
    }

    fn unavailable() -> SendAttemptResult {
        try_again(StatusCode::SERVICE_UNAVAILABLE, None)
    }

    fn no_connection() -> SendAttemptResult {
        SendAttemptResult::Retriable(TemporaryFailure {
            status: None,
            retry_after: None,
            throttled: false,
            error: "no connection".to_string(),
        })
    }

    fn wrong_credentials() -> SendAttemptResult {
        SendAttemptResult::Permanent(Error::Apns("403".to_string()))
    }

    fn expired_credentials() -> SendAttemptResult {
        SendAttemptResult::AuthRejected(Error::Apns("403".to_string()))
    }

    /// A lane with a [`FakeProvider`], for tests with a paused clock.
    struct TestLane {
        lane: Lane,
        requests: mpsc::UnboundedReceiver<Request>,
        metrics: Metrics,
        tasks: TaskTracker,
        shutdown: CancellationToken,
        next_token: AtomicU64,
    }

    impl TestLane {
        fn open() -> Self {
            let (sender, requests) = mpsc::unbounded_channel();
            let metrics = Metrics::new();
            let (tasks, shutdown) = (TaskTracker::new(), CancellationToken::new());
            Self {
                lane: Lane::open(FakeProvider(sender), &tasks, &shutdown, &metrics),
                requests,
                metrics,
                tasks,
                shutdown,
                next_token: AtomicU64::new(0),
            }
        }

        fn queue(&self, pushes: usize) {
            assert!(self.try_queue(pushes), "the queue has no room");
        }

        fn try_queue(&self, pushes: usize) -> bool {
            let tokens = std::iter::repeat_with(|| {
                let id = self.next_token.fetch_add(1, Ordering::Relaxed);
                self.lane.encode_token(&id.to_be_bytes()).unwrap()
            })
            .take(pushes);
            self.lane.queue(tokens.collect())
        }

        /// Queue `count` pushes targeting the exact same `device_token`.
        fn queue_token(&self, device_token: &[u8], count: usize) {
            let encoded = self.lane.encode_token(device_token).unwrap();
            let tokens = std::iter::repeat_n(encoded, count).collect();
            assert!(self.lane.queue(tokens), "the queue has no room");
        }

        /// The requests that came until every task waits for something.
        async fn requests(&mut self) -> Vec<Request> {
            // Only then does the paused clock move.
            sleep(Duration::from_millis(1)).await;
            std::iter::from_fn(|| self.requests.try_recv().ok()).collect()
        }

        /// Answer the requests, wait for what follows, and return how many there
        /// were.
        async fn answer(&mut self, answer: fn() -> SendAttemptResult) -> usize {
            let requests = self.requests().await;
            let count = requests.len();
            for request in requests {
                request.answer.send(answer()).unwrap();
            }
            sleep(Duration::from_millis(1)).await;
            count
        }

        /// Start to shut down, as the dispatcher does.
        fn shut_down(&self) {
            self.shutdown.cancel();
            self.tasks.close();
        }

        /// How many pushes wait, and how many more requests could run.
        fn gauges(&self) -> [usize; 2] {
            self.lane.publish_gauges();
            [
                "transponder_push_queue_size",
                "transponder_push_semaphore_available",
            ]
            .map(|name| gauge_value(&self.metrics, name, &[("platform", "apns")]) as usize)
        }

        fn failed(&self, reason: &str) -> f64 {
            let labels = [("platform", "apns"), ("reason", reason)];
            counter_value(&self.metrics, "transponder_push_failed_total", &labels)
        }

        /// How many more tries pushes got because of failures of this kind.
        fn retried(&self, kind: &str) -> f64 {
            let labels = [("platform", "apns"), ("kind", kind)];
            counter_value(&self.metrics, "transponder_push_retries_total", &labels)
        }

        /// How many pushes the queue did not take.
        fn rejected(&self) -> usize {
            let name = "transponder_push_queue_rejected_total";
            counter_value(&self.metrics, name, &[]) as usize
        }
    }

    /// The gauges of a lane without pushes.
    const IDLE: [usize; 2] = [0, MAX_CONCURRENT_PUSHES];

    #[tokio::test(start_paused = true)]
    async fn only_so_many_requests_run_at_once() {
        let mut lane = TestLane::open();
        lane.queue(MAX_CONCURRENT_PUSHES + 3);

        assert_eq!(lane.answer(sent).await, MAX_CONCURRENT_PUSHES);
        assert_eq!(lane.answer(sent).await, 3);
    }

    #[tokio::test(start_paused = true)]
    async fn pushes_that_wait_do_not_hold_up_new_ones() {
        let mut lane = TestLane::open();
        lane.queue(10 * MAX_CONCURRENT_PUSHES);
        for _ in 0..10 {
            let failed = lane.answer(try_again_in_a_minute).await;
            assert_eq!(failed, MAX_CONCURRENT_PUSHES);
        }

        lane.queue(1);
        assert_eq!(lane.answer(sent).await, 1);
    }

    /// Otherwise a provider that fails every request would use up the memory
    /// (#160).
    #[tokio::test(start_paused = true)]
    async fn pushes_that_wait_count_against_the_limit() {
        let mut lane = TestLane::open();
        lane.queue(MAX_PUSHES);

        lane.answer(try_again_in_a_minute).await;
        assert!(!lane.try_queue(1));
        lane.answer(sent).await;
        lane.queue(MAX_CONCURRENT_PUSHES);
    }

    #[tokio::test(start_paused = true)]
    async fn a_push_that_waited_is_one_of_so_many_requests() {
        let mut lane = TestLane::open();
        lane.queue(1);
        lane.answer(try_again_in_a_minute).await;
        sleep(Duration::from_secs(120)).await;
        let second_try = lane.requests().await;
        assert_eq!(second_try.len(), 1);

        lane.queue(MAX_CONCURRENT_PUSHES);
        assert_eq!(lane.requests().await.len(), MAX_CONCURRENT_PUSHES - 1);
    }

    #[tokio::test(start_paused = true)]
    async fn a_batch_is_queued_whole_or_not_at_all() {
        let mut lane = TestLane::open();

        assert!(!lane.try_queue(MAX_PUSHES + 1));
        assert!(lane.requests().await.is_empty());
        assert_eq!(lane.rejected(), MAX_PUSHES + 1);

        lane.queue(MAX_PUSHES);
    }

    #[tokio::test(start_paused = true)]
    async fn a_full_queue_is_logged_once_until_it_has_been_empty() {
        let mut lane = TestLane::open();
        let log = LogCapture::start(tracing::Level::INFO);
        // A request in progress does not wait, so the queue is empty with one.
        lane.queue(1);
        let mut in_progress = lane.requests().await;

        for times_full in 1..=2 {
            // One place stays free, which is too little for two pushes.
            let places = lane.lane.state.places.clone();
            let most = places.available_permits() - 1;
            let taken = places.try_acquire_many_owned(most as u32).unwrap();
            for _ in 0..3 {
                assert!(!lane.try_queue(2));
            }
            assert_eq!(log.text().matches("Push queue full").count(), times_full);

            drop(taken);
            lane.queue(1);
            in_progress.append(&mut lane.requests().await);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn each_push_is_counted_by_how_it_ended() {
        let mut lane = TestLane::open();

        for answer in [
            sent,
            invalid_token,
            throttled_for_an_hour,
            try_again_in_an_hour,
            wrong_credentials,
        ] {
            lane.queue(1);
            assert_eq!(lane.answer(answer).await, 1);
        }

        let apns = [("platform", "apns")];
        for (name, count) in [
            ("transponder_push_dispatched_total", 5.0),
            ("transponder_push_success_total", 1.0),
        ] {
            assert_eq!(counter_value(&lane.metrics, name, &apns), count, "{name}");
        }
        for reason in ["invalid_token", "throttled", "retries_exhausted", "error"] {
            assert_eq!(lane.failed(reason), 1.0, "{reason}");
        }
        let panics = "transponder_push_send_task_panicked_total";
        assert_eq!(counter_value(&lane.metrics, panics, &[]), 0.0);
    }

    #[tokio::test(start_paused = true)]
    async fn a_push_gets_through_after_failures_that_pass() {
        let mut lane = TestLane::open();
        lane.queue(1);

        assert_eq!(lane.answer(no_connection).await, 1);
        sleep(Duration::from_secs(2)).await;
        assert_eq!(lane.answer(unavailable).await, 1);
        sleep(Duration::from_secs(13)).await;
        assert_eq!(lane.answer(sent).await, 1);

        assert!(lane.tasks.is_empty(), "the push should have ended");
        assert_eq!(lane.retried("transport"), 1.0);
        assert_eq!(lane.retried("provider"), 1.0);
        let sent = "transponder_push_success_total";
        assert_eq!(counter_value(&lane.metrics, sent, &[]), 1.0);
    }

    #[tokio::test(start_paused = true)]
    async fn a_push_is_sent_again_until_it_would_be_too_old() {
        let mut lane = TestLane::open();
        let start = Instant::now();
        let a_day_later = start + Duration::from_secs(86_400);
        lane.queue(1);
        lane.tasks.close();

        let mut tries = Vec::new();
        loop {
            tokio::select! {
                () = lane.tasks.wait() => break,
                Some(request) = lane.requests.recv() => {
                    tries.push(start.elapsed());
                    // Another try does not make the push valid for longer.
                    assert_eq!(request.expires_at, a_day_later);
                    request.answer.send(unavailable()).unwrap();
                }
            }
        }

        // The next one would come after 310 seconds or more.
        let earliest = [0, 10, 30, 70, 150].map(Duration::from_secs);
        assert_eq!(tries.len(), earliest.len(), "{tries:?}");
        assert!(tries.iter().zip(&earliest).all(|(at, least)| at >= least));
        assert_eq!(tries.last(), Some(&start.elapsed()), "it should end here");

        // It is still one push.
        assert_eq!(lane.retried("provider"), 4.0);
        assert_eq!(lane.failed("retries_exhausted"), 1.0);
        let duration = "transponder_push_request_duration_seconds";
        assert_eq!(histogram_sample_count(&lane.metrics, duration, &[]), 1);
        assert_eq!(
            histogram_sample_sum(&lane.metrics, duration, &[]),
            start.elapsed().as_secs_f64()
        );
    }

    /// The provider answers so slowly that its turn does not come in time.
    #[tokio::test(start_paused = true)]
    async fn a_push_that_is_too_old_gives_up_its_place_in_line() {
        let mut lane = TestLane::open();
        lane.queue(1);
        lane.answer(expired_credentials).await;
        lane.answer(try_again_in_a_minute).await;
        lane.queue(MAX_CONCURRENT_PUSHES);
        let in_progress = lane.requests().await;

        sleep(MAX_AGE).await;

        assert_eq!(lane.failed("expired"), 1.0);
        assert_eq!(lane.gauges(), [0, 0], "only the requests should be left");
        assert_eq!(lane.retried("provider"), 1.0, "it had only two tries");

        // For these it would be their turn, but they are too old by now.
        for request in in_progress {
            request.answer.send(expired_credentials()).unwrap();
        }
        assert!(lane.requests().await.is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn a_push_gets_older_from_when_it_is_accepted() {
        let mut lane = TestLane::open();
        lane.queue(1);
        // The push has not run yet when this returns.
        tokio::time::advance(MAX_AGE - Duration::from_secs(10)).await;

        assert_eq!(lane.answer(unavailable).await, 1);

        assert!(lane.tasks.is_empty(), "it is too old for another try");
    }

    /// The client signs in again first, so there is nothing to wait for (#85).
    #[tokio::test(start_paused = true)]
    async fn a_push_with_expired_credentials_is_sent_once_more() {
        let mut lane = TestLane::open();

        for second_answer in [sent, expired_credentials] {
            lane.queue(1);
            assert_eq!(lane.answer(expired_credentials).await, 1);
            assert_eq!(lane.answer(second_answer).await, 1);
        }
        assert_eq!(lane.retried("provider"), 2.0);
        assert_eq!(lane.failed("error"), 1.0);
    }

    #[tokio::test(start_paused = true)]
    async fn the_outcomes_of_pushes_decide_whether_the_provider_is_delivering() {
        let mut lane = TestLane::open();
        assert!(lane.lane.is_delivering());

        let outcomes: [(fn() -> SendAttemptResult, bool); 9] = [
            // It counts at once, although these pushes get another try.
            (try_again_in_a_minute, false),
            (sent, true),
            (no_connection, false),
            (sent, true),
            // A provider that asks to wait may or may not deliver.
            (throttled_for_an_hour, true),
            (throttled_403_for_an_hour, true),
            (wrong_credentials, false),
            (throttled_for_an_hour, false),
            // It processed the request, or it would not know that.
            (invalid_token, true),
        ];
        for (step, (answer, is_delivering)) in outcomes.into_iter().enumerate() {
            let pushes = DELIVERY_FAILURE_STREAK_THRESHOLD as usize + 1;
            lane.queue(pushes);
            assert_eq!(lane.answer(answer).await, pushes);
            assert_eq!(lane.lane.is_delivering(), is_delivering, "step {step}");
        }
        assert_eq!(
            lane.failed("throttled"),
            (3 * (DELIVERY_FAILURE_STREAK_THRESHOLD as usize + 1)) as f64
        );
    }

    /// Anyone can cause pushes, and would decide how much is logged.
    #[tokio::test(start_paused = true)]
    async fn failures_are_a_warning_only_once_a_minute() {
        let mut lane = TestLane::open();
        let log = LogCapture::start(tracing::Level::INFO);

        for warnings in 1..=2 {
            for _ in 0..3 {
                lane.queue(1);
                lane.answer(try_again_in_an_hour).await;
            }
            let log = log.text();
            assert_eq!(log.matches("WARN").count(), warnings, "{log}");
            let error = "503 Service Unavailable";
            assert_eq!(log.matches(error).count(), warnings, "{log}");

            sleep(WARNING_INTERVAL).await;
        }
    }

    /// The URL of an APNs request contains the device token (#172).
    #[tokio::test(start_paused = true)]
    async fn a_failed_push_is_logged_without_the_url_that_contains_the_token() {
        let url = "https://api.push.apple.com/3/device/aabbcc";
        let answer = axum::http::Response::builder().url(url.parse().unwrap());
        let answer = reqwest::Response::from(answer.status(500).body("").unwrap());
        let error = Error::Http(answer.error_for_status().unwrap_err());
        assert!(error.to_string().contains("aabbcc"));
        let mut lane = TestLane::open();
        let log = LogCapture::start(tracing::Level::TRACE);

        lane.queue(1);
        let request = lane.requests().await.remove(0);
        request
            .answer
            .send(SendAttemptResult::Permanent(error))
            .unwrap();
        assert!(lane.requests().await.is_empty());

        let log = log.text();
        assert!(log.contains("500 Internal Server Error"), "{log}");
        assert!(!log.contains("aabbcc"), "{log}");
    }

    #[tokio::test(start_paused = true)]
    async fn a_panic_is_counted_and_gives_back_its_place() {
        let mut lane = TestLane::open();
        lane.queue(1);

        drop(lane.requests().await);

        assert!(lane.requests().await.is_empty());
        let panics = "transponder_push_send_task_panicked_total";
        assert_eq!(counter_value(&lane.metrics, panics, &[]), 1.0);
        assert_eq!(lane.gauges(), IDLE);
    }

    #[tokio::test(start_paused = true)]
    async fn the_gauges_show_what_waits_and_what_is_free_now() {
        let mut lane = TestLane::open();
        assert_eq!(lane.gauges(), IDLE);

        lane.queue(MAX_CONCURRENT_PUSHES + 3);
        let requests = lane.requests().await;
        assert_eq!(lane.gauges(), [3, 0]);

        // These wait for another try, and make room for the last three.
        for request in requests {
            request.answer.send(try_again_in_a_minute()).unwrap();
        }
        let requests = lane.requests().await;
        assert_eq!(
            lane.gauges(),
            [MAX_CONCURRENT_PUSHES, MAX_CONCURRENT_PUSHES - 3]
        );

        for request in requests {
            request.answer.send(sent()).unwrap();
        }
        sleep(Duration::from_secs(120)).await;
        assert_eq!(lane.answer(sent).await, MAX_CONCURRENT_PUSHES);
        assert_eq!(lane.gauges(), IDLE);

        for (name, limit) in [
            ("transponder_push_queue_capacity", MAX_PUSHES),
            ("transponder_push_concurrency_limit", MAX_CONCURRENT_PUSHES),
        ] {
            let value = gauge_value(&lane.metrics, name, &[("platform", "apns")]);
            assert_eq!(value, limit as f64, "{name}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn shutdown_sends_what_is_queued_and_gives_up_on_what_waits() {
        let mut lane = TestLane::open();
        lane.queue(2 * MAX_CONCURRENT_PUSHES + 3);
        lane.answer(try_again_in_a_minute).await;

        lane.shut_down();

        let first_tries = lane.answer(try_again_in_a_minute).await;
        assert_eq!(first_tries, MAX_CONCURRENT_PUSHES);
        assert_eq!(lane.answer(sent).await, 3);
        assert!(lane.tasks.is_empty(), "every push should have ended");
        let given_up = lane.failed("shutdown");
        assert_eq!(given_up, (2 * MAX_CONCURRENT_PUSHES) as f64);
        assert_eq!(lane.failed("retries_exhausted"), 0.0);
        assert!(!lane.try_queue(1), "the queue should be closed");
        assert_eq!(lane.rejected(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn shutdown_during_throttled_backoff_records_shutdown_reason() {
        let mut lane = TestLane::open();
        lane.queue(1);
        lane.answer(|| try_again(StatusCode::TOO_MANY_REQUESTS, None))
            .await;

        lane.shut_down();

        assert!(lane.requests().await.is_empty());
        assert!(lane.tasks.is_empty(), "the push should have ended");
        assert_eq!(lane.failed("shutdown"), 1.0);
        assert_eq!(lane.failed("throttled"), 0.0);
        assert_eq!(lane.failed("retries_exhausted"), 0.0);
    }

    /// A request takes up time that the server may not have when it stops.
    #[tokio::test(start_paused = true)]
    async fn shutdown_gives_up_on_a_push_that_is_due_at_the_same_moment() {
        let mut lane = TestLane::open();
        lane.queue(1);
        lane.answer(try_again_in_a_minute).await;

        // The push has not run yet when both have happened.
        tokio::time::advance(Duration::from_secs(120)).await;
        lane.shut_down();

        assert!(lane.requests().await.is_empty(), "it should not be sent");
        assert!(lane.tasks.is_empty(), "the push should have ended");
        assert_eq!(lane.failed("shutdown"), 1.0);
        assert_eq!(lane.failed("retries_exhausted"), 0.0);
    }

    /// It waits only for its turn, like a push that was not sent yet.
    #[tokio::test(start_paused = true)]
    async fn shutdown_sends_a_push_that_is_in_line_for_another_try() {
        let mut lane = TestLane::open();
        lane.queue(1);
        lane.answer(try_again_in_a_minute).await;
        lane.queue(MAX_CONCURRENT_PUSHES);
        let in_progress = lane.requests().await;
        sleep(Duration::from_secs(120)).await;

        lane.shut_down();
        assert!(lane.requests().await.is_empty(), "it is not its turn");
        for request in in_progress {
            request.answer.send(sent()).unwrap();
        }

        assert_eq!(lane.answer(sent).await, 1);
        assert!(lane.tasks.is_empty(), "every push should have ended");
    }

    #[tokio::test(start_paused = true)]
    async fn shutdown_waits_for_a_push_that_is_about_to_start() {
        let mut lane = TestLane::open();
        let tasks = lane.tasks.clone();
        let start = std::mem::replace(&mut lane.lane.start, Box::new(|_, _| ()));
        lane.lane.start = Box::new(move |token, place| {
            tasks.close();
            assert!(!tasks.is_empty(), "shutdown would end here");
            start(token, place);
        });

        lane.queue(1);
        assert_eq!(lane.answer(sent).await, 1);
    }

    #[tokio::test(start_paused = true)]
    async fn queued_burst_of_rejected_token_is_suppressed_without_healing_health() {
        let mut lane = TestLane::open();
        lane.lane.fail_provider_for_test();
        assert!(!lane.lane.is_delivering());

        // Fill all request permits first and confirm they are in flight before
        // queueing duplicates, so scheduling order cannot admit a duplicate
        // ahead of the unrelated pushes.
        let bad_token = b"bad-burst-token";
        let encoded_bad = lane.lane.encode_token(bad_token).unwrap();
        lane.queue_token(bad_token, 1);
        lane.queue(MAX_CONCURRENT_PUSHES - 1);

        let mut in_flight = lane.requests().await;
        assert_eq!(in_flight.len(), MAX_CONCURRENT_PUSHES);

        // Queue enough copies of the same bad token behind the full semaphore
        // that calling `record_processed()` on cache hits would heal health.
        let queued_duplicates = DELIVERY_FAILURE_STREAK_THRESHOLD as usize + 10;
        lane.queue_token(bad_token, queued_duplicates);
        let bad_idx = in_flight
            .iter()
            .position(|req| req.device_token == *encoded_bad)
            .expect("the first bad token must be in flight");
        in_flight
            .remove(bad_idx)
            .answer
            .send(invalid_token())
            .unwrap();

        // All queued copies of `bad_token` must be suppressed without calling
        // `provider.send` and without healing `DeliveryHealth`.
        assert!(
            lane.requests().await.is_empty(),
            "queued copies of a rejected token must not contact the provider"
        );
        assert_eq!(lane.failed("invalid_token"), (1 + queued_duplicates) as f64);
        assert!(
            !lane.lane.is_delivering(),
            "negative-cache hits must not heal DeliveryHealth"
        );

        for req in in_flight {
            req.answer.send(sent()).unwrap();
        }
        assert!(lane.requests().await.is_empty());
        assert!(lane.tasks.is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn retrying_push_for_newly_rejected_token_is_suppressed_without_counting_retry() {
        let mut lane = TestLane::open();
        let bad_token = b"retry-then-invalid";

        // Copy 1 fails transiently and enters retry backoff.
        lane.queue_token(bad_token, 1);
        assert_eq!(lane.answer(try_again_in_a_minute).await, 1);

        // Copy 2 reaches the provider and gets rejected as invalid.
        lane.queue_token(bad_token, 1);
        assert_eq!(lane.answer(invalid_token).await, 1);

        // When copy 1 wakes from backoff, it must be suppressed without
        // contacting the provider or recording a retry attempt.
        sleep(Duration::from_secs(120)).await;
        assert!(lane.requests().await.is_empty());
        assert!(lane.tasks.is_empty());
        assert!(!has_family(&lane.metrics, "transponder_push_retries_total"));
        assert_eq!(lane.failed("invalid_token"), 2.0);
    }

    #[tokio::test(start_paused = true)]
    async fn lane_cleanup_sweeps_expired_invalid_tokens_without_lookup() {
        let mut lane = TestLane::open();
        lane.queue_token(b"uninstalled-device", 1);
        assert_eq!(lane.answer(invalid_token).await, 1);
        assert_eq!(lane.lane.state.invalid_tokens.len(), 1);

        // Without any further lookup, the lane's periodic sweeper removes the
        // expired rejection once TTL + one cleanup interval have elapsed.
        sleep(INVALID_TOKEN_TTL + INVALID_TOKEN_CLEANUP_INTERVAL).await;
        assert_eq!(lane.lane.state.invalid_tokens.len(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn lane_cleanup_stops_on_shutdown_and_drop() {
        // Cancelling shutdown exits the sweeper loop cleanly.
        let lane = TestLane::open();
        let cleanup = lane.lane._cleanup.as_ref().expect("tokio runtime active");
        assert!(!cleanup.is_finished());
        lane.shut_down();
        sleep(Duration::from_millis(1)).await;
        assert!(cleanup.is_finished());

        // Dropping a lane aborts its sweeper and releases its `Arc<LaneState>`.
        let lane = TestLane::open();
        let weak_state = Arc::downgrade(&lane.lane.state);
        drop(lane);
        sleep(Duration::from_millis(1)).await;
        assert!(weak_state.upgrade().is_none());
    }
}
