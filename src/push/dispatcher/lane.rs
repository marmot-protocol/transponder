//! One provider's pushes, their limits and the provider's delivery health.
//!
//! Every push is a task of its own until it ends. Two limits make sure that a
//! provider that cannot keep up does not use up the server's memory: one on the
//! requests in progress, and one on all pushes, which also counts those that
//! wait for their turn or for another try.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;
use tracing::{debug, trace, warn};
use zeroize::Zeroizing;

#[cfg(test)]
use super::health::DELIVERY_FAILURE_STREAK_THRESHOLD;
use super::health::DeliveryHealth;
use crate::crypto::Platform;
use crate::error::{Error, Result};
use crate::metrics::Metrics;
use crate::push::Provider;
use crate::push::retry::{BackoffPermit, PushSendOutcome};

/// Maximum concurrent outbound push requests per provider.
pub(super) const MAX_CONCURRENT_PUSHES: usize = 100;

/// Maximum number of pushes that the server holds for each provider.
///
/// Each of them takes up memory and holds a decrypted device token, also while
/// it waits for another try (#160). What does not fit is rejected.
const MAX_PUSHES: usize = 10_000;

/// One provider's part of the dispatcher.
pub(super) struct Lane {
    state: Arc<LaneState>,
    encode_token: fn(&[u8]) -> Option<Zeroizing<String>>,
    /// Starts the task of a push.
    start: Box<dyn Fn(Zeroizing<String>, OwnedSemaphorePermit) + Send + Sync>,
    /// The tasks of all lanes, closed by shutdown.
    tasks: TaskTracker,
    /// Whether a warning about the full queue was logged since the queue was
    /// last empty. Anyone can fill it, and would decide how much is logged.
    warned_full: AtomicBool,
}

/// What a lane shares with its pushes.
struct LaneState {
    platform: Platform,
    health: DeliveryHealth,
    /// Limits the pushes, each of which holds a permit until it ends.
    places: Arc<Semaphore>,
    /// Limits the requests in progress.
    requests: Arc<Semaphore>,
    metrics: Metrics,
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
            places: Arc::new(Semaphore::new(MAX_PUSHES)),
            requests: Arc::new(Semaphore::new(MAX_CONCURRENT_PUSHES)),
            metrics: metrics.clone(),
        });
        let start = {
            let (provider, tasks) = (Arc::new(provider), tasks.clone());
            let (state, shutdown) = (state.clone(), shutdown.clone());
            move |token, place| {
                let (provider, state, shutdown) =
                    (provider.clone(), state.clone(), shutdown.clone());
                tasks.spawn(send(provider, state, token, place, shutdown));
            }
        };
        Self {
            state,
            encode_token: P::encode_token,
            start: Box::new(start),
            tasks: tasks.clone(),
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

    /// Queue a push to each of `tokens`, or none if there is no room for all.
    pub(super) fn queue(&self, tokens: Vec<Zeroizing<String>>) -> Result<()> {
        // Shutdown waits for this as for a push, so it cannot end before the
        // pushes that this accepts have started.
        let _accepting = self.tasks.token();
        let metrics = &self.state.metrics;
        let mut places = self
            .reserve(tokens.len())
            .inspect_err(|_| metrics.record_push_queue_rejected(tokens.len() as u64))?;
        for token in tokens {
            let place = places.split(1).expect("there is a place for each token");
            (self.start)(token, place);
            metrics.record_push_dispatched(self.platform().label());
        }
        Ok(())
    }

    /// Take places for `count` pushes, or none if there are not enough.
    fn reserve(&self, count: usize) -> Result<OwnedSemaphorePermit> {
        let platform = self.platform().label();
        if self.tasks.is_closed() {
            return Err(Error::Dispatch(format!(
                "{platform} push queue closed by shutdown"
            )));
        }
        if self.waiting() == 0 {
            self.warned_full.store(false, Ordering::Relaxed);
        }
        let permits = u32::try_from(count).unwrap_or(u32::MAX);
        let places = self.state.places.clone().try_acquire_many_owned(permits);
        places.map_err(|_| {
            if !self.warned_full.swap(true, Ordering::Relaxed) {
                warn!(
                    platform,
                    "Push queue full, dropping pushes until there is room"
                );
            }
            Error::Dispatch(format!(
                "Push queue full: unable to queue {count} {platform} notifications"
            ))
        })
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
    shutdown: CancellationToken,
) {
    let _panics = CountPanic(&lane.metrics);
    let mut permit = BackoffPermit::acquire(lane.requests.clone(), shutdown).await;
    // Boxed, because thousands of pushes may wait for their turn.
    let result = Box::pin(provider.send(token, Some(&mut permit))).await;
    lane.record(result);
}

impl LaneState {
    /// Record how a push ended, and what that says about the provider.
    fn record(&self, result: Result<PushSendOutcome>) {
        let platform = self.platform.label();
        let reason = match result {
            Ok(PushSendOutcome::Sent) => {
                self.health.record_processed();
                trace!(platform, "push notification sent");
                self.metrics.record_push_success(platform);
                return;
            }
            // The provider let the server in and looked at the push.
            Ok(PushSendOutcome::InvalidToken) => {
                self.health.record_processed();
                "invalid_token"
            }
            // The provider is reachable, so this is no outage.
            Ok(PushSendOutcome::Throttled) => "throttled",
            Ok(PushSendOutcome::RetriesExhausted) => {
                self.health.record_hard_failure();
                "retries_exhausted"
            }
            // This includes credentials the provider does not accept.
            Err(error) => {
                self.health.record_hard_failure();
                // The URL of an APNs request contains the device token (#172).
                // The client has removed it already. This makes sure of it.
                debug!(platform, error = %error.redact_transport_url(), "push send error");
                "error"
            }
        };
        trace!(platform, reason, "push notification failed");
        self.metrics.record_push_failed(platform, reason);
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
    use std::time::Duration;

    use tokio::sync::{mpsc, oneshot};
    use tokio::time::sleep;

    use super::*;
    use crate::push::retry::{RetryConfig, SendAttemptResult, with_retry};
    use crate::test_metrics::{counter_value, gauge_value};
    use crate::test_support::LogCapture;

    /// A provider whose requests the test answers. Dropping one makes it panic.
    struct FakeProvider(mpsc::UnboundedSender<Request>);

    type Request = oneshot::Sender<SendAttemptResult>;

    impl Provider for FakeProvider {
        const PLATFORM: Platform = Platform::Apns;

        fn encode_token(device_token: &[u8]) -> Option<Zeroizing<String>> {
            Some(Zeroizing::new(hex::encode(device_token)))
        }

        async fn send(
            &self,
            _device_token: Zeroizing<String>,
            permit: Option<&mut BackoffPermit>,
        ) -> Result<PushSendOutcome> {
            let request = || async {
                let (request, answer) = oneshot::channel();
                self.0.send(request).unwrap();
                answer.await.expect("the test dropped the request")
            };
            let config = RetryConfig::fcm();
            with_retry(&config, "APNs", request, permit, Metrics::disabled()).await
        }
    }

    fn sent() -> SendAttemptResult {
        SendAttemptResult::Success(true)
    }

    fn invalid_token() -> SendAttemptResult {
        SendAttemptResult::Success(false)
    }

    fn try_again_in_a_minute() -> SendAttemptResult {
        SendAttemptResult::Retriable {
            status_code: 503,
            retry_after: Some(Duration::from_secs(60)),
        }
    }

    /// A push is not worth waiting that long, so it is given up.
    fn try_again_in_an_hour(status_code: u16) -> SendAttemptResult {
        SendAttemptResult::Retriable {
            status_code,
            retry_after: Some(Duration::from_secs(3600)),
        }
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
    }

    impl TestLane {
        fn open() -> Self {
            let (sender, requests) = mpsc::unbounded_channel();
            let metrics = Metrics::new().unwrap();
            let (tasks, shutdown) = (TaskTracker::new(), CancellationToken::new());
            Self {
                lane: Lane::open(FakeProvider(sender), &tasks, &shutdown, &metrics),
                requests,
                metrics,
                tasks,
                shutdown,
            }
        }

        fn queue(&self, pushes: usize) -> Result<()> {
            let token = || self.lane.encode_token(b"device").unwrap();
            let tokens = std::iter::repeat_with(token).take(pushes);
            self.lane.queue(tokens.collect())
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
                request.send(answer()).unwrap();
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
        lane.queue(MAX_CONCURRENT_PUSHES + 3).unwrap();

        assert_eq!(lane.answer(sent).await, MAX_CONCURRENT_PUSHES);
        assert_eq!(lane.answer(sent).await, 3);
    }

    #[tokio::test(start_paused = true)]
    async fn pushes_that_wait_do_not_hold_up_new_ones() {
        let mut lane = TestLane::open();
        lane.queue(10 * MAX_CONCURRENT_PUSHES).unwrap();
        for _ in 0..10 {
            let failed = lane.answer(try_again_in_a_minute).await;
            assert_eq!(failed, MAX_CONCURRENT_PUSHES);
        }

        lane.queue(1).unwrap();
        assert_eq!(lane.answer(sent).await, 1);
    }

    /// Otherwise a provider that fails every request would use up the memory
    /// (#160).
    #[tokio::test(start_paused = true)]
    async fn pushes_that_wait_count_against_the_limit() {
        let mut lane = TestLane::open();
        lane.queue(MAX_PUSHES).unwrap();

        lane.answer(try_again_in_a_minute).await;
        assert!(lane.queue(1).is_err());
        lane.answer(sent).await;
        lane.queue(MAX_CONCURRENT_PUSHES).unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn a_push_that_waited_is_one_of_so_many_requests() {
        let mut lane = TestLane::open();
        lane.queue(1).unwrap();
        lane.answer(try_again_in_a_minute).await;
        sleep(Duration::from_secs(120)).await;
        let second_try = lane.requests().await;
        assert_eq!(second_try.len(), 1);

        lane.queue(MAX_CONCURRENT_PUSHES).unwrap();
        assert_eq!(lane.requests().await.len(), MAX_CONCURRENT_PUSHES - 1);
    }

    #[tokio::test(start_paused = true)]
    async fn a_batch_is_queued_whole_or_not_at_all() {
        let mut lane = TestLane::open();

        assert!(lane.queue(MAX_PUSHES + 1).is_err());
        assert!(lane.requests().await.is_empty());
        assert_eq!(lane.rejected(), MAX_PUSHES + 1);

        lane.queue(MAX_PUSHES).unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn a_full_queue_is_logged_once_until_it_has_been_empty() {
        let mut lane = TestLane::open();
        let log = LogCapture::start(tracing::Level::INFO);
        // A request in progress does not wait, so the queue is empty with one.
        lane.queue(1).unwrap();
        let mut in_progress = lane.requests().await;

        for times_full in 1..=2 {
            // One place stays free, which is too little for two pushes.
            let places = lane.lane.state.places.clone();
            let most = places.available_permits() - 1;
            let taken = places.try_acquire_many_owned(most as u32).unwrap();
            for _ in 0..3 {
                assert!(lane.queue(2).is_err());
            }
            assert_eq!(log.text().matches("Push queue full").count(), times_full);

            drop(taken);
            lane.queue(1).unwrap();
            in_progress.append(&mut lane.requests().await);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn each_push_is_counted_by_how_it_ended() {
        let mut lane = TestLane::open();

        for answer in [
            sent,
            invalid_token,
            || try_again_in_an_hour(429),
            || try_again_in_an_hour(503),
            wrong_credentials,
        ] {
            lane.queue(1).unwrap();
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

    /// The client signs in again first, so there is nothing to wait for (#85).
    #[tokio::test(start_paused = true)]
    async fn a_push_with_expired_credentials_is_sent_once_more() {
        let mut lane = TestLane::open();

        for second_answer in [sent, expired_credentials] {
            lane.queue(1).unwrap();
            assert_eq!(lane.answer(expired_credentials).await, 1);
            assert_eq!(lane.answer(second_answer).await, 1);
        }
        assert_eq!(lane.failed("error"), 1.0);
    }

    #[tokio::test(start_paused = true)]
    async fn the_outcomes_of_pushes_decide_whether_the_provider_is_delivering() {
        let mut lane = TestLane::open();
        assert!(lane.lane.is_delivering());

        let outcomes: [(fn() -> SendAttemptResult, bool); 6] = [
            (|| try_again_in_an_hour(503), false),
            (sent, true),
            (wrong_credentials, false),
            // A provider that asks to wait may or may not deliver.
            (|| try_again_in_an_hour(429), false),
            // It processed the request, or it would not know that.
            (invalid_token, true),
            (|| try_again_in_an_hour(429), true),
        ];
        for (step, (answer, is_delivering)) in outcomes.into_iter().enumerate() {
            let pushes = DELIVERY_FAILURE_STREAK_THRESHOLD as usize + 1;
            lane.queue(pushes).unwrap();
            assert_eq!(lane.answer(answer).await, pushes);
            assert_eq!(lane.lane.is_delivering(), is_delivering, "step {step}");
        }
    }

    #[tokio::test]
    async fn a_failed_push_is_logged_without_the_url_that_contains_the_token() {
        let request = reqwest::Client::new().post("http://127.0.0.1:9/3/device/aabbcc");
        let error = Error::Http(request.send().await.unwrap_err());
        assert!(error.to_string().contains("aabbcc"));

        let log = LogCapture::start(tracing::Level::TRACE);
        TestLane::open().lane.state.record(Err(error));

        let log = log.text();
        assert!(log.contains("push send error"), "{log}");
        assert!(!log.contains("aabbcc"), "{log}");
    }

    #[tokio::test(start_paused = true)]
    async fn a_panic_is_counted_and_gives_back_its_place() {
        let mut lane = TestLane::open();
        lane.queue(1).unwrap();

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

        lane.queue(MAX_CONCURRENT_PUSHES + 3).unwrap();
        let requests = lane.requests().await;
        assert_eq!(lane.gauges(), [3, 0]);

        // These wait for another try, and make room for the last three.
        for request in requests {
            request.send(try_again_in_a_minute()).unwrap();
        }
        let requests = lane.requests().await;
        assert_eq!(
            lane.gauges(),
            [MAX_CONCURRENT_PUSHES, MAX_CONCURRENT_PUSHES - 3]
        );

        for request in requests {
            request.send(sent()).unwrap();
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
        lane.queue(2 * MAX_CONCURRENT_PUSHES + 3).unwrap();
        lane.answer(try_again_in_a_minute).await;

        lane.shut_down();

        let first_tries = lane.answer(try_again_in_a_minute).await;
        assert_eq!(first_tries, MAX_CONCURRENT_PUSHES);
        assert_eq!(lane.answer(sent).await, 3);
        assert!(lane.tasks.is_empty(), "every push should have ended");
        let given_up = lane.failed("retries_exhausted");
        assert_eq!(given_up, (2 * MAX_CONCURRENT_PUSHES) as f64);
        assert!(lane.queue(1).is_err(), "the queue should be closed");
        assert_eq!(lane.rejected(), 1);
    }

    /// A request takes up time that the server may not have when it stops.
    #[tokio::test(start_paused = true)]
    async fn shutdown_gives_up_on_a_push_that_is_due_at_the_same_moment() {
        let mut lane = TestLane::open();
        lane.queue(1).unwrap();
        lane.answer(try_again_in_a_minute).await;

        // The push has not run yet when both have happened.
        tokio::time::advance(Duration::from_secs(120)).await;
        lane.shut_down();

        assert!(lane.requests().await.is_empty(), "it should not be sent");
        assert!(lane.tasks.is_empty(), "the push should have ended");
    }

    /// It waits only for its turn, like a push that was not sent yet.
    #[tokio::test(start_paused = true)]
    async fn shutdown_sends_a_push_that_is_in_line_for_another_try() {
        let mut lane = TestLane::open();
        lane.queue(1).unwrap();
        lane.answer(try_again_in_a_minute).await;
        lane.queue(MAX_CONCURRENT_PUSHES).unwrap();
        let in_progress = lane.requests().await;
        sleep(Duration::from_secs(120)).await;

        lane.shut_down();
        assert!(lane.requests().await.is_empty(), "it is not its turn");
        for request in in_progress {
            request.send(sent()).unwrap();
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

        lane.queue(1).unwrap();
        assert_eq!(lane.answer(sent).await, 1);
    }
}
