//! One provider's queue, limits and delivery health.
//!
//! A queue loop takes pushes from the queue and starts a send task for each.
//! Two limits hold it back, so that a provider that cannot keep up fills its
//! queue instead of the server's memory: one on the requests in progress, and
//! one on the send tasks, which also counts those that wait to try again.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use tokio::sync::mpsc::error::TrySendError;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc};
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

/// Maximum number of simultaneously live send tasks per provider.
///
/// A task that waits to try again gives its request permit to another one, but
/// it still holds a decrypted device token. If a provider fails every request,
/// all of them wait, and without this limit the whole queue would turn into
/// waiting tasks (#160). Twice the requests leaves room for a normal number of
/// retries.
const MAX_LIVE_SEND_TASKS: usize = MAX_CONCURRENT_PUSHES * 2;

/// Maximum number of pending notifications in each provider's queue.
///
/// This bounds the memory that waiting pushes use. What does not fit is
/// rejected.
const MAX_PENDING_QUEUE_SIZE: usize = 10_000;

/// One provider's part of the dispatcher.
///
/// Dropping it ends its queue loop once the queue is empty.
pub(super) struct Lane {
    state: Arc<LaneState>,
    sender: mpsc::Sender<Zeroizing<String>>,
    encode_token: fn(&[u8]) -> Option<Zeroizing<String>>,
    /// Whether a warning about the full queue was logged since the queue was
    /// last empty. Anyone can fill it, and would decide how much is logged.
    warned_full: AtomicBool,
}

/// What a lane shares with its queue loop and its send tasks.
struct LaneState {
    platform: Platform,
    health: DeliveryHealth,
    /// Limits the requests in progress.
    semaphore: Arc<Semaphore>,
    /// Limits the send tasks, each of which holds a permit until it ends.
    live_task_semaphore: Arc<Semaphore>,
    metrics: Metrics,
}

impl Lane {
    /// Start sending what is queued for `provider`.
    ///
    /// The queue loop and the send tasks run on `tasks`. When `shutdown` is
    /// cancelled the queue closes. What it holds is still sent, but a push that
    /// waits before its next try gives up.
    #[must_use]
    pub(super) fn open<P: Provider>(
        provider: P,
        tasks: &TaskTracker,
        shutdown: &CancellationToken,
        metrics: &Metrics,
    ) -> Self {
        let label = P::PLATFORM.label();
        metrics.set_push_queue_capacity(label, MAX_PENDING_QUEUE_SIZE);
        metrics.set_push_concurrency_limit(label, MAX_CONCURRENT_PUSHES);
        metrics.set_push_live_tasks_limit(label, MAX_LIVE_SEND_TASKS);

        let (sender, receiver) = mpsc::channel(MAX_PENDING_QUEUE_SIZE);
        let lane = Self {
            state: Arc::new(LaneState {
                platform: P::PLATFORM,
                health: DeliveryHealth::default(),
                semaphore: Arc::new(Semaphore::new(MAX_CONCURRENT_PUSHES)),
                live_task_semaphore: Arc::new(Semaphore::new(MAX_LIVE_SEND_TASKS)),
                metrics: metrics.clone(),
            }),
            sender,
            encode_token: P::encode_token,
            warned_full: AtomicBool::new(false),
        };
        tasks.spawn(send_queued(
            Arc::new(provider),
            lane.state.clone(),
            receiver,
            tasks.clone(),
            shutdown.clone(),
        ));
        lane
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
        let platform = self.platform().label();
        let metrics = &self.state.metrics;
        if self.sender.capacity() == self.sender.max_capacity() {
            self.warned_full.store(false, Ordering::Relaxed);
        }

        let requested = tokens.len();
        let permits = self.sender.try_reserve_many(requested).map_err(|error| {
            metrics.record_push_queue_rejected(requested as u64);
            Error::Dispatch(match error {
                TrySendError::Full(()) => {
                    if !self.warned_full.swap(true, Ordering::Relaxed) {
                        warn!(
                            platform,
                            "Push queue full, dropping pushes until there is room"
                        );
                    }
                    format!("Push queue full: unable to queue {requested} {platform} notifications")
                }
                TrySendError::Closed(()) => format!("{platform} push queue closed by shutdown"),
            })
        })?;
        for (permit, token) in permits.zip(tokens) {
            permit.send(token);
            metrics.record_push_dispatched(platform);
        }
        Ok(())
    }

    /// Set the gauges for the queue and the permits to their current values.
    pub(super) fn publish_gauges(&self) {
        let platform = self.platform().label();
        let metrics = &self.state.metrics;
        let queued = self.sender.max_capacity() - self.sender.capacity();
        metrics.set_push_queue_size(platform, queued);
        let free_requests = self.state.semaphore.available_permits();
        metrics.set_push_semaphore_available(platform, free_requests);
        let free_tasks = self.state.live_task_semaphore.available_permits();
        metrics.set_push_live_tasks_available(platform, free_tasks);
    }
}

/// Start a send task for each queued push, until the queue is closed and empty.
async fn send_queued<P: Provider>(
    provider: Arc<P>,
    lane: Arc<LaneState>,
    mut queue: mpsc::Receiver<Zeroizing<String>>,
    tasks: TaskTracker,
    shutdown: CancellationToken,
) {
    loop {
        let next = match shutdown.run_until_cancelled(queue.recv()).await {
            Some(next) => next,
            None => {
                queue.close(); // It still gives out what it holds.
                queue.recv().await
            }
        };
        let Some(token) = next else { break };

        // The task holds one permit until it ends, and the other one only while
        // it has a request in progress.
        let live_task_permit = acquire(&lane.live_task_semaphore).await;
        let permit = acquire(&lane.semaphore).await;
        let mut permit = BackoffPermit::new(lane.semaphore.clone(), permit, shutdown.clone());
        let (provider, lane) = (provider.clone(), lane.clone());
        tasks.spawn(async move {
            let _live_task_permit = live_task_permit;
            let _panics = CountPanic(&lane.metrics);
            let result = provider.send(token, Some(&mut permit)).await;
            lane.record(result);
        });
    }
    // Every queued push was tried. Those that wait for another try give up.
    lane.semaphore.close();
    debug!(platform = lane.platform.label(), "Push queue drained");
}

async fn acquire(semaphore: &Arc<Semaphore>) -> OwnedSemaphorePermit {
    let permit = semaphore.clone().acquire_owned().await;
    permit.expect("only the queue loop closes a semaphore, when it ends")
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

/// Counts a panic of the send task that holds it.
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
        let sender = &self.sender;
        sender.try_reserve_many(sender.capacity()).unwrap()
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

    use tokio::sync::oneshot;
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

        /// The queue size, the free requests and the free live tasks.
        fn gauges(&self) -> [usize; 3] {
            self.lane.publish_gauges();
            [
                "transponder_push_queue_size",
                "transponder_push_semaphore_available",
                "transponder_push_live_tasks_available",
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
    const IDLE: [usize; 3] = [0, MAX_CONCURRENT_PUSHES, MAX_LIVE_SEND_TASKS];

    #[tokio::test(start_paused = true)]
    async fn only_so_many_requests_run_at_once() {
        let mut lane = TestLane::open();
        lane.queue(MAX_CONCURRENT_PUSHES + 3).unwrap();

        assert_eq!(lane.answer(sent).await, MAX_CONCURRENT_PUSHES);
        assert_eq!(lane.answer(sent).await, 3);
    }

    /// Without the second limit, a provider that fails every request would turn
    /// the whole queue into waiting tasks (#160).
    #[tokio::test(start_paused = true)]
    async fn pushes_that_wait_make_room_for_others_up_to_a_limit() {
        let mut lane = TestLane::open();
        lane.queue(MAX_LIVE_SEND_TASKS + 3).unwrap();

        let first = lane.answer(try_again_in_a_minute).await;
        let second = lane.answer(try_again_in_a_minute).await;
        assert_eq!(first + second, MAX_LIVE_SEND_TASKS);
        assert_eq!(lane.answer(try_again_in_a_minute).await, 0);
    }

    #[tokio::test(start_paused = true)]
    async fn a_push_that_waited_takes_a_place_again() {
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

        assert!(lane.queue(MAX_PENDING_QUEUE_SIZE + 1).is_err());
        assert!(lane.requests().await.is_empty());
        assert_eq!(lane.rejected(), MAX_PENDING_QUEUE_SIZE + 1);

        lane.queue(MAX_PENDING_QUEUE_SIZE).unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn a_full_queue_is_logged_once_until_it_has_been_empty() {
        let lane = TestLane::open();
        let log = LogCapture::start(tracing::Level::INFO);

        for times_full in 1..=2 {
            // One place stays free, which is too little for two pushes.
            let places = lane.lane.sender.reserve_many(MAX_PENDING_QUEUE_SIZE - 1);
            let places = places.await.unwrap();
            for _ in 0..3 {
                assert!(lane.queue(2).is_err());
            }
            assert_eq!(log.text().matches("Push queue full").count(), times_full);

            drop(places);
            lane.queue(1).unwrap();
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
    async fn the_gauges_show_what_is_queued_and_free_now() {
        let mut lane = TestLane::open();
        assert_eq!(lane.gauges(), IDLE);

        // The loop waits for a place with one push in hand.
        lane.queue(MAX_CONCURRENT_PUSHES + 3).unwrap();
        let requests = lane.requests().await;
        let free_tasks = MAX_LIVE_SEND_TASKS - MAX_CONCURRENT_PUSHES - 1;
        assert_eq!(lane.gauges(), [2, 0, free_tasks]);

        for request in requests {
            request.send(sent()).unwrap();
        }
        lane.answer(sent).await;
        assert_eq!(lane.gauges(), IDLE);

        for (name, limit) in [
            ("transponder_push_queue_capacity", MAX_PENDING_QUEUE_SIZE),
            ("transponder_push_concurrency_limit", MAX_CONCURRENT_PUSHES),
            ("transponder_push_live_tasks_limit", MAX_LIVE_SEND_TASKS),
        ] {
            let value = gauge_value(&lane.metrics, name, &[("platform", "apns")]);
            assert_eq!(value, limit as f64, "{name}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn shutdown_sends_what_is_queued_and_gives_up_on_what_waits() {
        let mut lane = TestLane::open();
        lane.queue(MAX_LIVE_SEND_TASKS + 3).unwrap();
        lane.answer(try_again_in_a_minute).await;
        lane.answer(try_again_in_a_minute).await;

        lane.shutdown.cancel();

        assert_eq!(lane.answer(try_again_in_a_minute).await, 3);
        assert!(lane.tasks.is_empty(), "every push should have ended");
        let given_up = lane.failed("retries_exhausted");
        assert_eq!(given_up, (MAX_LIVE_SEND_TASKS + 3) as f64);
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
        lane.shutdown.cancel();

        assert!(lane.requests().await.is_empty(), "it should not be sent");
        assert!(lane.tasks.is_empty(), "the push should have ended");
    }

    #[tokio::test(start_paused = true)]
    async fn shutdown_gives_up_on_a_push_that_waits_for_a_place() {
        let mut lane = TestLane::open();
        lane.queue(MAX_CONCURRENT_PUSHES + 1).unwrap();
        // Another push takes the place of the first one, which wants it back.
        let mut requests = lane.requests().await;
        let first = requests.swap_remove(0);
        first.send(try_again_in_a_minute()).unwrap();
        sleep(Duration::from_secs(120)).await;
        requests.append(&mut lane.requests().await);
        assert_eq!(requests.len(), MAX_CONCURRENT_PUSHES);

        lane.shutdown.cancel();
        assert!(lane.requests().await.is_empty());
        for request in requests {
            request.send(sent()).unwrap();
        }

        assert!(lane.requests().await.is_empty(), "it should not be sent");
        assert!(lane.tasks.is_empty(), "every push should have ended");
    }
}
