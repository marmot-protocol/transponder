//! Push notification dispatcher.
//!
//! Routes decrypted tokens to the appropriate push service (APNs or FCM)
//! with a bounded queue and semaphore-based concurrency control.
//!
//! # Provider Lanes
//!
//! Each configured provider gets its own lane: a bounded queue, a queue loop,
//! an active-HTTP semaphore and a live-task semaphore. A provider that is
//! throttling, slow or down fills only its own lane, so the other provider
//! keeps delivering. FCM can ask for minutes of backoff after a `429`, and a
//! shared pool would let those sleeping retries stall every APNs send.
//!
//! # Bounded Queue Pattern
//!
//! To prevent unbounded task spawning (a potential DoS vector), each lane uses
//! a bounded channel. When a lane's queue is full, that lane's share of a new
//! batch is rejected before admission. This provides backpressure and protects
//! against OOM conditions during traffic spikes.
//!
//! # Security
//!
//! Device tokens are wrapped in `Zeroizing<String>` while queued and while
//! handed to provider clients, reducing avoidable cleartext heap copies before
//! request serialization.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use tokio::sync::Semaphore;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tracing::{debug, trace, warn};
use zeroize::Zeroizing;

use crate::crypto::{Platform, TokenPayload};
use crate::error::{Error, Result};
use crate::metrics::Metrics;
use crate::push::fcm::is_valid_fcm_token;
use crate::push::retry::PushSendOutcome;
use crate::push::{ApnsClient, FcmClient};

/// Maximum concurrent outbound push requests per provider lane.
const MAX_CONCURRENT_PUSHES: usize = 100;

/// Maximum number of simultaneously *live* send tasks (active plus
/// sleeping-in-backoff), as a multiple of [`MAX_CONCURRENT_PUSHES`].
///
/// A send task releases its concurrency permit during a retry backoff sleep
/// (see [`crate::push::retry::BackoffPermit`]) so an active HTTP slot is not
/// wasted while sleeping, but the task stays alive and still holds a decrypted
/// device token. Under a provider 429/5xx storm every in-flight task can enter
/// backoff and release its permit at once, letting the recv loop drain the
/// entire queue and spawn thousands of live token-holding tasks — the
/// concurrency bound silently balloons to the queue size (#160).
///
/// A second semaphore, acquired at task *spawn* and held for the task's whole
/// life (never released during backoff), caps the live-task count
/// independently. Sizing it at 2x the active-concurrency limit leaves generous
/// headroom for tasks legitimately sleeping in backoff while still bounding
/// decrypted-token residency to a small constant instead of the 10k queue.
const LIVE_TASK_MULTIPLIER: usize = 2;

/// Maximum number of simultaneously live send tasks per provider lane. See
/// [`LIVE_TASK_MULTIPLIER`].
const MAX_LIVE_SEND_TASKS: usize = MAX_CONCURRENT_PUSHES * LIVE_TASK_MULTIPLIER;

/// Maximum number of pending notifications in each provider lane's queue.
///
/// This bounds the memory used by waiting tasks. When this limit is reached,
/// that lane's share of new notification batches is rejected to protect
/// against DoS attacks.
const MAX_PENDING_QUEUE_SIZE: usize = 10_000;

mod health;
mod inflight;

pub use health::{DELIVERY_FAILURE_STREAK_THRESHOLD, DeliveryHealth};
pub(crate) use inflight::InFlightTracker;

/// Metrics/logging label for a push platform.
fn platform_label(platform: Platform) -> &'static str {
    match platform {
        Platform::Apns => "apns",
        Platform::Fcm => "fcm",
    }
}

/// Internal message for the push queue.
enum PushMessage {
    Send {
        platform: Platform,
        token: Zeroizing<String>,
    },
    Shutdown,
}

/// Cloneable shared state handed to the queue-draining dispatcher loop and, in
/// turn, to each spawned send task. Groups the fields so the spawn path stays a
/// single argument rather than a long positional list.
#[derive(Clone)]
struct DispatchWorkerContext {
    /// The provider this lane serves; labels its capacity gauges.
    platform: Platform,
    apns_client: Option<Arc<ApnsClient>>,
    fcm_client: Option<Arc<FcmClient>>,
    /// Active-HTTP concurrency limit (released during backoff sleeps).
    semaphore: Arc<Semaphore>,
    /// Live-task limit (held for a task's whole life; see [`MAX_LIVE_SEND_TASKS`]).
    live_task_semaphore: Arc<Semaphore>,
    inflight: Arc<InFlightTracker>,
    /// Cancelled at shutdown so retries parked in provider backoff are shed.
    backoff_shutdown: CancellationToken,
    /// Passive per-provider delivery-health signal (see [`DeliveryHealth`]).
    delivery_health: Arc<DeliveryHealth>,
    metrics: Metrics,
}

/// Owns send-task resources until completion, cancellation, or panic.
///
/// Release permits before refreshing gauges, then let the in-flight guard
/// signal idle only after cleanup finishes. Panics keep unwinding to Tokio;
/// the existing global panic hook remains responsible for reporting them.
struct SendTaskGuard {
    platform: Platform,
    backoff_permit: Option<crate::push::retry::BackoffPermit>,
    live_task_permit: Option<tokio::sync::OwnedSemaphorePermit>,
    semaphore: Arc<Semaphore>,
    live_task_semaphore: Arc<Semaphore>,
    metrics: Metrics,
    _inflight_guard: inflight::InFlightGuard,
}

impl Drop for SendTaskGuard {
    fn drop(&mut self) {
        drop(self.backoff_permit.take());
        drop(self.live_task_permit.take());
        PushDispatcher::update_semaphore_available_metric(
            &self.metrics,
            self.platform,
            &self.semaphore,
        );
        PushDispatcher::update_live_task_available_metric(
            &self.metrics,
            self.platform,
            &self.live_task_semaphore,
        );
        if std::thread::panicking() {
            // Aggregate only: never inspect or log the panic payload, which
            // may contain provider URLs or device tokens.
            self.metrics.record_push_send_task_panic();
        }
    }
}

/// One provider's queue and concurrency limits (see the module docs).
struct ProviderLane {
    platform: Platform,
    sender: mpsc::Sender<PushMessage>,
    /// Active-HTTP concurrency limit (released during backoff sleeps).
    semaphore: Arc<Semaphore>,
    /// Caps the number of simultaneously live send tasks (see
    /// [`MAX_LIVE_SEND_TASKS`]). A permit is acquired at task spawn and held
    /// for the task's whole life, so a task sleeping in backoff still counts.
    ///
    /// The lane's queue loop holds its own clone (via
    /// [`DispatchWorkerContext`]); this handle lets shutdown and tests observe
    /// the live-task bound.
    live_task_semaphore: Arc<Semaphore>,
    queue_depth: Arc<AtomicUsize>,
    /// Whether a warning about the full queue was logged since the queue was
    /// last empty. Anyone can fill it, and would decide how much is logged.
    warned_full: AtomicBool,
}

/// Push notification dispatcher.
pub struct PushDispatcher {
    apns_client: Option<Arc<ApnsClient>>,
    fcm_client: Option<Arc<FcmClient>>,
    /// One lane per configured provider client.
    lanes: Vec<ProviderLane>,
    shutting_down: Arc<AtomicBool>,
    admission_lock: tokio::sync::Mutex<()>,
    dispatcher_handles: tokio::sync::Mutex<Vec<JoinHandle<()>>>,
    inflight: Arc<InFlightTracker>,
    backoff_shutdown: CancellationToken,
    delivery_health: Arc<DeliveryHealth>,
    metrics: Metrics,
}

/// Result of admitting a batch with [`PushDispatcher::dispatch`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DispatchAdmission {
    /// Notifications queued for delivery.
    pub admitted: usize,
    /// Providers whose share of the batch was rejected because their queue
    /// was full or closed. Their notifications were not queued.
    pub rejected: Vec<Platform>,
}

impl PushDispatcher {
    /// Create a new push dispatcher.
    ///
    /// This spawns one queue loop per configured provider.
    #[allow(dead_code)]
    pub fn new(apns_client: Option<ApnsClient>, fcm_client: Option<FcmClient>) -> Self {
        Self::with_metrics(apns_client, fcm_client, Metrics::disabled())
    }

    /// Create a new push dispatcher with metrics.
    ///
    /// This spawns one queue loop per configured provider.
    pub fn with_metrics(
        apns_client: Option<ApnsClient>,
        fcm_client: Option<FcmClient>,
        metrics: Metrics,
    ) -> Self {
        let apns_client = apns_client.map(Arc::new);
        let fcm_client = fcm_client.map(Arc::new);
        let shutting_down = Arc::new(AtomicBool::new(false));
        let inflight = Arc::new(InFlightTracker::new());
        let backoff_shutdown = CancellationToken::new();
        let delivery_health = Arc::new(DeliveryHealth::default());

        let mut lanes = Vec::new();
        let mut dispatcher_handles = Vec::new();
        let configured = [
            (Platform::Apns, apns_client.is_some()),
            (Platform::Fcm, fcm_client.is_some()),
        ];
        for (platform, is_configured) in configured {
            if !is_configured {
                continue;
            }
            let label = platform_label(platform);
            let semaphore = Arc::new(Semaphore::new(MAX_CONCURRENT_PUSHES));
            let live_task_semaphore = Arc::new(Semaphore::new(MAX_LIVE_SEND_TASKS));
            let (sender, receiver) = mpsc::channel(MAX_PENDING_QUEUE_SIZE);
            let queue_depth = Arc::new(AtomicUsize::new(0));

            metrics.set_push_queue_size(label, 0);
            metrics.set_push_queue_capacity(label, MAX_PENDING_QUEUE_SIZE);
            metrics.set_push_semaphore_available(label, MAX_CONCURRENT_PUSHES);
            metrics.set_push_concurrency_limit(label, MAX_CONCURRENT_PUSHES);
            metrics.set_push_live_tasks_available(label, MAX_LIVE_SEND_TASKS);
            metrics.set_push_live_tasks_limit(label, MAX_LIVE_SEND_TASKS);

            let worker_context = DispatchWorkerContext {
                platform,
                apns_client: apns_client.clone(),
                fcm_client: fcm_client.clone(),
                semaphore: semaphore.clone(),
                live_task_semaphore: live_task_semaphore.clone(),
                inflight: inflight.clone(),
                backoff_shutdown: backoff_shutdown.clone(),
                delivery_health: delivery_health.clone(),
                metrics: metrics.clone(),
            };
            dispatcher_handles.push(Self::spawn_dispatcher(
                receiver,
                queue_depth.clone(),
                worker_context,
            ));
            lanes.push(ProviderLane {
                platform,
                sender,
                semaphore,
                live_task_semaphore,
                queue_depth,
                warned_full: AtomicBool::new(false),
            });
        }

        Self {
            apns_client,
            fcm_client,
            lanes,
            shutting_down,
            admission_lock: tokio::sync::Mutex::new(()),
            dispatcher_handles: tokio::sync::Mutex::new(dispatcher_handles),
            inflight,
            backoff_shutdown,
            delivery_health,
            metrics,
        }
    }

    fn lane(&self, platform: Platform) -> Option<&ProviderLane> {
        self.lanes.iter().find(|lane| lane.platform == platform)
    }

    fn update_queue_size_metric(metrics: &Metrics, platform: Platform, queue_depth: &AtomicUsize) {
        metrics.set_push_queue_size(platform_label(platform), queue_depth.load(Ordering::SeqCst));
    }

    fn increment_queue_depth(queue_depth: &AtomicUsize, count: usize) {
        queue_depth.fetch_add(count, Ordering::SeqCst);
    }

    fn decrement_queue_depth(queue_depth: &AtomicUsize) {
        let _ = queue_depth.try_update(Ordering::SeqCst, Ordering::SeqCst, |current| {
            current.checked_sub(1)
        });
    }

    fn update_semaphore_available_metric(
        metrics: &Metrics,
        platform: Platform,
        semaphore: &Semaphore,
    ) {
        metrics
            .set_push_semaphore_available(platform_label(platform), semaphore.available_permits());
    }

    fn update_live_task_available_metric(
        metrics: &Metrics,
        platform: Platform,
        live_task_semaphore: &Semaphore,
    ) {
        metrics.set_push_live_tasks_available(
            platform_label(platform),
            live_task_semaphore.available_permits(),
        );
    }

    async fn acquire_push_permit(
        semaphore: Arc<Semaphore>,
        platform: Platform,
        metrics: &Metrics,
    ) -> std::result::Result<tokio::sync::OwnedSemaphorePermit, tokio::sync::AcquireError> {
        let permit = semaphore.clone().acquire_owned().await?;
        Self::update_semaphore_available_metric(metrics, platform, &semaphore);
        Ok(permit)
    }

    async fn acquire_live_task_permit(
        live_task_semaphore: Arc<Semaphore>,
        platform: Platform,
        metrics: &Metrics,
    ) -> std::result::Result<tokio::sync::OwnedSemaphorePermit, tokio::sync::AcquireError> {
        let permit = live_task_semaphore.clone().acquire_owned().await?;
        Self::update_live_task_available_metric(metrics, platform, &live_task_semaphore);
        Ok(permit)
    }

    fn record_send_outcome(
        service_name: &str,
        platform: Platform,
        outcome: PushSendOutcome,
        metrics: &Metrics,
        delivery_health: &DeliveryHealth,
    ) {
        let platform_str = platform_label(platform);
        match outcome {
            PushSendOutcome::Sent => {
                delivery_health.record_processed(platform);
                trace!(service = service_name, "push notification sent");
                metrics.record_push_success(platform_str);
            }
            PushSendOutcome::InvalidToken => {
                // A definitive invalid-token verdict proves the provider
                // authenticated and processed the request, so it decays the
                // hard-failure score.
                delivery_health.record_processed(platform);
                trace!(
                    service = service_name,
                    "push notification failed (invalid token)"
                );
                metrics.record_push_failed(platform_str, "invalid_token");
            }
            PushSendOutcome::Throttled => {
                // Backpressure proves the provider is reachable and must not be
                // promoted into a provider-outage readiness signal.
                trace!(service = service_name, "push notification throttled");
                metrics.record_push_failed(platform_str, "throttled");
            }
            PushSendOutcome::RetriesExhausted => {
                delivery_health.record_hard_failure(platform);
                trace!(
                    service = service_name,
                    "push notification failed (retries exhausted)"
                );
                metrics.record_push_failed(platform_str, "retries_exhausted");
            }
        }
    }

    fn record_missing_client(
        platform: Platform,
        metrics: &Metrics,
        delivery_health: &DeliveryHealth,
    ) {
        let platform_str = platform_label(platform);
        delivery_health.record_hard_failure(platform);
        warn!(
            platform = platform_str,
            "Push task reached send path without a configured provider client"
        );
        metrics.record_push_failed(platform_str, "missing_client");
    }

    async fn send_push(
        platform: Platform,
        token: Zeroizing<String>,
        apns_client: Option<Arc<ApnsClient>>,
        fcm_client: Option<Arc<FcmClient>>,
        metrics: Metrics,
        delivery_health: &DeliveryHealth,
        backoff_permit: Option<&mut crate::push::retry::BackoffPermit>,
    ) {
        let platform_str = platform_label(platform);

        match platform {
            Platform::Apns => {
                if let Some(client) = apns_client {
                    match client.send(token, backoff_permit).await {
                        Ok(outcome) => {
                            Self::record_send_outcome(
                                "APNs",
                                platform,
                                outcome,
                                &metrics,
                                delivery_health,
                            );
                        }
                        Err(e) => {
                            // Permanent send errors include provider auth
                            // rejections (revoked key, expired credentials),
                            // so they increase the hard-failure score.
                            delivery_health.record_hard_failure(platform);
                            // Redact any embedded URL before logging: the APNs
                            // URL carries the device token (#172). The send
                            // path already strips it, but redact again here so
                            // this log sink is safe regardless.
                            debug!(error = %e.redact_transport_url(), "APNs send error");
                            metrics.record_push_failed(platform_str, "error");
                        }
                    }
                } else {
                    Self::record_missing_client(platform, &metrics, delivery_health);
                }
            }
            Platform::Fcm => {
                if let Some(client) = fcm_client {
                    match client.send(token, backoff_permit).await {
                        Ok(outcome) => {
                            Self::record_send_outcome(
                                "FCM",
                                platform,
                                outcome,
                                &metrics,
                                delivery_health,
                            );
                        }
                        Err(e) => {
                            // Permanent send errors include provider auth
                            // rejections (revoked key, expired credentials),
                            // so they increase the hard-failure score.
                            delivery_health.record_hard_failure(platform);
                            // Uniform with APNs: strip any embedded URL before
                            // logging (#172). FCM's URL carries no token, but
                            // keeping the redaction uniform is defense-in-depth.
                            debug!(error = %e.redact_transport_url(), "FCM send error");
                            metrics.record_push_failed(platform_str, "error");
                        }
                    }
                } else {
                    Self::record_missing_client(platform, &metrics, delivery_health);
                }
            }
        }
        // Token is automatically zeroed when dropped here.
    }

    /// Spawn the queue loop that drains one provider lane.
    fn spawn_dispatcher(
        mut receiver: mpsc::Receiver<PushMessage>,
        queue_depth: Arc<AtomicUsize>,
        ctx: DispatchWorkerContext,
    ) -> JoinHandle<()> {
        tokio::spawn(async move {
            let metrics = ctx.metrics.clone();
            loop {
                match receiver.recv().await {
                    Some(PushMessage::Send { platform, token }) => {
                        Self::decrement_queue_depth(&queue_depth);
                        Self::update_queue_size_metric(&metrics, ctx.platform, &queue_depth);

                        // Bound the number of simultaneously LIVE send tasks
                        // (active + sleeping-in-backoff) first: this permit is
                        // held for the task's whole life and is NOT released
                        // during backoff, so a provider storm can no longer let
                        // released concurrency permits balloon live
                        // token-holding tasks to the queue size (#160). The
                        // recv loop blocks here once MAX_LIVE_SEND_TASKS tasks
                        // are alive, applying backpressure to the queue instead.
                        let live_task_permit = match Self::acquire_live_task_permit(
                            ctx.live_task_semaphore.clone(),
                            ctx.platform,
                            &metrics,
                        )
                        .await
                        {
                            Ok(p) => p,
                            Err(_) => {
                                debug!("Live-task semaphore closed, dispatcher exiting");
                                break;
                            }
                        };

                        // Acquire a concurrency permit before spawning the send
                        // task. This semaphore, not a worker pool, is the
                        // outbound *active-HTTP* concurrency limit; the send's
                        // backoff releases it during sleeps (the live-task
                        // permit above stays held).
                        let permit = match Self::acquire_push_permit(
                            ctx.semaphore.clone(),
                            ctx.platform,
                            &metrics,
                        )
                        .await
                        {
                            Ok(p) => p,
                            Err(_) => {
                                // Normal shutdown closes this semaphore only after the
                                // queue loop exits. If another path closes it earlier, the
                                // dequeued token is zeroed as this loop scope unwinds.
                                drop(live_task_permit);
                                Self::update_live_task_available_metric(
                                    &metrics,
                                    ctx.platform,
                                    &ctx.live_task_semaphore,
                                );
                                debug!("Push semaphore closed, dispatcher exiting");
                                break;
                            }
                        };

                        let apns_client = ctx.apns_client.clone();
                        let fcm_client = ctx.fcm_client.clone();
                        let task_metrics = metrics.clone();
                        let semaphore = ctx.semaphore.clone();
                        let live_task_semaphore = ctx.live_task_semaphore.clone();
                        let delivery_health = ctx.delivery_health.clone();

                        // Register the send task as in-flight BEFORE spawning
                        // so graceful shutdown can never observe a window where
                        // a live send task is uncounted. The guard is moved into
                        // the task and dropped only when the task body finishes
                        // (after all retries/backoff), independent of whether the
                        // task currently holds a concurrency permit.
                        let task_guard = SendTaskGuard {
                            platform: ctx.platform,
                            // Backoff can release the active-HTTP slot while
                            // the live-task permit remains held throughout.
                            backoff_permit: Some(
                                crate::push::retry::BackoffPermit::new(semaphore.clone(), permit)
                                    .with_shutdown(ctx.backoff_shutdown.clone()),
                            ),
                            live_task_permit: Some(live_task_permit),
                            semaphore,
                            live_task_semaphore,
                            metrics: task_metrics.clone(),
                            _inflight_guard: ctx.inflight.enter(),
                        };

                        tokio::spawn(async move {
                            let mut task_guard = task_guard;
                            Self::send_push(
                                platform,
                                token,
                                apns_client,
                                fcm_client,
                                task_metrics,
                                &delivery_health,
                                task_guard.backoff_permit.as_mut(),
                            )
                            .await;
                            // Task resources and gauges are cleaned up by Drop
                            // on normal completion, cancellation, or unwind.
                        });
                    }
                    Some(PushMessage::Shutdown) => {
                        // Every notification admitted ahead of the marker has
                        // now been spawned. Close this lane's active-HTTP
                        // semaphore here rather than after every lane stops,
                        // so its retries parked in backoff cannot reacquire a
                        // slot and send again while another lane still drains.
                        ctx.semaphore.close();
                        debug!("Push dispatcher received shutdown signal");
                        break;
                    }
                    None => {
                        debug!("Push queue channel closed, dispatcher exiting");
                        break;
                    }
                }
            }
        })
    }

    /// Dispatch push notifications for all payloads.
    ///
    /// Each provider lane admits its share of the batch atomically: either all
    /// of that provider's notifications are queued or none are. A full lane
    /// rejects only its own share, so a backed-up provider cannot block the
    /// other provider's notifications in the same batch. Returns `Err` when no
    /// notification could be queued (shutdown, or every lane with work
    /// rejected); otherwise [`DispatchAdmission::rejected`] names the providers
    /// whose share was dropped. Invalid tokens are silently ignored as
    /// advisory push hygiene.
    pub async fn dispatch(&self, payloads: Vec<TokenPayload>) -> Result<DispatchAdmission> {
        let _admission_guard = self.admission_lock.lock().await;
        let mut by_lane: Vec<Vec<Zeroizing<String>>> =
            self.lanes.iter().map(|_| Vec::new()).collect();

        for payload in payloads {
            // `process_inner` has already dropped the tokens that cannot be
            // sent, with `accepts` and `token_is_encodable`, before it charged
            // the rate limiters (#177). The checks here cover only what this
            // function needs: a lane and text. In the normal event path these
            // `continue`s do not fire.
            let Some(lane_index) = self
                .lanes
                .iter()
                .position(|lane| lane.platform == payload.platform)
            else {
                trace!(
                    platform = platform_label(payload.platform),
                    "Provider not configured, skipping notification"
                );
                continue;
            };
            // Extract token as Zeroizing<String> for automatic cleanup
            let token = match payload.platform {
                Platform::Apns => payload.device_token_hex(),
                Platform::Fcm => match payload.device_token_string() {
                    Some(token) => token,
                    None => {
                        trace!("Invalid FCM token (not UTF-8)");
                        continue;
                    }
                },
            };
            by_lane[lane_index].push(token);
        }

        let message_count: usize = by_lane.iter().map(Vec::len).sum();
        // Check shutdown after platform/token filtering so post-shutdown requests
        // always fail while the rejection metric only counts admissible messages.
        if self.shutting_down.load(Ordering::SeqCst) {
            self.metrics
                .record_push_queue_rejected(message_count as u64);

            debug!("Dispatcher shutting down, ignoring dispatch request");
            return Err(Error::Dispatch("Dispatcher is shutting down".to_string()));
        }

        if message_count == 0 {
            return Ok(DispatchAdmission::default());
        }

        // Reserve every lane's share before sending anything, so a lane's
        // share is admitted all-or-nothing.
        let mut reserved = Vec::new();
        let mut admission = DispatchAdmission::default();
        let mut last_error = None;
        for (lane, tokens) in self.lanes.iter().zip(by_lane) {
            if tokens.is_empty() {
                continue;
            }
            if lane.sender.capacity() == lane.sender.max_capacity() {
                lane.warned_full.store(false, Ordering::Relaxed);
            }
            match lane.sender.try_reserve_many(tokens.len()) {
                Ok(permits) => reserved.push((lane, tokens, permits)),
                Err(error) => {
                    let requested = tokens.len();
                    self.metrics.record_push_queue_rejected(requested as u64);
                    let platform = platform_label(lane.platform);
                    last_error = Some(match error {
                        mpsc::error::TrySendError::Full(_) => {
                            if !lane.warned_full.swap(true, Ordering::Relaxed) {
                                warn!(
                                    platform,
                                    "Push queue full, dropping pushes until there is room"
                                );
                            }
                            Error::Dispatch(format!(
                                "Push queue full: unable to queue {requested} {platform} notifications"
                            ))
                        }
                        mpsc::error::TrySendError::Closed(_) => {
                            warn!(
                                platform,
                                "Push queue closed, rejecting this provider's share of the batch"
                            );
                            Error::Dispatch(format!("{platform} push queue closed"))
                        }
                    });
                    admission.rejected.push(lane.platform);
                }
            }
        }
        if reserved.is_empty() {
            return Err(last_error.expect("a batch with work and no admitted lane was rejected"));
        }

        for (lane, tokens, mut permits) in reserved {
            let platform_str = platform_label(lane.platform);
            // Increment the queue depth for the whole share *before* sending
            // any message into the channel. A message becomes dequeueable the
            // instant `permit.send(...)` runs, so the lane loop can decrement
            // `queue_depth` immediately. If the increment happened after the
            // send loop, that decrement could fire while `queue_depth` is
            // still 0; the saturating `checked_sub` would drop it, and the
            // later increment would over-count, drifting the gauge upward.
            // `admission_lock` serializes dispatch calls, so accounting for the
            // share up front cannot double-count.
            Self::increment_queue_depth(&lane.queue_depth, tokens.len());
            Self::update_queue_size_metric(&self.metrics, lane.platform, &lane.queue_depth);
            admission.admitted += tokens.len();

            for token in tokens {
                let permit = permits
                    .next()
                    .expect("reserved permits should match queued message count");
                permit.send(PushMessage::Send {
                    platform: lane.platform,
                    token,
                });

                self.metrics.record_push_dispatched(platform_str);
            }
        }

        Ok(admission)
    }

    /// Whether the dispatcher has a client wired for `platform`.
    ///
    /// This is the cheap pre-charge admission gate: `process_inner` calls it
    /// *before* spending rate-limit budget so a token targeting an unconfigured
    /// platform is dropped without charging (and refunding) the limiters (#177).
    /// It is the same lane lookup [`Self::dispatch`] routes by (a lane exists
    /// exactly when that provider's client is configured), keeping the two in
    /// lock-step: `dispatch` still filters defensively, but a token this returns
    /// `false` for never reaches it.
    #[must_use]
    pub fn accepts(&self, platform: Platform) -> bool {
        self.lane(platform).is_some()
    }

    /// Whether `payload`'s device token can be sent to its provider at all.
    ///
    /// `process_inner` drops a token that cannot before it counts against a rate
    /// limit (#177). Otherwise senders could fill the limiters with made-up
    /// tokens as fast as the server decrypts them, since no provider is asked.
    /// APNs tokens are hex-encoded from raw bytes, so all of them can be sent.
    #[must_use]
    pub fn token_is_encodable(payload: &TokenPayload) -> bool {
        match payload.platform {
            Platform::Apns => true,
            Platform::Fcm => {
                std::str::from_utf8(&payload.device_token).is_ok_and(is_valid_fcm_token)
            }
        }
    }

    /// Check if APNs is configured and ready.
    #[must_use]
    pub fn has_apns(&self) -> bool {
        self.apns_client
            .as_ref()
            .map(|c| c.is_configured())
            .unwrap_or(false)
    }

    /// Check if FCM is configured and ready.
    #[must_use]
    pub fn has_fcm(&self) -> bool {
        self.fcm_client
            .as_ref()
            .map(|c| c.is_configured())
            .unwrap_or(false)
    }

    /// Check if at least one push service is configured.
    #[must_use]
    pub fn is_ready(&self) -> bool {
        self.has_apns() || self.has_fcm()
    }

    /// Passive per-provider delivery-health signal (see [`DeliveryHealth`]).
    ///
    /// Test-only: production readers go through [`Self::is_apns_delivering`]
    /// and [`Self::is_fcm_delivering`]; tests use this to simulate observed
    /// send outcomes.
    #[cfg(test)]
    #[must_use]
    pub fn delivery_health(&self) -> &DeliveryHealth {
        &self.delivery_health
    }

    /// Whether APNs is currently delivering: its bounded failure score is below
    /// the threshold. Authentication rejections, permanent errors, and
    /// exhausted retries increase the score. Always `true` until failures are
    /// observed.
    #[must_use]
    pub fn is_apns_delivering(&self) -> bool {
        self.delivery_health.is_delivering(Platform::Apns)
    }

    /// Whether FCM is currently delivering: its bounded failure score is below
    /// the threshold. Authentication rejections, permanent errors, and
    /// exhausted retries increase the score. Always `true` until failures are
    /// observed.
    #[must_use]
    pub fn is_fcm_delivering(&self) -> bool {
        self.delivery_health.is_delivering(Platform::Fcm)
    }

    /// Wait for all in-flight push notifications to complete.
    ///
    /// This is used during graceful shutdown. It stops accepting new dispatches,
    /// enqueues one shutdown message behind any queued notifications, and then
    /// waits for the dispatcher task to exit. This guarantees queued work is
    /// drained before shutdown completes.
    pub async fn wait_for_completion(&self) {
        {
            let _admission_guard = self.admission_lock.lock().await;
            self.shutting_down.store(true, Ordering::SeqCst);
        }

        // Shed retries parked in provider backoff now, before waiting on the
        // queue loops. FCM backoff lasts minutes, and when sleeping retries hold
        // every live-task slot of a lane its queue loop cannot reach the
        // shutdown marker until they wake. Queued first attempts still run; one
        // that is answered with a retriable status is not retried.
        self.backoff_shutdown.cancel();

        // Serialize shutdown coordination by retaining the handle lock until
        // every queue loop has stopped. A concurrent caller must not close a
        // semaphore while the first caller is still draining queued sends.
        let mut dispatcher_handles = self.dispatcher_handles.lock().await;
        if !dispatcher_handles.is_empty() {
            // Never hold the admission lock across a potentially blocking
            // bounded-channel send; concurrent dispatchers can now observe
            // shutdown and fail fast. Each marker is placed behind every
            // previously admitted notification in its lane, so each loop spawns
            // all of them, then closes its own semaphore, before it exits.
            // Offer every lane its marker before waiting on any full lane, so
            // one backed-up lane cannot delay another lane's shutdown.
            let mut full_lanes = Vec::new();
            for lane in &self.lanes {
                if let Err(mpsc::error::TrySendError::Full(marker)) =
                    lane.sender.try_send(PushMessage::Shutdown)
                {
                    full_lanes.push((lane, marker));
                }
            }
            for (lane, marker) in full_lanes {
                let _ = lane.sender.send(marker).await;
            }

            for handle in dispatcher_handles.drain(..) {
                if let Err(error) = handle.await {
                    warn!(error = %error, "Push dispatcher exited unexpectedly during shutdown");
                }
            }

            // Every queued send has now become an in-flight task. Each loop
            // closed its semaphore on its marker; close them again here for a
            // loop that exited because its channel closed instead.
            for lane in &self.lanes {
                lane.semaphore.close();
            }
        }

        // Wait for all spawned send tasks to finish. We track task lifetimes
        // explicitly rather than draining concurrency permits: a send task in a
        // retry backoff sleep releases its permit (see `BackoffPermit`), so
        // "all permits acquired" does NOT prove every send task has finished —
        // a sleeping retry holds no permit yet is still alive and may re-acquire
        // a permit and send again. The in-flight tracker counts task lifetimes
        // end-to-end, so this honours the drain guarantee even under provider
        // backoff storms.
        self.inflight.wait_idle().await;

        for lane in &self.lanes {
            lane.queue_depth.store(0, Ordering::SeqCst);
            Self::update_queue_size_metric(&self.metrics, lane.platform, &lane.queue_depth);
            Self::update_semaphore_available_metric(&self.metrics, lane.platform, &lane.semaphore);
            Self::update_live_task_available_metric(
                &self.metrics,
                lane.platform,
                &lane.live_task_semaphore,
            );
        }

        debug!("All queued push notifications drained");
    }

    /// Returns the queue capacity still available in `platform`'s lane.
    #[cfg(test)]
    #[must_use]
    pub fn queue_capacity(&self, platform: Platform) -> usize {
        self.test_lane(platform).sender.capacity()
    }

    /// Returns the maximum queue size of each lane.
    #[cfg(test)]
    #[must_use]
    pub fn max_queue_size(&self) -> usize {
        MAX_PENDING_QUEUE_SIZE
    }

    /// Available live-task permits in `platform`'s lane (test inspection for
    /// the #160 bound).
    #[cfg(test)]
    #[must_use]
    fn available_live_task_permits(&self, platform: Platform) -> usize {
        self.test_lane(platform)
            .live_task_semaphore
            .available_permits()
    }

    /// `platform`'s lane, which tests expect to be configured.
    #[cfg(test)]
    fn test_lane(&self, platform: Platform) -> &ProviderLane {
        self.lane(platform)
            .expect("provider lane should be configured")
    }

    /// Stop `platform`'s queue loop so that lane rejects new work as closed,
    /// leaving every other lane running.
    #[cfg(test)]
    pub(crate) async fn close_lane_for_test(&self, platform: Platform) {
        let lane = self.test_lane(platform);
        lane.sender
            .send(PushMessage::Shutdown)
            .await
            .expect("lane loop should be running");
        while !lane.sender.is_closed() {
            tokio::task::yield_now().await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_metrics::{
        counter_value as metric_counter_value, gauge_value as metric_gauge_value,
    };
    use std::time::Duration;

    /// Read one of the APNs lane's capacity gauges.
    fn gauge_metric_value(metrics: &crate::metrics::Metrics, name: &str) -> i64 {
        metric_gauge_value(metrics, name, &[("platform", "apns")]) as i64
    }

    fn counter_metric_value(metrics: &crate::metrics::Metrics, name: &str) -> u64 {
        metric_counter_value(metrics, name, &[]) as u64
    }

    fn queue_size_metric_value(metrics: &crate::metrics::Metrics) -> i64 {
        gauge_metric_value(metrics, "transponder_push_queue_size")
    }

    fn apns_test_payload() -> TokenPayload {
        TokenPayload {
            platform: Platform::Apns,
            device_token: vec![0xaa, 0xbb, 0xcc].into(),
        }
    }

    fn repeated_apns_payloads(count: usize) -> Vec<TokenPayload> {
        (0..count).map(|_| apns_test_payload()).collect()
    }

    fn push_failed_metric_value(
        metrics: &crate::metrics::Metrics,
        platform: &str,
        reason: &str,
    ) -> u64 {
        metric_counter_value(
            metrics,
            "transponder_push_failed_total",
            &[("platform", platform), ("reason", reason)],
        ) as u64
    }

    fn push_success_metric_value(metrics: &crate::metrics::Metrics, platform: &str) -> u64 {
        metric_counter_value(
            metrics,
            "transponder_push_success_total",
            &[("platform", platform)],
        ) as u64
    }

    // Stop the queue loop and drain its tasks without shutdown's final gauge
    // refresh, which would mask a missing update in the send task itself.
    async fn drain_send_tasks(dispatcher: &PushDispatcher) {
        for lane in &dispatcher.lanes {
            lane.sender.send(PushMessage::Shutdown).await.unwrap();
        }
        let handles: Vec<_> = dispatcher
            .dispatcher_handles
            .lock()
            .await
            .drain(..)
            .collect();
        tokio::time::timeout(Duration::from_secs(2), async {
            for handle in handles {
                handle.await.unwrap();
            }
            dispatcher.inflight.wait_idle().await;
        })
        .await
        .expect("send tasks should drain even after a panic");
        assert_eq!(dispatcher.inflight.in_flight_count(), 0);
    }

    fn mock_apns_config() -> crate::config::ApnsConfig {
        crate::config::ApnsConfig {
            enabled: true,
            private_key_path: String::new(),
            key_id: "TEST123".to_string(),
            team_id: "TEAM123".to_string(),
            environment: crate::config::ApnsEnvironment::Sandbox,
            bundle_id: "com.example.app".to_string(),
            payload_mode: Default::default(),
            alert_title: String::new(),
            alert_body: String::new(),
            collapse_id: String::new(),
        }
    }

    /// A dispatcher with only an (unconfigured, never-sending) APNs lane.
    fn apns_only_dispatcher(metrics: Metrics) -> PushDispatcher {
        PushDispatcher::with_metrics(
            Some(ApnsClient::mock(mock_apns_config(), false)),
            None,
            metrics,
        )
    }

    async fn dispatcher_after_mock_send(panic_on_send: bool) -> (PushDispatcher, Metrics) {
        let config = crate::config::ApnsConfig {
            enabled: true,
            private_key_path: String::new(),
            key_id: "TEST123".to_string(),
            team_id: "TEAM123".to_string(),
            environment: crate::config::ApnsEnvironment::Sandbox,
            bundle_id: "com.example.app".to_string(),
            payload_mode: Default::default(),
            alert_title: String::new(),
            alert_body: String::new(),
            collapse_id: String::new(),
        };
        let mut client = ApnsClient::mock(config, false);
        client.test_panic_on_send = panic_on_send;
        let metrics = Metrics::new().unwrap();
        let dispatcher = PushDispatcher::with_metrics(Some(client), None, metrics.clone());
        assert_eq!(
            dispatcher
                .dispatch(vec![apns_test_payload()])
                .await
                .unwrap()
                .admitted,
            1
        );
        drain_send_tasks(&dispatcher).await;
        assert_eq!(
            dispatcher
                .test_lane(Platform::Apns)
                .semaphore
                .available_permits(),
            MAX_CONCURRENT_PUSHES
        );
        assert_eq!(
            dispatcher.available_live_task_permits(Platform::Apns),
            MAX_LIVE_SEND_TASKS
        );
        (dispatcher, metrics)
    }

    #[tokio::test]
    async fn send_task_panic_resynchronizes_capacity_gauges() {
        let (dispatcher, metrics) = dispatcher_after_mock_send(true).await;
        assert_eq!(
            gauge_metric_value(&metrics, "transponder_push_semaphore_available"),
            MAX_CONCURRENT_PUSHES as i64,
        );
        assert_eq!(
            gauge_metric_value(&metrics, "transponder_push_live_tasks_available"),
            MAX_LIVE_SEND_TASKS as i64,
        );
        tokio::time::timeout(Duration::from_secs(2), dispatcher.wait_for_completion())
            .await
            .expect("shutdown should complete after a send panic");
    }

    #[tokio::test]
    async fn send_task_normal_error_resynchronizes_gauges_without_counting_a_panic() {
        // The mock has no encoding key, so authentication returns an error
        // before contacting a provider.
        let (_, metrics) = dispatcher_after_mock_send(false).await;
        assert_eq!(
            counter_metric_value(&metrics, "transponder_push_send_task_panicked_total"),
            0,
        );
        assert_eq!(push_failed_metric_value(&metrics, "apns", "error"), 1);
        assert_eq!(
            gauge_metric_value(&metrics, "transponder_push_semaphore_available"),
            MAX_CONCURRENT_PUSHES as i64,
        );
        assert_eq!(
            gauge_metric_value(&metrics, "transponder_push_live_tasks_available"),
            MAX_LIVE_SEND_TASKS as i64,
        );
    }

    #[tokio::test]
    async fn send_task_panic_records_dedicated_metric() {
        let (_, metrics) = dispatcher_after_mock_send(true).await;
        assert_eq!(
            counter_metric_value(&metrics, "transponder_push_send_task_panicked_total"),
            1,
        );
    }

    #[tokio::test]
    async fn send_push_records_invalid_token_metrics() {
        use crate::config::FcmConfig;
        use wiremock::matchers::method;
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let fcm_server = MockServer::start().await;
        let unregistered = serde_json::json!({ "error": {
            "code": 404, "message": "", "status": "NOT_FOUND",
            "details": [{
                "@type": "type.googleapis.com/google.firebase.fcm.v1.FcmError",
                "errorCode": "UNREGISTERED",
            }],
        }});
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(404).set_body_json(unregistered))
            .mount(&fcm_server)
            .await;
        let fcm_config = FcmConfig {
            enabled: true,
            service_account_path: String::new(),
            project_id: "test-project".to_string(),
        };
        let mut client = FcmClient::mock(fcm_config, true);
        client.test_fcm_api_base_url = Some(fcm_server.uri());
        let expires_at = std::time::SystemTime::now() + Duration::from_secs(3600);
        client.seed_token("cached", expires_at).await;
        let metrics = Metrics::new().unwrap();

        PushDispatcher::send_push(
            Platform::Fcm,
            Zeroizing::new("fcm-token".to_string()),
            None,
            Some(Arc::new(client)),
            metrics.clone(),
            &DeliveryHealth::default(),
            None,
        )
        .await;

        assert_eq!(
            push_failed_metric_value(&metrics, "fcm", "invalid_token"),
            1
        );
    }

    #[tokio::test]
    async fn send_push_records_missing_client_failures() {
        let metrics = crate::metrics::Metrics::new().unwrap();
        let delivery_health = DeliveryHealth::default();

        for _ in 0..DELIVERY_FAILURE_STREAK_THRESHOLD {
            PushDispatcher::send_push(
                Platform::Apns,
                Zeroizing::new("deadbeef".to_string()),
                None,
                None,
                metrics.clone(),
                &delivery_health,
                None,
            )
            .await;
        }

        assert_eq!(
            push_failed_metric_value(&metrics, "apns", "missing_client"),
            DELIVERY_FAILURE_STREAK_THRESHOLD as u64
        );
        assert!(
            !delivery_health.is_delivering(Platform::Apns),
            "missing APNs client should count as a hard delivery failure"
        );

        PushDispatcher::send_push(
            Platform::Fcm,
            Zeroizing::new("fcm-token".to_string()),
            None,
            None,
            metrics.clone(),
            &delivery_health,
            None,
        )
        .await;

        assert_eq!(
            push_failed_metric_value(&metrics, "fcm", "missing_client"),
            1
        );
    }

    #[test]
    fn test_send_outcome_metrics_distinguish_invalid_token_and_retries_exhausted() {
        let metrics = crate::metrics::Metrics::new().unwrap();
        let metrics = metrics.clone();
        let delivery_health = DeliveryHealth::default();

        PushDispatcher::record_send_outcome(
            "APNs",
            Platform::Apns,
            PushSendOutcome::InvalidToken,
            &metrics,
            &delivery_health,
        );
        PushDispatcher::record_send_outcome(
            "APNs",
            Platform::Apns,
            PushSendOutcome::RetriesExhausted,
            &metrics,
            &delivery_health,
        );
        PushDispatcher::record_send_outcome(
            "FCM",
            Platform::Fcm,
            PushSendOutcome::Sent,
            &metrics,
            &delivery_health,
        );

        assert_eq!(
            push_failed_metric_value(&metrics, "apns", "invalid_token"),
            1
        );
        assert_eq!(
            push_failed_metric_value(&metrics, "apns", "retries_exhausted"),
            1
        );
        assert_eq!(push_success_metric_value(&metrics, "fcm"), 1);
    }

    #[test]
    fn delivery_health_defaults_to_delivering() {
        let health = DeliveryHealth::default();

        assert!(health.is_delivering(Platform::Apns));
        assert!(health.is_delivering(Platform::Fcm));
    }

    #[test]
    fn delivery_health_flags_provider_after_sustained_hard_failure_score() {
        let health = DeliveryHealth::default();
        let failures_to_trip = DELIVERY_FAILURE_STREAK_THRESHOLD.div_ceil(2);

        for _ in 0..failures_to_trip - 1 {
            health.record_hard_failure(Platform::Apns);
        }
        assert!(
            health.is_delivering(Platform::Apns),
            "a score below the threshold must not flag the provider"
        );

        health.record_hard_failure(Platform::Apns);
        assert!(
            !health.is_delivering(Platform::Apns),
            "reaching the threshold must flag the provider as not delivering"
        );
        assert!(
            health.is_delivering(Platform::Fcm),
            "platforms must be tracked independently"
        );
    }

    #[test]
    fn delivery_health_processed_request_decays_score() {
        let health = DeliveryHealth::default();

        for _ in 0..DELIVERY_FAILURE_STREAK_THRESHOLD.div_ceil(2) {
            health.record_hard_failure(Platform::Fcm);
        }
        assert!(!health.is_delivering(Platform::Fcm));

        health.record_processed(Platform::Fcm);
        assert!(
            !health.is_delivering(Platform::Fcm),
            "one processed request must not erase accumulated outage evidence"
        );
        for _ in 0..DELIVERY_FAILURE_STREAK_THRESHOLD {
            health.record_processed(Platform::Fcm);
        }
        assert!(health.is_delivering(Platform::Fcm));
    }

    #[test]
    fn delivery_health_recovery_is_bounded_after_long_outage() {
        let health = DeliveryHealth::default();

        for _ in 0..10_000 {
            health.record_hard_failure(Platform::Apns);
        }
        assert!(!health.is_delivering(Platform::Apns));

        for _ in 0..DELIVERY_FAILURE_STREAK_THRESHOLD {
            health.record_processed(Platform::Apns);
        }
        assert!(
            !health.is_delivering(Platform::Apns),
            "the bounded score must retain outage evidence through the threshold"
        );

        health.record_processed(Platform::Apns);
        assert!(
            health.is_delivering(Platform::Apns),
            "recovery must be bounded independently of outage duration"
        );
    }

    #[test]
    fn record_send_outcome_updates_delivery_health() {
        let metrics = Metrics::disabled();
        let delivery_health = DeliveryHealth::default();

        for _ in 0..DELIVERY_FAILURE_STREAK_THRESHOLD {
            PushDispatcher::record_send_outcome(
                "APNs",
                Platform::Apns,
                PushSendOutcome::RetriesExhausted,
                &metrics,
                &delivery_health,
            );
        }
        assert!(
            !delivery_health.is_delivering(Platform::Apns),
            "sustained exhausted-retry outcomes must flag the provider"
        );

        // An invalid-token verdict proves the provider processed a request and
        // decays the score, but one success cannot hide a sustained outage.
        PushDispatcher::record_send_outcome(
            "APNs",
            Platform::Apns,
            PushSendOutcome::InvalidToken,
            &metrics,
            &delivery_health,
        );
        assert!(!delivery_health.is_delivering(Platform::Apns));
    }

    #[tokio::test]
    async fn dispatcher_reports_delivering_by_default() {
        let dispatcher = PushDispatcher::new(None, None);

        assert!(dispatcher.is_apns_delivering());
        assert!(dispatcher.is_fcm_delivering());

        for _ in 0..DELIVERY_FAILURE_STREAK_THRESHOLD {
            dispatcher
                .delivery_health()
                .record_hard_failure(Platform::Apns);
        }

        assert!(!dispatcher.is_apns_delivering());
        assert!(dispatcher.is_fcm_delivering());
    }

    #[tokio::test]
    async fn test_dispatcher_no_clients() {
        let dispatcher = PushDispatcher::new(None, None);
        assert!(!dispatcher.has_apns());
        assert!(!dispatcher.has_fcm());
        assert!(!dispatcher.is_ready());
    }

    #[tokio::test]
    async fn test_dispatch_empty_payloads() {
        let dispatcher = PushDispatcher::new(None, None);

        // Should not panic with empty payloads
        assert_eq!(dispatcher.dispatch(vec![]).await.unwrap().admitted, 0);
    }

    #[tokio::test]
    async fn test_accepts_reflects_configured_platforms() {
        use crate::config::ApnsConfig;
        use crate::push::ApnsClient;

        // No clients: accepts nothing.
        let none = PushDispatcher::new(None, None);
        assert!(!none.accepts(Platform::Apns));
        assert!(!none.accepts(Platform::Fcm));

        // APNs-only: accepts APNs, rejects FCM (mirrors dispatch()'s filter).
        let apns_config = ApnsConfig {
            enabled: true,
            key_id: "KEY123".to_string(),
            team_id: "TEAM456".to_string(),
            private_key_path: String::new(),
            environment: crate::config::ApnsEnvironment::Sandbox,
            bundle_id: "com.example.app".to_string(),
            payload_mode: Default::default(),
            alert_title: String::new(),
            alert_body: String::new(),
            collapse_id: String::new(),
        };
        let apns_only = PushDispatcher::new(Some(ApnsClient::mock(apns_config, true)), None);
        assert!(apns_only.accepts(Platform::Apns));
        assert!(!apns_only.accepts(Platform::Fcm));
    }

    #[test]
    fn test_token_is_encodable_matches_dispatch_encoding() {
        // APNs tokens (hex-encoded) are always encodable, including binary bytes.
        assert!(PushDispatcher::token_is_encodable(&TokenPayload {
            platform: Platform::Apns,
            device_token: vec![0xff, 0x00, 0x01].into(),
        }));
        // UTF-8 FCM token is encodable.
        assert!(PushDispatcher::token_is_encodable(&TokenPayload {
            platform: Platform::Fcm,
            device_token: b"fcm-token-123".to_vec().into(),
        }));
        // Bytes that are not UTF-8, and text that no FCM token contains.
        for token in [&[0xff, 0xfe, 0x00, 0x01][..], b"token with space"] {
            assert!(!PushDispatcher::token_is_encodable(&TokenPayload {
                platform: Platform::Fcm,
                device_token: token.to_vec().into(),
            }));
        }
    }

    #[tokio::test]
    async fn test_dispatch_without_clients() {
        let dispatcher = PushDispatcher::new(None, None);

        let payloads = vec![
            TokenPayload {
                platform: Platform::Apns,
                device_token: vec![0xaa, 0xbb, 0xcc].into(),
            },
            TokenPayload {
                platform: Platform::Fcm,
                device_token: b"fcm-token-123".to_vec().into(),
            },
        ];

        // Should not panic - just skips notifications
        assert_eq!(dispatcher.dispatch(payloads).await.unwrap().admitted, 0);
    }

    #[tokio::test]
    async fn test_wait_for_completion() {
        let dispatcher = PushDispatcher::new(None, None);

        // Should complete immediately when no pushes in flight
        let result =
            tokio::time::timeout(Duration::from_secs(1), dispatcher.wait_for_completion()).await;

        assert!(result.is_ok());
    }

    #[tokio::test]
    async fn test_has_apns_with_configured_client() {
        use crate::config::ApnsConfig;
        use crate::push::ApnsClient;

        let config = ApnsConfig {
            enabled: true,
            key_id: "KEY123".to_string(),
            team_id: "TEAM456".to_string(),
            private_key_path: String::new(),
            environment: crate::config::ApnsEnvironment::Sandbox,
            bundle_id: "com.example.app".to_string(),
            payload_mode: Default::default(),
            alert_title: String::new(),
            alert_body: String::new(),
            collapse_id: String::new(),
        };

        let apns_client = ApnsClient::mock(config, true);
        let dispatcher = PushDispatcher::new(Some(apns_client), None);

        assert!(dispatcher.has_apns());
        assert!(!dispatcher.has_fcm());
        assert!(dispatcher.is_ready());
    }

    #[tokio::test]
    async fn test_has_fcm_with_configured_client() {
        use crate::config::FcmConfig;
        use crate::push::FcmClient;

        let config = FcmConfig {
            enabled: true,
            service_account_path: String::new(),
            project_id: "test-project".to_string(),
        };

        let fcm_client = FcmClient::mock(config, true);
        let dispatcher = PushDispatcher::new(None, Some(fcm_client));

        assert!(!dispatcher.has_apns());
        assert!(dispatcher.has_fcm());
        assert!(dispatcher.is_ready());
    }

    #[tokio::test]
    async fn test_dispatch_apns_without_apns_client() {
        use crate::config::FcmConfig;
        use crate::push::FcmClient;

        // Only FCM client configured
        let fcm_config = FcmConfig {
            enabled: true,
            service_account_path: String::new(),
            project_id: "test-project".to_string(),
        };
        let fcm_client = FcmClient::mock(fcm_config, true);
        let dispatcher = PushDispatcher::new(None, Some(fcm_client));

        // Try to dispatch an APNs payload - should be skipped
        let payloads = vec![TokenPayload {
            platform: Platform::Apns,
            device_token: vec![0xaa, 0xbb, 0xcc].into(),
        }];

        assert_eq!(dispatcher.dispatch(payloads).await.unwrap().admitted, 0);
        // Should not panic, just skip the notification
    }

    #[tokio::test]
    async fn test_dispatch_fcm_without_fcm_client() {
        use crate::config::ApnsConfig;
        use crate::push::ApnsClient;

        // Only APNs client configured
        let apns_config = ApnsConfig {
            enabled: true,
            key_id: "KEY123".to_string(),
            team_id: "TEAM456".to_string(),
            private_key_path: String::new(),
            environment: crate::config::ApnsEnvironment::Sandbox,
            bundle_id: "com.example.app".to_string(),
            payload_mode: Default::default(),
            alert_title: String::new(),
            alert_body: String::new(),
            collapse_id: String::new(),
        };
        let apns_client = ApnsClient::mock(apns_config, true);
        let dispatcher = PushDispatcher::new(Some(apns_client), None);

        // Try to dispatch an FCM payload - should be skipped
        let payloads = vec![TokenPayload {
            platform: Platform::Fcm,
            device_token: b"fcm-token-123".to_vec().into(),
        }];

        assert_eq!(dispatcher.dispatch(payloads).await.unwrap().admitted, 0);
        // Should not panic, just skip the notification
    }

    #[tokio::test]
    async fn test_dispatch_fcm_invalid_utf8_token() {
        use crate::config::FcmConfig;
        use crate::push::FcmClient;

        let fcm_config = FcmConfig {
            enabled: true,
            service_account_path: String::new(),
            project_id: "test-project".to_string(),
        };
        let fcm_client = FcmClient::mock(fcm_config, true);
        let dispatcher = PushDispatcher::new(None, Some(fcm_client));

        // Invalid UTF-8 FCM token - should be skipped
        let payloads = vec![TokenPayload {
            platform: Platform::Fcm,
            device_token: vec![0xff, 0xfe, 0x00, 0x01].into(), // Invalid UTF-8
        }];

        assert_eq!(dispatcher.dispatch(payloads).await.unwrap().admitted, 0);
        // Should not panic, just skip the notification
    }

    #[tokio::test]
    async fn test_dispatch_both_platforms() {
        use crate::config::{ApnsConfig, FcmConfig};
        use crate::metrics::Metrics;
        use crate::push::{ApnsClient, FcmClient};

        let apns_config = ApnsConfig {
            enabled: true,
            key_id: "KEY123".to_string(),
            team_id: "TEAM456".to_string(),
            private_key_path: String::new(),
            environment: crate::config::ApnsEnvironment::Sandbox,
            bundle_id: "com.example.app".to_string(),
            payload_mode: Default::default(),
            alert_title: String::new(),
            alert_body: String::new(),
            collapse_id: String::new(),
        };
        let apns_client = ApnsClient::mock(apns_config, true);

        let fcm_config = FcmConfig {
            enabled: true,
            service_account_path: String::new(),
            project_id: "test-project".to_string(),
        };
        let fcm_client = FcmClient::mock(fcm_config, true);

        let metrics = Metrics::new().unwrap();
        let dispatcher =
            PushDispatcher::with_metrics(Some(apns_client), Some(fcm_client), metrics.clone());

        // Dispatch both APNs and FCM payloads
        let payloads = vec![
            TokenPayload {
                platform: Platform::Apns,
                device_token: vec![0xaa, 0xbb, 0xcc].into(),
            },
            TokenPayload {
                platform: Platform::Fcm,
                device_token: b"fcm-token-123".to_vec().into(),
            },
        ];

        assert_eq!(dispatcher.dispatch(payloads).await.unwrap().admitted, 2);
        // Tasks are spawned - give them time to start
        tokio::time::sleep(Duration::from_millis(50)).await;

        // Verify metrics
        let families = metrics.gather();
        let mut apns_dispatched = false;
        let mut fcm_dispatched = false;

        for family in families {
            if family.name() == "transponder_push_dispatched_total" {
                for metric in family.get_metric() {
                    for label in metric.get_label() {
                        if label.name() == "platform" {
                            if label.value() == "apns" {
                                assert_eq!(metric.get_counter().value, Some(1.0));
                                apns_dispatched = true;
                            } else if label.value() == "fcm" {
                                assert_eq!(metric.get_counter().value, Some(1.0));
                                fcm_dispatched = true;
                            }
                        }
                    }
                }
            }
        }

        assert!(apns_dispatched, "APNs dispatch metric missing");
        assert!(fcm_dispatched, "FCM dispatch metric missing");
    }

    #[tokio::test]
    async fn test_queue_metric_updates_after_dispatcher_dequeue() {
        use crate::config::ApnsConfig;
        use crate::metrics::Metrics;
        use crate::push::ApnsClient;

        let apns_config = ApnsConfig {
            enabled: true,
            key_id: "KEY123".to_string(),
            team_id: "TEAM456".to_string(),
            private_key_path: String::new(),
            environment: crate::config::ApnsEnvironment::Sandbox,
            bundle_id: "com.example.app".to_string(),
            payload_mode: Default::default(),
            alert_title: String::new(),
            alert_body: String::new(),
            collapse_id: String::new(),
        };

        let metrics = Metrics::new().unwrap();
        let dispatcher = PushDispatcher::with_metrics(
            Some(ApnsClient::mock(apns_config, true)),
            None,
            metrics.clone(),
        );

        let permits = dispatcher
            .test_lane(Platform::Apns)
            .semaphore
            .acquire_many(MAX_CONCURRENT_PUSHES as u32)
            .await
            .unwrap();

        let payloads = repeated_apns_payloads(2);

        assert_eq!(dispatcher.dispatch(payloads).await.unwrap().admitted, 2);

        for _ in 0..20 {
            if queue_size_metric_value(&metrics) == 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(queue_size_metric_value(&metrics), 1);

        drop(permits);
        dispatcher.wait_for_completion().await;
    }

    #[tokio::test]
    async fn test_is_ready_both_clients() {
        use crate::config::{ApnsConfig, FcmConfig};
        use crate::push::{ApnsClient, FcmClient};

        let apns_config = ApnsConfig {
            enabled: true,
            key_id: "KEY123".to_string(),
            team_id: "TEAM456".to_string(),
            private_key_path: String::new(),
            environment: crate::config::ApnsEnvironment::Sandbox,
            bundle_id: "com.example.app".to_string(),
            payload_mode: Default::default(),
            alert_title: String::new(),
            alert_body: String::new(),
            collapse_id: String::new(),
        };
        let apns_client = ApnsClient::mock(apns_config, true);

        let fcm_config = FcmConfig {
            enabled: true,
            service_account_path: String::new(),
            project_id: "test-project".to_string(),
        };
        let fcm_client = FcmClient::mock(fcm_config, true);

        let dispatcher = PushDispatcher::new(Some(apns_client), Some(fcm_client));

        assert!(dispatcher.has_apns());
        assert!(dispatcher.has_fcm());
        assert!(dispatcher.is_ready());
    }

    #[tokio::test]
    async fn a_lane_closes_its_semaphore_as_soon_as_its_own_loop_stops() {
        let fcm_config = crate::config::FcmConfig {
            enabled: true,
            service_account_path: String::new(),
            project_id: "test-project".to_string(),
        };
        let dispatcher = PushDispatcher::new(
            Some(ApnsClient::mock(mock_apns_config(), true)),
            Some(FcmClient::mock(fcm_config, true)),
        );

        // Stopping FCM's loop must stop its parked retries from reacquiring a
        // slot, even while the APNs lane is still running.
        dispatcher.close_lane_for_test(Platform::Fcm).await;

        assert!(dispatcher.test_lane(Platform::Fcm).semaphore.is_closed());
        assert!(!dispatcher.test_lane(Platform::Apns).semaphore.is_closed());
    }

    #[tokio::test]
    async fn test_has_apns_unconfigured_client() {
        use crate::config::ApnsConfig;
        use crate::push::ApnsClient;

        // APNs client that is not properly configured
        let apns_config = ApnsConfig {
            enabled: false, // Disabled
            key_id: String::new(),
            team_id: String::new(),
            private_key_path: String::new(),
            environment: crate::config::ApnsEnvironment::Sandbox,
            bundle_id: String::new(),
            payload_mode: Default::default(),
            alert_title: String::new(),
            alert_body: String::new(),
            collapse_id: String::new(),
        };
        let apns_client = ApnsClient::mock(apns_config, false);
        let dispatcher = PushDispatcher::new(Some(apns_client), None);

        assert!(!dispatcher.has_apns()); // Client exists but not configured
        assert!(!dispatcher.is_ready());
    }

    #[tokio::test]
    async fn test_has_fcm_unconfigured_client() {
        use crate::config::FcmConfig;
        use crate::push::FcmClient;

        // FCM client that is not properly configured
        let fcm_config = FcmConfig {
            enabled: false, // Disabled
            service_account_path: String::new(),
            project_id: String::new(),
        };
        let fcm_client = FcmClient::mock(fcm_config, false);
        let dispatcher = PushDispatcher::new(None, Some(fcm_client));

        assert!(!dispatcher.has_fcm()); // Client exists but not configured
        assert!(!dispatcher.is_ready());
    }

    #[tokio::test]
    async fn test_queue_capacity() {
        let dispatcher = apns_only_dispatcher(Metrics::disabled());

        // Queue should have capacity available
        assert!(dispatcher.queue_capacity(Platform::Apns) > 0);
        assert_eq!(dispatcher.max_queue_size(), MAX_PENDING_QUEUE_SIZE);
    }

    #[tokio::test]
    async fn test_dispatch_after_shutdown() {
        use crate::config::ApnsConfig;
        use crate::push::ApnsClient;

        let dispatcher = PushDispatcher::new(
            Some(ApnsClient::mock(
                ApnsConfig {
                    enabled: true,
                    key_id: "KEY123".to_string(),
                    team_id: "TEAM456".to_string(),
                    private_key_path: String::new(),
                    environment: crate::config::ApnsEnvironment::Sandbox,
                    bundle_id: "com.example.app".to_string(),
                    payload_mode: Default::default(),
                    alert_title: String::new(),
                    alert_body: String::new(),
                    collapse_id: String::new(),
                },
                true,
            )),
            None,
        );

        // Shutdown the dispatcher
        dispatcher.wait_for_completion().await;

        // Dispatch should be ignored after shutdown
        let payloads = vec![TokenPayload {
            platform: Platform::Apns,
            device_token: vec![0xaa, 0xbb, 0xcc].into(),
        }];

        let error = dispatcher.dispatch(payloads).await.unwrap_err();
        assert!(matches!(error, Error::Dispatch(_)));
    }

    #[tokio::test]
    async fn test_capacity_metrics_initialized() {
        use crate::metrics::Metrics;

        let metrics = Metrics::new().unwrap();
        let _dispatcher = apns_only_dispatcher(metrics.clone());

        assert_eq!(queue_size_metric_value(&metrics), 0);
        assert_eq!(
            gauge_metric_value(&metrics, "transponder_push_queue_capacity"),
            MAX_PENDING_QUEUE_SIZE as i64
        );
        assert_eq!(
            gauge_metric_value(&metrics, "transponder_push_semaphore_available"),
            MAX_CONCURRENT_PUSHES as i64
        );
        assert_eq!(
            gauge_metric_value(&metrics, "transponder_push_concurrency_limit"),
            MAX_CONCURRENT_PUSHES as i64
        );
        assert_eq!(
            gauge_metric_value(&metrics, "transponder_push_live_tasks_available"),
            MAX_LIVE_SEND_TASKS as i64
        );
        assert_eq!(
            gauge_metric_value(&metrics, "transponder_push_live_tasks_limit"),
            MAX_LIVE_SEND_TASKS as i64
        );
        // An unconfigured provider has no lane, so it exports no capacity.
        let exported_platforms: Vec<String> = metrics
            .registry
            .gather()
            .into_iter()
            .filter(|family| family.name() == "transponder_push_queue_capacity")
            .flat_map(|family| family.get_metric().to_vec())
            .flat_map(|metric| metric.get_label().to_vec())
            .map(|label| label.value().to_string())
            .collect();
        assert_eq!(exported_platforms, vec!["apns".to_string()]);
    }

    #[tokio::test]
    async fn test_semaphore_available_metric_updates_on_permit_acquire() {
        use crate::metrics::Metrics;

        let metrics = Metrics::new().unwrap();
        let metrics = metrics.clone();
        let semaphore = Arc::new(Semaphore::new(MAX_CONCURRENT_PUSHES));

        metrics.set_push_semaphore_available("apns", MAX_CONCURRENT_PUSHES);

        let permit =
            PushDispatcher::acquire_push_permit(semaphore.clone(), Platform::Apns, &metrics)
                .await
                .expect("permit should be acquired");

        assert_eq!(
            gauge_metric_value(&metrics, "transponder_push_semaphore_available"),
            (MAX_CONCURRENT_PUSHES - 1) as i64
        );

        drop(permit);
        PushDispatcher::update_semaphore_available_metric(&metrics, Platform::Apns, &semaphore);

        assert_eq!(
            gauge_metric_value(&metrics, "transponder_push_semaphore_available"),
            MAX_CONCURRENT_PUSHES as i64
        );
    }

    #[tokio::test]
    async fn test_live_task_available_metric_updates_on_permit_acquire() {
        use crate::metrics::Metrics;

        let metrics = Metrics::new().unwrap();
        let metrics = metrics.clone();
        let semaphore = Arc::new(Semaphore::new(MAX_LIVE_SEND_TASKS));

        metrics.set_push_live_tasks_available("apns", MAX_LIVE_SEND_TASKS);

        let permit =
            PushDispatcher::acquire_live_task_permit(semaphore.clone(), Platform::Apns, &metrics)
                .await
                .expect("permit should be acquired");

        assert_eq!(
            gauge_metric_value(&metrics, "transponder_push_live_tasks_available"),
            (MAX_LIVE_SEND_TASKS - 1) as i64
        );

        drop(permit);
        PushDispatcher::update_live_task_available_metric(&metrics, Platform::Apns, &semaphore);

        assert_eq!(
            gauge_metric_value(&metrics, "transponder_push_live_tasks_available"),
            MAX_LIVE_SEND_TASKS as i64
        );
    }

    #[tokio::test]
    async fn test_live_task_metric_exposes_saturation_when_active_permits_are_idle() {
        use crate::metrics::Metrics;

        let metrics = Metrics::new().unwrap();
        let live_task_semaphore = Arc::new(Semaphore::new(MAX_LIVE_SEND_TASKS));
        let mut permits = Vec::with_capacity(MAX_LIVE_SEND_TASKS);

        metrics.set_push_semaphore_available("apns", MAX_CONCURRENT_PUSHES);
        metrics.set_push_live_tasks_available("apns", MAX_LIVE_SEND_TASKS);

        for _ in 0..MAX_LIVE_SEND_TASKS {
            permits.push(
                PushDispatcher::acquire_live_task_permit(
                    live_task_semaphore.clone(),
                    Platform::Apns,
                    &metrics,
                )
                .await
                .expect("permit should be acquired"),
            );
        }

        assert_eq!(
            gauge_metric_value(&metrics, "transponder_push_semaphore_available"),
            MAX_CONCURRENT_PUSHES as i64,
            "active HTTP permits can be fully available while live tasks are saturated"
        );
        assert_eq!(
            gauge_metric_value(&metrics, "transponder_push_live_tasks_available"),
            0
        );

        drop(permits);
        PushDispatcher::update_live_task_available_metric(
            &metrics,
            Platform::Apns,
            &live_task_semaphore,
        );
        assert_eq!(
            gauge_metric_value(&metrics, "transponder_push_live_tasks_available"),
            MAX_LIVE_SEND_TASKS as i64
        );
    }

    #[tokio::test]
    async fn test_dispatch_after_shutdown_records_rejection_metric() {
        use crate::config::ApnsConfig;
        use crate::metrics::Metrics;
        use crate::push::ApnsClient;

        let metrics = Metrics::new().unwrap();
        let dispatcher = PushDispatcher::with_metrics(
            Some(ApnsClient::mock(
                ApnsConfig {
                    enabled: true,
                    key_id: "KEY123".to_string(),
                    team_id: "TEAM456".to_string(),
                    private_key_path: String::new(),
                    environment: crate::config::ApnsEnvironment::Sandbox,
                    bundle_id: "com.example.app".to_string(),
                    payload_mode: Default::default(),
                    alert_title: String::new(),
                    alert_body: String::new(),
                    collapse_id: String::new(),
                },
                true,
            )),
            None,
            metrics.clone(),
        );

        dispatcher.wait_for_completion().await;

        let payloads = vec![TokenPayload {
            platform: Platform::Apns,
            device_token: vec![0xaa, 0xbb, 0xcc].into(),
        }];

        let error = dispatcher.dispatch(payloads).await.unwrap_err();
        assert!(matches!(error, Error::Dispatch(_)));
        assert_eq!(
            counter_metric_value(&metrics, "transponder_push_queue_rejected_total"),
            1
        );
    }

    #[tokio::test]
    async fn test_dispatch_after_shutdown_rejects_only_admissible_payloads() {
        use crate::config::ApnsConfig;
        use crate::metrics::Metrics;
        use crate::push::ApnsClient;

        let metrics = Metrics::new().unwrap();
        let dispatcher = PushDispatcher::with_metrics(
            Some(ApnsClient::mock(
                ApnsConfig {
                    enabled: true,
                    key_id: "KEY123".to_string(),
                    team_id: "TEAM456".to_string(),
                    private_key_path: String::new(),
                    environment: crate::config::ApnsEnvironment::Sandbox,
                    bundle_id: "com.example.app".to_string(),
                    payload_mode: Default::default(),
                    alert_title: String::new(),
                    alert_body: String::new(),
                    collapse_id: String::new(),
                },
                true,
            )),
            None,
            metrics.clone(),
        );

        dispatcher.wait_for_completion().await;

        let payloads = vec![
            TokenPayload {
                platform: Platform::Apns,
                device_token: vec![0xaa, 0xbb, 0xcc].into(),
            },
            TokenPayload {
                platform: Platform::Fcm,
                device_token: b"fcm-token-123".to_vec().into(),
            },
        ];

        let error = dispatcher.dispatch(payloads).await.unwrap_err();
        assert!(matches!(error, Error::Dispatch(_)));
        assert_eq!(
            counter_metric_value(&metrics, "transponder_push_queue_rejected_total"),
            1
        );
    }

    #[tokio::test]
    async fn test_dispatch_after_shutdown_rejects_filtered_batch() {
        let dispatcher = PushDispatcher::new(None, None);

        dispatcher.wait_for_completion().await;

        let payloads = vec![TokenPayload {
            platform: Platform::Apns,
            device_token: vec![0xaa, 0xbb, 0xcc].into(),
        }];

        let error = dispatcher.dispatch(payloads).await.unwrap_err();
        assert!(matches!(error, Error::Dispatch(_)));
    }

    #[tokio::test]
    async fn test_bounded_queue_prevents_unbounded_growth() {
        use crate::config::ApnsConfig;
        use crate::push::ApnsClient;

        // Create a dispatcher with a mock client
        let apns_config = ApnsConfig {
            enabled: true,
            key_id: "KEY123".to_string(),
            team_id: "TEAM456".to_string(),
            private_key_path: String::new(),
            environment: crate::config::ApnsEnvironment::Sandbox,
            bundle_id: "com.example.app".to_string(),
            payload_mode: Default::default(),
            alert_title: String::new(),
            alert_body: String::new(),
            collapse_id: String::new(),
        };
        let apns_client = ApnsClient::mock(apns_config, true);
        let dispatcher = PushDispatcher::new(Some(apns_client), None);

        // The queue should be bounded
        assert!(dispatcher.queue_capacity(Platform::Apns) <= MAX_PENDING_QUEUE_SIZE);
        assert_eq!(dispatcher.max_queue_size(), MAX_PENDING_QUEUE_SIZE);
    }

    #[tokio::test]
    async fn test_wait_for_completion_drains_backlog_before_returning() {
        use crate::config::ApnsConfig;
        use crate::metrics::Metrics;
        use crate::push::ApnsClient;

        let apns_config = ApnsConfig {
            enabled: true,
            key_id: "KEY123".to_string(),
            team_id: "TEAM456".to_string(),
            private_key_path: String::new(),
            environment: crate::config::ApnsEnvironment::Sandbox,
            bundle_id: "com.example.app".to_string(),
            payload_mode: Default::default(),
            alert_title: String::new(),
            alert_body: String::new(),
            collapse_id: String::new(),
        };
        let metrics = Metrics::new().unwrap();
        let dispatcher = Arc::new(PushDispatcher::with_metrics(
            Some(ApnsClient::mock(apns_config, true)),
            None,
            metrics.clone(),
        ));

        let permits = dispatcher
            .test_lane(Platform::Apns)
            .semaphore
            .acquire_many(MAX_CONCURRENT_PUSHES as u32)
            .await
            .unwrap();

        let payloads = repeated_apns_payloads(MAX_CONCURRENT_PUSHES + 2);
        assert_eq!(
            dispatcher.dispatch(payloads).await.unwrap().admitted,
            MAX_CONCURRENT_PUSHES + 2
        );

        let shutdown_dispatcher = dispatcher.clone();
        let shutdown_handle = tokio::spawn(async move {
            shutdown_dispatcher.wait_for_completion().await;
        });

        tokio::time::sleep(Duration::from_millis(50)).await;
        drop(permits);

        tokio::time::timeout(Duration::from_secs(1), shutdown_handle)
            .await
            .expect("shutdown should complete")
            .expect("shutdown task should not panic");

        assert_eq!(
            dispatcher.queue_capacity(Platform::Apns),
            MAX_PENDING_QUEUE_SIZE
        );
        assert_eq!(
            push_failed_metric_value(&metrics, "apns", "error"),
            (MAX_CONCURRENT_PUSHES + 2) as u64,
            "every admitted notification must reach the mock send path before shutdown returns"
        );
    }

    #[tokio::test]
    async fn test_concurrency_limit_blocks_when_semaphore_is_saturated() {
        use crate::config::ApnsConfig;
        use crate::push::ApnsClient;

        let apns_config = ApnsConfig {
            enabled: true,
            key_id: "KEY123".to_string(),
            team_id: "TEAM456".to_string(),
            private_key_path: String::new(),
            environment: crate::config::ApnsEnvironment::Sandbox,
            bundle_id: "com.example.app".to_string(),
            payload_mode: Default::default(),
            alert_title: String::new(),
            alert_body: String::new(),
            collapse_id: String::new(),
        };
        let dispatcher = Arc::new(PushDispatcher::new(
            Some(ApnsClient::mock(apns_config, true)),
            None,
        ));
        assert_eq!(
            dispatcher
                .test_lane(Platform::Apns)
                .semaphore
                .available_permits(),
            MAX_CONCURRENT_PUSHES
        );

        // Saturate the semaphore as if MAX_CONCURRENT_PUSHES sends are already
        // in flight. The next queued push is the 101st send and must block in
        // the dispatcher until a permit is released.
        let saturated_permits = dispatcher
            .test_lane(Platform::Apns)
            .semaphore
            .acquire_many(MAX_CONCURRENT_PUSHES as u32)
            .await
            .unwrap();

        assert_eq!(
            dispatcher
                .dispatch(vec![TokenPayload {
                    platform: Platform::Apns,
                    device_token: vec![0xaa, 0xbb, 0xcc].into(),
                }])
                .await
                .unwrap()
                .admitted,
            1
        );

        let shutdown_dispatcher = dispatcher.clone();
        let shutdown_handle = tokio::spawn(async move {
            shutdown_dispatcher.wait_for_completion().await;
        });

        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(
            !shutdown_handle.is_finished(),
            "shutdown must wait rather than shed an admitted notification"
        );
        drop(saturated_permits);

        tokio::time::timeout(Duration::from_secs(1), shutdown_handle)
            .await
            .expect("shutdown should complete after capacity is restored")
            .expect("shutdown task should not panic");
        assert_eq!(
            dispatcher
                .test_lane(Platform::Apns)
                .semaphore
                .available_permits(),
            MAX_CONCURRENT_PUSHES
        );
    }

    #[tokio::test]
    async fn test_dispatch_rejects_batch_larger_than_queue() {
        use crate::config::ApnsConfig;
        use crate::metrics::Metrics;
        use crate::push::ApnsClient;

        let apns_config = ApnsConfig {
            enabled: true,
            key_id: "KEY123".to_string(),
            team_id: "TEAM456".to_string(),
            private_key_path: String::new(),
            environment: crate::config::ApnsEnvironment::Sandbox,
            bundle_id: "com.example.app".to_string(),
            payload_mode: Default::default(),
            alert_title: String::new(),
            alert_body: String::new(),
            collapse_id: String::new(),
        };
        let apns_client = ApnsClient::mock(apns_config, true);
        let metrics = Metrics::new().unwrap();
        let dispatcher = PushDispatcher::with_metrics(Some(apns_client), None, metrics.clone());

        let payloads = repeated_apns_payloads(MAX_PENDING_QUEUE_SIZE + 1);

        let error = dispatcher.dispatch(payloads).await.unwrap_err();

        assert!(matches!(error, Error::Dispatch(message) if message.contains("Push queue full")));
        assert_eq!(
            counter_metric_value(&metrics, "transponder_push_queue_rejected_total"),
            (MAX_PENDING_QUEUE_SIZE + 1) as u64
        );
    }

    #[tokio::test]
    async fn a_full_queue_is_logged_once_until_it_has_been_empty() {
        use crate::config::ApnsConfig;
        use crate::push::ApnsClient;
        use crate::test_support::LogCapture;

        let apns_config = ApnsConfig {
            enabled: true,
            key_id: "KEY123".to_string(),
            team_id: "TEAM456".to_string(),
            private_key_path: String::new(),
            environment: crate::config::ApnsEnvironment::Sandbox,
            bundle_id: "com.example.app".to_string(),
            payload_mode: Default::default(),
            alert_title: String::new(),
            alert_body: String::new(),
            collapse_id: String::new(),
        };
        let dispatcher = PushDispatcher::new(Some(ApnsClient::mock(apns_config, true)), None);
        let queue = &dispatcher.test_lane(Platform::Apns).sender;
        let log = LogCapture::start(tracing::Level::INFO);

        for times_full in 1..=2 {
            // One place stays free, which is too little for two pushes.
            let places = queue
                .reserve_many(MAX_PENDING_QUEUE_SIZE - 1)
                .await
                .unwrap();
            for _ in 0..3 {
                assert!(
                    dispatcher
                        .dispatch(repeated_apns_payloads(2))
                        .await
                        .is_err()
                );
            }
            assert_eq!(log.text().matches("Push queue full").count(), times_full);

            drop(places);
            assert!(dispatcher.dispatch(repeated_apns_payloads(1)).await.is_ok());
        }
    }

    /// Regression test for the increment-after-send race in `dispatch()`.
    ///
    /// `dispatch()` must increment `queue_depth` for the whole batch *before*
    /// sending any message into the channel. A message becomes dequeueable the
    /// instant `permit.send(...)` runs, so a worker can decrement `queue_depth`
    /// immediately. If the increment happened after the send loop, a worker
    /// decrement could fire while `queue_depth` was still 0; the saturating
    /// `checked_sub` would silently drop it, and the later batch increment would
    /// over-count. Across many batches the `transponder_push_queue_size` gauge
    /// would drift upward and stop reflecting the real queue depth.
    ///
    /// Here each dispatched message is fully drained (the mock send succeeds and
    /// no permits are held back), so the *correct* steady-state gauge value is
    /// exactly 0 after every batch. With the buggy ordering at least one
    /// decrement per batch raced ahead of the increment and was clamped away,
    /// leaving the gauge stuck above 0 and climbing. We run several batches and
    /// assert the gauge returns to exactly 0 each time — i.e. no upward drift.
    ///
    /// This test deliberately uses a **multi-threaded** runtime. The race only
    /// manifests when a worker task runs concurrently with `dispatch()` on a
    /// different thread: under the default current-thread runtime there is no
    /// `.await` point between the (buggy) post-loop increment and the sends, so
    /// a worker can never be polled in between and the buggy ordering would pass
    /// undetected. With `worker_threads = 2` the worker pool can dequeue and
    /// decrement on a separate thread while `dispatch()` is still running,
    /// reproducing the lost-decrement race the fix guards against.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_queue_depth_does_not_drift_across_batches() {
        use crate::config::ApnsConfig;
        use crate::metrics::Metrics;
        use crate::push::ApnsClient;

        let apns_config = ApnsConfig {
            enabled: true,
            key_id: "KEY123".to_string(),
            team_id: "TEAM456".to_string(),
            private_key_path: String::new(),
            environment: crate::config::ApnsEnvironment::Sandbox,
            bundle_id: "com.example.app".to_string(),
            payload_mode: Default::default(),
            alert_title: String::new(),
            alert_body: String::new(),
            collapse_id: String::new(),
        };

        let metrics = Metrics::new().unwrap();
        let dispatcher = PushDispatcher::with_metrics(
            Some(ApnsClient::mock(apns_config, true)),
            None,
            metrics.clone(),
        );

        // Many small batches maximize the number of opportunities for a worker
        // to dequeue (and decrement) before the batch increment would have run
        // under the old ordering.
        for _ in 0..50 {
            let payloads = repeated_apns_payloads(4);
            assert_eq!(dispatcher.dispatch(payloads).await.unwrap().admitted, 4);

            // Once the worker drains the batch, the gauge must settle at
            // exactly 0. Lost decrements leave it above 0 for good, so a bounded
            // wait still catches the race without relying on a fixed delay.
            let settled = tokio::time::timeout(Duration::from_secs(2), async {
                while dispatcher.queue_capacity(Platform::Apns) < MAX_PENDING_QUEUE_SIZE
                    || queue_size_metric_value(&metrics) != 0
                {
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
            })
            .await;
            assert!(
                settled.is_ok(),
                "queue_size gauge drifted above 0 — decrement-after-send race regressed"
            );
        }

        dispatcher.wait_for_completion().await;
    }

    #[tokio::test]
    async fn test_inflight_tracker_blocks_until_guard_dropped() {
        let tracker = Arc::new(InFlightTracker::new());

        // No in-flight tasks: wait_idle returns immediately.
        tokio::time::timeout(Duration::from_millis(200), tracker.wait_idle())
            .await
            .expect("wait_idle should return immediately with no in-flight tasks");

        // Hold a guard, then assert wait_idle does NOT return until it is dropped.
        let guard = tracker.enter();
        assert_eq!(tracker.in_flight_count(), 1);

        let waiter_tracker = tracker.clone();
        let waiter = tokio::spawn(async move { waiter_tracker.wait_idle().await });

        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(
            !waiter.is_finished(),
            "wait_idle must not complete while a guard is still held"
        );

        drop(guard);

        tokio::time::timeout(Duration::from_secs(1), waiter)
            .await
            .expect("wait_idle should complete after the last guard is dropped")
            .expect("waiter task should not panic");

        assert_eq!(tracker.in_flight_count(), 0);
    }

    /// Regression for transponder#65: graceful shutdown must wait for send tasks
    /// that are sitting in a retry backoff sleep, even though such a task has
    /// released its concurrency permit (so "all permits acquired" would wrongly
    /// declare the pool drained). The drain guarantee is enforced by the
    /// in-flight task tracker, not by permit accounting.
    #[tokio::test]
    async fn test_wait_for_completion_waits_for_retry_task_during_backoff() {
        use crate::push::retry::{BackoffPermit, RetryConfig, SendAttemptResult, with_retry};
        use std::sync::atomic::AtomicU32;

        let dispatcher = Arc::new(apns_only_dispatcher(Metrics::disabled()));

        // Acquire one real permit from the dispatcher's semaphore and wrap it,
        // mirroring exactly what spawn_workers does for a send task.
        let permit = dispatcher
            .test_lane(Platform::Apns)
            .semaphore
            .clone()
            .acquire_owned()
            .await
            .expect("semaphore should grant a permit");
        let mut backoff_permit = BackoffPermit::new(
            dispatcher.test_lane(Platform::Apns).semaphore.clone(),
            permit,
        );

        // Register the simulated send task as in-flight, just like the real path.
        let guard = dispatcher.inflight.enter();

        // A retry config with a backoff long enough to observe the sleep window
        // deterministically from the test even after retry jitter shortens the
        // fallback sleep by up to half.
        let config = RetryConfig {
            max_retries: 3,
            initial_backoff: Duration::from_millis(600),
            ..RetryConfig::default()
        };
        let attempts = Arc::new(AtomicU32::new(0));
        let attempts_op = attempts.clone();

        // Spawn the simulated send task: one retriable result forces a backoff
        // sleep (during which the permit is released), then success.
        let send_task = tokio::spawn(async move {
            let _guard = guard;
            let result = with_retry(
                &config,
                "test",
                || {
                    let n = attempts_op.clone();
                    async move {
                        if n.fetch_add(1, Ordering::SeqCst) == 0 {
                            SendAttemptResult::Retriable {
                                status_code: 429,
                                retry_after: None,
                            }
                        } else {
                            SendAttemptResult::Success(true)
                        }
                    }
                },
                Some(&mut backoff_permit),
                Metrics::disabled(),
            )
            .await;
            assert!(matches!(result, Ok(PushSendOutcome::RetriesExhausted)));
        });

        // Let the task reach its backoff sleep (first attempt + release of permit).
        tokio::time::sleep(Duration::from_millis(100)).await;

        // During backoff the permit IS released, so the now-unsound "acquire all
        // permits" approach would observe a fully-available pool and wrongly
        // declare drain complete. Prove the permit is free:
        assert_eq!(
            dispatcher
                .test_lane(Platform::Apns)
                .semaphore
                .available_permits(),
            MAX_CONCURRENT_PUSHES,
            "the retry task should have released its permit during the backoff sleep"
        );

        // Despite the free permit, wait_for_completion must NOT return while the
        // retry task is still alive.
        let shutdown_dispatcher = dispatcher.clone();
        let shutdown = tokio::spawn(async move {
            shutdown_dispatcher.wait_for_completion().await;
        });

        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(
            !shutdown.is_finished(),
            "wait_for_completion must not complete while a retry task is sleeping in backoff"
        );

        // Once the backoff ends, the closed semaphore aborts the retry instead
        // of allowing another provider request during teardown.
        send_task.await.expect("send task should not panic");

        tokio::time::timeout(Duration::from_secs(2), shutdown)
            .await
            .expect("wait_for_completion should complete after the retry task finishes")
            .expect("shutdown task should not panic");

        assert_eq!(attempts.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn test_live_task_bound_is_twice_the_concurrency_limit() {
        // The live-task ceiling must be a small constant multiple of the
        // active-concurrency limit, not the queue size (#160).
        const _: () = assert!(MAX_LIVE_SEND_TASKS == MAX_CONCURRENT_PUSHES * 2);
        const _: () = assert!(MAX_LIVE_SEND_TASKS < MAX_PENDING_QUEUE_SIZE);
    }

    fn fcm_test_payloads(count: usize) -> Vec<TokenPayload> {
        (0..count)
            .map(|_| TokenPayload {
                platform: Platform::Fcm,
                device_token: b"fcm-device-token".to_vec().into(),
            })
            .collect()
    }

    /// A dispatcher whose FCM lane is saturated: FCM answers every send with a
    /// `429` and a 30-second `Retry-After`, so every FCM live-task slot holds
    /// a send parked in backoff and more FCM work waits in its queue. APNs
    /// answers `200`. Returns the dispatcher and the APNs and FCM mock servers.
    async fn dispatcher_with_saturated_fcm_lane()
    -> (PushDispatcher, wiremock::MockServer, wiremock::MockServer) {
        use crate::config::FcmConfig;
        use wiremock::matchers::{method, path_regex};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let fcm_server = MockServer::start().await;
        let (received, mut fcm_sends) = tokio::sync::mpsc::unbounded_channel();
        Mock::given(method("POST"))
            .and(path_regex(r"/v1/projects/.+/messages:send"))
            .respond_with(move |_: &wiremock::Request| {
                let _ = received.send(());
                ResponseTemplate::new(429).insert_header("retry-after", "30")
            })
            .mount(&fcm_server)
            .await;
        let apns_server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path_regex(r"/3/device/[a-f0-9]+"))
            .respond_with(ResponseTemplate::new(200))
            .mount(&apns_server)
            .await;

        let expires_at = std::time::SystemTime::now() + Duration::from_secs(3600);
        let mut fcm = FcmClient::mock(
            FcmConfig {
                enabled: true,
                service_account_path: String::new(),
                project_id: "test-project".to_string(),
            },
            true,
        );
        fcm.test_fcm_api_base_url = Some(fcm_server.uri());
        fcm.seed_token("cached", expires_at).await;
        let mut apns = ApnsClient::mock(mock_apns_config(), true);
        apns.test_base_url = Some(apns_server.uri());
        apns.seed_token("cached", expires_at).await;
        let dispatcher = PushDispatcher::new(Some(apns), Some(fcm));

        let fcm_batch = MAX_LIVE_SEND_TASKS + 50;
        assert_eq!(
            dispatcher
                .dispatch(fcm_test_payloads(fcm_batch))
                .await
                .unwrap()
                .admitted,
            fcm_batch
        );
        // The slots hold sends FCM actually throttled.
        // A live-task permit is taken before the request is spawned, so wait
        // for the requests themselves. The mock signals each one, so this wait
        // runs the same lines on every run; a polling loop that can exit on
        // its first check skips lines on fast runs, which the coverage ratchet
        // reports as lost coverage.
        tokio::time::timeout(Duration::from_secs(5), async {
            for _ in 0..MAX_LIVE_SEND_TASKS {
                fcm_sends
                    .recv()
                    .await
                    .expect("the FCM mock outlives the wait");
            }
        })
        .await
        .expect("every FCM live-task slot should hold a throttled send");
        assert_eq!(dispatcher.available_live_task_permits(Platform::Fcm), 0);
        assert!(dispatcher.queue_capacity(Platform::Fcm) < MAX_PENDING_QUEUE_SIZE);
        assert_eq!(
            fcm_server.received_requests().await.unwrap().len(),
            MAX_LIVE_SEND_TASKS
        );
        (dispatcher, apns_server, fcm_server)
    }

    #[tokio::test]
    async fn apns_keeps_delivering_while_the_fcm_lane_is_saturated() {
        let (dispatcher, apns_server, _fcm_server) = dispatcher_with_saturated_fcm_lane().await;

        assert_eq!(
            dispatcher
                .dispatch(vec![apns_test_payload()])
                .await
                .unwrap()
                .admitted,
            1
        );
        tokio::time::timeout(Duration::from_secs(2), async {
            while apns_server.received_requests().await.unwrap().is_empty() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("APNs must not wait behind FCM sends parked in backoff");
        assert_eq!(dispatcher.available_live_task_permits(Platform::Fcm), 0);
    }

    #[tokio::test]
    async fn a_full_lane_rejects_only_its_own_share_of_a_batch() {
        let (dispatcher, _apns_server, _fcm_server) = dispatcher_with_saturated_fcm_lane().await;
        let room = dispatcher.queue_capacity(Platform::Fcm);
        assert_eq!(
            dispatcher
                .dispatch(fcm_test_payloads(room))
                .await
                .unwrap()
                .admitted,
            room
        );

        let mut mixed = fcm_test_payloads(2);
        mixed.push(apns_test_payload());
        assert_eq!(
            dispatcher.dispatch(mixed).await.unwrap(),
            DispatchAdmission {
                admitted: 1,
                rejected: vec![Platform::Fcm],
            }
        );
        assert!(
            dispatcher.dispatch(fcm_test_payloads(1)).await.is_err(),
            "a batch no lane can admit is an error"
        );
    }

    #[tokio::test]
    async fn shutdown_sheds_retries_parked_in_provider_backoff() {
        // Sends parked in a long provider backoff must not hold graceful
        // shutdown open until their sleeps end: FCM backoff can last minutes,
        // far beyond the shutdown timeout. Fill every live-task slot with
        // sleeping retries and keep more work queued behind them, so the queue
        // loop itself is blocked until the retries are shed.
        use crate::config::ApnsConfig;
        use crate::push::ApnsClient;
        use wiremock::matchers::{method, path_regex};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let mock_server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path_regex(r"/3/device/[a-f0-9]+"))
            .respond_with(ResponseTemplate::new(429).insert_header("retry-after", "30"))
            .mount(&mock_server)
            .await;
        let apns_config = ApnsConfig {
            enabled: true,
            key_id: "KEY123".to_string(),
            team_id: "TEAM456".to_string(),
            private_key_path: String::new(),
            environment: crate::config::ApnsEnvironment::Sandbox,
            bundle_id: "com.example.app".to_string(),
            payload_mode: Default::default(),
            alert_title: String::new(),
            alert_body: String::new(),
            collapse_id: String::new(),
        };
        let mut client = ApnsClient::mock(apns_config, true);
        client.test_base_url = Some(mock_server.uri());
        client
            .seed_token(
                "cached",
                std::time::SystemTime::now() + Duration::from_secs(3600),
            )
            .await;
        let dispatcher = PushDispatcher::new(Some(client), None);
        let queued_behind = 5;
        let batch = MAX_LIVE_SEND_TASKS + queued_behind;
        assert_eq!(
            dispatcher
                .dispatch(repeated_apns_payloads(batch))
                .await
                .unwrap()
                .admitted,
            batch
        );

        // Wait until every live-task slot holds a send sleeping in backoff
        // (all active-HTTP permits released) and the rest are still queued.
        for _ in 0..500 {
            if dispatcher.available_live_task_permits(Platform::Apns) == 0
                && dispatcher
                    .test_lane(Platform::Apns)
                    .semaphore
                    .available_permits()
                    == MAX_CONCURRENT_PUSHES
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(dispatcher.available_live_task_permits(Platform::Apns), 0);
        assert_eq!(
            dispatcher
                .test_lane(Platform::Apns)
                .semaphore
                .available_permits(),
            MAX_CONCURRENT_PUSHES
        );
        assert!(dispatcher.queue_capacity(Platform::Apns) < MAX_PENDING_QUEUE_SIZE);

        tokio::time::timeout(Duration::from_secs(5), dispatcher.wait_for_completion())
            .await
            .expect("shutdown must not wait out parked provider backoff");
        assert_eq!(
            dispatcher.available_live_task_permits(Platform::Apns),
            MAX_LIVE_SEND_TASKS
        );
        // Queued sends still got their first attempt before shutdown finished.
        assert_eq!(mock_server.received_requests().await.unwrap().len(), batch);
    }

    #[tokio::test]
    async fn test_live_task_semaphore_caps_live_tasks_under_backoff_storm() {
        // Regression for #160: under a provider 429 storm every in-flight send
        // enters backoff and RELEASES its concurrency permit while staying
        // alive (still holding a decrypted token). The recv loop would then
        // reacquire the freed concurrency permits and drain the whole queue,
        // ballooning live token-holding tasks to the queue size. The live-task
        // semaphore (acquired at spawn, held across backoff) must cap live
        // tasks at MAX_LIVE_SEND_TASKS regardless of how many are queued.
        use crate::config::ApnsConfig;
        use crate::push::ApnsClient;
        use wiremock::matchers::{method, path_regex};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        // Every send gets a 429 with a long Retry-After, so tasks stay in
        // backoff (permit released, live-task permit held) for the whole test.
        let mock_server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path_regex(r"/3/device/[a-f0-9]+"))
            .respond_with(ResponseTemplate::new(429).insert_header("retry-after", "30"))
            .mount(&mock_server)
            .await;

        let apns_config = ApnsConfig {
            enabled: true,
            key_id: "KEY123".to_string(),
            team_id: "TEAM456".to_string(),
            private_key_path: String::new(),
            environment: crate::config::ApnsEnvironment::Sandbox,
            bundle_id: "com.example.app".to_string(),
            payload_mode: Default::default(),
            alert_title: String::new(),
            alert_body: String::new(),
            collapse_id: String::new(),
        };
        let mut client = ApnsClient::mock(apns_config, true);
        client.test_base_url = Some(mock_server.uri());
        client
            .seed_token(
                "cached",
                std::time::SystemTime::now() + Duration::from_secs(3600),
            )
            .await;
        let metrics = crate::metrics::Metrics::new().unwrap();
        let dispatcher = Arc::new(PushDispatcher::with_metrics(
            Some(client),
            None,
            metrics.clone(),
        ));

        // Queue far more messages than the live-task ceiling.
        let batch = MAX_LIVE_SEND_TASKS + 300;
        assert_eq!(
            dispatcher
                .dispatch(repeated_apns_payloads(batch))
                .await
                .unwrap()
                .admitted,
            batch
        );

        // Wait until the live-task semaphore is exhausted (recv loop blocked on
        // it), i.e. exactly MAX_LIVE_SEND_TASKS tasks are alive.
        for _ in 0..200 {
            if dispatcher.available_live_task_permits(Platform::Apns) == 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(
            dispatcher.available_live_task_permits(Platform::Apns),
            0,
            "live-task semaphore should be fully consumed under the storm"
        );
        assert_eq!(
            gauge_metric_value(&metrics, "transponder_push_live_tasks_available"),
            0,
            "live-task metric should expose saturation while tasks sleep in backoff"
        );

        // The cap must hold: even though tasks keep releasing their concurrency
        // permits during backoff, no more than MAX_LIVE_SEND_TASKS are alive,
        // so the remaining messages stay queued rather than spawned.
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(dispatcher.available_live_task_permits(Platform::Apns), 0);
        assert!(
            dispatcher.queue_capacity(Platform::Apns) < MAX_PENDING_QUEUE_SIZE,
            "messages beyond the live-task ceiling must stay queued, not spawned"
        );

        // Point the client at nothing further; abandon the storming tasks by
        // dropping the dispatcher (test process ends). We do not wait_for
        // completion here because the 30s Retry-After would stall the test;
        // the invariant under test (bounded live tasks) is already proven.
    }
}
