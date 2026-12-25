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

use super::DeliveryHealth;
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
pub(super) const MAX_LIVE_SEND_TASKS: usize = MAX_CONCURRENT_PUSHES * 2;

/// Maximum number of pending notifications in each provider's queue.
///
/// This bounds the memory that waiting pushes use. What does not fit is
/// rejected.
pub(super) const MAX_PENDING_QUEUE_SIZE: usize = 10_000;

/// One provider's part of the dispatcher.
///
/// Dropping it ends its queue loop once the queue is empty.
pub(super) struct Lane {
    pub(super) state: Arc<LaneState>,
    pub(super) sender: mpsc::Sender<Zeroizing<String>>,
    encode_token: fn(&[u8]) -> Option<Zeroizing<String>>,
    /// Whether a warning about the full queue was logged since the queue was
    /// last empty. Anyone can fill it, and would decide how much is logged.
    warned_full: AtomicBool,
}

/// What a lane shares with its queue loop and its send tasks.
pub(super) struct LaneState {
    platform: Platform,
    pub(super) health: DeliveryHealth,
    /// Limits the requests in progress.
    pub(super) semaphore: Arc<Semaphore>,
    /// Limits the send tasks, each of which holds a permit until it ends.
    pub(super) live_task_semaphore: Arc<Semaphore>,
    metrics: Metrics,
}

impl Lane {
    /// Start sending what is queued for `provider`.
    ///
    /// The queue loop and the send tasks run on `tasks`. When `shutdown` is
    /// cancelled the queue closes. What it holds is still sent, but a push that
    /// waits before its next try gives up.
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

    pub(super) fn platform(&self) -> Platform {
        self.state.platform
    }

    /// See [`DeliveryHealth::is_delivering`].
    pub(super) fn is_delivering(&self) -> bool {
        self.state.health.is_delivering()
    }

    /// See [`Provider::encode_token`].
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
        let mut permit =
            BackoffPermit::new(lane.semaphore.clone(), permit).with_shutdown(shutdown.clone());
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
    pub(super) fn record(&self, result: Result<PushSendOutcome>) {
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
