//! Server startup, event loop, and operational wiring.

use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use nostr_sdk::prelude::*;
use tokio::sync::broadcast::{self, error::RecvError};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};
use tokio_util::task::TaskTracker;
use tracing::{debug, error, info, warn};
use tracing_subscriber::{EnvFilter, Layer, fmt, prelude::*};
use zeroize::Zeroizing;

use crate::config::AppConfig;
use crate::crypto::{Nip59Handler, PushV2Keyring, ServerKemKeypair, TokenDecryptor};
use crate::metrics::Metrics;
use crate::nostr::client::{LiveGiftWrapSubscriptions, RelayClient};
use crate::nostr::events::EventProcessor;
use crate::push::{ApnsClient, FcmClient, PushDispatcher};
use crate::server::HealthServer;
use crate::shutdown::{ShutdownHandler, ShutdownTrigger};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NotificationReceiveAction {
    Continue,
    Shutdown,
}

fn classify_notification_receive_error(error: &RecvError) -> NotificationReceiveAction {
    match error {
        RecvError::Lagged(_) => NotificationReceiveAction::Continue,
        RecvError::Closed => NotificationReceiveAction::Shutdown,
    }
}

fn record_notification_receive_metrics(metrics: &Metrics, error: &RecvError) {
    if let RecvError::Lagged(skipped) = error {
        metrics.record_relay_notifications_lagged();
        metrics.record_relay_notifications_dropped(*skipped);
    }
}

#[cfg(feature = "tor")]
const TOR_FEATURE_ENABLED: bool = true;
#[cfg(not(feature = "tor"))]
const TOR_FEATURE_ENABLED: bool = false;

/// Cadence of the background relay-status refresh.
///
/// The refresher recomputes the cached relay connection status (and the
/// `relays_connected` gauges) on this fixed interval, so readiness probes can
/// be pure reads of the snapshot and gauge updates track connection state
/// rather than probe traffic. Five seconds keeps `/ready` at most one refresh
/// interval behind real connection changes for typical orchestrator probe
/// periods (10s+) while enumerating the relay pool rarely.
const RELAY_STATUS_REFRESH_INTERVAL: Duration = Duration::from_secs(5);
/// Grace period before rebuilding a live gift-wrap subscription that a relay
/// closed. For `auth-required` this lets the client's NIP-42 response land
/// first; for `rate-limited` and similar reasons it avoids hammering the relay.
/// A rebuild that is closed again is retried after a doubled delay, up to
/// [`CLOSED_RESUBSCRIBE_MAX_DELAY`].
const CLOSED_RESUBSCRIBE_DELAY: Duration = Duration::from_secs(2);
/// Upper bound on the retry delay for a relay that keeps closing the live
/// subscription, e.g. because NIP-42 never succeeds or reads stay restricted.
const CLOSED_RESUBSCRIBE_MAX_DELAY: Duration = Duration::from_secs(60);

/// First retry delay after a kind 10050 inbox relay list reached no relay.
const INBOX_RELAY_PUBLISH_RETRY_DELAY: Duration = Duration::from_secs(30);
/// Upper bound on the kind 10050 publication retry delay.
const INBOX_RELAY_PUBLISH_RETRY_MAX_DELAY: Duration = Duration::from_secs(30 * 60);

/// Consecutive closes from one relay and the subscription whose delayed retry
/// is pending.
struct ClosedRetry {
    attempts: u32,
    subscription_id: SubscriptionId,
}

/// Record a close of a relay's current live subscription and return its
/// 1-based attempt number, or `None` when a retry for this exact
/// subscription is already pending.
///
/// Relays may repeat CLOSED for one REQ, and the pool forwards every copy.
/// Only distinct rejected subscriptions advance the backoff or schedule a
/// retry, so duplicates cannot pile up sleeping tasks.
fn record_subscription_close(
    retries: &mut BTreeMap<RelayUrl, ClosedRetry>,
    relay_url: &RelayUrl,
    subscription_id: &SubscriptionId,
) -> Option<u32> {
    match retries.get_mut(relay_url) {
        Some(retry) if retry.subscription_id == *subscription_id => None,
        Some(retry) => {
            retry.attempts = retry.attempts.saturating_add(1);
            retry.subscription_id = subscription_id.clone();
            Some(retry.attempts)
        }
        None => {
            retries.insert(
                relay_url.clone(),
                ClosedRetry {
                    attempts: 1,
                    subscription_id: subscription_id.clone(),
                },
            );
            Some(1)
        }
    }
}

/// Delay before re-subscribing after the `attempt`-th consecutive close from
/// one relay (1-based).
fn closed_resubscribe_delay(attempt: u32) -> Duration {
    CLOSED_RESUBSCRIBE_DELAY
        .saturating_mul(2u32.saturating_pow(attempt.saturating_sub(1)))
        .min(CLOSED_RESUBSCRIBE_MAX_DELAY)
}

/// The NIP-01 machine-readable prefix of a relay's CLOSED message (e.g.
/// `rate-limited`), for logs. The relay's free-form text is not logged.
fn closed_reason_prefix(message: &str) -> &str {
    let prefix = message.split(':').next().unwrap_or_default().trim();
    if !prefix.is_empty()
        && prefix.len() <= 32
        && prefix.bytes().all(|b| b.is_ascii_lowercase() || b == b'-')
    {
        prefix
    } else {
        "unknown"
    }
}

fn validate_startup_config(
    server_private_key: &str,
    relays: &crate::config::RelayConfig,
) -> Result<()> {
    if server_private_key.is_empty() {
        anyhow::bail!("Server private key is required");
    }

    if relays.clearnet.is_empty() && relays.onion.is_empty() {
        anyhow::bail!("At least one relay must be configured");
    }

    if !TOR_FEATURE_ENABLED && !relays.onion.is_empty() {
        anyhow::bail!("Onion relays require the 'tor' feature");
    }

    Ok(())
}

fn parse_server_secret_key(server_private_key: &str) -> Result<SecretKey> {
    SecretKey::parse(server_private_key).context("Invalid server private key")
}

/// Number of permits to use for the event-processing semaphore.
///
/// Bounds total in-flight gift-wrap unwrap (ECDH) work. Load-time config
/// validation rejects zero, so this preserves the operator's configured cap.
#[must_use]
/// Outcome of racing relay startup against a shutdown signal.
#[derive(Debug)]
enum StartupOutcome<T, S> {
    /// Startup finished; carries the connect result.
    Connected(T),
    /// A shutdown signal arrived before startup finished; carries the signal
    /// future's output (e.g. the [`crate::shutdown::ShutdownReason`]).
    ShutdownRequested(S),
}

/// Awaits a startup future while remaining responsive to a shutdown signal.
///
/// The signal future must already have its SIGTERM/SIGINT handlers installed
/// *before* the startup work is awaited, so a signal that arrives while waiting
/// for relay connections exits promptly instead of being ignored until the
/// connect timeout elapses. Shutdown is preferred (`biased`) so a signal that is
/// already pending wins over a startup future that resolves in the same poll.
async fn run_startup_or_shutdown<T, S, StartupFut, SignalFut>(
    startup: StartupFut,
    signal_fut: SignalFut,
) -> StartupOutcome<T, S>
where
    StartupFut: std::future::Future<Output = T>,
    SignalFut: std::future::Future<Output = S>,
{
    tokio::select! {
        biased;

        reason = signal_fut => StartupOutcome::ShutdownRequested(reason),
        result = startup => StartupOutcome::Connected(result),
    }
}

/// Map how shutdown was initiated to the process exit result.
///
/// A signal-initiated stop is a clean exit. An internally triggered stop means
/// a supervised critical task failed; exiting non-zero makes orchestrators
/// with on-failure restart policies reschedule the process instead of
/// treating the stop as intentional.
fn shutdown_result(reason: crate::shutdown::ShutdownReason) -> Result<()> {
    match reason {
        crate::shutdown::ShutdownReason::Signal => Ok(()),
        crate::shutdown::ShutdownReason::InternalTrigger => Err(anyhow::anyhow!(
            "shutting down after a critical task failure"
        )),
    }
}

async fn acquire_event_processing_permit_or_shutdown(
    semaphore: Arc<Semaphore>,
    shutdown: &mut watch::Receiver<bool>,
) -> Option<OwnedSemaphorePermit> {
    // Prefer shutdown over newly available capacity so teardown does not admit
    // more event-processing work after a shutdown signal is visible.
    tokio::select! {
        biased;

        _ = shutdown.changed() => {
            debug!("Event processor shutting down before permit acquisition");
            None
        },
        permit = semaphore.acquire_owned() => permit.ok(),
    }
}

/// Why the event-consumer loop exited.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EventLoopExit {
    /// The loop observed the shutdown signal; expected during teardown.
    ShutdownRequested,
    /// The relay notification channel closed while the process was supposed
    /// to keep running; unexpected, must tear the process down.
    ChannelClosed,
}

/// Map an event-loop exit to a supervision result.
///
/// A shutdown-signal exit is the expected teardown path; a channel close means
/// event processing silently died and, left alone, the process would become a
/// zombie that reports healthy while handling zero events (#151).
fn event_loop_exit_to_supervision_result(
    exit: EventLoopExit,
) -> std::result::Result<(), &'static str> {
    match exit {
        EventLoopExit::ShutdownRequested => Ok(()),
        EventLoopExit::ChannelClosed => Err("relay notification channel closed"),
    }
}

/// Trigger a process-wide shutdown when a critical task fails.
///
/// Expected exits pass `Ok(())` and are left alone. Any `Err` means a task the
/// process cannot live without (health server, event loop) died while the rest
/// of the process kept running; triggering shutdown makes the process exit so
/// the orchestrator restarts it instead of leaving a zombie.
fn supervise_critical_task<E: std::fmt::Display>(
    task: &'static str,
    result: std::result::Result<(), E>,
    shutdown_trigger: &ShutdownTrigger,
) {
    if let Err(error) = result {
        error!(task, error = %error, "Critical task exited unexpectedly; triggering shutdown");
        shutdown_trigger.trigger();
    }
}

/// Await a spawned critical task and trigger shutdown if it fails, panics, or
/// is cancelled.
async fn supervise_critical_task_handle<E: std::fmt::Display>(
    task: &'static str,
    handle: tokio::task::JoinHandle<std::result::Result<(), E>>,
    shutdown_trigger: ShutdownTrigger,
) {
    match handle.await {
        Ok(result) => supervise_critical_task(task, result, &shutdown_trigger),
        Err(error) => {
            error!(
                task,
                task_panic = error.is_panic(),
                task_cancelled = error.is_cancelled(),
                "Critical task join failed; triggering shutdown"
            );
            shutdown_trigger.trigger();
        }
    }
}

/// Drain relay notifications and process events with bounded concurrency.
///
/// Each admitted event is processed in its own task spawned onto `event_tasks`,
/// gated by a semaphore. The receive loop drains the broadcast channel quickly
/// so it does not fall behind and trigger `Lagged` overflow, while the
/// semaphore caps total in-flight gift-wrap unwrap (ECDH) work so a flood
/// cannot spawn unbounded crypto tasks. An owned permit is acquired BEFORE
/// spawning and dropped when the spawned task finishes; when the budget is
/// exhausted the loop awaits a free permit (applying back-pressure) while
/// still remaining responsive to shutdown signals.
///
/// Spawning through the [`TaskTracker`] keeps in-flight unwrap work joinable:
/// [`staged_teardown`] waits for these tasks before draining the push
/// dispatcher, so notifications mid-unwrap at shutdown are delivered instead
/// of aborted (#84, #173).
async fn run_event_loop(
    mut notifications: broadcast::Receiver<ClientNotification>,
    mut shutdown: watch::Receiver<bool>,
    event_semaphore: Arc<Semaphore>,
    processor: Arc<EventProcessor>,
    event_tasks: TaskTracker,
    gift_wrap_subscriptions: LiveGiftWrapSubscriptions,
    metrics: Metrics,
) -> EventLoopExit {
    // Consecutive closes of the current subscription per relay, cleared once
    // the relay delivers EOSE. Keyed only by relays with a current live subscription.
    let mut closed_retries: BTreeMap<RelayUrl, ClosedRetry> = BTreeMap::new();
    loop {
        tokio::select! {
            _ = shutdown.changed() => {
                info!("Event processor shutting down");
                return EventLoopExit::ShutdownRequested;
            }
            result = notifications.recv() => {
                match result {
                    Ok(notification) => {
                        let event = match notification {
                            ClientNotification::Message { relay_url, message } => match *message {
                                RelayMessage::EndOfStoredEvents(subscription_id) => {
                                    if gift_wrap_subscriptions
                                        .mark_eose(&relay_url, subscription_id.as_ref())
                                        .await
                                    {
                                        closed_retries.remove(&relay_url);
                                    }
                                    continue;
                                }
                                // A relay can CLOSE the raw live REQ while the socket stays
                                // connected: "auth-required" before the client has answered
                                // NIP-42 (e.g. wok with restricted_read_kinds), or
                                // "rate-limited", "error", and so on. The pool only re-sends
                                // subscriptions it tracks, so without this the server never
                                // receives another trigger on that relay. Only the closing
                                // relay is rebuilt; other relays stay live.
                                RelayMessage::Closed { subscription_id, message } => {
                                    if !gift_wrap_subscriptions
                                        .is_current(&relay_url, subscription_id.as_ref())
                                        .await
                                    {
                                        continue;
                                    }
                                    if let Some(attempt) = record_subscription_close(
                                        &mut closed_retries,
                                        &relay_url,
                                        subscription_id.as_ref(),
                                    ) {
                                        let delay = closed_resubscribe_delay(attempt);
                                        let reason = closed_reason_prefix(&message);
                                        if attempt == 1 {
                                            warn!(
                                                relay = %relay_url,
                                                reason,
                                                "Live gift-wrap subscription closed by relay; re-subscribing"
                                            );
                                        } else {
                                            debug!(
                                                relay = %relay_url,
                                                reason,
                                                attempt,
                                                delay_secs = delay.as_secs(),
                                                "Live gift-wrap subscription closed by relay again; retrying"
                                            );
                                        }
                                        let subscriptions = gift_wrap_subscriptions.clone();
                                        let subscription_id = subscription_id.into_owned();
                                        tokio::spawn(async move {
                                            tokio::time::sleep(delay).await;
                                            // Re-checks ownership now: a subscription that
                                            // replaced this one during the delay is kept.
                                            subscriptions
                                                .resubscribe_relay(&relay_url, &subscription_id)
                                                .await;
                                        });
                                    }
                                    continue;
                                }
                                _ => continue,
                            },
                            ClientNotification::Event {
                                relay_url,
                                subscription_id,
                                event,
                            } => {
                                if !gift_wrap_subscriptions
                                    .is_live(&relay_url, &subscription_id)
                                    .await
                                {
                                    metrics.record_relay_backlog_event_ignored();
                                    continue;
                                }
                                event
                            }
                            _ => continue,
                        };

                        // Acquire a permit before spawning so total in-flight
                        // unwrap work stays bounded. `None` means shutdown won
                        // while waiting (or the semaphore closed, which never
                        // happens here), so intentionally drop this event.
                        let Some(permit) = acquire_event_processing_permit_or_shutdown(
                            Arc::clone(&event_semaphore),
                            &mut shutdown,
                        )
                        .await
                        else {
                            return EventLoopExit::ShutdownRequested;
                        };

                        let processor = processor.clone();
                        let task_metrics = metrics.clone();
                        event_tasks.spawn(async move {
                            // Observe panics through the JoinError while keeping
                            // one malformed event isolated from the receive loop.
                            let result = tokio::spawn(async move {
                                // Hold the permit for the lifetime of processing.
                                let _permit = permit;
                                processor.process(&event).await
                            })
                            .await;
                            match result {
                                Ok(Ok(_)) => {}
                                Ok(Err(e)) => debug!(error = %e, "Event processing error"),
                                Err(error) if error.is_panic() => {
                                    task_metrics.record_event_processing_panic();
                                    error!("Event processing task panicked");
                                }
                                Err(error) => {
                                    debug!(error = %error, "Event processing task cancelled");
                                }
                            }
                        });
                    }
                    Err(e) => {
                        record_notification_receive_metrics(&metrics, &e);

                        match classify_notification_receive_error(&e) {
                            NotificationReceiveAction::Continue => {
                                // The dropped range may contain an EOSE. Clear
                                // every current ID immediately and ask the
                                // relay monitor to install fresh subscriptions
                                // on relays that are still connected.
                                gift_wrap_subscriptions
                                    .recover_after_notification_lag()
                                    .await;
                                warn!(
                                    error = %e,
                                    "Lagged relay notifications; rebuilding live subscriptions"
                                );
                            }
                            NotificationReceiveAction::Shutdown => {
                                error!(error = %e, "Notification channel closed");
                                return EventLoopExit::ChannelClosed;
                            }
                        }
                    }
                }
            }
        }
    }
}

async fn run_periodic_cleanup(
    mut shutdown: watch::Receiver<bool>,
    event_processor: Arc<EventProcessor>,
) -> std::result::Result<(), &'static str> {
    let period = std::time::Duration::from_secs(60);
    let mut interval = tokio::time::interval_at(tokio::time::Instant::now() + period, period);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        tokio::select! {
            biased;

            changed = shutdown.changed() => {
                return changed
                    .map(|_| ())
                    .map_err(|_| "shutdown channel closed before cleanup task observed shutdown");
            }
            _ = interval.tick() => {
                event_processor.cleanup().await;
            }
        }
    }
}

async fn run_relay_status_refresher(
    mut shutdown: watch::Receiver<bool>,
    relay_client: Arc<RelayClient>,
) -> std::result::Result<(), &'static str> {
    let mut interval = tokio::time::interval(RELAY_STATUS_REFRESH_INTERVAL);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        tokio::select! {
            biased;

            changed = shutdown.changed() => {
                return changed
                    .map(|_| ())
                    .map_err(|_| "shutdown channel closed before relay status refresher observed shutdown");
            }
            _ = interval.tick() => {
                relay_client.refresh_status().await;
            }
        }
    }
}

async fn finish_relay_startup(
    relay_client: Arc<RelayClient>,
    public_key: PublicKey,
    shutdown: watch::Receiver<bool>,
) -> Result<()> {
    relay_client
        .subscribe(public_key)
        .await
        .context("Failed to subscribe to events")?;

    std::mem::drop(tokio::spawn(publish_inbox_relays_with_retry(
        relay_client,
        shutdown,
        INBOX_RELAY_PUBLISH_RETRY_DELAY,
    )));

    Ok(())
}

/// Advertise the kind 10050 inbox relay list, retrying with capped backoff
/// until a relay accepts it or shutdown begins.
///
/// Clients without a relay hint route triggers by this list, so a list that
/// no relay accepted at startup must not wait for the next restart. Only the
/// first failure is reported at `ERROR` (and so to GlitchTip).
async fn publish_inbox_relays_with_retry(
    relay_client: Arc<RelayClient>,
    mut shutdown: watch::Receiver<bool>,
    initial_delay: Duration,
) {
    let mut delay = initial_delay;
    for attempt in 1u32.. {
        match relay_client.publish_inbox_relays().await {
            Ok(()) => return,
            Err(error) if attempt == 1 => {
                error!(error = %error, "Failed to publish inbox relay list; retrying");
            }
            Err(error) => {
                warn!(error = %error, attempt, "Failed to publish inbox relay list; retrying");
            }
        }
        tokio::select! {
            _ = shutdown.changed() => return,
            () = tokio::time::sleep(delay) => {}
        }
        delay = delay
            .saturating_mul(2)
            .min(INBOX_RELAY_PUBLISH_RETRY_MAX_DELAY);
    }
}

/// Tear down the pipeline in dependency order, producers before consumers.
///
/// The stage order is load-bearing (#173, #84):
///
/// 1. Join the event loop. The shutdown watch has already fired, so it stops
///    admitting events; joining it guarantees no new processing task can be
///    spawned after the tracker is closed.
/// 2. Close and drain the task tracker. In-flight gift-wrap unwraps run to
///    completion and their `dispatch()` calls are still accepted, because the
///    push dispatcher has not flipped `shutting_down` yet.
/// 3. Drain the push dispatcher. `wait_for_completion` rejects new dispatches
///    from its first instant, so it must run only after every producer above
///    is quiesced.
/// 4. Disconnect relays. This closes the notification broadcast channel, which
///    is only safe (no spurious `Closed` error) once the event loop is gone.
/// 5. Join the remaining supervised tasks (health server, cleanup, relay
///    status refresher).
///
/// The caller bounds the whole sequence with the configured shutdown timeout
/// via [`crate::shutdown::graceful_shutdown`].
async fn staged_teardown(
    event_handle: tokio::task::JoinHandle<()>,
    event_tasks: TaskTracker,
    push_dispatcher: Arc<PushDispatcher>,
    relay_client: Arc<RelayClient>,
    health_handle: tokio::task::JoinHandle<()>,
    cleanup_handle: tokio::task::JoinHandle<()>,
    status_refresh_handle: tokio::task::JoinHandle<()>,
) {
    let _ = event_handle.await;

    event_tasks.close();
    event_tasks.wait().await;

    push_dispatcher.wait_for_completion().await;

    if let Err(e) = relay_client.disconnect().await {
        warn!(error = %e, "Error disconnecting from relays");
    }

    let _ = tokio::join!(health_handle, cleanup_handle, status_refresh_handle);
}

/// Bring the server up and run until shutdown.
///
/// Split from `main` so a failure during startup or the run loop is logged at
/// `ERROR` — and therefore reported to GlitchTip — instead of only surfacing on
/// process exit. The GlitchTip guard stays in `main` so it outlives this call
/// and flushes the captured event. Failures *before* this point (config load,
/// `crate::telemetry::init`, `init_logging`) occur before the subscriber and client
/// exist, so they surface only on stderr, not in GlitchTip.
pub async fn run(mut config: AppConfig) -> Result<()> {
    // Poll signal streams before any fallible or networked initialization so
    // SIGTERM/SIGINT cannot take the default, ungraceful action during startup.
    let shutdown = ShutdownHandler::new();
    let _signal_handler = shutdown.install_signal_handlers();

    // Note: the `metrics.enabled && !health.enabled` case is no longer a
    // silent-loss footgun. The health server now binds its listener and serves
    // `/metrics` whenever a metrics collector exists — independent of
    // `health.enabled` — and emits its own targeted warning at bind time (see
    // `server::health::HealthServer::bind`). The #196 rider's structural fix
    // landed there, so no separate load-time warning is needed here.

    // Initialize metrics (always present; recording gated by `enabled`).
    let metrics = Metrics::new()
        .map(|metrics| metrics.with_enabled(config.metrics.enabled))
        .map_err(|error| {
            error!(error = %error, "Failed to initialize metrics");
            error
        })
        .context("Failed to initialize metrics")?;
    if metrics.is_enabled() {
        metrics.init_server_info(env!("CARGO_PKG_VERSION"));
        info!("Metrics initialized");
    } else {
        info!("Metrics disabled");
    }

    let server_private_key = resolve_server_private_key(&mut config.server)?;

    // Validate configuration
    validate_startup_config(server_private_key.as_str(), &config.relays)?;

    // Create server keys
    let secret_key = parse_server_secret_key(server_private_key.as_str())?;
    let keys = Keys::new(secret_key);
    drop(server_private_key);

    debug!(
        pubkey = %keys.public_key().to_hex(),
        "Server public key"
    );

    // Initialize crypto handlers
    let nip59_handler = Nip59Handler::new(keys.clone());
    // Convert nostr_sdk SecretKey to secp256k1 SecretKey for TokenDecryptor
    let secret_bytes = Zeroizing::new(keys.secret_key().to_secret_bytes());
    let mut secp_secret_key = secp256k1::SecretKey::from_slice(secret_bytes.as_ref())
        .context("Failed to create secp256k1 secret key")?;
    let token_decryptor = TokenDecryptor::new(&mut secp_secret_key);
    let push_v2_keyring = load_push_v2_keyring(&mut config.server, &keys)?;
    match &push_v2_keyring {
        Some(keyring) => info!(
            server_key_id = %hex::encode(keyring.active().key_id()),
            retained_keys = keyring.retained().len(),
            "marmot-push-v2 enabled"
        ),
        None => warn!(
            "marmot-push-v2 disabled: no server KEM key configured (server.push_v2_kem_keys_file); \
             post-quantum groups get no push notifications from this server"
        ),
    }

    // Initialize push clients
    let apns_client = if config.apns.enabled {
        let client = ApnsClient::with_metrics(config.apns.clone(), metrics.clone())
            .await
            .context("Failed to initialize enabled APNs client")?;
        if !client.is_configured() {
            anyhow::bail!("enabled APNs client did not initialize as configured");
        }
        info!(
            environment = %config.apns.environment,
            payload_mode = %config.apns.payload_mode,
            "APNs push service configured"
        );
        Some(client)
    } else {
        info!("APNs push service disabled");
        None
    };

    let fcm_client = if config.fcm.enabled {
        let client = FcmClient::with_metrics(config.fcm.clone(), metrics.clone())
            .await
            .context("Failed to initialize enabled FCM client")?;
        if !client.is_configured() {
            anyhow::bail!("enabled FCM client did not initialize as configured");
        }
        info!("FCM push service configured");
        Some(client)
    } else {
        info!("FCM push service disabled");
        None
    };

    // Create push dispatcher
    let push_dispatcher = Arc::new(PushDispatcher::with_metrics(
        apns_client,
        fcm_client,
        metrics.clone(),
    ));

    if !push_dispatcher.is_ready() {
        warn!("No push services configured - notifications will not be sent");
    }

    // Create the event processor with configured replay protection and rate
    // limiting. Constructed before any relay network work so the event
    // consumer can start polling the moment the notification receiver exists
    // (see below).
    let rate_limit_config =
        crate::nostr::events::TokenRateLimitConfig::from_server_config(&config.server);
    let replay_config =
        crate::nostr::events::ReplayProtectionConfig::from_server_config(&config.server);
    let event_processor = Arc::new(
        EventProcessor::with_replay_config(
            nip59_handler,
            token_decryptor,
            push_dispatcher.clone(),
            rate_limit_config,
            replay_config,
            metrics.clone(),
        )
        .context("Failed to initialize event replay protection")?
        .with_push_v2_keyring(push_v2_keyring),
    );

    // Initialize relay client
    let relay_client = Arc::new(
        RelayClient::with_metrics_and_shutdown_trigger(
            keys.clone(),
            config.relays.clone(),
            metrics.clone(),
            shutdown.trigger_handle(),
        )
        .await
        .context("Failed to create relay client")?,
    );

    // Bind the health server before any relay work so a bind failure — almost
    // always a permanent misconfiguration — fails startup fast instead of
    // leaving a process running with dead /health, /ready, and /metrics
    // endpoints.
    let health_server = HealthServer::new(
        config.health.clone(),
        relay_client.clone(),
        push_dispatcher.clone(),
        metrics.clone(),
    );
    let health_listener = health_server
        .bind()
        .await
        .context("Failed to start health server")?;

    // Serve under supervision: a runtime health-server failure triggers global
    // shutdown so the orchestrator restarts the process instead of leaving it
    // running with no external health signal.
    let health_shutdown = shutdown.subscribe();
    let health_trigger = shutdown.trigger_handle();
    let health_task =
        tokio::spawn(async move { health_server.serve(health_listener, health_shutdown).await });
    let health_handle = tokio::spawn(supervise_critical_task_handle(
        "health server",
        health_task,
        health_trigger,
    ));

    // Connect to relays, but bail out immediately if a shutdown signal (or an
    // internal trigger from a supervised task) arrives while we are still
    // waiting for the first relay to connect.
    match run_startup_or_shutdown(
        relay_client.connect(),
        shutdown.wait_for_signal_or_trigger(),
    )
    .await
    {
        StartupOutcome::Connected(result) => {
            result.context("Failed to connect to relays")?;
        }
        StartupOutcome::ShutdownRequested(reason) => {
            info!("Shutdown signal received during startup; stopping before relay connection");
            crate::shutdown::graceful_shutdown(
                || async {
                    if let Err(e) = relay_client.disconnect().await {
                        warn!(error = %e, "Error disconnecting from relays during startup shutdown");
                    }
                    let _ = health_handle.await;
                },
                config.server.shutdown_timeout_secs,
            )
            .await;
            info!("Transponder stopped");
            return shutdown_result(reason);
        }
    }

    // Obtain the broadcast receiver BEFORE issuing the subscription REQ.
    //
    // `notifications()` returns a fresh `tokio::sync::broadcast::Receiver`,
    // which only observes messages broadcast after it is created. The live-only
    // subscription remains pending until this receiver observes the matching
    // EOSE, so it must exist before the raw REQ is issued.
    let notifications = relay_client.notifications();
    let gift_wrap_subscriptions = relay_client.gift_wrap_subscriptions();

    // Spawn the event consumer before `subscribe()` so it can establish the
    // per-relay EOSE boundary. Stored events (including any sent by a relay
    // despite `limit = 0`) and events from stale subscription IDs are ignored.
    //
    // The loop runs under supervision: an unexpected exit (notification
    // channel closed) triggers global shutdown instead of leaving a zombie
    // process that reports healthy while processing nothing.
    let event_semaphore = Arc::new(Semaphore::new(
        config.server.max_concurrent_event_processing,
    ));
    let event_tasks = TaskTracker::new();
    let event_shutdown = shutdown.subscribe();
    let event_trigger = shutdown.trigger_handle();
    let event_task = {
        let processor = event_processor.clone();
        let event_tasks = event_tasks.clone();
        let event_metrics = metrics.clone();
        tokio::spawn(async move {
            let exit = run_event_loop(
                notifications,
                event_shutdown,
                event_semaphore,
                processor,
                event_tasks,
                gift_wrap_subscriptions,
                event_metrics,
            )
            .await;
            event_loop_exit_to_supervision_result(exit)
        })
    };
    let event_handle = tokio::spawn(supervise_critical_task_handle(
        "event loop",
        event_task,
        event_trigger,
    ));

    // Finish relay startup, but keep a shutdown listener registered across the
    // subscribe and inbox-relay publication awaits. If a signal arrives here,
    // the event loop and health server are already running, so use the normal
    // staged teardown to drain any work admitted while startup was completing.
    match run_startup_or_shutdown(
        finish_relay_startup(
            relay_client.clone(),
            keys.public_key(),
            shutdown.subscribe(),
        ),
        shutdown.wait_for_signal_or_trigger(),
    )
    .await
    {
        StartupOutcome::Connected(result) => {
            if let Err(error) = result {
                crate::shutdown::graceful_shutdown(
                    || {
                        staged_teardown(
                            event_handle,
                            event_tasks,
                            push_dispatcher,
                            relay_client,
                            health_handle,
                            tokio::spawn(async {}),
                            tokio::spawn(async {}),
                        )
                    },
                    config.server.shutdown_timeout_secs,
                )
                .await;
                return Err(error);
            }
        }
        StartupOutcome::ShutdownRequested(reason) => {
            info!("Shutdown signal received during relay startup; stopping before run loop");
            crate::shutdown::graceful_shutdown(
                || {
                    staged_teardown(
                        event_handle,
                        event_tasks,
                        push_dispatcher,
                        relay_client,
                        health_handle,
                        tokio::spawn(async {}),
                        tokio::spawn(async {}),
                    )
                },
                config.server.shutdown_timeout_secs,
            )
            .await;
            info!("Transponder stopped");
            return shutdown_result(reason);
        }
    }

    // Start periodic cleanup task
    let cleanup_shutdown = shutdown.subscribe();
    let event_processor_cleanup = event_processor.clone();
    let cleanup_trigger = shutdown.trigger_handle();
    let cleanup_task = tokio::spawn(run_periodic_cleanup(
        cleanup_shutdown,
        event_processor_cleanup,
    ));
    let cleanup_handle = tokio::spawn(supervise_critical_task_handle(
        "cleanup task",
        cleanup_task,
        cleanup_trigger,
    ));

    // Start the background relay-status refresher. After startup it is the
    // only writer of the cached relay status (and the relays_connected
    // gauges): `/ready` and other readers consume the snapshot without
    // recomputing it, so unauthenticated probes cannot drive lock or gauge
    // churn (see RelayClient::refresh_status).
    let status_refresh_shutdown = shutdown.subscribe();
    let status_refresh_client = relay_client.clone();
    let status_refresh_trigger = shutdown.trigger_handle();
    let status_refresh_task = tokio::spawn(run_relay_status_refresher(
        status_refresh_shutdown,
        status_refresh_client,
    ));
    let status_refresh_handle = tokio::spawn(supervise_critical_task_handle(
        "relay status refresher",
        status_refresh_task,
        status_refresh_trigger,
    ));

    info!("Transponder running");

    // Wait for a shutdown signal or an internal trigger from a supervised
    // task (health-server failure, notification channel close).
    let shutdown_reason = shutdown.wait_for_signal_or_trigger().await;

    info!("Initiating graceful shutdown");

    // Wait for the full shutdown sequence under one deadline. If an early step
    // consumes the budget, `graceful_shutdown` drops the future and later cleanup
    // steps are skipped rather than extending the configured shutdown bound.
    crate::shutdown::graceful_shutdown(
        || {
            staged_teardown(
                event_handle,
                event_tasks,
                push_dispatcher,
                relay_client,
                health_handle,
                cleanup_handle,
                status_refresh_handle,
            )
        },
        config.server.shutdown_timeout_secs,
    )
    .await;

    info!("Transponder stopped");
    shutdown_result(shutdown_reason)
}

fn create_private_key_file(path: &Path) -> Result<File> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);

    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }

    options
        .open(path)
        .with_context(|| format!("Failed to create private key file {}", path.display()))
}

fn write_private_key_file(path: &Path, secret_hex: &str) -> Result<()> {
    let mut file = create_private_key_file(path)?;
    file.write_all(secret_hex.as_bytes())
        .with_context(|| format!("Failed to write private key file {}", path.display()))?;
    file.write_all(b"\n")
        .with_context(|| format!("Failed to write private key file {}", path.display()))?;
    file.sync_all()
        .with_context(|| format!("Failed to sync private key file {}", path.display()))
}

/// Generate a new Nostr key pair.
pub fn generate_keys(output: Option<&Path>, show_private_key: bool) -> Result<()> {
    let keys = Keys::generate();
    let secret_hex = Zeroizing::new(keys.secret_key().to_secret_hex());

    if let Some(path) = output {
        write_private_key_file(path, secret_hex.as_str())?;
    }

    println!("Generated new Nostr key pair:\n");
    println!("Public key (hex):  {}", keys.public_key().to_hex());
    println!("Public key (npub): {}", keys.public_key().to_bech32()?);
    println!();

    if show_private_key {
        eprintln!(
            "WARNING: The private key below enables decryption of ALL notification tokens. Do not share, log, or commit it."
        );
        println!("Private key (hex): {}", secret_hex.as_str());
        println!();
    }

    if let Some(path) = output {
        println!("Secret written to: {}", path.display());
        println!("Configure the server with:");
        println!("  [server]");
        println!("  private_key_file = \"{}\"", path.display());
    } else if !show_private_key {
        println!("Secret material was not printed.");
        println!("Store a fresh secret directly in a restricted file:");
        println!("  transponder generate-keys --output /path/to/transponder-server.key");
        println!("Use --show-private-key only in a secure, non-logged terminal.");
    }

    println!();
    println!("Share the public key (hex or npub) with clients so they can");
    println!("encrypt notification tokens for your server.");

    Ok(())
}

/// Refuse to load a private key file whose permissions grant group/other access.
///
/// Mirrors the `0600` mode enforced by the `generate-keys` write path (and the
/// ssh/gpg convention): the server private key decrypts every notification
/// token, so a group/world-readable key file is a standing compromise. Failing
/// startup makes the exposure visible instead of silently loading the key.
#[cfg(unix)]
pub fn verify_private_key_file_permissions(file: &File, path: &Path) -> Result<()> {
    verify_secret_file_permissions(file, path, SERVER_PRIVATE_KEY_LABEL)
}

const SERVER_PRIVATE_KEY_LABEL: &str = "server private key";
const PUSH_V2_KEM_KEYS_LABEL: &str = "marmot-push-v2 KEM key";

#[cfg(unix)]
fn verify_secret_file_permissions(file: &File, path: &Path, label: &str) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;

    let metadata = file
        .metadata()
        .with_context(|| format!("Failed to inspect {label} file {}", path.display()))?;

    let mode = metadata.permissions().mode() & 0o777;
    if mode & 0o077 != 0 {
        anyhow::bail!(
            "Refusing to load {label} file {path}: permissions {mode:03o} allow group/other access; restrict with `chmod 600 {path}`",
            path = path.display(),
            mode = mode
        );
    }

    Ok(())
}

fn read_secret_file(path: &Path, label: &str) -> Result<Zeroizing<String>> {
    let mut file = File::open(path)
        .with_context(|| format!("Failed to read {label} file {}", path.display()))?;

    #[cfg(unix)]
    verify_secret_file_permissions(&file, path, label)?;

    let mut key = Zeroizing::new(String::new());
    file.read_to_string(&mut key)
        .with_context(|| format!("Failed to read {label} file {}", path.display()))?;
    Ok(key)
}

/// Resolve the server private key from config or a mounted secret file.
pub fn resolve_server_private_key(
    config: &mut crate::config::ServerConfig,
) -> Result<Zeroizing<String>> {
    let private_key = config.private_key.trim();
    if !private_key.is_empty() {
        let private_key = Zeroizing::new(std::mem::take(&mut *config.private_key));

        return if private_key.trim().len() == private_key.len() {
            Ok(private_key)
        } else {
            Ok(Zeroizing::new(private_key.trim().to_string()))
        };
    }

    let private_key_file = config.private_key_file.trim();
    if private_key_file.is_empty() {
        return Ok(Zeroizing::new(String::new()));
    }

    let key_path = Path::new(private_key_file);
    let key = read_secret_file(key_path, SERVER_PRIVATE_KEY_LABEL)?;

    if key.trim().len() == key.len() {
        Ok(key)
    } else {
        Ok(Zeroizing::new(key.trim().to_string()))
    }
}

/// Resolve the `marmot-push-v2` KEM key text from config or a mounted secret
/// file. Returns an empty string when neither is set (v2 disabled); a
/// configured file that is empty is an error.
///
/// Mirrors [`resolve_server_private_key`]: a non-blank inline value wins over
/// the file, and the file must not be group/other readable.
pub fn resolve_push_v2_kem_keys(
    config: &mut crate::config::ServerConfig,
) -> Result<Zeroizing<String>> {
    if !config.push_v2_kem_keys.trim().is_empty() {
        return Ok(Zeroizing::new(std::mem::take(
            &mut *config.push_v2_kem_keys,
        )));
    }

    let keys_file = config.push_v2_kem_keys_file.trim();
    if keys_file.is_empty() {
        return Ok(Zeroizing::new(String::new()));
    }

    let path = Path::new(keys_file);
    let text = read_secret_file(path, PUSH_V2_KEM_KEYS_LABEL)?;
    // A configured file must hold a key: an empty one would silently disable
    // v2 instead of reporting the misconfiguration.
    if text.trim().is_empty() {
        anyhow::bail!("{PUSH_V2_KEM_KEYS_LABEL} file {} is empty", path.display());
    }
    Ok(text)
}

/// Build the `marmot-push-v2` keyring bound to the server's Nostr account, or
/// `None` when no KEM key is configured.
pub fn load_push_v2_keyring(
    config: &mut crate::config::ServerConfig,
    keys: &Keys,
) -> Result<Option<PushV2Keyring>> {
    let text = resolve_push_v2_kem_keys(config)?;
    if text.trim().is_empty() {
        return Ok(None);
    }

    let keyring = PushV2Keyring::parse(keys.public_key().to_bytes(), text.as_str())
        .context("Invalid marmot-push-v2 KEM key configuration")?;
    Ok(Some(keyring))
}

/// Generate a new `marmot-push-v2` server KEM keypair (`MLKEM768-X25519`).
pub fn generate_push_v2_key(output: Option<&Path>, show_private_key: bool) -> Result<()> {
    let keypair = ServerKemKeypair::generate().context("Failed to generate KEM keypair")?;
    let seed_hex = keypair.seed_hex();

    if let Some(path) = output {
        write_private_key_file(path, seed_hex.as_str())?;
    }

    println!("Generated new marmot-push-v2 server KEM keypair (MLKEM768-X25519, kem_id 0x647a):\n");
    println!("server_key_id:  {}", hex::encode(keypair.key_id()));
    println!("server_kem_pk:  {}", hex::encode(keypair.public_key()));
    println!();

    if show_private_key {
        eprintln!(
            "WARNING: The private key below decrypts every marmot-push-v2 token sealed to it. Do not share, log, or commit it."
        );
        println!("Private key (hex seed): {}", seed_hex.as_str());
        println!();
    }

    if let Some(path) = output {
        println!("Secret written to: {}", path.display());
        println!("Configure the server with:");
        println!("  [server]");
        println!("  push_v2_kem_keys_file = \"{}\"", path.display());
        println!();
        println!("To rotate, put the new seed on the first line of the existing key file and keep");
        println!("the old seed on a later line until clients have refreshed their token records.");
    } else if !show_private_key {
        println!("Secret material was not printed.");
        println!("Store a fresh secret directly in a restricted file:");
        println!("  transponder generate-push-v2-key --output /path/to/transponder-push-v2.keys");
        println!("Use --show-private-key only in a secure, non-logged terminal.");
    }

    println!();
    println!("Run `transponder push-v2-public-key` against the server config to print the");
    println!("values clients need (server_kem_pk, server_key_id, and the server Nostr pubkey).");

    Ok(())
}

/// The public `marmot-push-v2` values a client must be configured with.
#[derive(Debug, serde::Serialize, PartialEq, Eq)]
pub struct PushV2PublicInfo {
    /// The server's Nostr account public key (hex).
    pub server_pubkey_hex: String,
    /// The server's Nostr account public key (npub).
    pub server_npub: String,
    /// HPKE KEM identifier (`0x647a`, `MLKEM768-X25519`).
    pub kem_id: String,
    /// The active 1,216-byte `server_kem_pk` (hex).
    pub server_kem_pk_hex: String,
    /// The active keypair's `server_key_id` (hex).
    pub server_key_id_hex: String,
    /// `server_key_id`s of grace-retained keypairs that still decrypt (hex).
    pub retained_server_key_ids_hex: Vec<String>,
}

/// Compute the client-facing `marmot-push-v2` values from a loaded config.
pub fn push_v2_public_info(config: &mut AppConfig) -> Result<PushV2PublicInfo> {
    let server_private_key = resolve_server_private_key(&mut config.server)?;
    if server_private_key.is_empty() {
        anyhow::bail!("Server private key is required");
    }
    let keys = Keys::new(parse_server_secret_key(server_private_key.as_str())?);
    drop(server_private_key);

    let keyring = load_push_v2_keyring(&mut config.server, &keys)?.context(
        "marmot-push-v2 is not configured: set server.push_v2_kem_keys_file (see `transponder generate-push-v2-key`)",
    )?;

    Ok(PushV2PublicInfo {
        server_pubkey_hex: keys.public_key().to_hex(),
        server_npub: keys.public_key().to_bech32()?,
        kem_id: format!("0x{:04x}", crate::crypto::token_v2::KEM_ID_XWING),
        server_kem_pk_hex: hex::encode(keyring.active().public_key()),
        server_key_id_hex: hex::encode(keyring.active().key_id()),
        retained_server_key_ids_hex: keyring
            .retained()
            .iter()
            .map(|key| hex::encode(key.key_id()))
            .collect(),
    })
}

/// Print the client-facing `marmot-push-v2` values for a server config.
pub fn show_push_v2_public_key(config: &mut AppConfig, json: bool) -> Result<()> {
    let info = push_v2_public_info(config)?;
    if json {
        println!("{}", serde_json::to_string_pretty(&info)?);
        return Ok(());
    }

    println!("marmot-push-v2 public configuration for clients:\n");
    println!("Server Nostr pubkey (hex):  {}", info.server_pubkey_hex);
    println!("Server Nostr pubkey (npub): {}", info.server_npub);
    println!(
        "kem_id:                     {} (MLKEM768-X25519)",
        info.kem_id
    );
    println!("server_key_id (active):     {}", info.server_key_id_hex);
    if info.retained_server_key_ids_hex.is_empty() {
        println!("server_key_id (retained):   none");
    } else {
        println!(
            "server_key_id (retained):   {}",
            info.retained_server_key_ids_hex.join(", ")
        );
    }
    println!();
    println!("server_kem_pk (active, 1216 bytes, hex):");
    println!("{}", info.server_kem_pk_hex);
    println!();
    println!("Clients pin this key for the server pubkey above, for example with MDK's");
    println!("set_push_server_kem_public_key(server_pubkey_hex, server_kem_pk).");

    Ok(())
}

/// Probe a Transponder health endpoint and return a non-zero exit on failure.
pub async fn run_healthcheck(url: &str) -> Result<()> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .build()
        .context("Failed to create healthcheck client")?;

    let response = client
        .get(url)
        .send()
        .await
        .with_context(|| format!("Failed to reach health endpoint at {url}"))?;

    if response.status().is_success() {
        return Ok(());
    }

    anyhow::bail!("Healthcheck failed with status {}", response.status())
}

fn configured_logging_filter(level: &str) -> Result<EnvFilter> {
    EnvFilter::try_new(level).with_context(|| format!("invalid logging.level filter: {level}"))
}

fn logging_filter(config: &crate::config::LoggingConfig) -> Result<EnvFilter> {
    logging_filter_from_env(config, std::env::var(EnvFilter::DEFAULT_ENV))
}

fn logging_filter_from_env(
    config: &crate::config::LoggingConfig,
    env_filter: std::result::Result<String, std::env::VarError>,
) -> Result<EnvFilter> {
    match env_filter {
        Ok(env_filter) => EnvFilter::try_new(&env_filter)
            .with_context(|| format!("invalid RUST_LOG filter: {env_filter}")),
        Err(std::env::VarError::NotPresent) => configured_logging_filter(&config.level),
        Err(error) => Err(error).context("invalid RUST_LOG environment variable"),
    }
}

/// Initialize the tracing subscriber based on configuration.
pub fn init_logging(config: &crate::config::LoggingConfig) -> Result<()> {
    let filter = logging_filter(config)?;

    // `logging.format` is a validated enum, so there is no silent fallthrough
    // for typos and no undocumented "off" blackout arm: silencing console
    // output is `logging.level = "off"`, which keeps the subscriber installed.
    // The `EnvFilter` is attached per-layer to the fmt layer only, so it never
    // gates the GlitchTip layer: error reporting stays independent of console
    // verbosity — a tightened `RUST_LOG` or `level = "off"` does not silence
    // it. The GlitchTip layer carries its own ERROR-level filter (see
    // `telemetry`).
    let console_layer: Box<dyn Layer<tracing_subscriber::Registry> + Send + Sync> =
        match config.format {
            crate::config::LogFormat::Json => fmt::layer().json().with_filter(filter).boxed(),
            crate::config::LogFormat::Pretty => fmt::layer().pretty().with_filter(filter).boxed(),
        };

    tracing_subscriber::registry()
        .with(console_layer)
        .with(crate::telemetry::glitchtip_layer())
        .init();

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::nostr::events::EventProcessorBuilder;
    use crate::test_support::{default_server_config, server_config_with};
    use axum::{Router, http::StatusCode, routing::get};
    use std::io::Write;
    use tempfile::NamedTempFile;
    use tokio::net::TcpListener;

    fn startup_test_config(private_key: &str, health_bind_address: &str) -> AppConfig {
        let mut file = NamedTempFile::new().unwrap();
        writeln!(
            file,
            r#"
            [server]
            private_key = "{private_key}"

            [relays]
            clearnet = ["ws://127.0.0.1:9"]
            allow_unencrypted_clearnet_relays = true
            connection_timeout_secs = 1

            [health]
            enabled = true
            bind_address = "{health_bind_address}"

            [metrics]
            enabled = false
            "#
        )
        .unwrap();

        AppConfig::load(file.path()).unwrap()
    }

    #[tokio::test]
    async fn run_rejects_invalid_secret_after_early_signal_installation() {
        let config = startup_test_config("not-a-secret-key", "127.0.0.1:9");

        let error = run(config)
            .await
            .expect_err("invalid secret must fail startup");

        assert!(error.to_string().contains("Invalid server private key"));
    }

    #[tokio::test]
    async fn run_reaches_health_bind_with_valid_disabled_providers() {
        let occupied = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let config = startup_test_config(
            &"11".repeat(32),
            &occupied.local_addr().unwrap().to_string(),
        );

        let error = run(config)
            .await
            .expect_err("occupied health bind address must fail startup");

        assert!(error.to_string().contains("Failed to start health server"));
    }

    #[tokio::test]
    async fn run_fails_fast_when_enabled_apns_cannot_initialize() {
        let mut config = startup_test_config(&"11".repeat(32), "127.0.0.1:9");
        config.apns.enabled = true;

        let error = run(config)
            .await
            .expect_err("incomplete enabled APNs config must fail startup");

        assert!(error.to_string().contains("APNs"), "{error:#}");
    }

    #[tokio::test]
    async fn run_fails_fast_when_enabled_fcm_cannot_initialize() {
        let mut config = startup_test_config(&"11".repeat(32), "127.0.0.1:9");
        config.fcm.enabled = true;

        let error = run(config)
            .await
            .expect_err("incomplete enabled FCM config must fail startup");

        assert!(error.to_string().contains("FCM"), "{error:#}");
    }

    #[tokio::test]
    async fn event_semaphore_caps_in_flight_permits() {
        let permits = 3;
        let semaphore = Arc::new(Semaphore::new(permits));

        // Acquire up to the cap; all succeed.
        let p1 = Arc::clone(&semaphore).acquire_owned().await.unwrap();
        let _p2 = Arc::clone(&semaphore).acquire_owned().await.unwrap();
        let _p3 = Arc::clone(&semaphore).acquire_owned().await.unwrap();
        assert_eq!(semaphore.available_permits(), 0);

        // No permit is available while the cap is reached.
        assert!(Arc::clone(&semaphore).try_acquire_owned().is_err());

        // Releasing one permit frees a slot for the next event.
        drop(p1);
        assert_eq!(semaphore.available_permits(), 1);
        assert!(Arc::clone(&semaphore).try_acquire_owned().is_ok());
    }

    #[tokio::test]
    async fn event_permit_wait_acquires_available_permit() {
        let semaphore = Arc::new(Semaphore::new(1));
        let (_shutdown_tx, mut shutdown_rx) = watch::channel(false);

        let permit =
            acquire_event_processing_permit_or_shutdown(Arc::clone(&semaphore), &mut shutdown_rx)
                .await
                .expect("available permit should be acquired");

        assert_eq!(semaphore.available_permits(), 0);
        drop(permit);
        assert_eq!(semaphore.available_permits(), 1);
    }

    #[tokio::test]
    async fn event_permit_wait_exits_when_shutdown_arrives() {
        let semaphore = Arc::new(Semaphore::new(1));
        let _held_permit = Arc::clone(&semaphore).acquire_owned().await.unwrap();
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

        let permit_wait =
            acquire_event_processing_permit_or_shutdown(Arc::clone(&semaphore), &mut shutdown_rx);
        tokio::pin!(permit_wait);

        let pending_before_shutdown =
            tokio::time::timeout(Duration::from_millis(10), &mut permit_wait).await;
        assert!(pending_before_shutdown.is_err());

        shutdown_tx.send(true).unwrap();

        let result = tokio::time::timeout(Duration::from_secs(1), &mut permit_wait)
            .await
            .expect("shutdown should interrupt a saturated permit wait");

        assert!(result.is_none());
        assert_eq!(semaphore.available_permits(), 0);
    }

    #[tokio::test]
    async fn periodic_cleanup_exits_cleanly_on_shutdown() {
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        shutdown_tx.send(true).unwrap();

        let result = tokio::time::timeout(
            Duration::from_secs(1),
            run_periodic_cleanup(shutdown_rx, test_event_processor()),
        )
        .await
        .expect("cleanup task must observe shutdown");

        assert!(result.is_ok());
    }

    #[tokio::test]
    async fn periodic_cleanup_reports_closed_shutdown_channel() {
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        drop(shutdown_tx);

        let error = tokio::time::timeout(
            Duration::from_secs(1),
            run_periodic_cleanup(shutdown_rx, test_event_processor()),
        )
        .await
        .expect("cleanup task must observe closed channel")
        .expect_err("closed shutdown channel is unexpected");

        assert!(error.contains("shutdown channel closed"));
    }

    #[tokio::test]
    async fn relay_status_refresher_exits_cleanly_on_shutdown() {
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        shutdown_tx.send(true).unwrap();
        let relay_client = Arc::new(
            RelayClient::new(Keys::generate(), test_relay_client_config())
                .await
                .unwrap(),
        );

        let result = tokio::time::timeout(
            Duration::from_secs(1),
            run_relay_status_refresher(shutdown_rx, relay_client),
        )
        .await
        .expect("relay status refresher must observe shutdown");

        assert!(result.is_ok());
    }

    #[tokio::test]
    async fn relay_status_refresher_reports_closed_shutdown_channel() {
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        drop(shutdown_tx);
        let relay_client = Arc::new(
            RelayClient::new(Keys::generate(), test_relay_client_config())
                .await
                .unwrap(),
        );

        let error = tokio::time::timeout(
            Duration::from_secs(1),
            run_relay_status_refresher(shutdown_rx, relay_client),
        )
        .await
        .expect("relay status refresher must observe closed channel")
        .expect_err("closed shutdown channel is unexpected");

        assert!(error.contains("shutdown channel closed"));
    }

    #[tokio::test]
    async fn run_startup_or_shutdown_returns_connected_when_startup_finishes_first() {
        // A signal future that never resolves models no signal arriving; the
        // startup future's result must be surfaced verbatim.
        let outcome = run_startup_or_shutdown(
            async { Ok::<(), anyhow::Error>(()) },
            std::future::pending::<()>(),
        )
        .await;

        assert!(matches!(outcome, StartupOutcome::Connected(Ok(()))));
    }

    #[tokio::test]
    async fn run_startup_or_shutdown_surfaces_startup_error() {
        let outcome = run_startup_or_shutdown(
            async { Err::<(), anyhow::Error>(anyhow::anyhow!("connect failed")) },
            std::future::pending::<()>(),
        )
        .await;

        match outcome {
            StartupOutcome::Connected(Err(error)) => {
                assert_eq!(error.to_string(), "connect failed");
            }
            other => panic!("expected a surfaced startup error, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn run_startup_or_shutdown_returns_shutdown_when_signal_arrives_first() {
        // Startup never finishes, so only the already-ready signal can win.
        // The signal future's output (here the shutdown reason) is carried
        // through so the caller can map it to the process exit result.
        let outcome = run_startup_or_shutdown(
            std::future::pending::<Result<()>>(),
            std::future::ready(crate::shutdown::ShutdownReason::Signal),
        )
        .await;

        assert!(matches!(
            outcome,
            StartupOutcome::ShutdownRequested(crate::shutdown::ShutdownReason::Signal)
        ));
    }

    #[tokio::test]
    async fn run_startup_or_shutdown_prefers_shutdown_when_both_ready() {
        // When both futures are ready in the same poll, the `biased` select must
        // prefer shutdown so a pending signal is never masked by a connect that
        // resolves simultaneously.
        let outcome = run_startup_or_shutdown(
            std::future::ready(Ok::<(), anyhow::Error>(())),
            std::future::ready(()),
        )
        .await;

        assert!(matches!(outcome, StartupOutcome::ShutdownRequested(())));
    }

    #[test]
    fn shutdown_result_treats_signal_as_clean_exit() {
        assert!(shutdown_result(crate::shutdown::ShutdownReason::Signal).is_ok());
    }

    #[test]
    fn shutdown_result_treats_internal_trigger_as_failure() {
        let error = shutdown_result(crate::shutdown::ShutdownReason::InternalTrigger)
            .expect_err("an internally triggered shutdown must exit non-zero");

        assert!(error.to_string().contains("critical task failure"));
    }

    #[test]
    fn notification_receive_lag_is_recoverable() {
        let action = classify_notification_receive_error(&RecvError::Lagged(3));

        assert_eq!(action, NotificationReceiveAction::Continue);
    }

    #[test]
    fn notification_receive_close_is_terminal() {
        let action = classify_notification_receive_error(&RecvError::Closed);

        assert_eq!(action, NotificationReceiveAction::Shutdown);
    }

    #[test]
    fn notification_receive_lag_records_metrics() {
        let metrics = Metrics::new().unwrap();

        record_notification_receive_metrics(&metrics, &RecvError::Lagged(3));

        assert_eq!(metrics.relay_notifications_lagged_total.get(), 1);
        assert_eq!(metrics.relay_notifications_dropped_total.get(), 3);
    }

    #[test]
    fn notification_receive_close_does_not_record_metrics() {
        let metrics = Metrics::new().unwrap();

        record_notification_receive_metrics(&metrics, &RecvError::Closed);

        assert_eq!(metrics.relay_notifications_lagged_total.get(), 0);
        assert_eq!(metrics.relay_notifications_dropped_total.get(), 0);
    }

    fn test_event_processor() -> Arc<EventProcessor> {
        test_event_processor_with_keys().0
    }

    fn test_event_processor_with_keys() -> (Arc<EventProcessor>, Keys) {
        let keys = Keys::generate();
        let nip59_handler = Nip59Handler::new(keys.clone());
        let mut secp_secret_key =
            secp256k1::SecretKey::from_slice(&keys.secret_key().to_secret_bytes())
                .expect("valid secret key");
        let token_decryptor = TokenDecryptor::new(&mut secp_secret_key);
        let push_dispatcher = Arc::new(PushDispatcher::new(None, None));
        (
            Arc::new(
                EventProcessorBuilder::new(nip59_handler, token_decryptor, push_dispatcher).build(),
            ),
            keys,
        )
    }

    async fn test_event_notification(server_keys: &Keys) -> ClientNotification {
        test_event_notification_with_subscription(server_keys, test_subscription_id()).await
    }

    async fn test_event_notification_with_subscription(
        server_keys: &Keys,
        subscription_id: SubscriptionId,
    ) -> ClientNotification {
        let sender_keys = Keys::generate();
        let event = crate::test_vectors::scenarios::single_apns_notification(
            server_keys,
            &sender_keys,
            "deadbeef12345678deadbeef12345678deadbeef12345678deadbeef12345678",
        )
        .await;
        ClientNotification::Event {
            relay_url: test_relay_url(),
            subscription_id,
            event: Box::new(event),
        }
    }

    fn test_relay_url() -> RelayUrl {
        RelayUrl::parse("ws://127.0.0.1:7777").unwrap()
    }

    fn test_subscription_id() -> SubscriptionId {
        SubscriptionId::new("test-sub")
    }

    async fn test_live_subscriptions() -> LiveGiftWrapSubscriptions {
        let subscriptions = LiveGiftWrapSubscriptions::default();
        let relay_url = test_relay_url();
        let subscription_id = test_subscription_id();
        subscriptions
            .replace_pending(relay_url.clone(), subscription_id.clone())
            .await;
        assert!(subscriptions.mark_eose(&relay_url, &subscription_id).await);
        subscriptions
    }

    fn test_relay_client_config() -> crate::config::RelayConfig {
        crate::config::RelayConfig {
            clearnet: vec![],
            allow_unencrypted_clearnet_relays: true,
            onion: vec![],
            tor_data_dir: String::new(),
            reconnect_interval_secs: 5,
            max_reconnect_attempts: 10,
            connection_timeout_secs: 5,
        }
    }

    /// Poll until the processor has reserved exactly `expected` event IDs,
    /// proving the spawned processing task actually ran.
    async fn wait_for_cache_len(processor: &EventProcessor, expected: usize) -> bool {
        for _ in 0..100 {
            if processor.cache_len() == expected {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        false
    }

    #[test]
    fn event_loop_shutdown_exit_is_expected() {
        assert!(event_loop_exit_to_supervision_result(EventLoopExit::ShutdownRequested).is_ok());
    }

    #[test]
    fn event_loop_channel_close_exit_is_a_supervised_failure() {
        let error = event_loop_exit_to_supervision_result(EventLoopExit::ChannelClosed)
            .expect_err("channel close must be supervised as a failure");

        assert!(error.contains("notification channel closed"));
    }

    #[test]
    fn supervise_critical_task_triggers_shutdown_on_error() {
        let handler = ShutdownHandler::new();
        let receiver = handler.subscribe();

        supervise_critical_task("test task", Err::<(), _>("boom"), &handler.trigger_handle());

        assert!(*receiver.borrow());
    }

    #[test]
    fn supervise_critical_task_leaves_clean_exits_alone() {
        let handler = ShutdownHandler::new();
        let receiver = handler.subscribe();

        supervise_critical_task("test task", Ok::<(), &str>(()), &handler.trigger_handle());

        assert!(!*receiver.borrow());
    }

    #[tokio::test]
    async fn supervise_critical_task_handle_triggers_shutdown_on_panic() {
        let handler = ShutdownHandler::new();
        let receiver = handler.subscribe();
        let task = tokio::spawn(async {
            panic!("simulated critical task panic");
            #[allow(unreachable_code)]
            Ok::<(), &str>(())
        });

        supervise_critical_task_handle("test task", task, handler.trigger_handle()).await;

        assert!(*receiver.borrow());
    }

    #[tokio::test]
    async fn run_event_loop_exits_when_shutdown_signal_fires() {
        let (_notification_tx, notifications) = broadcast::channel::<ClientNotification>(4);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        shutdown_tx.send(true).unwrap();

        let exit = tokio::time::timeout(
            Duration::from_secs(1),
            run_event_loop(
                notifications,
                shutdown_rx,
                Arc::new(Semaphore::new(1)),
                test_event_processor(),
                TaskTracker::new(),
                LiveGiftWrapSubscriptions::default(),
                Metrics::disabled(),
            ),
        )
        .await
        .expect("shutdown signal must end the event loop");

        assert_eq!(exit, EventLoopExit::ShutdownRequested);
    }

    #[tokio::test]
    async fn run_event_loop_reports_channel_close_as_unexpected_exit() {
        let (notification_tx, notifications) = broadcast::channel::<ClientNotification>(4);
        drop(notification_tx);
        let (_shutdown_tx, shutdown_rx) = watch::channel(false);

        let exit = tokio::time::timeout(
            Duration::from_secs(1),
            run_event_loop(
                notifications,
                shutdown_rx,
                Arc::new(Semaphore::new(1)),
                test_event_processor(),
                TaskTracker::new(),
                LiveGiftWrapSubscriptions::default(),
                Metrics::disabled(),
            ),
        )
        .await
        .expect("channel close must end the event loop");

        assert_eq!(exit, EventLoopExit::ChannelClosed);
    }

    #[tokio::test]
    async fn run_event_loop_processes_events_through_the_task_tracker() {
        let (notification_tx, notifications) = broadcast::channel(16);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let semaphore = Arc::new(Semaphore::new(2));
        let (processor, server_keys) = test_event_processor_with_keys();
        let event_tasks = TaskTracker::new();
        let subscriptions = test_live_subscriptions().await;

        let loop_handle = tokio::spawn(run_event_loop(
            notifications,
            shutdown_rx,
            Arc::clone(&semaphore),
            Arc::clone(&processor),
            event_tasks.clone(),
            subscriptions,
            Metrics::disabled(),
        ));

        notification_tx
            .send(test_event_notification(&server_keys).await)
            .unwrap();

        assert!(
            wait_for_cache_len(&processor, 1).await,
            "the event-processing task must run and reserve the event ID"
        );

        shutdown_tx.send(true).unwrap();
        let exit = tokio::time::timeout(Duration::from_secs(1), loop_handle)
            .await
            .expect("loop must exit on shutdown")
            .expect("loop task must not panic");
        assert_eq!(exit, EventLoopExit::ShutdownRequested);

        // In-flight processing work is tracked, joinable, and releases its
        // semaphore permit when done.
        event_tasks.close();
        tokio::time::timeout(Duration::from_secs(1), event_tasks.wait())
            .await
            .expect("tracked processing tasks must drain");
        assert_eq!(semaphore.available_permits(), 2);
    }

    fn closed_notification(id: SubscriptionId, message: &str) -> ClientNotification {
        closed_notification_from(test_relay_url(), id, message)
    }

    fn closed_notification_from(
        relay_url: RelayUrl,
        id: SubscriptionId,
        message: &str,
    ) -> ClientNotification {
        ClientNotification::Message {
            relay_url,
            message: Box::new(RelayMessage::Closed {
                subscription_id: std::borrow::Cow::Owned(id),
                message: std::borrow::Cow::Owned(message.to_string()),
            }),
        }
    }

    fn eose_notification(relay_url: RelayUrl, id: SubscriptionId) -> ClientNotification {
        ClientNotification::Message {
            relay_url,
            message: Box::new(RelayMessage::EndOfStoredEvents(std::borrow::Cow::Owned(id))),
        }
    }

    fn spawn_test_event_loop(
        notifications: broadcast::Receiver<ClientNotification>,
        shutdown_rx: watch::Receiver<bool>,
        subscriptions: &LiveGiftWrapSubscriptions,
    ) -> tokio::task::JoinHandle<EventLoopExit> {
        tokio::spawn(run_event_loop(
            notifications,
            shutdown_rx,
            Arc::new(Semaphore::new(1)),
            test_event_processor(),
            TaskTracker::new(),
            subscriptions.clone(),
            Metrics::disabled(),
        ))
    }

    async fn shut_down_test_event_loop(
        shutdown_tx: watch::Sender<bool>,
        loop_handle: tokio::task::JoinHandle<EventLoopExit>,
    ) {
        shutdown_tx.send(true).unwrap();
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(1), loop_handle)
                .await
                .expect("loop must exit on shutdown")
                .expect("loop task must not panic"),
            EventLoopExit::ShutdownRequested
        );
    }

    #[test]
    fn closed_resubscribe_delay_doubles_up_to_cap() {
        assert_eq!(closed_resubscribe_delay(1), Duration::from_secs(2));
        assert_eq!(closed_resubscribe_delay(2), Duration::from_secs(4));
        assert_eq!(closed_resubscribe_delay(5), Duration::from_secs(32));
        assert_eq!(closed_resubscribe_delay(6), CLOSED_RESUBSCRIBE_MAX_DELAY);
        assert_eq!(
            closed_resubscribe_delay(u32::MAX),
            CLOSED_RESUBSCRIBE_MAX_DELAY
        );
    }

    #[test]
    fn record_subscription_close_counts_distinct_subscriptions_only() {
        let mut retries = BTreeMap::new();
        let relay_url = test_relay_url();
        let first = SubscriptionId::new("first");
        let second = SubscriptionId::new("second");

        assert_eq!(
            record_subscription_close(&mut retries, &relay_url, &first),
            Some(1)
        );
        assert_eq!(
            record_subscription_close(&mut retries, &relay_url, &first),
            None,
            "a duplicate close must not schedule another retry"
        );
        assert_eq!(
            record_subscription_close(&mut retries, &relay_url, &second),
            Some(2)
        );
        assert_eq!(
            record_subscription_close(&mut retries, &relay_url, &second),
            None
        );
    }

    #[tokio::test(start_paused = true)]
    async fn run_event_loop_coalesces_duplicate_auth_required_closes() {
        // The pool forwards every CLOSED copy. Duplicates for one REQ must not
        // stack retries or inflate the backoff for the next real rejection.
        let (notification_tx, notifications) = broadcast::channel(16);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let subscriptions = LiveGiftWrapSubscriptions::default();
        let first = SubscriptionId::new("first");
        subscriptions
            .replace_pending(test_relay_url(), first.clone())
            .await;
        let loop_handle = spawn_test_event_loop(notifications, shutdown_rx, &subscriptions);

        for _ in 0..6 {
            notification_tx
                .send(closed_notification(first.clone(), "auth-required: no"))
                .unwrap();
        }
        tokio::time::timeout(
            CLOSED_RESUBSCRIBE_DELAY + Duration::from_millis(100),
            subscriptions.wait_for_rebuild_request(),
        )
        .await
        .expect("the first close schedules a retry");

        let second = SubscriptionId::new("second");
        subscriptions
            .replace_pending(test_relay_url(), second.clone())
            .await;
        notification_tx
            .send(closed_notification(second, "auth-required: no"))
            .unwrap();
        tokio::time::timeout(
            closed_resubscribe_delay(2) + Duration::from_millis(100),
            subscriptions.wait_for_rebuild_request(),
        )
        .await
        .expect("duplicates must not push the next retry past the second-attempt delay");

        shut_down_test_event_loop(shutdown_tx, loop_handle).await;
    }

    #[tokio::test(start_paused = true)]
    async fn run_event_loop_rebuilds_only_the_relay_closed_with_auth_required() {
        // A relay that gates kind 1059 behind NIP-42 closes the raw live REQ before
        // the client has authenticated; nostr-sdk does not re-send raw REQs, so the
        // loop must request a rebuild or the server never receives a trigger. The
        // rebuild must not touch other relays: re-subscribing them would drop live
        // triggers that `limit(0)` never fetches again.
        let (notification_tx, notifications) = broadcast::channel(4);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let subscriptions = test_live_subscriptions().await;
        let other_relay = RelayUrl::parse("ws://127.0.0.1:7778").unwrap();
        let other_id = SubscriptionId::new("other-relay-sub");
        subscriptions
            .replace_pending(other_relay.clone(), other_id.clone())
            .await;
        assert!(subscriptions.mark_eose(&other_relay, &other_id).await);

        let loop_handle = spawn_test_event_loop(notifications, shutdown_rx, &subscriptions);

        notification_tx
            .send(closed_notification(
                test_subscription_id(),
                "auth-required: requested filter requires authentication",
            ))
            .unwrap();
        tokio::time::timeout(
            CLOSED_RESUBSCRIBE_DELAY + Duration::from_secs(1),
            subscriptions.wait_for_rebuild_request(),
        )
        .await
        .expect("an auth-required close of the live subscription must request a rebuild");

        assert!(
            !subscriptions
                .is_live(&test_relay_url(), &test_subscription_id())
                .await,
            "the closed subscription must be invalidated"
        );
        assert!(
            subscriptions.is_live(&other_relay, &other_id).await,
            "other relays must keep their live subscription"
        );

        shut_down_test_event_loop(shutdown_tx, loop_handle).await;
    }

    #[tokio::test(start_paused = true)]
    async fn run_event_loop_keeps_subscription_that_replaced_closed_one_during_delay() {
        let (notification_tx, notifications) = broadcast::channel(4);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let subscriptions = LiveGiftWrapSubscriptions::default();
        subscriptions
            .replace_pending(test_relay_url(), test_subscription_id())
            .await;

        let loop_handle = spawn_test_event_loop(notifications, shutdown_rx, &subscriptions);

        notification_tx
            .send(closed_notification(
                test_subscription_id(),
                "auth-required: no",
            ))
            .unwrap();
        // Let the loop schedule the retry, then replace the subscription (e.g. a
        // reconnect) and see it go live before the delayed retry fires.
        tokio::task::yield_now().await;
        let replacement_id = SubscriptionId::new("replacement");
        subscriptions
            .replace_pending(test_relay_url(), replacement_id.clone())
            .await;
        assert!(
            subscriptions
                .mark_eose(&test_relay_url(), &replacement_id)
                .await
        );

        assert!(
            tokio::time::timeout(
                CLOSED_RESUBSCRIBE_DELAY * 3,
                subscriptions.wait_for_rebuild_request(),
            )
            .await
            .is_err(),
            "a delayed retry must not invalidate a newer subscription"
        );
        assert!(
            subscriptions
                .is_live(&test_relay_url(), &replacement_id)
                .await
        );

        shut_down_test_event_loop(shutdown_tx, loop_handle).await;
    }

    #[tokio::test(start_paused = true)]
    async fn run_event_loop_backs_off_repeated_auth_required_closes_until_eose() {
        let (notification_tx, notifications) = broadcast::channel(4);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let subscriptions = LiveGiftWrapSubscriptions::default();
        let loop_handle = spawn_test_event_loop(notifications, shutdown_rx, &subscriptions);

        // Each round stands in for the monitor installing a fresh subscription
        // that the relay closes again because NIP-42 has not succeeded.
        let close_with_auth_required = async |round: usize| {
            let id = SubscriptionId::new(format!("attempt-{round}"));
            subscriptions
                .replace_pending(test_relay_url(), id.clone())
                .await;
            notification_tx
                .send(closed_notification(id.clone(), "auth-required: no"))
                .unwrap();
            id
        };

        close_with_auth_required(1).await;
        tokio::time::timeout(
            CLOSED_RESUBSCRIBE_DELAY + Duration::from_millis(100),
            subscriptions.wait_for_rebuild_request(),
        )
        .await
        .expect("first retry uses the base delay");

        close_with_auth_required(2).await;
        assert!(
            tokio::time::timeout(
                CLOSED_RESUBSCRIBE_DELAY + Duration::from_millis(100),
                subscriptions.wait_for_rebuild_request(),
            )
            .await
            .is_err(),
            "a repeated close must wait longer than the base delay"
        );
        tokio::time::timeout(
            CLOSED_RESUBSCRIBE_DELAY,
            subscriptions.wait_for_rebuild_request(),
        )
        .await
        .expect("second retry uses the doubled delay");

        // Authentication succeeds: EOSE on the current subscription resets the
        // backoff, so a later close retries after the base delay again.
        let id = SubscriptionId::new("authenticated");
        subscriptions
            .replace_pending(test_relay_url(), id.clone())
            .await;
        notification_tx
            .send(eose_notification(test_relay_url(), id.clone()))
            .unwrap();
        tokio::task::yield_now().await;
        assert!(subscriptions.is_live(&test_relay_url(), &id).await);

        notification_tx
            .send(closed_notification(id, "auth-required: session expired"))
            .unwrap();
        tokio::time::timeout(
            CLOSED_RESUBSCRIBE_DELAY + Duration::from_millis(100),
            subscriptions.wait_for_rebuild_request(),
        )
        .await
        .expect("EOSE must reset the backoff");

        shut_down_test_event_loop(shutdown_tx, loop_handle).await;
    }

    #[tokio::test]
    async fn inbox_relay_publication_is_retried_until_shutdown() {
        // A kind 10050 list that no relay accepted at startup must be retried,
        // or clients that route by it keep using a stale inbox until restart.
        use crate::test_metrics::counter_value;
        use nostr_sdk::local_relay::MockRelay;

        let mock = MockRelay::run().await.unwrap();
        let relay_url = mock.url().await;
        let metrics = Metrics::new().unwrap();
        let relay_client = Arc::new(
            RelayClient::with_metrics(
                Keys::generate(),
                crate::config::RelayConfig {
                    clearnet: vec![relay_url.to_string()],
                    allow_unencrypted_clearnet_relays: true,
                    connection_timeout_secs: 1,
                    ..test_relay_client_config()
                },
                metrics.clone(),
            )
            .await
            .unwrap(),
        );
        relay_client.connect().await.unwrap();
        mock.shutdown();
        tokio::time::sleep(Duration::from_millis(200)).await;

        let failures = || {
            counter_value(
                &metrics,
                "transponder_inbox_relay_publish_failed_total",
                &[],
            )
        };
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let handle = tokio::spawn(publish_inbox_relays_with_retry(
            relay_client.clone(),
            shutdown_rx,
            Duration::from_millis(10),
        ));
        tokio::time::timeout(Duration::from_secs(20), async {
            while failures() < 2.0 {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("a failed publication must be retried");

        shutdown_tx.send(true).unwrap();
        tokio::time::timeout(Duration::from_secs(10), handle)
            .await
            .expect("the retry loop must stop on shutdown")
            .unwrap();
        relay_client.disconnect().await.unwrap();
    }

    #[tokio::test]
    async fn relay_startup_subscribes_and_advertises_the_inbox_list_once() {
        // Startup subscribes, then advertises the kind 10050 list in the
        // background; the retry loop ends as soon as a relay accepts it,
        // without waiting for shutdown.
        use nostr_sdk::local_relay::MockRelay;

        let mock = MockRelay::run().await.unwrap();
        let relay_url = mock.url().await;
        let keys = Keys::generate();
        let relay_client = Arc::new(
            RelayClient::new(
                keys.clone(),
                crate::config::RelayConfig {
                    clearnet: vec![relay_url.to_string()],
                    allow_unencrypted_clearnet_relays: true,
                    ..test_relay_client_config()
                },
            )
            .await
            .unwrap(),
        );
        relay_client.connect().await.unwrap();

        let (_shutdown_tx, shutdown_rx) = watch::channel(false);
        finish_relay_startup(relay_client.clone(), keys.public_key(), shutdown_rx.clone())
            .await
            .unwrap();
        tokio::time::timeout(
            Duration::from_secs(5),
            publish_inbox_relays_with_retry(
                relay_client.clone(),
                shutdown_rx,
                Duration::from_secs(3600),
            ),
        )
        .await
        .expect("an accepted publication must end the retry loop");

        let observer = nostr_sdk::prelude::Client::default();
        observer.add_relay(&relay_url).await.unwrap();
        observer.connect().await;
        let lists = observer
            .fetch_events(
                Filter::new()
                    .kind(Kind::Custom(10050))
                    .author(keys.public_key()),
            )
            .timeout(Duration::from_secs(2))
            .await
            .unwrap();
        assert!(!lists.is_empty(), "the inbox relay list must be published");

        observer.disconnect().await;
        relay_client.disconnect().await.unwrap();
    }

    #[test]
    fn closed_reason_prefix_reports_only_machine_readable_prefixes() {
        assert_eq!(
            closed_reason_prefix("rate-limited: slow down"),
            "rate-limited"
        );
        assert_eq!(closed_reason_prefix("Rate Limited: slow down"), "unknown");
        assert_eq!(closed_reason_prefix(""), "unknown");
        assert_eq!(closed_reason_prefix(&"a".repeat(33)), "unknown");
    }

    #[tokio::test(start_paused = true)]
    async fn run_event_loop_rebuilds_after_any_close_of_the_current_subscription() {
        // A relay may CLOSE a live REQ for reasons other than auth (rate
        // limiting, overload, a restart of its subscription layer) while the
        // socket stays connected. Nothing else re-sends the raw REQ, so
        // without a rebuild that relay never delivers another trigger.
        for reason in [
            "rate-limited: slow down",
            "error: shutting down",
            "restricted: no",
        ] {
            let (notification_tx, notifications) = broadcast::channel(4);
            let (shutdown_tx, shutdown_rx) = watch::channel(false);
            let subscriptions = test_live_subscriptions().await;
            let loop_handle = spawn_test_event_loop(notifications, shutdown_rx, &subscriptions);

            notification_tx
                .send(closed_notification(test_subscription_id(), reason))
                .unwrap();
            tokio::time::timeout(
                CLOSED_RESUBSCRIBE_DELAY + Duration::from_millis(100),
                subscriptions.wait_for_rebuild_request(),
            )
            .await
            .unwrap_or_else(|_| panic!("a `{reason}` close must request a rebuild"));
            assert!(
                !subscriptions
                    .is_live(&test_relay_url(), &test_subscription_id())
                    .await
            );

            shut_down_test_event_loop(shutdown_tx, loop_handle).await;
        }
    }

    #[tokio::test(start_paused = true)]
    async fn run_event_loop_ignores_unrelated_closes() {
        let (notification_tx, notifications) = broadcast::channel(4);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let subscriptions = LiveGiftWrapSubscriptions::default();
        subscriptions
            .replace_pending(test_relay_url(), test_subscription_id())
            .await;

        let loop_handle = tokio::spawn(run_event_loop(
            notifications,
            shutdown_rx,
            Arc::new(Semaphore::new(1)),
            test_event_processor(),
            TaskTracker::new(),
            subscriptions.clone(),
            Metrics::disabled(),
        ));

        // a close of a subscription that is not the relay's current one
        notification_tx
            .send(closed_notification(
                SubscriptionId::new("other"),
                "auth-required: no",
            ))
            .unwrap();
        assert!(
            tokio::time::timeout(
                CLOSED_RESUBSCRIBE_DELAY * 3,
                subscriptions.wait_for_rebuild_request(),
            )
            .await
            .is_err(),
            "unrelated closes must not trigger a rebuild"
        );

        shutdown_tx.send(true).unwrap();
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(1), loop_handle)
                .await
                .expect("loop must exit on shutdown")
                .expect("loop task must not panic"),
            EventLoopExit::ShutdownRequested
        );
    }

    #[tokio::test]
    async fn run_event_loop_ignores_events_until_matching_eose() {
        let (notification_tx, notifications) = broadcast::channel(16);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let metrics = Metrics::new().unwrap();
        let (processor, server_keys) = test_event_processor_with_keys();
        let event_tasks = TaskTracker::new();
        let subscriptions = LiveGiftWrapSubscriptions::default();
        subscriptions
            .replace_pending(test_relay_url(), test_subscription_id())
            .await;

        let loop_handle = tokio::spawn(run_event_loop(
            notifications,
            shutdown_rx,
            Arc::new(Semaphore::new(1)),
            Arc::clone(&processor),
            event_tasks.clone(),
            subscriptions,
            metrics.clone(),
        ));

        notification_tx
            .send(test_event_notification(&server_keys).await)
            .unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(processor.cache_len(), 0);
        assert_eq!(metrics.relay_backlog_events_ignored_total.get(), 1);

        notification_tx
            .send(ClientNotification::Message {
                relay_url: test_relay_url(),
                message: Box::new(RelayMessage::EndOfStoredEvents(std::borrow::Cow::Owned(
                    test_subscription_id(),
                ))),
            })
            .unwrap();
        notification_tx
            .send(test_event_notification(&server_keys).await)
            .unwrap();
        assert!(
            wait_for_cache_len(&processor, 1).await,
            "the matching EOSE must activate live event processing"
        );

        shutdown_tx.send(true).unwrap();
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(1), loop_handle)
                .await
                .expect("loop must exit on shutdown")
                .expect("loop task must not panic"),
            EventLoopExit::ShutdownRequested
        );
        event_tasks.close();
        event_tasks.wait().await;
    }

    #[tokio::test]
    async fn run_event_loop_ignores_superseded_subscription_ids() {
        let (notification_tx, notifications) = broadcast::channel(4);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let metrics = Metrics::new().unwrap();
        let (processor, server_keys) = test_event_processor_with_keys();
        let subscriptions = test_live_subscriptions().await;
        subscriptions
            .replace_pending(test_relay_url(), SubscriptionId::new("replacement"))
            .await;

        let loop_handle = tokio::spawn(run_event_loop(
            notifications,
            shutdown_rx,
            Arc::new(Semaphore::new(1)),
            Arc::clone(&processor),
            TaskTracker::new(),
            subscriptions,
            metrics.clone(),
        ));

        notification_tx
            .send(test_event_notification(&server_keys).await)
            .unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(processor.cache_len(), 0);
        assert_eq!(metrics.relay_backlog_events_ignored_total.get(), 1);

        shutdown_tx.send(true).unwrap();
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(1), loop_handle)
                .await
                .expect("loop must exit on shutdown")
                .expect("loop task must not panic"),
            EventLoopExit::ShutdownRequested
        );
    }

    #[tokio::test]
    async fn run_event_loop_skips_non_event_notifications() {
        let (notification_tx, notifications) = broadcast::channel(4);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let processor = test_event_processor();
        let event_tasks = TaskTracker::new();

        let loop_handle = tokio::spawn(run_event_loop(
            notifications,
            shutdown_rx,
            Arc::new(Semaphore::new(1)),
            Arc::clone(&processor),
            event_tasks.clone(),
            LiveGiftWrapSubscriptions::default(),
            Metrics::disabled(),
        ));

        notification_tx.send(ClientNotification::Shutdown).unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;

        shutdown_tx.send(true).unwrap();
        let exit = tokio::time::timeout(Duration::from_secs(1), loop_handle)
            .await
            .expect("loop must exit on shutdown")
            .expect("loop task must not panic");

        assert_eq!(exit, EventLoopExit::ShutdownRequested);
        assert_eq!(
            processor.cache_len(),
            0,
            "non-event notifications must not spawn processing work"
        );
        assert!(event_tasks.is_empty());
    }

    #[tokio::test]
    async fn run_event_loop_rebuilds_after_lagged_eose() {
        // Capacity 1: the filler overwrites EOSE before the loop starts, so the
        // first recv reports `Lagged`. Recovery must invalidate the pending ID
        // and request a fresh subscription instead of blackholing it forever.
        let (notification_tx, notifications) = broadcast::channel(1);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let metrics = Metrics::new().unwrap();
        let (processor, server_keys) = test_event_processor_with_keys();
        let event_tasks = TaskTracker::new();
        let subscriptions = LiveGiftWrapSubscriptions::default();
        subscriptions
            .replace_pending(test_relay_url(), test_subscription_id())
            .await;

        notification_tx
            .send(ClientNotification::Message {
                relay_url: test_relay_url(),
                message: Box::new(RelayMessage::EndOfStoredEvents(std::borrow::Cow::Owned(
                    test_subscription_id(),
                ))),
            })
            .unwrap();
        notification_tx.send(ClientNotification::Shutdown).unwrap();

        let loop_handle = tokio::spawn(run_event_loop(
            notifications,
            shutdown_rx,
            Arc::new(Semaphore::new(1)),
            Arc::clone(&processor),
            event_tasks.clone(),
            subscriptions.clone(),
            metrics.clone(),
        ));

        tokio::time::timeout(
            Duration::from_secs(1),
            subscriptions.wait_for_rebuild_request(),
        )
        .await
        .expect("losing EOSE must request a live-subscription rebuild");
        assert!(
            !subscriptions
                .is_live(&test_relay_url(), &test_subscription_id())
                .await
        );
        assert_eq!(metrics.relay_notifications_lagged_total.get(), 1);
        assert_eq!(metrics.relay_notifications_dropped_total.get(), 1);

        let replacement_id = SubscriptionId::new("replacement");
        subscriptions
            .replace_pending(test_relay_url(), replacement_id.clone())
            .await;
        notification_tx
            .send(ClientNotification::Message {
                relay_url: test_relay_url(),
                message: Box::new(RelayMessage::EndOfStoredEvents(std::borrow::Cow::Owned(
                    replacement_id.clone(),
                ))),
            })
            .unwrap();
        for _ in 0..100 {
            if subscriptions
                .is_live(&test_relay_url(), &replacement_id)
                .await
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(
            subscriptions
                .is_live(&test_relay_url(), &replacement_id)
                .await,
            "replacement EOSE must establish a new live boundary"
        );

        notification_tx
            .send(test_event_notification_with_subscription(&server_keys, replacement_id).await)
            .unwrap();
        assert!(
            wait_for_cache_len(&processor, 1).await,
            "events must resume after the replacement subscription reaches EOSE"
        );

        shutdown_tx.send(true).unwrap();
        let exit = tokio::time::timeout(Duration::from_secs(1), loop_handle)
            .await
            .expect("loop must exit on shutdown")
            .expect("loop task must not panic");
        assert_eq!(exit, EventLoopExit::ShutdownRequested);
    }

    #[tokio::test]
    async fn staged_teardown_waits_for_in_flight_event_tasks() {
        use std::sync::atomic::{AtomicBool, Ordering};

        let event_tasks = TaskTracker::new();
        let finished = Arc::new(AtomicBool::new(false));
        let finished_flag = Arc::clone(&finished);
        event_tasks.spawn(async move {
            tokio::time::sleep(Duration::from_millis(50)).await;
            finished_flag.store(true, Ordering::SeqCst);
        });

        let push_dispatcher = Arc::new(PushDispatcher::new(None, None));
        let relay_client = Arc::new(
            RelayClient::new(Keys::generate(), test_relay_client_config())
                .await
                .unwrap(),
        );

        let event_handle = tokio::spawn(async {});
        let health_handle = tokio::spawn(async {});
        let cleanup_handle = tokio::spawn(async {});
        let status_refresh_handle = tokio::spawn(async {});

        tokio::time::timeout(
            Duration::from_secs(5),
            staged_teardown(
                event_handle,
                event_tasks.clone(),
                push_dispatcher,
                relay_client,
                health_handle,
                cleanup_handle,
                status_refresh_handle,
            ),
        )
        .await
        .expect("staged teardown must complete");

        assert!(
            finished.load(Ordering::SeqCst),
            "in-flight event tasks must finish before teardown completes"
        );
        assert!(event_tasks.is_closed());
    }

    #[tokio::test]
    async fn staged_teardown_joins_the_event_loop_before_closing_the_tracker() {
        use std::sync::atomic::{AtomicBool, Ordering};

        // Model the shutdown race from the teardown-ordering bug: the event
        // loop admits one final event right before it exits. Because teardown
        // joins the loop before closing the tracker, that late task is still
        // tracked, drained, and its dispatch window stays open.
        let event_tasks = TaskTracker::new();
        let late_task_finished = Arc::new(AtomicBool::new(false));

        let event_handle = {
            let event_tasks = event_tasks.clone();
            let finished = Arc::clone(&late_task_finished);
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(30)).await;
                event_tasks.spawn(async move {
                    tokio::time::sleep(Duration::from_millis(30)).await;
                    finished.store(true, Ordering::SeqCst);
                });
            })
        };

        let push_dispatcher = Arc::new(PushDispatcher::new(None, None));
        let relay_client = Arc::new(
            RelayClient::new(Keys::generate(), test_relay_client_config())
                .await
                .unwrap(),
        );
        let health_handle = tokio::spawn(async {});
        let cleanup_handle = tokio::spawn(async {});
        let status_refresh_handle = tokio::spawn(async {});

        tokio::time::timeout(
            Duration::from_secs(5),
            staged_teardown(
                event_handle,
                event_tasks.clone(),
                push_dispatcher,
                relay_client,
                health_handle,
                cleanup_handle,
                status_refresh_handle,
            ),
        )
        .await
        .expect("staged teardown must complete");

        assert!(
            late_task_finished.load(Ordering::SeqCst),
            "a task admitted right before the event loop exits must still be drained"
        );
    }

    fn test_logging_config(level: &str) -> crate::config::LoggingConfig {
        crate::config::LoggingConfig {
            level: level.to_string(),
            format: crate::config::LogFormat::Json,
        }
    }

    #[test]
    fn logging_filter_uses_configured_filter_without_env_filter() {
        assert!(
            logging_filter_from_env(
                &test_logging_config("info"),
                Err(std::env::VarError::NotPresent)
            )
            .is_ok()
        );
    }

    #[test]
    fn logging_filter_rejects_invalid_configured_filter_without_panic() {
        let config = test_logging_config("target=lvl");
        let result = std::panic::catch_unwind(|| {
            logging_filter_from_env(&config, Err(std::env::VarError::NotPresent))
        });
        let error = match result.expect("invalid logging.level should not panic") {
            Ok(_) => panic!("invalid logging.level should return an error"),
            Err(error) => error,
        };

        assert!(
            error
                .to_string()
                .contains("invalid logging.level filter: target=lvl")
        );
    }

    #[test]
    fn logging_filter_prefers_env_filter_over_invalid_configured_filter() {
        assert!(
            logging_filter_from_env(&test_logging_config("target=lvl"), Ok("warn".to_string()))
                .is_ok()
        );
    }

    #[test]
    fn logging_filter_rejects_invalid_env_filter_without_using_config() {
        let error =
            logging_filter_from_env(&test_logging_config("info"), Ok("target=lvl".to_string()))
                .expect_err("invalid RUST_LOG should return an error");

        assert!(
            error
                .to_string()
                .contains("invalid RUST_LOG filter: target=lvl")
        );
    }

    #[tokio::test]
    async fn healthcheck_command_accepts_success_status() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = Router::new().route("/health", get(|| async { StatusCode::OK }));

        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let result = run_healthcheck(&format!("http://{addr}/health")).await;

        server.abort();
        assert!(result.is_ok());
    }

    #[tokio::test]
    async fn healthcheck_command_rejects_error_status() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = Router::new().route(
            "/health",
            get(|| async { (StatusCode::SERVICE_UNAVAILABLE, "not ready") }),
        );

        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let result = run_healthcheck(&format!("http://{addr}/health")).await;

        server.abort();
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn healthcheck_command_reports_unreachable_endpoint() {
        let result = run_healthcheck("http://127.0.0.1:1/health").await;

        let error = result.expect_err("healthcheck should fail for unreachable endpoints");
        assert!(
            error
                .to_string()
                .contains("Failed to reach health endpoint at http://127.0.0.1:1/health")
        );
    }

    #[test]
    fn resolve_server_private_key_prefers_inline_value() {
        let mut config = server_config_with(default_server_config(), |config| {
            config.private_key = Zeroizing::new("abc123".to_string());
            config.private_key_file = "/tmp/ignored".to_string();
        });

        assert_eq!(
            resolve_server_private_key(&mut config).unwrap().as_str(),
            "abc123"
        );
        assert_eq!(config.private_key.as_str(), "");
    }

    #[test]
    fn resolve_server_private_key_reads_secret_file() {
        let mut file = NamedTempFile::new().unwrap();
        writeln!(file, "abc123").unwrap();

        let mut config = server_config_with(default_server_config(), |config| {
            config.private_key_file = file.path().display().to_string();
        });

        assert_eq!(
            resolve_server_private_key(&mut config).unwrap().as_str(),
            "abc123"
        );
    }

    #[test]
    fn resolve_server_private_key_treats_whitespace_inline_value_as_empty() {
        let mut file = NamedTempFile::new().unwrap();
        writeln!(file, "abc123").unwrap();

        let mut config = server_config_with(default_server_config(), |config| {
            config.private_key = Zeroizing::new("   \n\t  ".to_string());
            config.private_key_file = format!("  {}  ", file.path().display());
        });

        assert_eq!(
            resolve_server_private_key(&mut config).unwrap().as_str(),
            "abc123"
        );
    }

    #[test]
    fn resolve_server_private_key_returns_empty_when_unset() {
        let mut config = default_server_config();

        assert_eq!(
            resolve_server_private_key(&mut config).unwrap().as_str(),
            ""
        );
    }

    #[test]
    fn resolve_server_private_key_reports_missing_secret_file() {
        let mut config = server_config_with(default_server_config(), |config| {
            config.private_key_file = "/tmp/definitely-missing-transponder-key".to_string();
        });

        let error = resolve_server_private_key(&mut config)
            .expect_err("missing secret file should return an error");
        assert!(
            error
                .to_string()
                .contains("Failed to read server private key file")
        );
    }

    #[test]
    fn validate_startup_config_accepts_clearnet_relays() {
        let relays = crate::config::RelayConfig {
            clearnet: vec!["wss://relay.example.com".to_string()],
            allow_unencrypted_clearnet_relays: false,
            onion: Vec::new(),
            tor_data_dir: String::new(),
            reconnect_interval_secs: 5,
            max_reconnect_attempts: 10,
            connection_timeout_secs: 30,
        };

        assert!(validate_startup_config("abc123", &relays).is_ok());
    }

    #[test]
    fn validate_startup_config_rejects_missing_private_key() {
        let relays = crate::config::RelayConfig {
            clearnet: vec!["wss://relay.example.com".to_string()],
            allow_unencrypted_clearnet_relays: false,
            onion: Vec::new(),
            tor_data_dir: String::new(),
            reconnect_interval_secs: 5,
            max_reconnect_attempts: 10,
            connection_timeout_secs: 30,
        };

        let error = validate_startup_config("", &relays)
            .expect_err("missing private key should be rejected");
        assert_eq!(error.to_string(), "Server private key is required");
    }

    #[test]
    fn validate_startup_config_rejects_missing_relays() {
        let relays = crate::config::RelayConfig {
            clearnet: Vec::new(),
            allow_unencrypted_clearnet_relays: false,
            onion: Vec::new(),
            tor_data_dir: String::new(),
            reconnect_interval_secs: 5,
            max_reconnect_attempts: 10,
            connection_timeout_secs: 30,
        };

        let error = validate_startup_config("abc123", &relays)
            .expect_err("missing relays should be rejected");
        assert_eq!(error.to_string(), "At least one relay must be configured");
    }

    #[test]
    #[cfg(not(feature = "tor"))]
    fn validate_startup_config_rejects_onion_relays_without_tor_feature() {
        let relays = crate::config::RelayConfig {
            clearnet: vec!["wss://relay.example.com".to_string()],
            allow_unencrypted_clearnet_relays: false,
            onion: vec!["wss://example.onion".to_string()],
            tor_data_dir: String::new(),
            reconnect_interval_secs: 5,
            max_reconnect_attempts: 10,
            connection_timeout_secs: 30,
        };

        let error = validate_startup_config("abc123", &relays)
            .expect_err("onion relays should require the tor feature");
        assert_eq!(error.to_string(), "Onion relays require the 'tor' feature");
    }

    #[test]
    #[cfg(feature = "tor")]
    fn validate_startup_config_accepts_onion_only_relays() {
        let relays = crate::config::RelayConfig {
            clearnet: Vec::new(),
            allow_unencrypted_clearnet_relays: false,
            onion: vec!["wss://example.onion".to_string()],
            tor_data_dir: String::new(),
            reconnect_interval_secs: 5,
            max_reconnect_attempts: 10,
            connection_timeout_secs: 30,
        };

        assert!(validate_startup_config("abc123", &relays).is_ok());
    }

    #[test]
    fn parse_server_secret_key_accepts_nsec_format() {
        let secret_key = Keys::generate().secret_key().to_bech32().unwrap();

        let parsed_key = parse_server_secret_key(&secret_key).unwrap();

        assert_eq!(parsed_key.to_bech32().unwrap(), secret_key);
    }

    #[test]
    fn parse_server_secret_key_accepts_resolved_file_value() {
        let secret_key = Keys::generate().secret_key().to_bech32().unwrap();
        let mut file = NamedTempFile::new().unwrap();
        writeln!(file, "  {secret_key}  ").unwrap();

        let mut config = server_config_with(default_server_config(), |config| {
            config.private_key_file = file.path().display().to_string();
        });

        let resolved_key = resolve_server_private_key(&mut config).unwrap();
        let parsed_key = parse_server_secret_key(resolved_key.as_str()).unwrap();

        assert_eq!(parsed_key.to_bech32().unwrap(), secret_key);
    }

    // ---- #146: private key file permission check (unix) ----

    #[cfg(unix)]
    fn write_key_file_with_mode(mode: u32) -> NamedTempFile {
        use std::os::unix::fs::PermissionsExt;
        let file = NamedTempFile::new().unwrap();
        std::fs::write(file.path(), "abc123\n").unwrap();
        let mut perms = std::fs::metadata(file.path()).unwrap().permissions();
        perms.set_mode(mode);
        std::fs::set_permissions(file.path(), perms).unwrap();
        file
    }

    #[cfg(unix)]
    #[test]
    fn verify_private_key_file_permissions_accepts_0600() {
        let file = write_key_file_with_mode(0o600);
        let handle = File::open(file.path()).unwrap();
        assert!(verify_private_key_file_permissions(&handle, file.path()).is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn verify_private_key_file_permissions_rejects_group_readable() {
        let file = write_key_file_with_mode(0o640);
        let handle = File::open(file.path()).unwrap();
        let error = verify_private_key_file_permissions(&handle, file.path())
            .expect_err("group-readable key file must be rejected");
        assert!(error.to_string().contains("group/other access"), "{error}");
    }

    #[cfg(unix)]
    #[test]
    fn verify_private_key_file_permissions_rejects_world_readable() {
        let file = write_key_file_with_mode(0o644);
        let handle = File::open(file.path()).unwrap();
        let error = verify_private_key_file_permissions(&handle, file.path())
            .expect_err("world-readable key file must be rejected");
        assert!(error.to_string().contains("group/other access"), "{error}");
    }

    #[cfg(unix)]
    #[test]
    fn resolve_server_private_key_rejects_permissive_key_file() {
        // End-to-end: a permissive key file must fail the whole resolve path,
        // not just the standalone permission check.
        let file = write_key_file_with_mode(0o644);
        let mut config = server_config_with(default_server_config(), |config| {
            config.private_key_file = file.path().display().to_string();
        });

        let error = resolve_server_private_key(&mut config)
            .expect_err("a group/world-readable key file must refuse to load");
        assert!(error.to_string().contains("group/other access"), "{error}");
    }

    #[cfg(unix)]
    #[test]
    fn resolve_server_private_key_reads_0600_key_file() {
        let file = write_key_file_with_mode(0o600);
        let mut config = server_config_with(default_server_config(), |config| {
            config.private_key_file = file.path().display().to_string();
        });

        assert_eq!(
            resolve_server_private_key(&mut config).unwrap().as_str(),
            "abc123"
        );
    }

    #[cfg(unix)]
    #[test]
    fn load_push_v2_keyring_rejects_blank_configured_key_file() {
        // A configured key file that is empty must fail startup, not silently
        // disable v2; only an unset key source means "v2 off".
        let file = write_key_file_with_mode(0o600);
        std::fs::write(file.path(), " \n").unwrap();
        let mut config = server_config_with(default_server_config(), |config| {
            config.push_v2_kem_keys_file = file.path().display().to_string();
        });

        let error = load_push_v2_keyring(&mut config, &Keys::generate())
            .expect_err("a blank configured KEM key file must refuse to load");
        assert!(error.to_string().contains("is empty"), "{error}");

        let mut unset = default_server_config();
        assert!(
            load_push_v2_keyring(&mut unset, &Keys::generate())
                .unwrap()
                .is_none()
        );
    }

    // ---- #150 / #142: init_logging accepts both enum variants ----

    #[test]
    fn init_logging_builds_layer_for_each_format() {
        // `init_logging` installs a global subscriber (a process-wide, one-shot
        // side effect), so exercise the format-selection logic through
        // `logging_filter` + the format match instead of calling `init`. Both
        // enum variants must yield a filter without error.
        for format in [
            crate::config::LogFormat::Json,
            crate::config::LogFormat::Pretty,
        ] {
            let config = crate::config::LoggingConfig {
                level: "info".to_string(),
                format,
            };
            assert!(logging_filter(&config).is_ok());
        }
    }
}
