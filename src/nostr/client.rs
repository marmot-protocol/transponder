//! Nostr relay client implementation.
//!
//! Handles connections to ClearNet relays, optional Tor relays, subscription
//! management, and automatic reconnection.

use std::collections::{BTreeMap, BTreeSet};
use std::future;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use nostr_sdk::prelude::*;
use nostr_sdk::transport::websocket::{DefaultWebsocketTransport, WebSocketTransport};
use tokio::sync::{Notify, RwLock, broadcast, mpsc};
use tracing::{debug, error, info, warn};

use super::intake::RelayIntake;
use crate::config::RelayConfig;
use crate::defaults::NIP59_TIMESTAMP_TWEAK_WINDOW_SECS;
use crate::error::{Error, Result};
use crate::metrics::Metrics;
use crate::shutdown::ShutdownTrigger;

// Type alias to avoid confusion with our RelayStatus
use nostr_sdk::relay::RelayStatus as NostrRelayStatus;
pub(super) type BoxedFuture<'a, T> =
    std::pin::Pin<Box<dyn std::future::Future<Output = T> + Send + 'a>>;

#[cfg(feature = "tor")]
const TOR_FEATURE_ENABLED: bool = true;
#[cfg(not(feature = "tor"))]
const TOR_FEATURE_ENABLED: bool = false;
const RELAY_MONITOR_CHANNEL_SIZE: usize = 64;

/// Largest relay message accepted: the largest gift wrap a valid trigger can
/// produce, with the relay's own JSON escaping allowed for, plus room for the
/// rest of the event (id, keys, signature, tags) and the
/// `["EVENT", <subscription id>, ...]` frame. About 399 KB.
///
/// The SDK default is 5 MiB. Every relay message is parsed before any trigger
/// check runs, so a relay passing large events could otherwise make the server
/// parse and queue far more than any trigger needs.
pub(crate) const MAX_RELAY_MESSAGE_LEN: usize =
    crate::crypto::nip59::json_escaped_len_bound(crate::crypto::nip59::MAX_GIFT_WRAP_CONTENT_LEN)
        + 16 * 1024;

const DEGRADED_RELAY_CLASS_WARNING_GRACE: Duration = Duration::from_secs(10);
/// Delay before retrying relays whose replacement live subscription failed to
/// send. Without a retry, a relay whose REQ never left stays connected but deaf
/// until it disconnects, since no CLOSED or EOSE arrives to trigger recovery.
const LIVE_SUBSCRIPTION_INSTALL_RETRY_DELAY: Duration = Duration::from_secs(5);
/// Grace period before replacing a live gift-wrap subscription that a relay
/// closed. For `auth-required` this lets the client's NIP-42 response land
/// first; for `rate-limited` and similar reasons it avoids hammering the relay.
/// A replacement that is closed again is retried after a doubled delay, up to
/// [`CLOSED_RESUBSCRIBE_MAX_DELAY`].
const CLOSED_RESUBSCRIBE_DELAY: Duration = Duration::from_secs(2);
/// Upper bound on the retry delay for a relay that keeps closing the live
/// subscription, e.g. because NIP-42 never succeeds or reads stay restricted.
const CLOSED_RESUBSCRIBE_MAX_DELAY: Duration = Duration::from_secs(60);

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

#[derive(Debug, Clone)]
struct LiveGiftWrapSubscription {
    id: SubscriptionId,
    state: LiveGiftWrapSubscriptionState,
    /// Subscriptions this relay closed in a row, up to this one.
    closes: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LiveGiftWrapSubscriptionState {
    /// Requested; the relay has not sent EOSE yet.
    Pending,
    /// EOSE received: events on this subscription are new.
    Live,
    /// Closed by the relay; a replacement is due after a delay.
    Closed,
    /// To be replaced now.
    Invalidated,
}

enum LiveGiftWrapInstall {
    Current,
    Replace {
        subscription_id: SubscriptionId,
        previous: Option<LiveGiftWrapSubscription>,
    },
}

/// Relay-scoped state for live-only gift-wrap subscriptions.
///
/// A relay/subscription pair is not eligible for event processing until its
/// matching EOSE has arrived. Replacing or removing an entry immediately makes
/// events from the old subscription stale.
#[derive(Debug, Clone, Default)]
pub(super) struct LiveGiftWrapSubscriptions {
    subscriptions: Arc<RwLock<BTreeMap<RelayUrl, LiveGiftWrapSubscription>>>,
    rebuild: Arc<Notify>,
}

impl LiveGiftWrapSubscriptions {
    #[cfg(test)]
    pub(super) async fn replace_pending(&self, relay_url: RelayUrl, id: SubscriptionId) {
        self.subscriptions.write().await.insert(
            relay_url,
            LiveGiftWrapSubscription {
                id,
                state: LiveGiftWrapSubscriptionState::Pending,
                closes: 0,
            },
        );
    }

    async fn prepare_install(
        &self,
        relay_url: RelayUrl,
        subscription_id: SubscriptionId,
    ) -> LiveGiftWrapInstall {
        let mut subscriptions = self.subscriptions.write().await;
        let previous = subscriptions.get(&relay_url);
        if previous.is_some_and(|subscription| {
            subscription.state != LiveGiftWrapSubscriptionState::Invalidated
        }) {
            return LiveGiftWrapInstall::Current;
        }

        let closes = previous.map_or(0, |subscription| subscription.closes);
        let previous = subscriptions.insert(
            relay_url,
            LiveGiftWrapSubscription {
                id: subscription_id.clone(),
                state: LiveGiftWrapSubscriptionState::Pending,
                closes,
            },
        );
        LiveGiftWrapInstall::Replace {
            subscription_id,
            previous,
        }
    }

    async fn invalidate(&self, relay_url: &RelayUrl) {
        self.subscriptions.write().await.remove(relay_url);
    }

    async fn restore_if_current(
        &self,
        relay_url: &RelayUrl,
        id: &SubscriptionId,
        previous: Option<LiveGiftWrapSubscription>,
    ) {
        let mut subscriptions = self.subscriptions.write().await;
        if subscriptions
            .get(relay_url)
            .is_some_and(|subscription| subscription.id == *id)
        {
            match previous {
                Some(previous) => {
                    subscriptions.insert(relay_url.clone(), previous);
                }
                // A failed first install must stay visible as invalidated:
                // removing it would leave the monitor's retry timer nothing
                // to retry, so a connected relay would stay deaf.
                None => {
                    if let Some(subscription) = subscriptions.get_mut(relay_url) {
                        subscription.state = LiveGiftWrapSubscriptionState::Invalidated;
                    }
                }
            }
        }
    }

    async fn invalidate_all_for_rebuild(&self) {
        for subscription in self.subscriptions.write().await.values_mut() {
            subscription.state = LiveGiftWrapSubscriptionState::Invalidated;
        }
    }

    /// Wait until a rebuild of invalidated subscriptions is requested.
    async fn wait_for_rebuild_request(&self) {
        self.rebuild.notified().await;
    }

    /// Number of relays whose current subscription has passed its EOSE
    /// boundary, i.e. relays that can deliver triggers now.
    async fn live_count(&self) -> usize {
        self.subscriptions
            .read()
            .await
            .values()
            .filter(|subscription| subscription.state == LiveGiftWrapSubscriptionState::Live)
            .count()
    }

    /// Return whether any relay still waits for a replacement subscription.
    async fn has_invalidated(&self) -> bool {
        self.subscriptions
            .read()
            .await
            .values()
            .any(|subscription| subscription.state == LiveGiftWrapSubscriptionState::Invalidated)
    }

    /// Mark a relay's current subscription live after receiving its EOSE.
    ///
    /// Returns `false` without changing anything when `id` is not the pending
    /// subscription of that relay.
    pub(super) async fn mark_eose(&self, relay_url: &RelayUrl, id: &SubscriptionId) -> bool {
        let mut subscriptions = self.subscriptions.write().await;
        let Some(subscription) = subscriptions.get_mut(relay_url).filter(|subscription| {
            subscription.id == *id && subscription.state == LiveGiftWrapSubscriptionState::Pending
        }) else {
            return false;
        };
        subscription.state = LiveGiftWrapSubscriptionState::Live;
        subscription.closes = 0;
        true
    }

    /// Record that a relay closed its current subscription, and replace it
    /// after a delay that doubles while the relay keeps closing.
    ///
    /// A relay can CLOSE the raw live REQ while the socket stays connected:
    /// `auth-required` before the client has answered NIP-42 (e.g. wok with
    /// `restricted_read_kinds`), or `rate-limited`, `error`, and so on. The
    /// pool re-sends only subscriptions it tracks, so without this the relay
    /// would never deliver another trigger. Other relays stay live. A repeated
    /// CLOSED, or one for a subscription already replaced, changes nothing.
    pub(super) async fn closed(&self, relay_url: &RelayUrl, id: &SubscriptionId, message: &str) {
        let attempt = {
            let mut subscriptions = self.subscriptions.write().await;
            let Some(subscription) = subscriptions.get_mut(relay_url).filter(|subscription| {
                subscription.id == *id
                    && matches!(
                        subscription.state,
                        LiveGiftWrapSubscriptionState::Pending
                            | LiveGiftWrapSubscriptionState::Live
                    )
            }) else {
                return;
            };
            subscription.state = LiveGiftWrapSubscriptionState::Closed;
            subscription.closes = subscription.closes.saturating_add(1);
            subscription.closes
        };

        let delay = closed_resubscribe_delay(attempt);
        let reason = closed_reason_prefix(message);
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

        let subscriptions = self.clone();
        let (relay_url, id) = (relay_url.clone(), id.clone());
        tokio::spawn(async move {
            tokio::time::sleep(delay).await;
            subscriptions.resubscribe_relay(&relay_url, &id).await;
        });
    }

    /// Invalidate one relay's subscription after the relay closed it and ask
    /// the monitor to install a replacement on that relay only.
    ///
    /// Returns `false` without changing anything when `id` is no longer the
    /// relay's current subscription or a replacement is already requested, so
    /// a delayed request never tears down a newer subscription.
    async fn resubscribe_relay(&self, relay_url: &RelayUrl, id: &SubscriptionId) -> bool {
        {
            let mut subscriptions = self.subscriptions.write().await;
            let Some(subscription) = subscriptions.get_mut(relay_url) else {
                return false;
            };
            if subscription.id != *id
                || subscription.state == LiveGiftWrapSubscriptionState::Invalidated
            {
                return false;
            }
            subscription.state = LiveGiftWrapSubscriptionState::Invalidated;
        }
        self.rebuild.notify_one();
        true
    }

    /// Return whether this is the current relay/subscription pair and its EOSE
    /// boundary has been observed.
    pub(super) async fn is_live(&self, relay_url: &RelayUrl, id: &SubscriptionId) -> bool {
        self.subscriptions
            .read()
            .await
            .get(relay_url)
            .is_some_and(|subscription| {
                subscription.id == *id && subscription.state == LiveGiftWrapSubscriptionState::Live
            })
    }
}

#[derive(Debug, Clone)]
struct ReconnectAttemptLimiter {
    max_reconnect_attempts: u32,
    attempts_since_connection: Arc<Mutex<BTreeMap<RelayUrl, u32>>>,
}

impl ReconnectAttemptLimiter {
    fn new(max_reconnect_attempts: u32) -> Self {
        Self {
            max_reconnect_attempts,
            attempts_since_connection: Arc::new(Mutex::new(BTreeMap::new())),
        }
    }

    fn attempts_since_connection(&self) -> MutexGuard<'_, BTreeMap<RelayUrl, u32>> {
        self.attempts_since_connection
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn admit_relay_connection(&self, relay_url: &RelayUrl) -> AdmitStatus {
        let mut attempts_since_connection = self.attempts_since_connection();
        let attempts = attempts_since_connection
            .entry(relay_url.clone())
            .or_default();

        if *attempts == self.max_reconnect_attempts.saturating_add(1) {
            warn!(
                attempts = *attempts,
                "Relay remains unavailable after the configured reconnect-attempt threshold; retrying indefinitely"
            );
        }

        *attempts = attempts.saturating_add(1);
        AdmitStatus::success()
    }

    fn reset(&self, relay_url: &RelayUrl) {
        self.attempts_since_connection()
            .insert(relay_url.clone(), 0);
    }

    fn remove(&self, relay_url: &RelayUrl) {
        self.attempts_since_connection().remove(relay_url);
    }
}

impl AdmitPolicy for ReconnectAttemptLimiter {
    fn admit_connection<'a>(
        &'a self,
        relay_url: &'a RelayUrl,
    ) -> BoxedFuture<'a, std::result::Result<AdmitStatus, nostr_sdk::error::Error>> {
        Box::pin(future::ready(Ok(self.admit_relay_connection(relay_url))))
    }
}

fn spawn_reconnect_attempt_monitor(
    monitor: Monitor,
    limiter: ReconnectAttemptLimiter,
    client: Client,
    shutting_down: Arc<AtomicBool>,
    shutdown_trigger: Option<ShutdownTrigger>,
) {
    let notifications = monitor.subscribe();
    std::mem::drop(tokio::spawn(async move {
        run_reconnect_attempt_monitor(notifications, limiter, client).await;
        if !shutting_down.load(Ordering::SeqCst) {
            error!("Relay reconnect-attempt monitor exited unexpectedly");
            if let Some(trigger) = shutdown_trigger {
                trigger.trigger();
            }
        }
    }));
}

fn resync_reconnect_attempts<I>(limiter: &ReconnectAttemptLimiter, relays: I)
where
    I: IntoIterator<Item = (RelayUrl, NostrRelayStatus)>,
{
    for (relay_url, status) in relays {
        match status {
            NostrRelayStatus::Connected => limiter.reset(&relay_url),
            NostrRelayStatus::Shutdown
            | NostrRelayStatus::Terminated
            | NostrRelayStatus::Banned => {
                limiter.remove(&relay_url);
            }
            NostrRelayStatus::Initialized
            | NostrRelayStatus::Pending
            | NostrRelayStatus::Connecting
            | NostrRelayStatus::Disconnected
            | NostrRelayStatus::Sleeping => {}
        }
    }
}

async fn resync_reconnect_attempts_from_client(client: &Client, limiter: &ReconnectAttemptLimiter) {
    let relays = client
        .relays()
        .await
        .into_iter()
        .map(|(relay_url, relay)| (relay_url, relay.status()));
    resync_reconnect_attempts(limiter, relays);
}

fn live_gift_wrap_subscription_filter(server_pubkey: PublicKey, now: u64) -> Filter {
    Filter::new()
        .kind(Kind::GiftWrap)
        .pubkey(server_pubkey)
        .since(Timestamp::from_secs(
            now.saturating_sub(NIP59_TIMESTAMP_TWEAK_WINDOW_SECS),
        ))
        // NIP-01 applies `limit` only to the stored query. The relay keeps the
        // subscription open after EOSE and ignores this limit for live events.
        .limit(0)
}

async fn install_live_gift_wrap_subscription(
    client: &Client,
    subscriptions: &LiveGiftWrapSubscriptions,
    relay_url: RelayUrl,
    server_pubkey: PublicKey,
) -> Result<()> {
    let LiveGiftWrapInstall::Replace {
        subscription_id,
        previous,
    } = subscriptions
        .prepare_install(relay_url.clone(), SubscriptionId::generate())
        .await
    else {
        return Ok(());
    };

    let filter = live_gift_wrap_subscription_filter(server_pubkey, Timestamp::now().as_secs());
    let output = match send_live_subscription_messages(
        client,
        &relay_url,
        previous.as_ref().map(|previous| &previous.id),
        ClientMessage::req(subscription_id.clone(), filter),
    )
    .await
    {
        Ok(output) => output,
        Err(error) => {
            subscriptions
                .restore_if_current(&relay_url, &subscription_id, previous)
                .await;
            return Err(Error::Nostr(format!(
                "Failed to send live subscription: {error}"
            )));
        }
    };

    if output.success.contains_key(&relay_url) {
        return Ok(());
    }

    subscriptions
        .restore_if_current(&relay_url, &subscription_id, previous)
        .await;
    let reason = output
        .failed
        .get(&relay_url)
        .map(String::as_str)
        .unwrap_or("relay did not accept the request");
    Err(Error::Nostr(format!(
        "Failed to send live subscription: {reason}"
    )))
}

async fn send_live_subscription_messages(
    client: &Client,
    relay_url: &RelayUrl,
    previous: Option<&SubscriptionId>,
    request: ClientMessage<'_>,
) -> std::result::Result<nostr_sdk::client::Output<()>, nostr_sdk::error::Error> {
    // CLOSE must precede REQ; abort and restore state if either send fails.
    if let Some(previous) = previous {
        let output = client
            .send_msg(ClientMessage::close(previous.clone()))
            .to([relay_url])
            .await?;
        if !output.success.contains_key(relay_url) {
            return Ok(output);
        }
    }
    client.send_msg(request).to([relay_url]).await
}

async fn install_for_connected_relays(
    client: &Client,
    subscriptions: &LiveGiftWrapSubscriptions,
    server_pubkey: PublicKey,
) -> usize {
    let relays = client.relays().await;
    let mut installed = 0;
    for (relay_url, relay) in relays {
        if relay.status() != NostrRelayStatus::Connected {
            subscriptions.invalidate(&relay_url).await;
            continue;
        }

        match install_live_gift_wrap_subscription(client, subscriptions, relay_url, server_pubkey)
            .await
        {
            Ok(()) => installed += 1,
            Err(error) => {
                warn!(error = %error, "Failed to install live gift-wrap subscription");
            }
        }
    }
    installed
}

async fn run_live_subscription_monitor(
    mut notifications: broadcast::Receiver<MonitorNotification>,
    client: Client,
    subscriptions: LiveGiftWrapSubscriptions,
    server_pubkey: PublicKey,
) {
    let rebuild_request = subscriptions.wait_for_rebuild_request();
    tokio::pin!(rebuild_request);
    // Arm the retry at start too: a relay whose install failed during the
    // initial pass is already invalidated, and nothing else may wake us.
    let mut install_retry_at = subscriptions
        .has_invalidated()
        .await
        .then(|| tokio::time::Instant::now() + LIVE_SUBSCRIPTION_INSTALL_RETRY_DELAY);

    loop {
        tokio::select! {
            _ = tokio::time::sleep_until(
                install_retry_at.unwrap_or_else(tokio::time::Instant::now)
            ), if install_retry_at.is_some() => {
                install_retry_at = None;
                debug!("Retrying failed live gift-wrap subscription installs");
                install_for_connected_relays(&client, &subscriptions, server_pubkey).await;
            }
            _ = &mut rebuild_request => {
                debug!("Rebuilding invalidated live gift-wrap subscriptions");
                // The affected IDs are invalidated before the signal.
                // Installation is idempotent, so a queued Connected status that
                // already replaced them is retained.
                install_for_connected_relays(&client, &subscriptions, server_pubkey).await;
                rebuild_request.set(subscriptions.wait_for_rebuild_request());
            }
            result = notifications.recv() => match result {
                Ok(MonitorNotification::StatusChanged { relay_url, status }) => match status {
                    NostrRelayStatus::Connected => {
                        if let Err(error) = install_live_gift_wrap_subscription(
                            &client,
                            &subscriptions,
                            relay_url,
                            server_pubkey,
                        )
                        .await
                        {
                            warn!(
                                error = %error,
                                "Failed to install live gift-wrap subscription after relay connection"
                            );
                        }
                    }
                    NostrRelayStatus::Initialized
                    | NostrRelayStatus::Pending
                    | NostrRelayStatus::Connecting
                    | NostrRelayStatus::Disconnected
                    | NostrRelayStatus::Sleeping
                    | NostrRelayStatus::Terminated
                    | NostrRelayStatus::Banned
                    | NostrRelayStatus::Shutdown => {
                        subscriptions.invalidate(&relay_url).await;
                    }
                },
                Err(broadcast::error::RecvError::Lagged(skipped)) => {
                    warn!(
                        skipped,
                        "Relay live-subscription monitor lagged; rebuilding current relay subscriptions"
                    );

                    // A lost status transition may hide a complete connection
                    // flap. Fail closed by invalidating every old ID, then install
                    // fresh raw subscriptions only on relays connected now.
                    subscriptions.invalidate_all_for_rebuild().await;
                    install_for_connected_relays(&client, &subscriptions, server_pubkey).await;
                }
                Err(broadcast::error::RecvError::Closed) => break,
            }
        }

        // A failed install restores the relay's invalidated entry. Keep one
        // pending retry while any remain so the relay is not left deaf.
        install_retry_at = if subscriptions.has_invalidated().await {
            install_retry_at.or_else(|| {
                Some(tokio::time::Instant::now() + LIVE_SUBSCRIPTION_INSTALL_RETRY_DELAY)
            })
        } else {
            None
        };
    }
}

async fn run_reconnect_attempt_monitor(
    mut notifications: broadcast::Receiver<MonitorNotification>,
    limiter: ReconnectAttemptLimiter,
    client: Client,
) {
    loop {
        match notifications.recv().await {
            Ok(MonitorNotification::StatusChanged { relay_url, status }) => match status {
                NostrRelayStatus::Connected => limiter.reset(&relay_url),
                NostrRelayStatus::Shutdown
                | NostrRelayStatus::Terminated
                | NostrRelayStatus::Banned => {
                    limiter.remove(&relay_url);
                }
                NostrRelayStatus::Initialized
                | NostrRelayStatus::Pending
                | NostrRelayStatus::Connecting
                | NostrRelayStatus::Disconnected
                | NostrRelayStatus::Sleeping => {}
            },
            Err(broadcast::error::RecvError::Lagged(skipped)) => {
                warn!(
                    skipped,
                    "Relay reconnect attempt monitor lagged; resynchronizing attempt counters from current relay status"
                );
                resync_reconnect_attempts_from_client(&client, &limiter).await;
            }
            Err(broadcast::error::RecvError::Closed) => break,
        }
    }
}

fn relay_options_for_config(config: &RelayConfig) -> RelayOptions {
    RelayOptions::default()
        .retry_interval(Duration::from_secs(config.reconnect_interval_secs))
        .connect_timeout(Duration::from_secs(config.connection_timeout_secs))
}

/// Status of relay connections.
#[derive(Debug, Clone, Default)]
pub struct RelayStatus {
    /// Number of connected ClearNet relays.
    pub clearnet_connected: usize,
    /// Number of connected Tor relays.
    pub tor_connected: usize,
    /// Number of relays with a live gift-wrap subscription (EOSE received),
    /// i.e. relays that are actually delivering triggers.
    pub live_subscriptions: usize,
    /// Total number of configured relays.
    pub total_configured: usize,
}

/// Provenance of a relay: which configured list (`relays.clearnet` vs
/// `relays.onion`) it came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RelayKind {
    Clearnet,
    Onion,
}

/// Classify a relay by the configured list it came from (its provenance).
///
/// Membership in the configured lists is authoritative: a clearnet relay whose
/// URL merely contains `.onion` somewhere (subdomain, path) must not be counted
/// as Tor, and an onion-list relay is Tor regardless of its URL shape. Relays
/// absent from both lists (possible only when relays are added outside
/// `connect()`, e.g. in tests) fall back to a lexical check anchored to the
/// host suffix via [`RelayUrl::is_onion`], never a substring scan.
fn classify_relay_kind(url: &RelayUrl, origins: &BTreeMap<RelayUrl, RelayKind>) -> RelayKind {
    match origins.get(url) {
        Some(kind) => *kind,
        None if url.is_onion() => RelayKind::Onion,
        None => RelayKind::Clearnet,
    }
}

/// Nostr relay client with support for ClearNet and optional Tor relays.
pub struct RelayClient {
    client: Client,
    keys: Keys,
    #[cfg(feature = "tor")]
    tor_transport: Option<Arc<super::tor_transport::TorTransport>>,
    config: RelayConfig,
    monitor: Monitor,
    status: Arc<RwLock<RelayStatus>>,
    /// Provenance of each configured relay, recorded when the relay is added
    /// in [`RelayClient::connect`]. Used by [`RelayClient::refresh_status`] to
    /// classify connected relays by origin list instead of URL shape.
    origins: Mutex<BTreeMap<RelayUrl, RelayKind>>,
    gift_wrap_subscriptions: LiveGiftWrapSubscriptions,
    metrics: Metrics,
    shutting_down: Arc<AtomicBool>,
    shutdown_trigger: Option<ShutdownTrigger>,
}

impl RelayClient {
    /// Create a new relay client with the given keys and configuration.
    ///
    /// The gift wraps it receives are discarded; see
    /// [`Self::with_metrics_and_shutdown_trigger`] to process them.
    #[allow(dead_code)]
    pub async fn new(keys: Keys, config: RelayConfig) -> Result<Self> {
        Self::with_metrics(keys, config, Metrics::new()).await
    }

    /// Like [`Self::new`], with metrics.
    pub async fn with_metrics(keys: Keys, config: RelayConfig, metrics: Metrics) -> Result<Self> {
        Self::with_optional_shutdown_trigger(keys, config, metrics, None)
            .await
            .map(|(client, _events)| client)
    }

    /// Create a relay client with metrics and critical-task shutdown signaling.
    ///
    /// Also returns the queue of new gift wraps. Each is verified and queued
    /// once, whichever relays deliver it. While the queue is full, relays are
    /// read more slowly, so its reader must keep up.
    pub async fn with_metrics_and_shutdown_trigger(
        keys: Keys,
        config: RelayConfig,
        metrics: Metrics,
        shutdown_trigger: ShutdownTrigger,
    ) -> Result<(Self, mpsc::Receiver<Event>)> {
        Self::with_optional_shutdown_trigger(keys, config, metrics, Some(shutdown_trigger)).await
    }

    async fn with_optional_shutdown_trigger(
        keys: Keys,
        config: RelayConfig,
        metrics: Metrics,
        shutdown_trigger: Option<ShutdownTrigger>,
    ) -> Result<(Self, mpsc::Receiver<Event>)> {
        validate_relay_config(&config)?;

        let reconnect_attempt_limiter = ReconnectAttemptLimiter::new(config.max_reconnect_attempts);
        let relay_monitor = Monitor::new(RELAY_MONITOR_CHANNEL_SIZE);
        let shutting_down = Arc::new(AtomicBool::new(false));

        #[cfg(feature = "tor")]
        let tor_transport = if config.onion.is_empty() {
            None
        } else {
            Some(Arc::new(
                super::tor_transport::TorTransport::new(&config)
                    .map_err(|_| Error::Nostr("Failed to configure embedded Tor".into()))?,
            ))
        };
        let transport: Arc<dyn WebSocketTransport> = Arc::new(DefaultWebsocketTransport);
        #[cfg(feature = "tor")]
        let transport = match &tor_transport {
            Some(tor_transport) => tor_transport.clone() as Arc<dyn WebSocketTransport>,
            None => transport,
        };
        let gift_wrap_subscriptions = LiveGiftWrapSubscriptions::default();
        let (intake, events) = RelayIntake::new(
            transport,
            keys.public_key(),
            gift_wrap_subscriptions.clone(),
            metrics.clone(),
        );

        let client = Client::builder()
            .websocket_transport(intake)
            .authenticator(SignerAuthenticator::new(keys.clone()))
            .admit_policy(reconnect_attempt_limiter.clone())
            .monitor(relay_monitor.clone())
            .build();
        spawn_reconnect_attempt_monitor(
            relay_monitor.clone(),
            reconnect_attempt_limiter.clone(),
            client.clone(),
            shutting_down.clone(),
            shutdown_trigger.clone(),
        );

        let total = config.clearnet.len() + config.onion.len();

        metrics.set_relay_counts(config.clearnet.len(), config.onion.len());
        metrics.set_relay_subscription_lookback(NIP59_TIMESTAMP_TWEAK_WINDOW_SECS);

        let relay_client = Self {
            client,
            keys,
            #[cfg(feature = "tor")]
            tor_transport,
            config,
            monitor: relay_monitor,
            status: Arc::new(RwLock::new(RelayStatus {
                clearnet_connected: 0,
                tor_connected: 0,
                total_configured: total,
                live_subscriptions: 0,
            })),
            origins: Mutex::new(BTreeMap::new()),
            gift_wrap_subscriptions,
            metrics,
            shutting_down,
            shutdown_trigger,
        };
        Ok((relay_client, events))
    }

    fn origins(&self) -> MutexGuard<'_, BTreeMap<RelayUrl, RelayKind>> {
        self.origins
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Connect to all configured relays.
    ///
    /// This method initiates connections to all configured relays and waits up to
    /// `connection_timeout_secs` for at least one relay to establish a connection.
    /// The timeout allows for network latency and relay responsiveness during startup.
    pub async fn connect(&self) -> Result<()> {
        // Add ClearNet relays
        for url in &self.config.clearnet {
            match self.add_configured_relay(url, RelayKind::Clearnet).await {
                Ok(_) => {
                    debug!(relay = %url, "Added ClearNet relay");
                }
                Err(e) => {
                    warn!(relay = %url, error = %e, "Failed to add ClearNet relay");
                }
            }
        }

        // Add onion relays; Transponder owns their direct embedded-Arti transport.
        for url in &self.config.onion {
            match self.add_configured_relay(url, RelayKind::Onion).await {
                Ok(_) => {
                    debug!(relay = %url, "Added Tor relay");
                }
                Err(e) => {
                    warn!(relay = %url, error = %e, "Failed to add Tor relay");
                }
            }
        }

        info!(
            clearnet = self.config.clearnet.len(),
            tor = self.config.onion.len(),
            "Configured relay subscriptions"
        );

        // Connect to all added relays (nostr-sdk connects in the background)
        self.client.connect().await;

        // Wait for at least one relay to connect with timeout
        let timeout = Duration::from_secs(self.config.connection_timeout_secs);
        let poll_interval = Duration::from_millis(100);
        let start = std::time::Instant::now();

        info!(
            timeout_secs = self.config.connection_timeout_secs,
            "Waiting for relay connections"
        );

        loop {
            self.refresh_status().await;
            let status = self.status.read().await;
            let connected = status.clearnet_connected + status.tor_connected;
            let elapsed = start.elapsed();

            if relay_startup_ready(&self.config, &status, elapsed) {
                info!(
                    clearnet = status.clearnet_connected,
                    tor = status.tor_connected,
                    total = status.total_configured,
                    elapsed_ms = elapsed.as_millis() as u64,
                    "Connected to relays"
                );

                warn_on_degraded_relay_classes(&self.config, &status);

                return Ok(());
            } else if connected > 0 {
                debug!(
                    clearnet = status.clearnet_connected,
                    tor = status.tor_connected,
                    total = status.total_configured,
                    elapsed_ms = elapsed.as_millis() as u64,
                    grace_ms = relay_class_warning_grace(&self.config).as_millis() as u64,
                    "Waiting briefly for slower configured relay classes before startup degraded warning"
                );
            }

            if elapsed >= timeout {
                warn!(
                    timeout_secs = self.config.connection_timeout_secs,
                    total_configured = status.total_configured,
                    "Timeout waiting for relay connections"
                );
                return Err(Error::Nostr(format!(
                    "Failed to connect to any relay within {} seconds",
                    self.config.connection_timeout_secs
                )));
            }

            drop(status); // Release lock before sleeping
            tokio::time::sleep(poll_interval).await;
        }
    }

    /// Subscribe to newly published gift-wrapped events for the server's public
    /// key without replaying relay history.
    pub async fn subscribe(&self, server_pubkey: PublicKey) -> Result<()> {
        debug!(
            pubkey = %server_pubkey,
            timestamp_filter_lookback_secs = NIP59_TIMESTAMP_TWEAK_WINDOW_SECS,
            "Subscribing to live gift wrap events"
        );

        // Subscribe to monitor notifications before the initial relay snapshot
        // so a concurrent connection transition is queued for reconciliation.
        let notifications = self.monitor.subscribe();
        let installed = install_for_connected_relays(
            &self.client,
            &self.gift_wrap_subscriptions,
            server_pubkey,
        )
        .await;
        if installed == 0 {
            return Err(Error::Nostr(
                "Failed to install a live gift-wrap subscription on any connected relay".into(),
            ));
        }

        let client = self.client.clone();
        let subscriptions = self.gift_wrap_subscriptions.clone();
        let shutting_down = self.shutting_down.clone();
        let shutdown_trigger = self.shutdown_trigger.clone();
        std::mem::drop(tokio::spawn(async move {
            run_live_subscription_monitor(notifications, client, subscriptions, server_pubkey)
                .await;
            if !shutting_down.load(Ordering::SeqCst) {
                error!("Relay live-subscription monitor exited unexpectedly");
                if let Some(trigger) = shutdown_trigger {
                    trigger.trigger();
                }
            }
        }));

        info!("Subscribed to live gift wrap events");
        Ok(())
    }

    /// Recompute the relay connection status and publish it.
    ///
    /// This is the only place the cached [`RelayStatus`] and the
    /// `transponder_relays_connected` gauges are written: it enumerates the
    /// relay pool, classifies each connected relay by the configured list it
    /// came from (see `classify_relay_kind`), and stores the result. It is
    /// driven by `connect()` while polling for the first connection and by
    /// `run_relays` in `app.rs` after that — never by the read paths
    /// ([`Self::get_status`]/[`Self::is_connected`]), so readiness probes are
    /// side-effect-free and the gauges update on refresh cadence, not probe
    /// cadence.
    pub async fn refresh_status(&self) {
        let relays = self.client.relays().await;

        let mut clearnet = 0;
        let mut tor = 0;

        {
            let origins = self.origins();
            for (url, relay) in &relays {
                if relay.status() == NostrRelayStatus::Connected {
                    match classify_relay_kind(url, &origins) {
                        RelayKind::Clearnet => clearnet += 1,
                        RelayKind::Onion => tor += 1,
                    }
                }
            }
        }

        self.metrics.set_relays_connected("clearnet", clearnet);
        self.metrics.set_relays_connected("onion", tor);
        let live_subscriptions = self.gift_wrap_subscriptions.live_count().await;
        self.metrics
            .set_relay_live_subscriptions(live_subscriptions);

        let mut status = self.status.write().await;
        status.clearnet_connected = clearnet;
        status.tor_connected = tor;
        status.live_subscriptions = live_subscriptions;
    }

    /// Get the current relay connection status.
    ///
    /// Pure read of the cached status snapshot: no relay-pool enumeration, no
    /// gauge writes, no write-lock acquisition. The snapshot is kept fresh by
    /// [`Self::refresh_status`].
    pub async fn get_status(&self) -> RelayStatus {
        self.status.read().await.clone()
    }

    /// Check if at least one relay is connected.
    ///
    /// Pure read of the cached status snapshot (see [`Self::get_status`]).
    pub async fn is_connected(&self) -> bool {
        let status = self.get_status().await;
        status.clearnet_connected + status.tor_connected > 0
    }

    /// Check if at least one relay has a live gift-wrap subscription.
    ///
    /// A connected socket alone does not deliver triggers: a relay can CLOSE
    /// the REQ or withhold EOSE while staying connected. Pure read of the
    /// cached status snapshot (see [`Self::get_status`]).
    pub async fn is_receiving(&self) -> bool {
        self.get_status().await.live_subscriptions > 0
    }

    /// Disconnect from all relays.
    pub async fn disconnect(&self) -> Result<()> {
        self.shutting_down.store(true, Ordering::SeqCst);
        #[cfg(feature = "tor")]
        if let Some(transport) = &self.tor_transport {
            transport.shutdown();
        }
        info!("Disconnecting from all relays");
        self.client.disconnect().await;
        Ok(())
    }

    async fn add_configured_relay(
        &self,
        url: &str,
        kind: RelayKind,
    ) -> std::result::Result<bool, String> {
        let added = self
            .client
            .add_relay(url)
            .opts(relay_options_for_config(&self.config))
            .await
            .map_err(|e| e.to_string())?;

        // Record which configured list the relay came from so status
        // refreshes classify it by provenance instead of guessing from the
        // URL string. Parsing cannot realistically fail here (the pool just
        // accepted the same string), but a parse failure only means the relay
        // falls back to the lexical classification.
        if let Ok(relay_url) = RelayUrl::parse(url) {
            self.origins().insert(relay_url, kind);
        }

        Ok(added)
    }

    /// Get the underlying nostr-sdk client.
    #[allow(dead_code)]
    pub fn inner(&self) -> &Client {
        &self.client
    }

    /// Publish a kind 10050 event to advertise inbox relays.
    ///
    /// Returns `Ok(())` when a relay accepted the list, the published list is
    /// already current, or no relays are configured. A failure to reach any
    /// relay (an outright send error or a send whose `success` set is empty)
    /// increments `transponder_inbox_relay_publish_failed_total` and returns
    /// `Err` without logging, so the caller decides how to log and retry.
    pub async fn publish_inbox_relays(&self) -> Result<()> {
        let relay_urls = self.configured_inbox_relays();

        if relay_urls.is_empty() {
            warn!("No relays configured for kind 10050 publication");
            return Ok(());
        }

        if !should_publish_inbox_relay_event(self.inbox_relay_event_is_current(&relay_urls).await) {
            info!("Skipping kind 10050 publish; inbox relay list unchanged");
            return Ok(());
        }

        let relay_tags: Vec<Tag> = relay_urls
            .iter()
            .map(|url| Tag::custom("relay", [url.as_str()]))
            .collect();
        let builder = EventBuilder::new(Kind::Custom(10050), "").tags(relay_tags);

        let event = builder
            .finalize(&self.keys)
            .map_err(|_| Error::Nostr("Failed to sign inbox relay list".into()))?;
        match self.client.send_event(&event).await {
            Ok(output) if !output.success.is_empty() => {
                debug!(event_id = %output.id(), "Published kind 10050 inbox relay list");
                info!("Published kind 10050 inbox relay list");
                Ok(())
            }
            Ok(output) => {
                self.record_inbox_relay_publish_failed();
                Err(Error::Nostr(format!(
                    "kind 10050 event reached no relay ({} failed)",
                    output.failed.len()
                )))
            }
            Err(e) => {
                self.record_inbox_relay_publish_failed();
                Err(Error::Nostr(format!(
                    "Failed to publish kind 10050 event: {e}"
                )))
            }
        }
    }

    fn record_inbox_relay_publish_failed(&self) {
        self.metrics.record_inbox_relay_publish_failed();
    }

    /// The configured relay URLs to advertise, as raw config strings.
    ///
    /// The `relay`-tag values published in the kind-10050 event preserve the
    /// operator's exact spelling; change-detection normalizes separately (see
    /// [`Self::inbox_relay_event_is_current`]).
    fn configured_inbox_relays(&self) -> BTreeSet<String> {
        self.config
            .clearnet
            .iter()
            .chain(self.config.onion.iter())
            .cloned()
            .collect()
    }

    async fn inbox_relay_event_is_current(&self, relay_urls: &BTreeSet<String>) -> Result<bool> {
        let public_key = self.keys.public_key();

        let filter = Filter::new()
            .kind(Kind::Custom(10050))
            .author(public_key)
            .limit(1);
        let events = self
            .client
            // Use the operator's relay timeout rather than a fixed two-second
            // window that routinely looks empty on Tor/high-latency relays and
            // causes a needless replaceable-event republish.
            .fetch_events(filter)
            .timeout(Duration::from_secs(self.config.connection_timeout_secs))
            .await
            .map_err(|e| Error::Nostr(format!("Failed to fetch existing kind 10050 event: {e}")))?;

        // kind 10050 is replaceable: compare against the newest fetched event by
        // `created_at`, not an arbitrary `events.first()` that can land on a
        // stale reply from a slow/secondary relay.
        let Some(newest) = events.iter().max_by_key(|event| event.created_at) else {
            return Ok(false);
        };

        // Normalize both sides through `RelayUrl` before comparing so cosmetic
        // differences (trailing slash, host case) between the config spelling
        // and the published tag do not trigger a spurious republish. Config
        // entries are already validated, so a parse failure there is a real
        // error; unparseable tag values on the network side are skipped.
        let configured = normalize_relay_urls(relay_urls.iter().map(String::as_str))?;
        let published = normalize_relay_tags(newest);

        Ok(configured == published)
    }
}

fn should_publish_inbox_relay_event(current: Result<bool>) -> bool {
    match current {
        Ok(is_current) => !is_current,
        Err(e) => {
            warn!(
                error = %e,
                "Publishing kind 10050 inbox relay list because existing relay list could not be verified"
            );
            true
        }
    }
}

fn relay_class_warning_grace(config: &RelayConfig) -> Duration {
    Duration::from_secs(config.connection_timeout_secs).min(DEGRADED_RELAY_CLASS_WARNING_GRACE)
}

fn relay_startup_ready(config: &RelayConfig, status: &RelayStatus, elapsed: Duration) -> bool {
    let connected = status.clearnet_connected + status.tor_connected;
    if connected == 0 {
        return false;
    }

    let (clearnet_degraded, tor_degraded) = degraded_relay_classes(config, status);
    !(clearnet_degraded || tor_degraded) || elapsed >= relay_class_warning_grace(config)
}

/// Normalize an iterator of config relay strings into a canonical set.
///
/// Returns an error if any entry fails to parse; config URLs are validated at
/// startup, so a failure here is a real misconfiguration rather than
/// network-supplied noise.
fn normalize_relay_urls<'a, I>(urls: I) -> Result<BTreeSet<RelayUrl>>
where
    I: IntoIterator<Item = &'a str>,
{
    urls.into_iter()
        .map(|url| {
            RelayUrl::parse(url)
                .map_err(|e| Error::Nostr(format!("Invalid configured relay URL '{url}': {e}")))
        })
        .collect()
}

/// Collect the `relay`-tag relay URLs from an event, normalized through
/// [`RelayUrl`]. Unparseable tag values are skipped rather than failing the
/// comparison, since the event is network-supplied.
fn normalize_relay_tags(event: &Event) -> BTreeSet<RelayUrl> {
    nip17::extract_relay_list(event).collect()
}

fn warn_on_degraded_relay_classes(config: &RelayConfig, status: &RelayStatus) {
    let (clearnet_degraded, tor_degraded) = degraded_relay_classes(config, status);

    // A configured relay class with zero live connections silently degrades
    // the deployment's guarantees: losing all Tor relays weakens the privacy
    // property, losing all ClearNet relays weakens reachability. Warn
    // prominently for each such class.
    if clearnet_degraded {
        warn!(
            configured = config.clearnet.len(),
            "No ClearNet relays connected at startup; configured ClearNet relays are all down"
        );
    }

    if tor_degraded {
        warn!(
            configured = config.onion.len(),
            "No Tor relays connected at startup; privacy is degraded because configured Tor relays are all down"
        );
    }
}

fn degraded_relay_classes(config: &RelayConfig, status: &RelayStatus) -> (bool, bool) {
    (
        degraded_relay_class(config.clearnet.len(), status.clearnet_connected),
        degraded_relay_class(config.onion.len(), status.tor_connected),
    )
}

/// Returns `true` when a relay class is configured but has zero live
/// connections, signalling a degraded startup for that class.
fn degraded_relay_class(configured: usize, connected: usize) -> bool {
    configured > 0 && connected == 0
}

fn validate_relay_config(config: &RelayConfig) -> Result<()> {
    // The address can identify a private relay, and errors at startup also go to
    // GlitchTip. So they say which entry is wrong, but not what it says.
    let wrong = |setting: &str, index: usize, problem: String| {
        Error::Nostr(format!("Entry {} of {setting} {problem}", index + 1))
    };

    for (index, url) in config.clearnet.iter().enumerate() {
        validate_clearnet_relay_url(url, config.allow_unencrypted_clearnet_relays)
            .map_err(|problem| wrong("relays.clearnet", index, problem))?;
    }

    if !TOR_FEATURE_ENABLED && !config.onion.is_empty() {
        return Err(Error::Nostr(
            "Onion relays are configured, but this build does not include Tor support. Rebuild with `--features tor`.".to_string(),
        ));
    }

    // Validate the onion list symmetrically with clearnet: without this, a
    // plaintext `ws://` or a misspelled `.onion` entry passed config validation
    // and was added blindly, defeating the wss-only TLS enforcement and
    // silently routing traffic over clearnet at connect time (only a `warn!`).
    for (index, url) in config.onion.iter().enumerate() {
        validate_onion_relay_url(url).map_err(|problem| wrong("relays.onion", index, problem))?;
    }

    Ok(())
}

/// Reject malformed, onion-hosted or unencrypted entries in the clearnet relay
/// list. The error says what is wrong with the entry, but not its address.
///
/// Provenance selects the transport, so accepting a `.onion` host here would
/// deliberately dial it outside Tor and expose the hidden-service address to
/// clearnet DNS. Parsing at startup also prevents a malformed `wss://` entry
/// from being silently dropped later while the live relay set shrinks.
fn validate_clearnet_relay_url(
    url: &str,
    allow_unencrypted: bool,
) -> std::result::Result<(), String> {
    let parsed =
        RelayUrl::parse(url).map_err(|e| format!("is not a valid ws:// or wss:// URL: {e}"))?;

    if parsed.is_onion() {
        return Err("must not have a .onion host; configure it under relays.onion".into());
    }

    if clearnet_relay_uses_tls(url) {
        return Ok(());
    }

    if !clearnet_relay_uses_plaintext_ws(url) {
        return Err("must use wss://".into());
    }

    if !allow_unencrypted {
        return Err("must use wss://; set relays.allow_unencrypted_clearnet_relays=true only for local development".into());
    }

    warn!(
        relay = %url,
        "Unencrypted ClearNet relay URL explicitly allowed; use only for local development"
    );
    Ok(())
}

/// Rejects an onion relay URL that does not parse as a `ws://`/`wss://` URL
/// with a `.onion` host.
///
/// A plaintext `ws://` entry in `relays.onion` would defeat the wss-only TLS
/// enforcement, and a typo'd `.onion` URL would be silently dropped at connect
/// time — either way the deployment degrades to clearnet without a hard
/// failure. Parsing through nostr-sdk's [`RelayUrl`] (the same type the pool
/// uses) rejects both fast at startup with a named error.
fn validate_onion_relay_url(url: &str) -> std::result::Result<(), String> {
    let parsed =
        RelayUrl::parse(url).map_err(|e| format!("is not a valid ws:// or wss:// URL: {e}"))?;

    if !parsed.is_onion() {
        return Err("must have a .onion host".into());
    }

    Ok(())
}

fn clearnet_relay_uses_tls(url: &str) -> bool {
    clearnet_relay_scheme(url).is_some_and(|scheme| scheme.eq_ignore_ascii_case("wss"))
}

fn clearnet_relay_uses_plaintext_ws(url: &str) -> bool {
    clearnet_relay_scheme(url).is_some_and(|scheme| scheme.eq_ignore_ascii_case("ws"))
}

fn clearnet_relay_scheme(url: &str) -> Option<&str> {
    url.split_once("://").map(|(scheme, _)| scheme)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_metrics::{counter_value, gauge_value};
    use crate::test_support::test_relay_config;

    async fn receive_eose(
        notifications: &mut (impl StreamExt<Item = ClientNotification> + Unpin),
        relay_url: &RelayUrl,
        timeout: std::time::Duration,
    ) -> Option<SubscriptionId> {
        tokio::time::timeout(timeout, async {
            while let Some(notification) = notifications.next().await {
                if let ClientNotification::Message {
                    relay_url: received_url,
                    message,
                } = notification
                    && received_url == *relay_url
                    && let RelayMessage::EndOfStoredEvents(subscription_id) = *message
                {
                    return Some(subscription_id.into_owned());
                }
            }
            None
        })
        .await
        .ok()
        .flatten()
    }

    async fn next_event(events: &mut mpsc::Receiver<Event>) -> Event {
        tokio::time::timeout(Duration::from_secs(5), events.recv())
            .await
            .expect("the relay must deliver the gift wrap")
            .expect("the event queue must stay open")
    }

    #[test]
    fn test_degraded_relay_class_flags_configured_class_with_no_connections() {
        // A configured class with zero live connections is degraded.
        assert!(degraded_relay_class(2, 0));
        // A configured class with at least one connection is healthy.
        assert!(!degraded_relay_class(2, 1));
        // An unconfigured class is never considered degraded.
        assert!(!degraded_relay_class(0, 0));
    }

    #[test]
    fn test_degraded_relay_classes_and_startup_warnings_cover_each_configured_class() {
        let config = RelayConfig {
            clearnet: vec!["wss://relay.example.com".to_string()],
            allow_unencrypted_clearnet_relays: false,
            onion: vec!["wss://example.onion".to_string()],
            tor_data_dir: String::new(),
            reconnect_interval_secs: 5,
            max_reconnect_attempts: 10,
            connection_timeout_secs: 5,
        };

        for (status, expected) in [
            (
                RelayStatus {
                    clearnet_connected: 0,
                    tor_connected: 1,
                    total_configured: 2,
                    live_subscriptions: 0,
                },
                (true, false),
            ),
            (
                RelayStatus {
                    clearnet_connected: 1,
                    tor_connected: 0,
                    total_configured: 2,
                    live_subscriptions: 0,
                },
                (false, true),
            ),
            (
                RelayStatus {
                    clearnet_connected: 1,
                    tor_connected: 1,
                    total_configured: 2,
                    live_subscriptions: 0,
                },
                (false, false),
            ),
        ] {
            assert_eq!(degraded_relay_classes(&config, &status), expected);
            warn_on_degraded_relay_classes(&config, &status);
        }
    }

    #[test]
    fn test_relay_startup_waits_before_warning_for_missing_configured_class() {
        let config = RelayConfig {
            clearnet: vec!["wss://relay.example.com".to_string()],
            allow_unencrypted_clearnet_relays: false,
            onion: vec!["wss://example.onion".to_string()],
            tor_data_dir: String::new(),
            reconnect_interval_secs: 5,
            max_reconnect_attempts: 10,
            connection_timeout_secs: 30,
        };
        let clearnet_only = RelayStatus {
            clearnet_connected: 1,
            tor_connected: 0,
            total_configured: 2,
            live_subscriptions: 0,
        };
        let all_classes = RelayStatus {
            clearnet_connected: 1,
            tor_connected: 1,
            total_configured: 2,
            live_subscriptions: 0,
        };

        assert!(
            !relay_startup_ready(&config, &clearnet_only, Duration::from_secs(1)),
            "first clearnet connection should not immediately emit a Tor-degraded warning"
        );
        assert!(
            relay_startup_ready(&config, &all_classes, Duration::from_secs(1)),
            "startup can finish immediately once every configured relay class is represented"
        );
        assert!(
            relay_startup_ready(&config, &clearnet_only, DEGRADED_RELAY_CLASS_WARNING_GRACE),
            "startup should eventually proceed with a real degraded-class warning"
        );
    }

    #[test]
    fn test_relay_startup_grace_is_capped_by_connection_timeout() {
        let config = RelayConfig {
            clearnet: vec!["wss://relay.example.com".to_string()],
            allow_unencrypted_clearnet_relays: false,
            onion: vec!["wss://example.onion".to_string()],
            tor_data_dir: String::new(),
            reconnect_interval_secs: 5,
            max_reconnect_attempts: 10,
            connection_timeout_secs: 2,
        };

        assert_eq!(relay_class_warning_grace(&config), Duration::from_secs(2));
    }

    #[test]
    fn test_relay_status_default() {
        let status = RelayStatus::default();
        assert_eq!(status.clearnet_connected, 0);
        assert_eq!(status.tor_connected, 0);
        assert_eq!(status.total_configured, 0);
    }

    #[test]
    fn test_classify_relay_kind_prefers_provenance_over_url_shape() {
        let onion_by_provenance = RelayUrl::parse("wss://127.0.0.1:2121").unwrap();
        let clearnet_with_onion_label =
            RelayUrl::parse("wss://relay.onionmail.example.com").unwrap();

        let mut origins = BTreeMap::new();
        origins.insert(onion_by_provenance.clone(), RelayKind::Onion);
        origins.insert(clearnet_with_onion_label.clone(), RelayKind::Clearnet);

        // Membership in the configured lists is authoritative: an onion-list
        // relay counts as Tor even without a .onion host...
        assert_eq!(
            classify_relay_kind(&onion_by_provenance, &origins),
            RelayKind::Onion
        );
        // ...and a clearnet relay whose host merely contains ".onion" is not
        // misreported as Tor.
        assert_eq!(
            classify_relay_kind(&clearnet_with_onion_label, &origins),
            RelayKind::Clearnet
        );
    }

    #[test]
    fn test_classify_relay_kind_fallback_anchors_to_onion_host_suffix() {
        let origins = BTreeMap::new();
        let onion = RelayUrl::parse("wss://example.onion").unwrap();
        let clearnet = RelayUrl::parse("wss://relay.example.com").unwrap();
        let onion_substring = RelayUrl::parse("wss://relay.onionmail.example.com").unwrap();

        // Unknown relays fall back to the host-suffix check.
        assert_eq!(classify_relay_kind(&onion, &origins), RelayKind::Onion);
        assert_eq!(
            classify_relay_kind(&clearnet, &origins),
            RelayKind::Clearnet
        );
        // The fallback must not degrade to a substring scan over the URL.
        assert_eq!(
            classify_relay_kind(&onion_substring, &origins),
            RelayKind::Clearnet
        );
    }

    #[tokio::test]
    async fn test_connect_records_clearnet_provenance() {
        use nostr_sdk::local_relay::MockRelay;

        let mock = MockRelay::run().await.unwrap();
        let relay_url = mock.url().await;

        let config = test_relay_config(vec![relay_url.to_string()]);
        let client = RelayClient::new(Keys::generate(), config).await.unwrap();
        client.connect().await.unwrap();

        let parsed = RelayUrl::parse(&relay_url.to_string()).unwrap();
        assert_eq!(
            client.origins().get(&parsed).copied(),
            Some(RelayKind::Clearnet),
            "connect() must record which configured list each relay came from"
        );

        client.disconnect().await.unwrap();
    }

    #[tokio::test]
    async fn the_metrics_show_the_state_of_the_relays() {
        use nostr_sdk::local_relay::MockRelay;

        let relay = MockRelay::run().await.unwrap();
        let config = test_relay_config(vec![relay.url().await.to_string()]);
        let metrics = Metrics::new();
        let keys = Keys::generate();
        let client = RelayClient::with_metrics(keys.clone(), config, metrics.clone());
        let client = client.await.unwrap();
        let by_type =
            |name| ["clearnet", "onion"].map(|kind| gauge_value(&metrics, name, &[("type", kind)]));
        let live = || gauge_value(&metrics, "transponder_relay_live_subscriptions", &[]);

        assert_eq!(by_type("transponder_relays_configured"), [1.0, 0.0]);
        let lookback = "transponder_relay_subscription_lookback_seconds";
        let two_days = 2.0 * 24.0 * 60.0 * 60.0;
        assert_eq!(gauge_value(&metrics, lookback, &[]), two_days);

        client.connect().await.unwrap();
        assert_eq!(by_type("transponder_relays_connected"), [1.0, 0.0]);
        assert_eq!(live(), 0.0);

        client.subscribe(keys.public_key()).await.unwrap();
        tokio::time::timeout(Duration::from_secs(5), async {
            while live() == 0.0 {
                tokio::time::sleep(Duration::from_millis(10)).await;
                client.refresh_status().await;
            }
        })
        .await
        .expect("the relay confirms the subscription");
        assert_eq!(live(), 1.0);
        client.disconnect().await.unwrap();
    }

    #[tokio::test]
    async fn test_refresh_status_updates_gauges_on_refresh_not_on_reads() {
        use nostr_sdk::local_relay::MockRelay;

        let mock = MockRelay::run().await.unwrap();
        let relay_url = mock.url().await;

        let keys = Keys::generate();
        let config = test_relay_config(vec![relay_url.to_string()]);
        let metrics = Metrics::new();

        let client = RelayClient::with_metrics(keys, config, metrics.clone())
            .await
            .unwrap();
        client.client.add_relay(&relay_url).await.unwrap();
        client.client.connect().await;
        tokio::time::sleep(Duration::from_millis(100)).await;

        // Reads never touch the gauges: despite the live connection, nothing
        // has refreshed yet, so the gauge family has not even been written.
        let _ = client.get_status().await;
        let _ = client.is_connected().await;
        assert!(
            !metrics
                .gather()
                .iter()
                .any(|family| family.name() == "transponder_relays_connected"),
            "pure reads must not write the relays_connected gauges"
        );

        client.refresh_status().await;
        assert_eq!(
            gauge_value(
                &metrics,
                "transponder_relays_connected",
                &[("type", "clearnet")]
            ),
            1.0,
            "an explicit refresh must publish the recomputed gauge"
        );

        client.disconnect().await.unwrap();
    }

    #[test]
    fn test_relay_options_use_configured_reconnect_interval() {
        let mut config = test_relay_config(vec![]);
        config.reconnect_interval_secs = 17;

        let opts = relay_options_for_config(&config);
        let debug = format!("{opts:?}");

        assert!(
            debug.contains("retry_interval: 17s"),
            "relay options must use configured retry interval, got: {debug}"
        );
    }

    #[cfg(feature = "tor")]
    #[tokio::test]
    async fn test_embedded_tor_adapter_installed_only_for_onion_configuration() {
        let config = test_relay_config(vec![]);
        let direct = RelayClient::new(Keys::generate(), config.clone())
            .await
            .unwrap();
        assert!(direct.tor_transport.is_none());
        let mut onion_config = config;
        onion_config.onion = vec!["ws://example.onion".into()];
        let onion = RelayClient::new(Keys::generate(), onion_config)
            .await
            .unwrap();
        assert!(onion.tor_transport.is_some());
        onion.disconnect().await.unwrap();
        direct.disconnect().await.unwrap();
    }

    #[test]
    fn test_reconnect_attempt_limiter_never_permanently_rejects_recovery() {
        let limiter = ReconnectAttemptLimiter::new(1);
        let relay_url = RelayUrl::parse("wss://relay.example.com").unwrap();

        assert_eq!(
            limiter.admit_relay_connection(&relay_url),
            AdmitStatus::Success
        );
        assert_eq!(
            limiter.admit_relay_connection(&relay_url),
            AdmitStatus::Success
        );
        assert_eq!(
            limiter.admit_relay_connection(&relay_url),
            AdmitStatus::Success
        );
        assert_eq!(
            limiter.attempts_since_connection().get(&relay_url),
            Some(&3)
        );

        limiter.reset(&relay_url);
        assert_eq!(
            limiter.admit_relay_connection(&relay_url),
            AdmitStatus::Success,
            "successful relay connection should reset the reconnect-attempt counter"
        );
    }

    #[tokio::test]
    async fn test_admit_policy_keeps_retrying_after_threshold() {
        let limiter = ReconnectAttemptLimiter::new(0);
        let relay_url = RelayUrl::parse("wss://relay.example.com").unwrap();

        // Exercise the AdmitPolicy trait entry point the relay pool calls.
        let first = AdmitPolicy::admit_connection(&limiter, &relay_url)
            .await
            .unwrap();
        assert_eq!(first, AdmitStatus::Success);

        let second = AdmitPolicy::admit_connection(&limiter, &relay_url)
            .await
            .unwrap();
        assert_eq!(second, AdmitStatus::Success);
    }

    #[test]
    fn test_reconnect_attempt_limiter_remove_clears_tracked_state() {
        let limiter = ReconnectAttemptLimiter::new(0);
        let relay_url = RelayUrl::parse("wss://relay.example.com").unwrap();

        assert_eq!(
            limiter.admit_relay_connection(&relay_url),
            AdmitStatus::Success
        );
        assert_eq!(
            limiter.admit_relay_connection(&relay_url),
            AdmitStatus::Success
        );

        limiter.remove(&relay_url);
        assert!(
            !limiter.attempts_since_connection().contains_key(&relay_url),
            "remove must drop the relay's entry so the map cannot grow unbounded"
        );
        assert_eq!(
            limiter.admit_relay_connection(&relay_url),
            AdmitStatus::Success,
            "a removed relay starts over with a fresh attempt budget"
        );
    }

    #[tokio::test]
    async fn test_reconnect_attempt_monitor_resets_and_removes_counters() {
        let limiter = ReconnectAttemptLimiter::new(0);
        let connected_url = RelayUrl::parse("wss://connected.example.com").unwrap();
        let terminated_url = RelayUrl::parse("wss://terminated.example.com").unwrap();

        // Exhaust both relays' budgets so the monitor's effect is observable.
        for url in [&connected_url, &terminated_url] {
            assert_eq!(limiter.admit_relay_connection(url), AdmitStatus::Success);
            assert_eq!(limiter.admit_relay_connection(url), AdmitStatus::Success);
        }

        let (sender, receiver) = broadcast::channel(8);
        let monitor_task = tokio::spawn(run_reconnect_attempt_monitor(
            receiver,
            limiter.clone(),
            Client::default(),
        ));

        sender
            .send(MonitorNotification::StatusChanged {
                relay_url: connected_url.clone(),
                status: NostrRelayStatus::Connected,
            })
            .unwrap();
        sender
            .send(MonitorNotification::StatusChanged {
                relay_url: terminated_url.clone(),
                status: NostrRelayStatus::Terminated,
            })
            .unwrap();
        // Ignored transitions must not disturb the counters.
        sender
            .send(MonitorNotification::StatusChanged {
                relay_url: connected_url.clone(),
                status: NostrRelayStatus::Connecting,
            })
            .unwrap();
        drop(sender);

        // Channel closed -> the monitor loop exits; all sends were processed.
        tokio::time::timeout(Duration::from_secs(5), monitor_task)
            .await
            .expect("monitor task must exit when the channel closes")
            .unwrap();

        assert_eq!(
            limiter.attempts_since_connection().get(&connected_url),
            Some(&0),
            "Connected must reset the counter to zero"
        );
        assert!(
            !limiter
                .attempts_since_connection()
                .contains_key(&terminated_url),
            "Terminated must remove the relay's entry"
        );
        assert_eq!(
            limiter.admit_relay_connection(&connected_url),
            AdmitStatus::Success
        );
        assert_eq!(
            limiter.admit_relay_connection(&terminated_url),
            AdmitStatus::Success
        );
    }

    #[test]
    fn test_reconnect_attempt_lag_resyncs_current_relay_statuses() {
        let limiter = ReconnectAttemptLimiter::new(0);
        let connected_url = RelayUrl::parse("wss://connected.example.com").unwrap();
        let terminated_url = RelayUrl::parse("wss://terminated.example.com").unwrap();
        let disconnected_url = RelayUrl::parse("wss://disconnected.example.com").unwrap();

        for url in [&connected_url, &terminated_url, &disconnected_url] {
            assert_eq!(limiter.admit_relay_connection(url), AdmitStatus::Success);
            assert_eq!(limiter.admit_relay_connection(url), AdmitStatus::Success);
        }

        resync_reconnect_attempts(
            &limiter,
            [
                (connected_url.clone(), NostrRelayStatus::Connected),
                (terminated_url.clone(), NostrRelayStatus::Terminated),
                (disconnected_url.clone(), NostrRelayStatus::Disconnected),
            ],
        );

        assert_eq!(
            limiter.attempts_since_connection().get(&connected_url),
            Some(&0),
            "lag resync must repair a missed Connected reset"
        );
        assert!(
            !limiter
                .attempts_since_connection()
                .contains_key(&terminated_url),
            "lag resync must remove terminal relay state"
        );
        assert_eq!(
            limiter.admit_relay_connection(&disconnected_url),
            AdmitStatus::Success
        );
        assert_eq!(
            limiter.attempts_since_connection().get(&disconnected_url),
            Some(&3),
            "lag resync must not erase counters for still-disconnected relays"
        );
    }

    #[tokio::test]
    async fn test_connect_adds_relays_with_configured_options() {
        let relay_url = "ws://127.0.0.1:12345";
        let mut config = test_relay_config(vec![relay_url.to_string()]);
        config.reconnect_interval_secs = 23;

        let client = RelayClient::new(Keys::generate(), config).await.unwrap();
        client
            .add_configured_relay(relay_url, RelayKind::Clearnet)
            .await
            .unwrap();

        let relay = client.client.relay(relay_url).await.unwrap().unwrap();
        let debug = format!("{:?}", relay.opts());
        assert!(
            debug.contains("retry_interval: 23s"),
            "configured relays must inherit reconnect_interval_secs, got: {debug}"
        );
    }

    #[tokio::test]
    async fn test_relay_client_rejects_unencrypted_clearnet_relays() {
        let keys = Keys::generate();
        let config = RelayConfig {
            clearnet: vec!["ws://relay.example.com".to_string()],
            allow_unencrypted_clearnet_relays: false,
            onion: vec![],
            tor_data_dir: String::new(),
            reconnect_interval_secs: 5,
            max_reconnect_attempts: 10,
            connection_timeout_secs: 5,
        };

        let result = RelayClient::new(keys, config).await;

        assert!(result.is_err());
        let err = result
            .err()
            .expect("ws:// clearnet relay should be rejected");
        assert!(err.to_string().contains("must use wss://"));
    }

    #[tokio::test]
    async fn test_relay_client_allows_unencrypted_clearnet_relays_when_enabled() {
        let keys = Keys::generate();
        let config = test_relay_config(vec!["ws://127.0.0.1:12345".to_string()]);

        let result = RelayClient::new(keys, config).await;

        assert!(result.is_ok());
    }

    #[tokio::test]
    async fn test_relay_client_rejects_malformed_clearnet_relay_even_when_unencrypted_enabled() {
        let keys = Keys::generate();
        let config = test_relay_config(vec!["relay.example.com".to_string()]);

        let result = RelayClient::new(keys, config).await;

        assert!(result.is_err());
        let err = result
            .err()
            .expect("malformed clearnet relay should be rejected");
        assert!(err.to_string().contains("not a valid"));
    }

    #[tokio::test]
    async fn test_relay_client_rejects_empty_host_clearnet_url() {
        let keys = Keys::generate();
        let config = test_relay_config(vec!["wss://".to_string()]);

        let error = RelayClient::new(keys, config)
            .await
            .err()
            .expect("empty relay host must fail at startup");

        assert!(error.to_string().contains("not a valid"));
    }

    #[tokio::test]
    async fn test_relay_client_rejects_onion_host_in_clearnet_list() {
        let keys = Keys::generate();
        let config = test_relay_config(vec![
            "wss://abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwx.onion".to_string(),
        ]);

        let error = RelayClient::new(keys, config)
            .await
            .err()
            .expect("onion relay must never use clearnet transport");

        assert!(error.to_string().contains("relays.onion"));
    }

    #[tokio::test]
    async fn test_relay_client_connects_to_mock_relay() {
        use nostr_sdk::local_relay::MockRelay;
        use std::time::Duration;

        // Start a mock relay
        let mock = MockRelay::run().await.unwrap();
        let relay_url = mock.url().await;

        // Create relay client with the mock relay URL
        let keys = Keys::generate();
        let config = test_relay_config(vec![relay_url.to_string()]);

        let client = RelayClient::new(keys, config).await.unwrap();

        // Add relays (but don't call our connect() which checks status immediately)
        client.client.add_relay(&relay_url).await.unwrap();
        client.client.connect().await;

        // Wait for connection to establish
        tokio::time::sleep(Duration::from_millis(100)).await;

        // get_status()/is_connected() are pure reads of the cached snapshot;
        // nothing has refreshed it yet, so they still report zero connections
        // even though the relay is connected.
        let status = client.get_status().await;
        assert_eq!(status.clearnet_connected, 0);
        assert!(!client.is_connected().await);

        // An explicit refresh recomputes the snapshot from the relay pool.
        client.refresh_status().await;
        let status = client.get_status().await;
        assert_eq!(status.clearnet_connected, 1);
        assert_eq!(status.tor_connected, 0);
        assert!(client.is_connected().await);

        // Disconnect
        client.disconnect().await.unwrap();
    }

    #[tokio::test]
    async fn test_relay_client_subscribe_to_gift_wrap() {
        use nostr_sdk::local_relay::MockRelay;
        use std::time::Duration;

        // Start a mock relay
        let mock = MockRelay::run().await.unwrap();
        let relay_url = mock.url().await;

        // Create relay client
        let keys = Keys::generate();
        let server_pubkey = keys.public_key();
        let config = test_relay_config(vec![relay_url.to_string()]);

        let client = RelayClient::new(keys, config).await.unwrap();

        // Connect directly through the inner client
        client.client.add_relay(&relay_url).await.unwrap();
        client.client.connect().await;
        tokio::time::sleep(Duration::from_millis(100)).await;

        // Subscribe to gift wrap events - should succeed
        let result = client.subscribe(server_pubkey).await;
        assert!(result.is_ok());

        client.disconnect().await.unwrap();
    }

    #[test]
    fn a_maximal_gift_wrap_fits_the_relay_limit_after_relay_escaping() {
        use base64::prelude::*;

        // Random base64 at the gift-wrap ceiling, as a relay that escapes
        // every `+` and `/` would frame it.
        let content = BASE64_STANDARD.encode(
            (0..crate::crypto::nip59::MAX_GIFT_WRAP_CONTENT_LEN / 4 * 3)
                .map(|_| rand::random::<u8>())
                .collect::<Vec<_>>(),
        );
        assert_eq!(
            content.len(),
            crate::crypto::nip59::MAX_GIFT_WRAP_CONTENT_LEN
        );
        let event = EventBuilder::new(Kind::GiftWrap, content)
            .tag(Tag::public_key(Keys::generate().public_key()))
            .finalize(&Keys::generate())
            .unwrap();
        let message = format!(r#"["EVENT","{}",{}]"#, "a".repeat(64), event.as_json())
            .replace('+', "\\u002B")
            .replace('/', "\\u002F");

        assert!(
            message.len() <= MAX_RELAY_MESSAGE_LEN,
            "{} > {MAX_RELAY_MESSAGE_LEN}",
            message.len()
        );
    }

    #[tokio::test]
    async fn test_relay_client_receives_nip59_backdated_gift_wraps() {
        use nostr_sdk::local_relay::MockRelay;
        use std::time::Duration;

        let mock = MockRelay::run().await.unwrap();
        let relay_url = mock.url().await;

        let server_keys = Keys::generate();
        let server_pubkey = server_keys.public_key();
        let config = test_relay_config(vec![relay_url.to_string()]);

        let metrics = Metrics::new();
        let (receiver, mut events) =
            RelayClient::with_optional_shutdown_trigger(server_keys, config, metrics.clone(), None)
                .await
                .unwrap();
        receiver.client.add_relay(&relay_url).await.unwrap();
        receiver.client.connect().await;
        tokio::time::sleep(Duration::from_millis(100)).await;

        let sender_keys = Keys::generate();
        let sender = Client::builder()
            .authenticator(SignerAuthenticator::new(sender_keys.clone()))
            .build();
        sender.add_relay(&relay_url).await.unwrap();
        sender.connect().await;
        tokio::time::sleep(Duration::from_millis(100)).await;

        let stored = EventBuilder::new(Kind::GiftWrap, "stored")
            .tags([Tag::public_key(server_pubkey)])
            .finalize(&sender_keys)
            .unwrap();
        sender.send_event(&stored).await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;

        // The intake handles EOSE before nostr-sdk reports it here.
        let mut notifications = receiver.client.notifications();
        receiver.subscribe(server_pubkey).await.unwrap();
        let first_subscription =
            receive_eose(&mut notifications, &relay_url, Duration::from_secs(2))
                .await
                .expect("live-only subscription must receive EOSE");
        assert!(
            receiver.client.subscriptions().await.is_empty(),
            "raw live-only subscriptions must not be retained by nostr-sdk"
        );

        let backdated = Timestamp::from_secs(
            Timestamp::now()
                .as_secs()
                .saturating_sub(NIP59_TIMESTAMP_TWEAK_WINDOW_SECS),
        );
        let gift_wrap = EventBuilder::new(Kind::GiftWrap, "ignored")
            .tags([Tag::public_key(server_pubkey)])
            .custom_created_at(backdated)
            .finalize(&sender_keys)
            .unwrap();

        sender.send_event(&gift_wrap).await.unwrap();

        assert_eq!(
            next_event(&mut events).await.id,
            gift_wrap.id,
            "subscription must receive kind 1059 events backdated within the NIP-59 tweak window"
        );

        install_live_gift_wrap_subscription(
            &receiver.client,
            &receiver.gift_wrap_subscriptions,
            relay_url.clone(),
            server_pubkey,
        )
        .await
        .unwrap();
        assert!(
            receiver
                .gift_wrap_subscriptions
                .is_live(&relay_url, &first_subscription)
                .await,
            "installing an existing live subscription must be idempotent"
        );

        receiver
            .gift_wrap_subscriptions
            .invalidate_all_for_rebuild()
            .await;
        install_live_gift_wrap_subscription(
            &receiver.client,
            &receiver.gift_wrap_subscriptions,
            relay_url.clone(),
            server_pubkey,
        )
        .await
        .unwrap();
        let replacement_subscription =
            receive_eose(&mut notifications, &relay_url, Duration::from_secs(2))
                .await
                .expect("replacement subscription must receive EOSE");
        assert_ne!(first_subscription, replacement_subscription);

        // The second event proves every copy of the first has been read.
        for content in ["after-rotation", "last"] {
            let event = EventBuilder::new(Kind::GiftWrap, content)
                .tags([Tag::public_key(server_pubkey)])
                .finalize(&sender_keys)
                .unwrap();
            sender.send_event(&event).await.unwrap();
            assert_eq!(next_event(&mut events).await.id, event.id);
        }
        let ignored = "transponder_relay_backlog_events_ignored_total";
        assert_eq!(
            counter_value(&metrics, ignored, &[]),
            0.0,
            "limit zero must suppress stored gift wraps, and rotation must close the old \
             relay-side subscription"
        );

        receiver.disconnect().await.unwrap();
        sender.disconnect().await;
    }

    #[test]
    fn live_subscription_filter_uses_tweak_window_and_zero_limit() {
        let now: u64 = 1_000_000;
        let server_pubkey = Keys::generate().public_key();
        let filter = live_gift_wrap_subscription_filter(server_pubkey, now);

        assert_eq!(
            filter.since,
            Some(Timestamp::from_secs(
                now.saturating_sub(NIP59_TIMESTAMP_TWEAK_WINDOW_SECS)
            ))
        );
        assert_eq!(filter.limit, Some(0));
        assert!(
            filter
                .kinds
                .as_ref()
                .is_some_and(|kinds| kinds.contains(&Kind::GiftWrap))
        );
        let matching_event = EventBuilder::new(Kind::GiftWrap, "ignored")
            .tags([Tag::public_key(server_pubkey)])
            .custom_created_at(Timestamp::from_secs(now))
            .finalize(&Keys::generate())
            .unwrap();
        assert!(filter.match_event(&matching_event, MatchEventOptions::default()));
    }

    #[tokio::test]
    async fn live_subscription_state_requires_current_id_and_matching_eose() {
        let subscriptions = LiveGiftWrapSubscriptions::default();
        let relay_url = RelayUrl::parse("wss://relay.example.com").unwrap();
        let old_id = SubscriptionId::new("old");
        let new_id = SubscriptionId::new("new");

        assert!(!subscriptions.mark_eose(&relay_url, &old_id).await);
        subscriptions
            .replace_pending(relay_url.clone(), old_id.clone())
            .await;
        assert!(!subscriptions.is_live(&relay_url, &old_id).await);
        assert!(subscriptions.mark_eose(&relay_url, &old_id).await);
        assert!(subscriptions.is_live(&relay_url, &old_id).await);

        subscriptions
            .replace_pending(relay_url.clone(), new_id.clone())
            .await;
        assert!(!subscriptions.mark_eose(&relay_url, &old_id).await);
        assert!(!subscriptions.is_live(&relay_url, &old_id).await);
        assert!(!subscriptions.is_live(&relay_url, &new_id).await);
        assert!(subscriptions.mark_eose(&relay_url, &new_id).await);
        assert!(subscriptions.is_live(&relay_url, &new_id).await);

        subscriptions.invalidate_all_for_rebuild().await;
        assert!(!subscriptions.mark_eose(&relay_url, &new_id).await);
        assert!(!subscriptions.is_live(&relay_url, &new_id).await);
    }

    #[tokio::test]
    async fn live_subscription_monitor_invalidates_on_disconnect() {
        let client = Client::default();
        let server_pubkey = Keys::generate().public_key();
        let subscriptions = LiveGiftWrapSubscriptions::default();
        let relay_url = RelayUrl::parse("wss://relay.example.com").unwrap();
        let subscription_id = SubscriptionId::new("active");
        subscriptions
            .replace_pending(relay_url.clone(), subscription_id.clone())
            .await;
        assert!(subscriptions.mark_eose(&relay_url, &subscription_id).await);
        let (sender, receiver) = broadcast::channel(8);

        sender
            .send(MonitorNotification::StatusChanged {
                relay_url: relay_url.clone(),
                status: NostrRelayStatus::Connected,
            })
            .unwrap();
        sender
            .send(MonitorNotification::StatusChanged {
                relay_url: relay_url.clone(),
                status: NostrRelayStatus::Disconnected,
            })
            .unwrap();
        drop(sender);

        tokio::time::timeout(
            Duration::from_secs(2),
            run_live_subscription_monitor(
                receiver,
                client.clone(),
                subscriptions.clone(),
                server_pubkey,
            ),
        )
        .await
        .expect("closed notification channel must stop the monitor");
        assert!(!subscriptions.is_live(&relay_url, &subscription_id).await);
    }

    #[tokio::test]
    async fn connected_rebuild_skips_disconnected_relays_and_invalidates_state() {
        let client = Client::default();
        let relay_url = RelayUrl::parse("wss://relay.example.com").unwrap();
        client.add_relay(&relay_url).await.unwrap();
        let subscriptions = LiveGiftWrapSubscriptions::default();
        let subscription_id = SubscriptionId::new("stale");
        subscriptions
            .replace_pending(relay_url.clone(), subscription_id.clone())
            .await;
        assert!(subscriptions.mark_eose(&relay_url, &subscription_id).await);

        assert_eq!(
            install_for_connected_relays(&client, &subscriptions, Keys::generate().public_key(),)
                .await,
            0
        );
        assert!(!subscriptions.is_live(&relay_url, &subscription_id).await);
    }

    #[tokio::test]
    async fn failed_first_live_subscription_send_leaves_relay_marked_for_retry() {
        // The SDK reports one failure per relay, or an error for the whole send.
        let client = Client::default();
        let unconnected = RelayUrl::parse("wss://relay.example.com").unwrap();
        client.add_relay(&unconnected).await.unwrap();
        let unknown = RelayUrl::parse("wss://unknown.example.com").unwrap();

        for relay_url in [unconnected, unknown] {
            let subscriptions = LiveGiftWrapSubscriptions::default();
            let error = install_live_gift_wrap_subscription(
                &client,
                &subscriptions,
                relay_url.clone(),
                Keys::generate().public_key(),
            )
            .await
            .expect_err("the raw subscription cannot be sent");

            assert!(
                error
                    .to_string()
                    .contains("Failed to send live subscription")
            );
            // Removing the entry would leave nothing for the monitor's retry
            // timer to find, so a connected relay whose first REQ failed stayed
            // deaf.
            assert!(subscriptions.has_invalidated().await);
            assert!(
                !subscriptions
                    .is_live(&relay_url, &SubscriptionId::new("any"))
                    .await
            );
        }
    }

    #[tokio::test]
    async fn failed_live_subscription_replacement_preserves_invalidated_id_for_retry() {
        let client = Client::default();
        let relay_url = RelayUrl::parse("wss://relay.example.com").unwrap();
        client.add_relay(&relay_url).await.unwrap();
        let subscriptions = LiveGiftWrapSubscriptions::default();
        let previous_id = SubscriptionId::new("previous");
        subscriptions
            .replace_pending(relay_url.clone(), previous_id.clone())
            .await;
        assert!(subscriptions.mark_eose(&relay_url, &previous_id).await);
        subscriptions.invalidate_all_for_rebuild().await;

        install_live_gift_wrap_subscription(
            &client,
            &subscriptions,
            relay_url.clone(),
            Keys::generate().public_key(),
        )
        .await
        .expect_err("an unconnected relay must reject the replacement");

        let stored = subscriptions.subscriptions.read().await;
        let restored = stored
            .get(&relay_url)
            .expect("failed replacement must retain the previous ID for retry");
        assert_eq!(restored.id, previous_id);
        assert_eq!(restored.state, LiveGiftWrapSubscriptionState::Invalidated);
    }

    #[tokio::test]
    async fn live_subscription_monitor_rebuilds_after_lag() {
        use nostr_sdk::local_relay::MockRelay;

        let mock = MockRelay::run().await.unwrap();
        let relay_url = mock.url().await;
        let client = Client::default();
        client.add_relay(&relay_url).await.unwrap();
        client.connect().await;
        tokio::time::sleep(Duration::from_millis(100)).await;

        let server_pubkey = Keys::generate().public_key();
        let subscriptions = LiveGiftWrapSubscriptions::default();
        let subscription_id = SubscriptionId::new("stale");
        subscriptions
            .replace_pending(relay_url.clone(), subscription_id.clone())
            .await;
        assert!(subscriptions.mark_eose(&relay_url, &subscription_id).await);
        let (sender, receiver) = broadcast::channel(1);
        let mut relay_notifications = client.notifications();

        for status in [
            NostrRelayStatus::Disconnected,
            NostrRelayStatus::Connecting,
            NostrRelayStatus::Connected,
        ] {
            sender
                .send(MonitorNotification::StatusChanged {
                    relay_url: relay_url.clone(),
                    status,
                })
                .unwrap();
        }
        drop(sender);

        tokio::time::timeout(
            Duration::from_secs(2),
            run_live_subscription_monitor(
                receiver,
                client.clone(),
                subscriptions.clone(),
                server_pubkey,
            ),
        )
        .await
        .expect("lag recovery must finish after the channel closes");
        assert!(
            !subscriptions.is_live(&relay_url, &subscription_id).await,
            "monitor lag recovery must invalidate stale subscription IDs"
        );

        let mut replacement_subscription = None;
        for _ in 0..3 {
            let id = receive_eose(&mut relay_notifications, &relay_url, Duration::from_secs(2))
                .await
                .expect("lag recovery must install a fresh subscription");
            if subscriptions.mark_eose(&relay_url, &id).await {
                replacement_subscription = Some(id);
                break;
            }
        }
        let replacement_subscription =
            replacement_subscription.expect("a fresh subscription must remain current");
        assert_ne!(replacement_subscription, subscription_id);
        assert!(
            subscriptions
                .is_live(&relay_url, &replacement_subscription)
                .await
        );

        client.disconnect().await;
    }

    #[tokio::test]
    async fn overlapping_rebuild_and_connected_signals_install_only_once() {
        use nostr_sdk::local_relay::MockRelay;

        let mock = MockRelay::run().await.unwrap();
        let relay_url = mock.url().await;
        let client = Client::default();
        client.add_relay(&relay_url).await.unwrap();
        client.connect().await;
        tokio::time::sleep(Duration::from_millis(100)).await;

        let server_pubkey = Keys::generate().public_key();
        let subscriptions = LiveGiftWrapSubscriptions::default();
        let stale_id = SubscriptionId::new("stale");
        subscriptions
            .replace_pending(relay_url.clone(), stale_id.clone())
            .await;
        assert!(subscriptions.mark_eose(&relay_url, &stale_id).await);

        let (monitor_sender, monitor_notifications) = broadcast::channel(8);
        let mut relay_notifications = client.notifications();
        let monitor_handle = tokio::spawn(run_live_subscription_monitor(
            monitor_notifications,
            client.clone(),
            subscriptions.clone(),
            server_pubkey,
        ));

        assert!(subscriptions.resubscribe_relay(&relay_url, &stale_id).await);
        monitor_sender
            .send(MonitorNotification::StatusChanged {
                relay_url: relay_url.clone(),
                status: NostrRelayStatus::Connected,
            })
            .unwrap();

        let replacement_id =
            receive_eose(&mut relay_notifications, &relay_url, Duration::from_secs(2))
                .await
                .expect("a rebuild request must install a fresh subscription");
        assert_ne!(replacement_id, stale_id);
        assert!(subscriptions.mark_eose(&relay_url, &replacement_id).await);
        assert!(subscriptions.is_live(&relay_url, &replacement_id).await);
        assert!(
            receive_eose(
                &mut relay_notifications,
                &relay_url,
                Duration::from_millis(100)
            )
            .await
            .is_none(),
            "overlapping rebuild and Connected signals must install only once"
        );

        monitor_handle.abort();
        let _ = monitor_handle.await;
        client.disconnect().await;
    }

    #[tokio::test]
    async fn resubscribe_relay_requires_current_uninvalidated_id() {
        let subscriptions = LiveGiftWrapSubscriptions::default();
        let relay_url = RelayUrl::parse("ws://127.0.0.1:7777").unwrap();
        let id = SubscriptionId::new("current");
        assert!(!subscriptions.resubscribe_relay(&relay_url, &id).await);

        subscriptions
            .replace_pending(relay_url.clone(), id.clone())
            .await;
        assert!(subscriptions.mark_eose(&relay_url, &id).await);
        assert!(
            !subscriptions
                .resubscribe_relay(&relay_url, &SubscriptionId::new("stale"))
                .await,
            "a stale id must not invalidate the current subscription"
        );
        assert!(subscriptions.is_live(&relay_url, &id).await);

        assert!(subscriptions.resubscribe_relay(&relay_url, &id).await);
        assert!(!subscriptions.is_live(&relay_url, &id).await);
        assert!(
            !subscriptions.resubscribe_relay(&relay_url, &id).await,
            "a replacement is already requested"
        );
        tokio::time::timeout(
            Duration::from_secs(1),
            subscriptions.wait_for_rebuild_request(),
        )
        .await
        .expect("resubscribing must wake the monitor");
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
    fn closed_reason_prefix_reports_only_machine_readable_prefixes() {
        assert_eq!(
            closed_reason_prefix("rate-limited: slow down"),
            "rate-limited"
        );
        assert_eq!(closed_reason_prefix("Rate Limited: slow down"), "unknown");
        assert_eq!(closed_reason_prefix(""), "unknown");
        assert_eq!(closed_reason_prefix(&"a".repeat(33)), "unknown");
    }

    /// Whether a replacement is requested within `delay`, plus some slack.
    async fn rebuild_requested_within(
        subscriptions: &LiveGiftWrapSubscriptions,
        delay: Duration,
    ) -> bool {
        tokio::time::timeout(
            delay + Duration::from_millis(100),
            subscriptions.wait_for_rebuild_request(),
        )
        .await
        .is_ok()
    }

    #[tokio::test(start_paused = true)]
    async fn any_close_replaces_only_the_closing_relays_subscription() {
        // The socket stays connected after a CLOSED, and nostr-sdk does not
        // re-send raw REQs, so without a replacement that relay never delivers
        // another trigger. Re-subscribing the others would drop live triggers
        // that `limit(0)` never fetches again.
        let closing_relay = RelayUrl::parse("ws://127.0.0.1:7777").unwrap();
        let other_relay = RelayUrl::parse("ws://127.0.0.1:7778").unwrap();
        let id = SubscriptionId::new("live");
        for reason in [
            "auth-required: requested filter requires authentication",
            "rate-limited: slow down",
            "error: shutting down",
            "restricted: no",
        ] {
            let subscriptions = LiveGiftWrapSubscriptions::default();
            for relay_url in [&closing_relay, &other_relay] {
                subscriptions
                    .replace_pending(relay_url.clone(), id.clone())
                    .await;
                assert!(subscriptions.mark_eose(relay_url, &id).await);
            }

            subscriptions.closed(&closing_relay, &id, reason).await;
            assert!(!subscriptions.is_live(&closing_relay, &id).await);
            assert!(
                matches!(
                    subscriptions
                        .prepare_install(closing_relay.clone(), SubscriptionId::generate())
                        .await,
                    LiveGiftWrapInstall::Current
                ),
                "a rebuild requested for another relay must not cut the delay short"
            );
            assert!(
                rebuild_requested_within(&subscriptions, CLOSED_RESUBSCRIBE_DELAY).await,
                "a `{reason}` close must request a replacement"
            );
            assert!(subscriptions.has_invalidated().await);
            assert!(subscriptions.is_live(&other_relay, &id).await);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn closes_of_a_replaced_subscription_change_nothing() {
        let relay_url = RelayUrl::parse("ws://127.0.0.1:7777").unwrap();
        let (old, new) = (SubscriptionId::new("old"), SubscriptionId::new("new"));
        let subscriptions = LiveGiftWrapSubscriptions::default();
        subscriptions
            .replace_pending(relay_url.clone(), old.clone())
            .await;

        // Closed, then replaced (e.g. after a reconnect) before the retry is due.
        subscriptions
            .closed(&relay_url, &old, "auth-required: no")
            .await;
        subscriptions
            .replace_pending(relay_url.clone(), new.clone())
            .await;
        assert!(subscriptions.mark_eose(&relay_url, &new).await);
        // A late copy of the same CLOSED.
        subscriptions
            .closed(&relay_url, &old, "auth-required: no")
            .await;

        assert!(!rebuild_requested_within(&subscriptions, CLOSED_RESUBSCRIBE_DELAY * 3).await);
        assert!(subscriptions.is_live(&relay_url, &new).await);
    }

    #[tokio::test(start_paused = true)]
    async fn repeated_closes_back_off_until_eose() {
        let relay_url = RelayUrl::parse("ws://127.0.0.1:7777").unwrap();
        let subscriptions = LiveGiftWrapSubscriptions::default();
        let install = async |id: &str| {
            let id = SubscriptionId::new(id);
            assert!(matches!(
                subscriptions
                    .prepare_install(relay_url.clone(), id.clone())
                    .await,
                LiveGiftWrapInstall::Replace { .. }
            ));
            id
        };

        // Relays may repeat CLOSED for one REQ: that is still one rejection.
        let first = install("first").await;
        for _ in 0..6 {
            subscriptions
                .closed(&relay_url, &first, "auth-required: no")
                .await;
        }
        assert!(rebuild_requested_within(&subscriptions, CLOSED_RESUBSCRIBE_DELAY).await);

        let second = install("second").await;
        subscriptions
            .closed(&relay_url, &second, "auth-required: no")
            .await;
        assert!(
            !rebuild_requested_within(&subscriptions, CLOSED_RESUBSCRIBE_DELAY).await,
            "a second close in a row must wait longer than the base delay"
        );
        assert!(
            rebuild_requested_within(&subscriptions, CLOSED_RESUBSCRIBE_DELAY).await,
            "the second retry uses the doubled delay"
        );

        // Authentication succeeds, so a later close starts over.
        let authenticated = install("authenticated").await;
        assert!(subscriptions.mark_eose(&relay_url, &authenticated).await);
        subscriptions
            .closed(&relay_url, &authenticated, "auth-required: session expired")
            .await;
        assert!(
            rebuild_requested_within(&subscriptions, CLOSED_RESUBSCRIBE_DELAY).await,
            "EOSE must reset the backoff"
        );
    }

    #[tokio::test]
    async fn live_subscription_monitor_resubscribes_only_the_requested_relay() {
        use nostr_sdk::local_relay::MockRelay;

        let closed_mock = MockRelay::run().await.unwrap();
        let healthy_mock = MockRelay::run().await.unwrap();
        let closed_url = closed_mock.url().await;
        let healthy_url = healthy_mock.url().await;
        let client = Client::default();
        client.add_relay(&closed_url).await.unwrap();
        client.add_relay(&healthy_url).await.unwrap();
        client.connect().await;
        tokio::time::sleep(Duration::from_millis(100)).await;

        let server_pubkey = Keys::generate().public_key();
        let subscriptions = LiveGiftWrapSubscriptions::default();
        let closed_id = SubscriptionId::new("closed");
        let healthy_id = SubscriptionId::new("healthy");
        for (relay_url, id) in [(&closed_url, &closed_id), (&healthy_url, &healthy_id)] {
            subscriptions
                .replace_pending(relay_url.clone(), id.clone())
                .await;
            assert!(subscriptions.mark_eose(relay_url, id).await);
        }

        let (_monitor_sender, monitor_notifications) = broadcast::channel(8);
        let mut relay_notifications = client.notifications();
        let monitor_handle = tokio::spawn(run_live_subscription_monitor(
            monitor_notifications,
            client.clone(),
            subscriptions.clone(),
            server_pubkey,
        ));

        assert!(
            subscriptions
                .resubscribe_relay(&closed_url, &closed_id)
                .await
        );

        let replacement_id = receive_eose(
            &mut relay_notifications,
            &closed_url,
            Duration::from_secs(2),
        )
        .await
        .expect("the closed relay must get a fresh subscription");
        assert_ne!(replacement_id, closed_id);
        assert!(subscriptions.mark_eose(&closed_url, &replacement_id).await);
        assert!(
            subscriptions.is_live(&healthy_url, &healthy_id).await,
            "the healthy relay must keep its live subscription"
        );
        assert!(
            receive_eose(
                &mut relay_notifications,
                &healthy_url,
                Duration::from_millis(200)
            )
            .await
            .is_none(),
            "the healthy relay must not be re-subscribed"
        );

        monitor_handle.abort();
        let _ = monitor_handle.await;
        client.disconnect().await;
    }

    #[tokio::test]
    async fn live_subscription_monitor_retries_relays_left_invalidated() {
        use nostr_sdk::local_relay::MockRelay;

        // A failed install (a first REQ at startup, or a replacement) leaves an
        // invalidated entry. No CLOSED, rebuild request, or status change
        // follows, so the monitor must retry on its own from the moment it
        // starts, or the relay stays connected but deaf.
        let mock = MockRelay::run().await.unwrap();
        let relay_url = mock.url().await;
        let client = Client::default();
        client.add_relay(&relay_url).await.unwrap();
        client.connect().await;
        tokio::time::sleep(Duration::from_millis(100)).await;

        let subscriptions = LiveGiftWrapSubscriptions::default();
        let stale_id = SubscriptionId::new("stale");
        subscriptions
            .replace_pending(relay_url.clone(), stale_id.clone())
            .await;
        subscriptions.invalidate_all_for_rebuild().await;

        let (_monitor_sender, monitor_notifications) = broadcast::channel(8);
        let mut relay_notifications = client.notifications();
        let monitor_handle = tokio::spawn(run_live_subscription_monitor(
            monitor_notifications,
            client.clone(),
            subscriptions.clone(),
            Keys::generate().public_key(),
        ));

        let replacement_id = receive_eose(
            &mut relay_notifications,
            &relay_url,
            LIVE_SUBSCRIPTION_INSTALL_RETRY_DELAY + Duration::from_secs(2),
        )
        .await
        .expect("the monitor must retry a relay left invalidated");
        assert_ne!(replacement_id, stale_id);
        assert!(subscriptions.mark_eose(&relay_url, &replacement_id).await);
        assert!(!subscriptions.has_invalidated().await);

        monitor_handle.abort();
        let _ = monitor_handle.await;
        client.disconnect().await;
    }

    #[tokio::test]
    async fn test_relay_client_fails_with_no_relays() {
        let keys = Keys::generate();
        let config = RelayConfig {
            clearnet: vec![],
            allow_unencrypted_clearnet_relays: false,
            onion: vec![],
            tor_data_dir: String::new(),
            reconnect_interval_secs: 5,
            max_reconnect_attempts: 10,
            connection_timeout_secs: 1, // Very short timeout for test
        };

        let client = RelayClient::new(keys, config).await.unwrap();

        // Should fail because no relays are configured (times out)
        let result = client.connect().await;
        assert!(result.is_err());
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("Failed to connect to any relay")
        );
    }

    #[tokio::test]
    async fn test_relay_client_multiple_relays() {
        use nostr_sdk::local_relay::MockRelay;
        use std::time::Duration;

        // Start multiple mock relays
        let mock1 = MockRelay::run().await.unwrap();
        let mock2 = MockRelay::run().await.unwrap();
        let url1 = mock1.url().await;
        let url2 = mock2.url().await;

        let keys = Keys::generate();
        let config = test_relay_config(vec![url1.to_string(), url2.to_string()]);

        let client = RelayClient::new(keys, config).await.unwrap();

        // Connect directly through the inner client
        client.client.add_relay(&url1).await.unwrap();
        client.client.add_relay(&url2).await.unwrap();
        client.client.connect().await;
        tokio::time::sleep(Duration::from_millis(100)).await;

        client.refresh_status().await;
        let status = client.get_status().await;
        assert_eq!(status.clearnet_connected, 2);
        assert_eq!(status.total_configured, 2);

        client.disconnect().await.unwrap();
    }

    #[tokio::test]
    async fn test_inner_returns_client() {
        let keys = Keys::generate();
        let config = test_relay_config(vec![]);

        let relay_client = RelayClient::new(keys, config).await.unwrap();

        // Verify inner() returns the underlying client
        let inner = relay_client.inner();
        assert!(inner.relays().await.is_empty());
    }

    #[tokio::test]
    async fn test_publish_inbox_relays_with_no_relays() {
        let keys = Keys::generate();
        let config = RelayConfig {
            clearnet: vec![],
            allow_unencrypted_clearnet_relays: false,
            onion: vec![],
            tor_data_dir: String::new(),
            reconnect_interval_secs: 5,
            max_reconnect_attempts: 10,
            connection_timeout_secs: 5,
        };

        let client = RelayClient::new(keys, config).await.unwrap();

        // Should return Ok even with no relays (just logs warning)
        let result = client.publish_inbox_relays().await;
        assert!(result.is_ok());
    }

    #[test]
    fn test_inbox_relay_publish_required_when_freshness_fetch_errors() {
        assert!(should_publish_inbox_relay_event(Err(Error::Nostr(
            "fetch failed".to_string()
        ))));
        assert!(should_publish_inbox_relay_event(Ok(false)));
        assert!(!should_publish_inbox_relay_event(Ok(true)));
    }

    #[tokio::test]
    async fn test_publish_inbox_relays_with_configured_relays() {
        use nostr_sdk::local_relay::MockRelay;

        // Start a mock relay
        let mock = MockRelay::run().await.unwrap();
        let relay_url = mock.url().await;

        let keys = Keys::generate();
        let config = RelayConfig {
            clearnet: vec![relay_url.to_string()],
            allow_unencrypted_clearnet_relays: true,
            onion: vec![],
            tor_data_dir: String::new(),
            reconnect_interval_secs: 5,
            max_reconnect_attempts: 10,
            connection_timeout_secs: 5,
        };

        let client = RelayClient::new(keys.clone(), config).await.unwrap();

        // Connect to the relay first
        client.client.add_relay(&relay_url).await.unwrap();
        client.client.connect().await;
        tokio::time::sleep(Duration::from_millis(100)).await;

        // Publish inbox relays
        let result = client.publish_inbox_relays().await;
        assert!(result.is_ok());

        // Give it time to publish
        tokio::time::sleep(Duration::from_millis(100)).await;

        client.disconnect().await.unwrap();
    }

    #[tokio::test]
    async fn test_publish_inbox_relays_records_metric_when_publish_reaches_no_relays() {
        use nostr_sdk::local_relay::MockRelay;

        let mock = MockRelay::run().await.unwrap();
        let relay_url = mock.url().await;

        let keys = Keys::generate();
        let config = test_relay_config(vec![relay_url.to_string()]);
        let metrics = Metrics::new();

        let client = RelayClient::with_metrics(keys, config, metrics.clone())
            .await
            .unwrap();
        client.client.add_relay(&relay_url).await.unwrap();
        client.client.connect().await;
        tokio::time::sleep(Duration::from_millis(100)).await;

        // Shut the relay down so the kind 10050 publish reaches zero relays and
        // therefore fails to advertise the inbox relay list.
        mock.shutdown();
        tokio::time::sleep(Duration::from_millis(200)).await;

        // The failure is reported so the caller can retry the advertisement.
        let result = client.publish_inbox_relays().await;
        assert!(result.is_err());

        assert_eq!(
            counter_value(
                &metrics,
                "transponder_inbox_relay_publish_failed_total",
                &[]
            ),
            1.0,
            "a kind 10050 publish that reaches no relays must increment the failure counter"
        );

        client.disconnect().await.unwrap();
    }

    #[tokio::test]
    async fn test_publish_inbox_relays_skips_when_existing_relay_list_matches() {
        use nostr_sdk::local_relay::MockRelay;

        let mock = MockRelay::run().await.unwrap();
        let relay_url = mock.url().await;
        let relay_url_string = relay_url.to_string();

        let keys = Keys::generate();
        let original_event = EventBuilder::new(Kind::Custom(10050), "")
            .tag(Tag::custom("relay", [relay_url_string.as_str()]))
            .custom_created_at(Timestamp::from_secs(1_700_000_000))
            .finalize(&keys)
            .unwrap();

        let publisher = Client::builder()
            .authenticator(SignerAuthenticator::new(keys.clone()))
            .build();
        publisher.add_relay(&relay_url).await.unwrap();
        publisher.connect().await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        publisher.send_event(&original_event).await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;

        let config = RelayConfig {
            clearnet: vec![relay_url_string],
            allow_unencrypted_clearnet_relays: true,
            onion: vec![],
            tor_data_dir: String::new(),
            reconnect_interval_secs: 5,
            max_reconnect_attempts: 10,
            connection_timeout_secs: 5,
        };

        let client = RelayClient::new(keys.clone(), config).await.unwrap();
        client.client.add_relay(&relay_url).await.unwrap();
        client.client.connect().await;
        tokio::time::sleep(Duration::from_millis(100)).await;

        let result = client.publish_inbox_relays().await;
        assert!(result.is_ok());
        tokio::time::sleep(Duration::from_millis(100)).await;

        let observer = Client::builder()
            .authenticator(SignerAuthenticator::new(Keys::generate()))
            .build();
        observer.add_relay(&relay_url).await.unwrap();
        observer.connect().await;
        tokio::time::sleep(Duration::from_millis(100)).await;

        let events = observer
            .fetch_events(
                Filter::new()
                    .kind(Kind::Custom(10050))
                    .author(keys.public_key())
                    .limit(1),
            )
            .timeout(Duration::from_secs(2))
            .await
            .unwrap();
        let latest = events.first().expect("kind 10050 event should exist");

        assert_eq!(
            latest.id, original_event.id,
            "matching relay list must not be republished with a fresh timestamp"
        );
        assert_eq!(latest.created_at, original_event.created_at);

        client.disconnect().await.unwrap();
        publisher.disconnect().await;
        observer.disconnect().await;
    }

    #[cfg(feature = "tor")]
    #[tokio::test]
    async fn test_publish_inbox_relays_with_onion_relays() {
        let keys = Keys::generate();
        let config = RelayConfig {
            clearnet: vec![],
            allow_unencrypted_clearnet_relays: false,
            onion: vec!["ws://example.onion".to_string()],
            tor_data_dir: String::new(),
            reconnect_interval_secs: 5,
            max_reconnect_attempts: 10,
            connection_timeout_secs: 5,
        };

        let client = RelayClient::new(keys, config).await.unwrap();

        // The onion relay is unreachable, so the advertisement reaches no relay
        // and is reported as a failure the caller retries.
        let result = client.publish_inbox_relays().await;
        assert!(result.is_err());
    }

    #[cfg(not(feature = "tor"))]
    #[tokio::test]
    async fn test_relay_client_rejects_onion_relays_without_tor_feature() {
        let keys = Keys::generate();
        let config = RelayConfig {
            clearnet: vec![],
            allow_unencrypted_clearnet_relays: false,
            onion: vec!["wss://example.onion".to_string()],
            tor_data_dir: String::new(),
            reconnect_interval_secs: 5,
            max_reconnect_attempts: 10,
            connection_timeout_secs: 5,
        };

        let result = RelayClient::new(keys, config).await;
        assert!(result.is_err());
        let err = result.err().expect("onion relays should be rejected");
        assert!(err.to_string().contains("does not include Tor support"));
    }

    #[cfg(feature = "tor")]
    #[tokio::test]
    async fn test_relay_client_allows_onion_relays_with_tor_feature() {
        let keys = Keys::generate();
        let config = RelayConfig {
            clearnet: vec![],
            allow_unencrypted_clearnet_relays: false,
            onion: vec!["wss://example.onion".to_string()],
            tor_data_dir: String::new(),
            reconnect_interval_secs: 5,
            max_reconnect_attempts: 10,
            connection_timeout_secs: 5,
        };

        let result = RelayClient::new(keys, config).await;
        assert!(result.is_ok());
    }

    #[tokio::test]
    async fn test_relay_client_connect_waits_for_connection() {
        use nostr_sdk::local_relay::MockRelay;

        // Start a mock relay
        let mock = MockRelay::run().await.unwrap();
        let relay_url = mock.url().await;

        let keys = Keys::generate();
        let config = RelayConfig {
            clearnet: vec![relay_url.to_string()],
            allow_unencrypted_clearnet_relays: true,
            onion: vec![],
            tor_data_dir: String::new(),
            reconnect_interval_secs: 5,
            max_reconnect_attempts: 10,
            connection_timeout_secs: 10, // Generous timeout
        };

        let client = RelayClient::new(keys, config).await.unwrap();

        // The new connect() method should wait for the connection to establish
        let result = client.connect().await;
        assert!(result.is_ok(), "Should successfully connect to mock relay");

        // Verify we're connected
        let status = client.get_status().await;
        assert_eq!(status.clearnet_connected, 1);

        client.disconnect().await.unwrap();
    }

    #[tokio::test]
    async fn test_relay_client_connect_times_out_with_unreachable_relay() {
        let keys = Keys::generate();
        let config = RelayConfig {
            // Use a relay URL that won't connect
            clearnet: vec!["ws://192.0.2.1:9999".to_string()], // TEST-NET address, won't route
            allow_unencrypted_clearnet_relays: true,
            onion: vec![],
            tor_data_dir: String::new(),
            reconnect_interval_secs: 5,
            max_reconnect_attempts: 10,
            connection_timeout_secs: 2, // Short timeout for test
        };

        let client = RelayClient::new(keys, config).await.unwrap();

        // Should fail after timeout because relay is unreachable
        let start = std::time::Instant::now();
        let result = client.connect().await;
        let elapsed = start.elapsed();

        assert!(result.is_err());
        assert!(
            elapsed >= Duration::from_secs(2),
            "Should wait at least 2 seconds before timing out"
        );
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("Failed to connect to any relay within 2 seconds")
        );
    }

    #[test]
    fn a_wrong_relay_is_named_by_its_place_and_not_its_address() {
        let relays_with = |url: &str| {
            let good = "wss://relay.example.com".to_string();
            RelayConfig {
                allow_unencrypted_clearnet_relays: false,
                ..test_relay_config(vec![good, url.to_string()])
            }
        };

        for (url, problem) in [
            ("https://private.example.com", "is not a valid ws://"),
            ("private.example.com", "is not a valid ws://"),
            ("wss:private.example.com", "must use wss://"),
            ("ws://private.example.com", "must use wss://; set relays."),
            ("wss://private.onion", "must not have a .onion host"),
        ] {
            let error = validate_relay_config(&relays_with(url)).unwrap_err();
            let error = error.to_string();
            let expected = format!("Nostr error: Entry 2 of relays.clearnet {problem}");
            assert!(error.starts_with(&expected), "{error}");
            assert!(!error.contains("private"), "{error}");
        }
        for url in ["https://private.onion", "wss://private.example.com"] {
            let problem = validate_onion_relay_url(url).unwrap_err();
            assert!(!problem.contains("private"), "{problem}");
        }
    }

    // ---- #122: onion relay URL validation (feature-independent parser) ----

    #[test]
    fn test_validate_onion_relay_url_accepts_ws_and_wss_onion() {
        assert!(validate_onion_relay_url("ws://abcabcabcabcabcd.onion").is_ok());
        assert!(validate_onion_relay_url("wss://abcabcabcabcabcd.onion").is_ok());
        // With an explicit port, too.
        assert!(validate_onion_relay_url("ws://abcabcabcabcabcd.onion:8080").is_ok());
    }

    #[test]
    fn test_validate_onion_relay_url_rejects_non_onion_host() {
        // A clearnet host slipped into relays.onion must be rejected.
        let error = validate_onion_relay_url("wss://relay.example.com").unwrap_err();
        assert!(error.to_string().contains(".onion"), "{error}");
    }

    #[test]
    fn test_validate_onion_relay_url_rejects_missing_scheme() {
        // A bare host (no ws://) must be rejected instead of silently dropped.
        let error = validate_onion_relay_url("abcabcabcabcabcd.onion").unwrap_err();
        assert!(
            error.to_string().contains("valid ws:// or wss:// URL"),
            "{error}"
        );
    }

    #[test]
    fn test_validate_onion_relay_url_rejects_non_ws_scheme() {
        // http:// is not a websocket scheme; RelayUrl::parse rejects it.
        let error = validate_onion_relay_url("http://abcabcabcabcabcd.onion").unwrap_err();
        assert!(
            error.to_string().contains("valid ws:// or wss:// URL"),
            "{error}"
        );
    }

    #[cfg(feature = "tor")]
    #[test]
    fn test_validate_relay_config_rejects_plaintext_ws_in_onion_list() {
        // The concrete #122 footgun: a plaintext ws:// entry with a clearnet
        // host in relays.onion. Only reachable when the tor feature is on
        // (otherwise the "requires tor feature" error fires first).
        let config = RelayConfig {
            clearnet: vec![],
            allow_unencrypted_clearnet_relays: false,
            onion: vec!["ws://plaintext.example.com".to_string()],
            tor_data_dir: String::new(),
            reconnect_interval_secs: 5,
            max_reconnect_attempts: 10,
            connection_timeout_secs: 5,
        };
        let error = validate_relay_config(&config).unwrap_err();
        assert!(error.to_string().contains(".onion"), "{error}");
    }

    #[cfg(feature = "tor")]
    #[test]
    fn test_validate_relay_config_accepts_valid_onion() {
        let config = RelayConfig {
            clearnet: vec![],
            allow_unencrypted_clearnet_relays: false,
            onion: vec!["ws://abcabcabcabcabcd.onion".to_string()],
            tor_data_dir: String::new(),
            reconnect_interval_secs: 5,
            max_reconnect_attempts: 10,
            connection_timeout_secs: 5,
        };
        assert!(validate_relay_config(&config).is_ok());
    }

    // ---- #124: normalized inbox comparison + newest-event selection ----

    fn kind_10050_event(keys: &Keys, created_at: Timestamp, relay_urls: &[&str]) -> Event {
        let tags: Vec<Tag> = relay_urls
            .iter()
            .map(|url| Tag::custom("relay", [*url]))
            .collect();
        EventBuilder::new(Kind::Custom(10050), "")
            .tags(tags)
            .custom_created_at(created_at)
            .finalize(keys)
            .unwrap()
    }

    #[test]
    fn test_normalize_relay_tags_ignores_trailing_slash_and_case() {
        let keys = Keys::generate();
        // The published event uses a trailing slash and mixed host case.
        let event = kind_10050_event(&keys, Timestamp::now(), &["wss://Relay.Example.com/"]);
        let published = normalize_relay_tags(&event);
        // The config side uses the bare, lowercase form.
        let configured = normalize_relay_urls(["wss://relay.example.com"]).unwrap();
        assert_eq!(
            published, configured,
            "cosmetic URL differences must normalize to the same set (no spurious republish)"
        );
    }

    #[test]
    fn test_normalize_relay_tags_skips_unparseable_tag_values() {
        let keys = Keys::generate();
        let event = kind_10050_event(
            &keys,
            Timestamp::now(),
            &["wss://relay.example.com", "not a url"],
        );
        let published = normalize_relay_tags(&event);
        // Only the parseable URL survives.
        assert_eq!(published.len(), 1);
        assert!(published.contains(&RelayUrl::parse("wss://relay.example.com").unwrap()));
    }

    #[test]
    fn test_normalize_relay_urls_errors_on_bad_config_entry() {
        let error = normalize_relay_urls(["totally invalid"]).unwrap_err();
        assert!(
            error.to_string().contains("Invalid configured relay URL"),
            "{error}"
        );
    }

    #[test]
    fn test_newest_kind_10050_event_selected_by_created_at() {
        // Verifies the max_by_key(created_at) selection logic: given two events,
        // the newest one's normalized tag set is what change-detection compares
        // against, regardless of fetch order.
        let keys = Keys::generate();
        let older = kind_10050_event(
            &keys,
            Timestamp::from(1_000),
            &["wss://old-relay.example.com"],
        );
        let newer = kind_10050_event(
            &keys,
            Timestamp::from(2_000),
            &["wss://new-relay.example.com"],
        );

        let events = [older.clone(), newer.clone()];
        let selected = events.iter().max_by_key(|e| e.created_at).unwrap();
        assert_eq!(selected.id, newer.id, "the newest event must be selected");

        let published = normalize_relay_tags(selected);
        let configured = normalize_relay_urls(["wss://new-relay.example.com"]).unwrap();
        assert_eq!(published, configured);
    }
}
