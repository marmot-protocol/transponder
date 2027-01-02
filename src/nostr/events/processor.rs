//! Gift-wrapped notification event processing.

use std::collections::HashSet;
use std::hash::Hash;
use std::num::NonZeroUsize;
use std::sync::Arc;
use std::time::Duration;

use nostr_sdk::prelude::*;
use sha2::{Digest, Sha256};
use tokio::sync::Semaphore;
use tokio::time::Instant;
use tracing::{debug, trace, warn};

use super::dedup::{CLEANUP_BATCH_SIZE, Reservation, SeenEventStore, TriggerKey};
use crate::config::ServerConfig;
use crate::crypto::nip59::ParsedTrigger;
use crate::crypto::{Nip59Handler, Platform, PushV2Keyring, PushVersion, TokenDecryptor};
use crate::defaults::MAX_EVENT_CRYPTO_CONCURRENCY;
use crate::error::{Error, Result};
use crate::metrics::{EventOutcome, Metrics, OperationOutcome};
use crate::push::PushDispatcher;
use crate::rate_limiter::{Charge, RateLimitConfig, RateLimiter};

fn crypto_concurrency() -> usize {
    std::thread::available_parallelism()
        .map(NonZeroUsize::get)
        .unwrap_or(4)
        .clamp(2, MAX_EVENT_CRYPTO_CONCURRENCY)
}

/// Event processor for handling incoming gift-wrapped notifications.
pub struct EventProcessor {
    nip59_handler: Arc<Nip59Handler>,
    /// `marmot-push-v1` token decryptor (the server's Nostr secp256k1 key).
    token_decryptor: Arc<TokenDecryptor>,
    /// `marmot-push-v2` KEM keyring. `None` disables v2: v2 triggers are
    /// then rejected as an unsupported version.
    push_v2_keyring: Option<Arc<PushV2Keyring>>,
    /// Bounds concurrent blocking-pool crypto tasks (unwrap/parse and batch
    /// token decryption) so event floods cannot saturate Tokio's blocking pool.
    crypto_permits: Arc<Semaphore>,
    push_dispatcher: Arc<PushDispatcher>,
    /// Short-lived SHA-256 deduplication state for decoded trigger content.
    seen_events: SeenEventStore,
    /// Test-only async pause gate so `seen_events()` can hold off dedup
    /// updates on a single-threaded Tokio test runtime without blocking the
    /// worker thread on a shard's `std::sync::Mutex`.
    #[cfg(test)]
    test_dedup_gate: tokio::sync::RwLock<()>,
    /// How long decoded trigger-content hashes remain in replay state.
    dedup_retention: Duration,
    /// Encrypted token rate limiter.
    encrypted_token_limiter: RateLimiter,
    /// Device token rate limiter.
    device_token_limiter: RateLimiter,
    /// Maximum encrypted tokens accepted in a single event.
    max_tokens_per_event: usize,
    metrics: Metrics,
}

/// Owned decryptor handle moved into the blocking batch-decrypt task.
enum BatchDecryptor {
    V1(Arc<TokenDecryptor>),
    V2(Arc<PushV2Keyring>),
}

/// Counts an event as in progress, and counts a panic that ends it.
struct InFlightEvent<'a>(&'a Metrics);

impl<'a> InFlightEvent<'a> {
    fn new(metrics: &'a Metrics) -> Self {
        metrics.inc_events_in_flight();
        Self(metrics)
    }
}

impl Drop for InFlightEvent<'_> {
    fn drop(&mut self) {
        self.0.dec_events_in_flight();
        if std::thread::panicking() {
            self.0.record_event_processing_panic();
        }
    }
}

/// The charges of a decrypted token. They are refunded unless it is queued.
struct AdmittedToken<'a> {
    platform: Platform,
    encrypted_charge: Charge<'a>,
    device_charge: Charge<'a>,
}

impl EventProcessor {
    /// Create a processor for the triggers that are sent to the server's `keys`.
    ///
    /// Without a `push_v2_keyring`, it rejects `marmot-push-v2` triggers.
    ///
    /// # Panics
    ///
    /// Panics if a cache size is zero, which loading the configuration rejects.
    #[must_use]
    pub fn new(
        config: &ServerConfig,
        keys: &Keys,
        push_v2_keyring: Option<PushV2Keyring>,
        push_dispatcher: Arc<PushDispatcher>,
        metrics: Metrics,
    ) -> Self {
        let cache_size = |size| NonZeroUsize::new(size).expect("a cache size is not zero");
        let token_limiter = |max_per_minute, max_per_hour| {
            RateLimiter::new(RateLimitConfig {
                max_per_minute,
                max_per_hour,
                max_entries: cache_size(config.max_rate_limit_cache_size),
            })
        };
        let seen_events = SeenEventStore::bounded(
            cache_size(config.max_dedup_cache_size),
            config.max_concurrent_event_processing,
        );

        Self {
            nip59_handler: Arc::new(Nip59Handler::new(keys.clone())),
            token_decryptor: Arc::new(TokenDecryptor::new(keys)),
            push_v2_keyring: push_v2_keyring.map(Arc::new),
            crypto_permits: Arc::new(Semaphore::new(crypto_concurrency())),
            push_dispatcher,
            seen_events,
            #[cfg(test)]
            test_dedup_gate: tokio::sync::RwLock::new(()),
            dedup_retention: Duration::from_secs(config.dedup_retention_secs),
            encrypted_token_limiter: token_limiter(
                config.encrypted_token_rate_limit_per_minute,
                config.encrypted_token_rate_limit_per_hour,
            ),
            device_token_limiter: token_limiter(
                config.device_token_rate_limit_per_minute,
                config.device_token_rate_limit_per_hour,
            ),
            max_tokens_per_event: config.max_tokens_per_event,
            metrics,
        }
    }

    /// Marmot Push versions this processor accepts.
    fn enabled_versions(&self) -> &'static [PushVersion] {
        if self.push_v2_keyring.is_some() {
            &[PushVersion::V1, PushVersion::V2]
        } else {
            &[PushVersion::V1]
        }
    }

    /// Process an incoming event, and record how that ended.
    pub async fn process(&self, event: &Event) -> EventOutcome {
        self.process_with_now(event, Timestamp::now()).await
    }

    /// Process an incoming event evaluated against an explicit wall-clock
    /// timestamp (used to exercise frozen historical interop fixtures without
    /// rewrapping them).
    #[cfg(test)]
    pub(crate) async fn process_at(&self, event: &Event, now: Timestamp) -> EventOutcome {
        self.process_with_now(event, now).await
    }

    async fn process_with_now(&self, event: &Event, now: Timestamp) -> EventOutcome {
        let _in_flight = InFlightEvent::new(&self.metrics);
        let started_at = Instant::now();
        self.metrics.record_event_received();
        trace!("Received Nostr notification event");

        let outcome = self.process_once(event, now).await;

        let duration = started_at.elapsed().as_secs_f64();
        self.metrics.record_event_outcome(outcome, duration);
        // Logged at trace, not info: a line per event at the default level
        // persists delivery-timing metadata in logs (and downstream log
        // shipping). The recipient fan-out count is intentionally omitted — it
        // is already captured in Prometheus via
        // `observe_notifications_admitted_per_event`.
        trace!(outcome = outcome.as_str(), "Processed notification event");
        outcome
    }

    /// Queue the pushes of an event, unless its trigger was processed before.
    async fn process_once(&self, event: &Event, now: Timestamp) -> EventOutcome {
        let (content_hash, trigger) = match self.parse_trigger(event, now).await {
            Ok(parsed) => parsed,
            Err(error) => {
                // Not a warning: anyone can send such events, and would decide
                // how much the server logs.
                debug!(%error, "Ignoring an invalid event");
                return EventOutcome::Failed;
            }
        };

        // Reserve the stable decoded-content hash, not the rewrappable outer
        // gift-wrap ID. A racing duplicate waits for the owner to finish. If
        // the owner releases a transient result, the waiter retries the
        // reservation itself instead of silently losing the only redelivery.
        //
        // The guard is bound for the rest of this call: dropping it is what
        // gives the reservation up, so an unwind past the explicit resolution
        // calls below (a panic inside `queue_pushes`) still hands the content
        // hash back instead of stranding it in flight forever (#370).
        let _reservation = loop {
            match self.try_reserve(content_hash).await {
                Reservation::Acquired { guard, reclaimed } => {
                    if reclaimed {
                        // The previous owner of this hash vanished without
                        // resolving its reservation. Pairs with the panic
                        // counter that `InFlightEvent` records.
                        warn!("Reclaimed a dedup reservation abandoned by an unfinished owner");
                    }
                    break guard;
                }
                Reservation::Duplicate => return EventOutcome::Duplicate,
                Reservation::Wait(mut completed) => {
                    // Resolves when the owner drops its reservation guard,
                    // which closes the channel. The error that close produces
                    // is the expected wake-up, not a failure.
                    let _ = completed.changed().await;
                }
                Reservation::AtCapacity => {
                    warn!(
                        "Deduplication cache is fully occupied by in-flight reservations; dropping trigger"
                    );
                    return EventOutcome::Failed;
                }
            }
        };

        let outcome = self.queue_pushes(trigger).await;
        // By now every charge is kept or refunded.
        self.publish_token_limiter_sizes();
        if outcome == EventOutcome::Processed {
            self.mark_seen(&content_hash).await;
        } else {
            // Nothing was queued, but that may change until a relay delivers
            // the trigger again. Then it must not count as a duplicate.
            self.release_reservation(&content_hash).await;
        }
        outcome
    }

    /// Run CPU-heavy crypto work on Tokio's blocking pool under the bounded
    /// crypto semaphore, counting panics and failing closed on task errors.
    async fn run_blocking_crypto<T, F>(&self, work: F) -> std::result::Result<T, ()>
    where
        T: Send + 'static,
        F: FnOnce() -> T + Send + 'static,
    {
        let permit = Arc::clone(&self.crypto_permits)
            .acquire_owned()
            .await
            .expect("crypto semaphore is never closed");
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            work()
        })
        .await
        .map_err(|join_err| {
            if join_err.is_panic() {
                self.metrics.record_event_processing_panic();
                warn!("Blocking crypto task panicked");
            }
        })
    }

    /// Unwrap, validate, and parse a trigger before it can enter the content-hash cache.
    async fn parse_trigger(
        &self,
        event: &Event,
        now: Timestamp,
    ) -> Result<(TriggerKey, ParsedTrigger)> {
        let nip59_handler = Arc::clone(&self.nip59_handler);
        let event = event.clone();
        let max_tokens = self.max_tokens_per_event;
        let enabled = self.enabled_versions();
        let metrics = self.metrics.clone();

        self.run_blocking_crypto(move || {
            let started_at = Instant::now();
            let notification = nip59_handler.unwrap_sync_at(&event, now);
            metrics.observe_gift_wrap_unwrap_duration(
                OperationOutcome::of(&notification),
                started_at.elapsed().as_secs_f64(),
            );
            let notification = notification?;
            debug!("Unwrapped notification request");

            let started_at = Instant::now();
            let trigger = notification.parse_trigger(max_tokens, enabled);
            metrics.observe_notification_parse_duration(
                OperationOutcome::of(&trigger),
                started_at.elapsed().as_secs_f64(),
            );
            let trigger = trigger?;
            metrics.observe_tokens_per_event(trigger.chunks().len());
            metrics.observe_notification_content_size_bytes(notification.content.len());
            metrics.record_trigger_version(trigger.version.metric_label());

            // Dedup key `(v, SHA-256(decoded content))`, padding included.
            let content_hash = TriggerKey::new(trigger.version, Self::hash_bytes(&trigger.content));

            Ok((content_hash, trigger))
        })
        .await
        .map_err(|()| Error::Crypto("Trigger parsing task failed".to_string()))?
    }

    /// Decrypt the tokens of a trigger, and queue a push for each that can be
    /// sent and is within the rate limits.
    async fn queue_pushes(&self, trigger: ParsedTrigger) -> EventOutcome {
        let version = trigger.version;
        let token_count = trigger.chunks().len();
        debug!(token_count, "Decrypting tokens");

        let keyring = match version {
            PushVersion::V1 => None,
            PushVersion::V2 => Some(Arc::clone(
                self.push_v2_keyring
                    .as_ref()
                    .expect("without a keyring, no v2 trigger is parsed"),
            )),
        };

        // Phase 1 (async task): deduplicate chunks within the trigger, run the
        // cheap v2 header precheck so padding/foreign keys never touch the rate
        // limiter, and reserve encrypted-token charges BEFORE offloading crypto.
        // The `Charge` guards stay on this task's stack across `.await` so any
        // cancellation or blocking-task failure refunds every charge cleanly.
        let mut pending_chunks = Vec::with_capacity(token_count);
        let mut rate_limited_any = false;
        {
            let mut unique_tokens = HashSet::with_capacity(token_count);
            for (chunk_idx, bytes) in trigger.chunks().enumerate() {
                if !unique_tokens.insert(bytes) {
                    trace!("Skipping repeated encrypted token within trigger");
                    continue;
                }

                if let Some(keyring) = keyring.as_deref() {
                    let started_at = Instant::now();
                    if let Err(error) = keyring.select(bytes) {
                        self.metrics.record_token_decryption(
                            OperationOutcome::Failed,
                            started_at.elapsed().as_secs_f64(),
                        );
                        trace!(%error, "Failed to decrypt token (ignoring)");
                        continue;
                    }
                }

                let Some(encrypted_charge) =
                    self.charge_token(&self.encrypted_token_limiter, "encrypted_token", bytes)
                else {
                    rate_limited_any = true;
                    continue;
                };

                pending_chunks.push((chunk_idx, encrypted_charge));
            }
        }

        // Phase 2 & 3: offload decryption of all surviving chunks in a single
        // blocking task, then apply device-token limits and atomic dispatch.
        let mut pushes = Vec::with_capacity(pending_chunks.len());
        let mut admitted_tokens = Vec::with_capacity(pending_chunks.len());
        if !pending_chunks.is_empty() {
            let indices: Vec<usize> = pending_chunks.iter().map(|(idx, _)| *idx).collect();
            let decryptor = match keyring {
                Some(keyring) => BatchDecryptor::V2(keyring),
                None => BatchDecryptor::V1(Arc::clone(&self.token_decryptor)),
            };
            let Ok(decrypted) = self
                .run_blocking_crypto(move || {
                    let chunk_size = trigger.version.chunk_size();
                    indices
                        .into_iter()
                        .map(|chunk_idx| {
                            let start = chunk_idx * chunk_size;
                            let bytes = &trigger.content[start..start + chunk_size];
                            let started_at = Instant::now();
                            let payload = match &decryptor {
                                BatchDecryptor::V1(decryptor) => decryptor.decrypt_bytes(bytes),
                                BatchDecryptor::V2(keyring) => keyring.decrypt_bytes(bytes),
                            };
                            (payload, started_at.elapsed().as_secs_f64())
                        })
                        .collect::<Vec<_>>()
                })
                .await
            else {
                return EventOutcome::Failed;
            };

            for ((_, encrypted_charge), (payload, elapsed_secs)) in
                pending_chunks.into_iter().zip(decrypted)
            {
                self.metrics
                    .record_token_decryption(OperationOutcome::of(&payload), elapsed_secs);
                let payload = match payload {
                    Ok(payload) => payload,
                    Err(error) => {
                        // Silently ignore invalid tokens as advisory push hygiene.
                        // Senders pad triggers with random chunks, so counting them
                        // would make the limiter forget real tokens.
                        // A decrypt failure is permanent for this token, but not
                        // for transiently-shed siblings in the same event.
                        trace!(%error, "Failed to decrypt token (ignoring)");
                        continue;
                    }
                };

                // A token that cannot be sent must not count against the limits.
                let Some(push) = self.push_dispatcher.prepare(&payload) else {
                    continue;
                };

                // Rate limit check 2: Is this device token within rate limits?
                // If not, the encrypted token's charge must be refunded (#170), or a
                // legitimate transient redelivery could read as a replay.
                let device_key = (payload.platform.as_byte(), &*payload.device_token);
                let Some(device_charge) =
                    self.charge_token(&self.device_token_limiter, "device_token", device_key)
                else {
                    rate_limited_any = true;
                    continue;
                };

                admitted_tokens.push(AdmittedToken {
                    platform: payload.platform,
                    encrypted_charge,
                    device_charge,
                });
                pushes.push(push);
            }
        }

        if pushes.is_empty() {
            self.metrics.observe_notifications_admitted_per_event(0);

            // A rate limited token may get through when a relay delivers the
            // trigger again. The other tokens never will.
            return if rate_limited_any {
                EventOutcome::RateLimited
            } else {
                EventOutcome::Processed
            };
        }

        // Dispatch notifications
        let started_at = Instant::now();
        let admission = self.push_dispatcher.dispatch(pushes);
        // A provider whose queue was full queued none of its share, so those
        // charges are refunded.
        for token in admitted_tokens {
            if !admission.rejected.contains(&token.platform) {
                self.keep_charge("encrypted_token", token.encrypted_charge);
                self.keep_charge("device_token", token.device_charge);
            }
        }
        let (queued, outcome) = if admission.admitted > 0 {
            // One queued push is enough. Processing the trigger again for a
            // token that was rate limited would send the others twice.
            (OperationOutcome::Success, EventOutcome::Processed)
        } else {
            (OperationOutcome::Failed, EventOutcome::Failed)
        };
        self.metrics
            .observe_push_dispatch_admission_duration(queued, started_at.elapsed().as_secs_f64());
        self.metrics
            .observe_notifications_admitted_per_event(admission.admitted);
        outcome
    }

    /// Charge a per-token limiter, or record that the key is at a limit.
    fn charge_token<'a>(
        &self,
        limiter: &'a RateLimiter,
        name: &'static str,
        key: impl Hash,
    ) -> Option<Charge<'a>> {
        let charge = limiter.charge(key).inspect_err(|limit| {
            let reason = limit.reason();
            trace!(limiter = name, reason, "Rate limited token");
            self.metrics.record_rate_limited(name, reason);
        });
        charge.ok()
    }

    /// Count a use for good, and record if that made the limiter forget a key.
    fn keep_charge(&self, name: &'static str, charge: Charge<'_>) {
        if charge.keep() {
            self.metrics.record_rate_limit_admission_eviction(name);
        }
    }

    /// Hash decoded trigger content for replay protection.
    fn hash_bytes(data: &[u8]) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(data);
        hasher.finalize().into()
    }

    /// Atomically reserve a decoded trigger-content hash for processing.
    async fn try_reserve(&self, content_hash: TriggerKey) -> Reservation {
        #[cfg(test)]
        let _gate = self.test_dedup_gate.read().await;
        let (reservation, len_changed) =
            self.seen_events.reserve(content_hash, self.dedup_retention);
        if len_changed {
            self.metrics.set_dedup_cache_size(self.seen_events.len());
        }
        reservation
    }

    /// Release a previously reserved trigger-content hash.
    ///
    /// Used to roll back a [`Self::try_reserve`] when processing did not reach
    /// a terminal state (nothing was queued because of a full queue or a rate
    /// limit), so the event remains eligible for retry.
    ///
    /// Only removes the entry: waiting duplicates are woken by the reservation
    /// guard dropping, so an owner that never reaches this call still releases
    /// them.
    async fn release_reservation(&self, content_hash: &TriggerKey) {
        #[cfg(test)]
        let _gate = self.test_dedup_gate.read().await;
        self.seen_events.release(content_hash);

        // Update cache size metric from the live atomic counter.
        self.metrics.set_dedup_cache_size(self.seen_events.len());
    }

    /// Remember a reserved trigger as processed, from now on.
    async fn mark_seen(&self, content_hash: &TriggerKey) {
        #[cfg(test)]
        let _gate = self.test_dedup_gate.read().await;
        self.seen_events.mark_terminal(content_hash);
    }

    /// Clean up all caches by removing expired entries.
    pub async fn cleanup(&self) {
        let now = Instant::now();
        let mut evicted = 0;
        let remaining = loop {
            // In batches, so that triggers do not wait for a long cleanup.
            let removed = {
                #[cfg(test)]
                let _gate = self.test_dedup_gate.read().await;
                self.seen_events.remove_expired(now, self.dedup_retention)
            };
            evicted += removed;
            if removed < CLEANUP_BATCH_SIZE {
                break self.seen_events.len();
            }
            tokio::task::yield_now().await;
        };

        self.metrics.set_dedup_cache_size(remaining);
        if evicted > 0 {
            self.metrics.record_dedup_evictions(evicted);
            debug!(
                removed = evicted,
                remaining = remaining,
                "Cleaned up event deduplication cache"
            );
        }

        for (name, limiter) in self.token_limiters() {
            let removed = limiter.cleanup();
            if removed > 0 {
                self.metrics.record_rate_limit_evictions(name, removed);
                debug!(limiter = name, removed, "Cleaned up rate limiter");
            }
        }
        self.publish_token_limiter_sizes();
    }

    fn token_limiters(&self) -> [(&'static str, &RateLimiter); 2] {
        [
            ("encrypted_token", &self.encrypted_token_limiter),
            ("device_token", &self.device_token_limiter),
        ]
    }

    fn publish_token_limiter_sizes(&self) {
        for (name, limiter) in self.token_limiters() {
            self.metrics
                .set_rate_limit_cache_size(name, limiter.tracked_keys());
        }
    }

    /// The remembered triggers. While a test has them, no event can be finished.
    #[cfg(test)]
    pub(crate) async fn seen_events(&self) -> SeenEventsTestGuard<'_> {
        let _gate = self.test_dedup_gate.write().await;
        SeenEventsTestGuard {
            _gate,
            store: &self.seen_events,
            retention: self.dedup_retention,
        }
    }
}

/// Exclusive test guard returned by [`EventProcessor::seen_events`].
#[cfg(test)]
pub(crate) struct SeenEventsTestGuard<'a> {
    _gate: tokio::sync::RwLockWriteGuard<'a, ()>,
    store: &'a SeenEventStore,
    retention: Duration,
}

#[cfg(test)]
impl SeenEventsTestGuard<'_> {
    pub(crate) fn len(&self) -> usize {
        self.store.len()
    }

    pub(crate) fn reserve(&self, content_hash: TriggerKey) -> Reservation {
        self.store.reserve(content_hash, self.retention).0
    }
}

#[cfg(test)]
mod tests {
    use std::panic::{AssertUnwindSafe, catch_unwind};

    use tokio::task::JoinSet;
    use tokio_test::{assert_pending, assert_ready};

    use super::*;
    use crate::crypto::token::{ENCRYPTED_TOKEN_SIZE, PLATFORM_FCM};
    use crate::defaults::DEFAULT_DEDUP_RETENTION_SECS;
    use crate::metrics::EventOutcome::{Duplicate, Failed, Processed, RateLimited};
    use crate::nostr::events::dedup::CLEANUP_BATCH_SIZE;
    use crate::test_metrics::{
        counter_value, gauge_value, has_family, histogram_sample_count, histogram_sample_sum,
    };
    use crate::test_support::{LogCapture, default_server_config, mock_apns, mock_fcm};
    use crate::test_vectors::{
        GiftWrapBuilder, TestToken, TokenEncryptor, apns_trigger, trigger, trigger_content,
    };

    const DEVICE: &str = "aabbccdd11223344aabbccdd11223344aabbccdd11223344aabbccdd11223344";
    const OTHER_DEVICE: &str = "1122334455667788112233445566778811223344556677881122334455667788";

    /// How long a trigger is remembered by default.
    const RETENTION: Duration = Duration::from_secs(DEFAULT_DEDUP_RETENTION_SECS);

    /// A processor with `change` applied to the default settings. It has both
    /// providers, but their servers do not exist.
    fn processor_with(
        server_keys: &Keys,
        change: impl FnOnce(&mut ServerConfig),
    ) -> (EventProcessor, Metrics) {
        let mut config = default_server_config();
        change(&mut config);
        let metrics = Metrics::new();
        let push_dispatcher =
            PushDispatcher::with_metrics(Some(mock_apns()), Some(mock_fcm()), metrics.clone());
        let processor = EventProcessor::new(
            &config,
            server_keys,
            None,
            Arc::new(push_dispatcher),
            metrics.clone(),
        );
        (processor, metrics)
    }

    fn processor(server_keys: &Keys) -> (EventProcessor, Metrics) {
        processor_with(server_keys, |_| {})
    }

    fn encrypt(server_keys: &Keys, token: &TestToken) -> Vec<u8> {
        TokenEncryptor::from_keys(server_keys).encrypt(token)
    }

    /// A chunk of random bytes. Senders pad their triggers with such chunks.
    fn padding() -> Vec<u8> {
        vec![0x11; ENCRYPTED_TOKEN_SIZE]
    }

    /// How many pushes to `platform` were queued.
    fn queued(metrics: &Metrics, platform: &str) -> f64 {
        // The family is missing until the first push. Tests that expect pushes
        // show that its name is right.
        let name = "transponder_push_dispatched_total";
        if !has_family(metrics, name) {
            return 0.0;
        }
        counter_value(metrics, name, &[("platform", platform)])
    }

    /// How often this step of the processing ended with `outcome`.
    fn timed(metrics: &Metrics, step: &str, outcome: &str) -> u64 {
        let name = format!("transponder_{step}_duration_seconds");
        histogram_sample_count(metrics, &name, &[("outcome", outcome)])
    }

    #[tokio::test]
    async fn every_step_is_counted_and_timed() {
        let server_keys = Keys::generate();
        let (processor, metrics) = processor(&server_keys);

        let event = apns_trigger(&server_keys, DEVICE).await;
        assert_eq!(processor.process(&event).await, Processed);

        for total in [
            "transponder_events_received_total",
            "transponder_events_processed_total",
            "transponder_tokens_decrypted_total",
        ] {
            assert_eq!(counter_value(&metrics, total, &[]), 1.0, "{total}");
        }
        for step in [
            "gift_wrap_unwrap",
            "notification_parse",
            "token_decrypt",
            "push_dispatch_admission",
        ] {
            assert_eq!(timed(&metrics, step, "success"), 1, "{step}");
        }
        assert_eq!(timed(&metrics, "event_processing", "processed"), 1);
        // The content is measured as it came, which is as base64.
        let content_size = (ENCRYPTED_TOKEN_SIZE.div_ceil(3) * 4) as f64;
        for (name, value) in [
            ("transponder_tokens_per_event", 1.0),
            ("transponder_notifications_admitted_per_event", 1.0),
            ("transponder_notification_content_size_bytes", content_size),
        ] {
            assert_eq!(histogram_sample_count(&metrics, name, &[]), 1, "{name}");
            assert_eq!(histogram_sample_sum(&metrics, name, &[]), value, "{name}");
        }
    }

    /// Otherwise anyone could fill the cache, so that the server forgets the
    /// triggers it has processed.
    #[tokio::test]
    async fn an_event_that_cannot_be_used_is_not_remembered() {
        let server_keys = Keys::generate();
        let for_another_server = apns_trigger(&Keys::generate(), DEVICE).await;
        let not_a_gift_wrap = EventBuilder::new(Kind::TextNote, "Hello, world!")
            .finalize(&Keys::generate())
            .unwrap();
        let without_tokens = trigger(&server_keys, &[]).await;
        let (processor, metrics) = processor(&server_keys);

        for event in [for_another_server, not_a_gift_wrap, without_tokens] {
            assert_eq!(processor.process(&event).await, Failed);
        }

        assert_eq!(processor.seen_events().await.len(), 0);
        let failed = counter_value(&metrics, "transponder_events_failed_total", &[]);
        assert_eq!(failed, 3.0);
        assert_eq!(timed(&metrics, "event_processing", "failed"), 3);
        assert_eq!(timed(&metrics, "gift_wrap_unwrap", "failed"), 2);
        assert_eq!(timed(&metrics, "notification_parse", "failed"), 1);
    }

    #[tokio::test]
    async fn stale_and_future_rumors_fail_without_dispatch_or_dedup_entry() {
        let server_keys = Keys::generate();
        let (processor, metrics) = processor(&server_keys);
        let content = trigger_content(&[encrypt(&server_keys, &TestToken::apns(DEVICE))]);
        let now = Timestamp::now().as_secs();

        let wrap_at = |created_at: Timestamp| {
            let sender = Keys::generate();
            let rumor = EventBuilder::new(
                Kind::Custom(crate::crypto::nip59::KIND_NOTIFICATION_REQUEST),
                &content,
            )
            .tag(Tag::parse(["v", "marmot-push-v1"]).unwrap())
            .custom_created_at(created_at)
            .finalize_unsigned(sender.public_key());
            nostr_sdk::prelude::GiftWrapBuilder::new(server_keys.public_key(), rumor)
                .finalize(&sender)
                .unwrap()
        };

        let stale = wrap_at(Timestamp::from_secs(now.saturating_sub(3600 + 60)));
        let future = wrap_at(Timestamp::from_secs(now.saturating_add(600 + 60)));

        let log = LogCapture::start(tracing::Level::DEBUG);
        assert_eq!(processor.process(&stale).await, Failed);
        assert_eq!(processor.process(&future).await, Failed);

        assert_eq!(processor.seen_events().await.len(), 0);
        assert_eq!(queued(&metrics, "apns"), 0.0);
        assert_eq!(timed(&metrics, "gift_wrap_unwrap", "failed"), 2);
        let logs = log.text();
        assert!(
            logs.contains("Notification rumor timestamp is stale"),
            "{logs}"
        );
        assert!(
            logs.contains("Notification rumor timestamp is too far in the future"),
            "{logs}"
        );
        assert!(!logs.contains(DEVICE), "{logs}");
    }

    #[tokio::test]
    async fn a_trigger_with_more_tokens_than_allowed_is_rejected() {
        let server_keys = Keys::generate();
        let (processor, _) = processor_with(&server_keys, |server| server.max_tokens_per_event = 1);

        for (tokens, outcome) in [(1, Processed), (2, Failed)] {
            let event = trigger(&server_keys, &vec![padding(); tokens]).await;
            assert_eq!(processor.process(&event).await, outcome);
        }
    }

    // === Duplicates ===

    /// Anyone can put a trigger into another gift wrap.
    #[tokio::test]
    async fn a_trigger_is_processed_once_whatever_it_comes_in() {
        let server_keys = Keys::generate();
        let chunks = [encrypt(&server_keys, &TestToken::apns(DEVICE))];
        let event = trigger(&server_keys, &chunks).await;
        let wrapped_again = trigger(&server_keys, &chunks).await;
        assert_ne!(event.id, wrapped_again.id);
        let (processor, metrics) = processor(&server_keys);

        assert_eq!(processor.process(&event).await, Processed);
        assert_eq!(processor.process(&event).await, Duplicate);
        assert_eq!(processor.process(&wrapped_again).await, Duplicate);

        assert_eq!(queued(&metrics, "apns"), 1.0);
        let duplicates = counter_value(&metrics, "transponder_events_deduplicated_total", &[]);
        assert_eq!(duplicates, 2.0);
        assert_eq!(timed(&metrics, "event_processing", "duplicate"), 2);
        let remembered = gauge_value(&metrics, "transponder_dedup_cache_size", &[]);
        assert_eq!(remembered, 1.0);
    }

    /// Several relays can deliver a trigger at the same moment.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_trigger_that_comes_many_times_at_once_is_processed_once() {
        let server_keys = Keys::generate();
        let event = apns_trigger(&server_keys, DEVICE).await;
        let (processor, metrics) = processor(&server_keys);
        let processor = Arc::new(processor);

        let mut deliveries = JoinSet::new();
        for _ in 0..32 {
            let (processor, event) = (processor.clone(), event.clone());
            deliveries.spawn(async move { processor.process(&event).await });
        }
        let outcomes = deliveries.join_all().await;

        let count = |wanted| outcomes.iter().filter(|got| **got == wanted).count();
        assert_eq!((count(Processed), count(Duplicate)), (1, 31));
        assert_eq!(queued(&metrics, "apns"), 1.0);
    }

    /// Waker backed by a `Notify` so manual-poll tests can wait deterministically
    /// for a `spawn_blocking` wakeup without sleeping or spinning.
    struct NotifyWaker(tokio::sync::Notify);

    impl std::task::Wake for NotifyWaker {
        fn wake(self: Arc<Self>) {
            self.0.notify_one();
        }
    }

    fn poll_once<F: Future + Unpin>(fut: &mut F) -> (std::task::Poll<F::Output>, Arc<NotifyWaker>) {
        let waker = Arc::new(NotifyWaker(tokio::sync::Notify::new()));
        let std_waker = std::task::Waker::from(Arc::clone(&waker));
        let mut cx = std::task::Context::from_waker(&std_waker);
        (std::pin::Pin::new(fut).poll(&mut cx), waker)
    }

    fn single_blocking_thread_runtime() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .max_blocking_threads(1)
            .build()
            .unwrap()
    }

    /// Occupies the single blocking thread on [`single_blocking_thread_runtime`]
    /// so newly spawned `spawn_blocking` work cannot finish before its
    /// `JoinHandle` is polled and registered with a waker.
    struct BlockingPoolBlocker {
        release_tx: tokio::sync::oneshot::Sender<()>,
        task: tokio::task::JoinHandle<()>,
    }

    impl BlockingPoolBlocker {
        async fn occupy() -> Self {
            let started = Arc::new(tokio::sync::Notify::new());
            let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();
            let started_clone = Arc::clone(&started);
            let task = tokio::task::spawn_blocking(move || {
                started_clone.notify_one();
                let _ = release_rx.blocking_recv();
            });
            started.notified().await;
            Self { release_tx, task }
        }

        async fn release(self) {
            self.release_tx.send(()).unwrap();
            self.task.await.unwrap();
        }
    }

    /// A copy that comes in between must wait, or its pushes would be sent too.
    #[test]
    fn a_trigger_stays_reserved_until_it_is_recorded() {
        let runtime = single_blocking_thread_runtime();
        runtime.block_on(async {
            let server_keys = Keys::generate();
            let event = apns_trigger(&server_keys, DEVICE).await;
            let (processor, metrics) = processor(&server_keys);
            let (content_hash, _) = processor
                .parse_trigger(&event, Timestamp::now())
                .await
                .unwrap();

            // Hold the dedup pause gate so `delivery` stops right after
            // `parse_trigger`, before acquiring its reservation.
            let lock = processor.seen_events().await;
            let mut delivery = Box::pin(processor.process(&event));
            // Poll 1: block the blocking pool so `parse_trigger` cannot finish
            // before its `JoinHandle` registers `wake`.
            let blocker = BlockingPoolBlocker::occupy().await;
            let (poll, wake) = poll_once(&mut delivery);
            assert_pending!(poll);
            blocker.release().await;
            wake.0.notified().await;
            // Poll 2: `parse_trigger` finishes and `try_reserve` parks on `lock`.
            assert_pending!(poll_once(&mut delivery).0);

            // Queue a second write lock behind `delivery`'s `try_reserve` read.
            let mut next_lock = tokio_test::task::spawn(processor.seen_events());
            assert!(next_lock.poll().is_pending());
            drop(lock);

            // Poll 3: `try_reserve` completes and releases its read guard (waking
            // `next_lock`), then `queue_pushes` queues its blocking decrypt task
            // behind `blocker` so `wake` is guaranteed to fire after release.
            let blocker = BlockingPoolBlocker::occupy().await;
            let (poll, wake) = poll_once(&mut delivery);
            assert_pending!(poll);
            let seen_events = assert_ready!(next_lock.poll());

            // Poll 4: blocking token decryption completes, pushes are dispatched,
            // and `mark_seen` parks on `seen_events`.
            blocker.release().await;
            wake.0.notified().await;
            assert_pending!(poll_once(&mut delivery).0);

            assert_eq!(queued(&metrics, "apns"), 1.0);
            let copy = seen_events.reserve(content_hash);
            assert!(matches!(copy, Reservation::Wait(_)));
        });
    }

    #[tokio::test]
    async fn a_trigger_that_shares_a_token_with_another_is_not_a_replay() {
        let server_keys = Keys::generate();
        let [a, b, c] = [(); 3].map(|()| encrypt(&server_keys, &TestToken::apns_random()));
        let processor = processor(&server_keys).0;

        for chunks in [[&a, &b], [&a, &c], [&c, &b]] {
            let event = trigger(&server_keys, &chunks.map(Vec::clone)).await;
            assert_eq!(processor.process(&event).await, Processed);
        }
    }

    #[tokio::test]
    async fn a_token_that_a_trigger_repeats_gets_one_push() {
        let server_keys = Keys::generate();
        let token = encrypt(&server_keys, &TestToken::apns(DEVICE));
        let event = trigger(&server_keys, &[token.clone(), token]).await;
        let (processor, metrics) = processor(&server_keys);

        assert_eq!(processor.process(&event).await, Processed);

        assert_eq!(queued(&metrics, "apns"), 1.0);
    }

    #[tokio::test(start_paused = true)]
    async fn a_cleanup_forgets_every_trigger_that_is_due_and_no_other() {
        let (processor, metrics) =
            processor_with(&Keys::generate(), |server| server.dedup_retention_secs = 60);
        let key = |n: usize| {
            let mut content_hash = [0; 32];
            content_hash[..8].copy_from_slice(&(n as u64).to_le_bytes());
            TriggerKey::v1(content_hash)
        };
        let due = 2 * CLEANUP_BATCH_SIZE + 1;
        for n in 0..=due {
            if n == due {
                tokio::time::advance(Duration::from_secs(1)).await;
            }
            let _reservation = processor.try_reserve(key(n)).await;
            processor.mark_seen(&key(n)).await;
        }

        tokio::time::advance(Duration::from_secs(59)).await;
        processor.cleanup().await;

        let remembered = gauge_value(&metrics, "transponder_dedup_cache_size", &[]);
        assert_eq!(remembered, 1.0);
        let last = processor.try_reserve(key(due)).await;
        assert!(matches!(last, Reservation::Duplicate));
        let forgotten = counter_value(&metrics, "transponder_dedup_cache_evictions_total", &[]);
        assert_eq!(forgotten, due as f64);
    }

    /// Cleanups stop at the first trigger that is not due, so the triggers have
    /// to be in the order of their times, even when several finish at once.
    #[tokio::test(start_paused = true)]
    async fn a_trigger_is_remembered_from_when_it_is_recorded() {
        let processor = processor(&Keys::generate()).0;
        let trigger = TriggerKey::v1([1; 32]);
        let _reservation = processor.try_reserve(trigger).await;

        let another_task = processor.seen_events().await;
        tokio::join!(processor.mark_seen(&trigger), async {
            tokio::time::advance(RETENTION).await;
            drop(another_task);
        });
        processor.cleanup().await;

        assert_eq!(processor.seen_events().await.len(), 1);
    }

    /// Expired terminal entries must not continue rejecting redeliveries while
    /// waiting up to 60 seconds for the next periodic cleanup tick.
    #[tokio::test(start_paused = true)]
    async fn an_expired_trigger_is_reprocessed_without_waiting_for_cleanup() {
        let server_keys = Keys::generate();
        let event = apns_trigger(&server_keys, DEVICE).await;
        let (processor, metrics) =
            processor_with(&server_keys, |server| server.dedup_retention_secs = 60);

        assert_eq!(processor.process(&event).await, Processed);

        tokio::time::advance(Duration::from_secs(60) - Duration::from_millis(1)).await;
        assert_eq!(processor.process(&event).await, Duplicate);

        // Crossing the retention boundary makes the trigger eligible again
        // immediately, without calling `processor.cleanup()`.
        tokio::time::advance(Duration::from_millis(1)).await;
        assert_eq!(processor.process(&event).await, Processed);
        assert_eq!(queued(&metrics, "apns"), 2.0);
    }

    /// Heavy event crypto (`parse_trigger` and token decryption) must run on
    /// Tokio's blocking pool so async I/O worker threads stay responsive.
    #[test]
    fn parse_trigger_and_token_decryption_run_on_the_blocking_pool() {
        let runtime = single_blocking_thread_runtime();

        runtime.block_on(async {
            let server_keys = Keys::generate();
            let event = apns_trigger(&server_keys, DEVICE).await;
            let (processor, metrics) = processor(&server_keys);
            let processor = Arc::new(processor);

            // Occupy the runtime's only blocking thread so any work offloaded to
            // `spawn_blocking` must wait until we release it, while the single
            // async worker thread remains free to run other async tasks.
            let blocker = BlockingPoolBlocker::occupy().await;

            let parse_processor = Arc::clone(&processor);
            let parse_event = event.clone();
            let parse_task = tokio::spawn(async move {
                parse_processor
                    .parse_trigger(&parse_event, Timestamp::now())
                    .await
            });

            // Yield to let `parse_task` start and hit `spawn_blocking`; a sibling
            // async task still makes progress on the single worker thread.
            let sibling_done = tokio::spawn(async { 42usize }).await.unwrap();
            assert_eq!(sibling_done, 42);
            assert!(
                !parse_task.is_finished(),
                "parse_trigger must offload crypto to the blocking pool"
            );

            blocker.release().await;
            let (_, parsed_trigger) = parse_task.await.unwrap().unwrap();

            // Verify token decryption in `queue_pushes` also offloads to the
            // blocking pool rather than running synchronously on the worker.
            let blocker = BlockingPoolBlocker::occupy().await;

            let decrypt_processor = Arc::clone(&processor);
            let decrypt_task =
                tokio::spawn(async move { decrypt_processor.queue_pushes(parsed_trigger).await });

            let sibling_done = tokio::spawn(async { 7usize }).await.unwrap();
            assert_eq!(sibling_done, 7);
            assert!(
                !decrypt_task.is_finished(),
                "queue_pushes must offload token decryption to the blocking pool"
            );

            blocker.release().await;
            assert_eq!(decrypt_task.await.unwrap(), Processed);
            assert_eq!(queued(&metrics, "apns"), 1.0);
        });
    }

    #[test]
    fn cancelling_queue_pushes_during_blocking_decrypt_refunds_encrypted_charges() {
        let runtime = single_blocking_thread_runtime();

        runtime.block_on(async {
            let server_keys = Keys::generate();
            let token = encrypt(&server_keys, &TestToken::apns(DEVICE));
            let event = trigger(&server_keys, std::slice::from_ref(&token)).await;
            let (processor, metrics) = processor_with(&server_keys, |server| {
                server.encrypted_token_rate_limit_per_minute = 1;
            });
            let (_, parsed_trigger) = processor
                .parse_trigger(&event, Timestamp::now())
                .await
                .unwrap();

            // Occupy the single blocking thread so `queue_pushes` charges the
            // encrypted-token limiter and then waits on `spawn_blocking`.
            let blocker = BlockingPoolBlocker::occupy().await;

            {
                let mut pending = Box::pin(processor.queue_pushes(parsed_trigger));
                assert_pending!(poll_once(&mut pending).0);
                // Charge is held while awaiting the blocking decrypt task.
                assert!(processor.encrypted_token_limiter.charge(&token).is_err());
                // Dropping the future simulates cancellation mid-await.
            }

            // Cancellation must refund the pending charge immediately.
            assert!(processor.encrypted_token_limiter.stored_keys().is_empty());
            blocker.release().await;
            assert_eq!(processor.process(&event).await, Processed);
            assert_eq!(queued(&metrics, "apns"), 1.0);
        });
    }

    #[tokio::test]
    async fn blocking_crypto_panic_is_counted_without_leaking_payload() {
        let server_keys = Keys::generate();
        let (processor, metrics) = processor(&server_keys);
        let log = LogCapture::start(tracing::Level::WARN);
        let secret = "sensitive-panic-payload-do-not-log";

        let result: std::result::Result<(), ()> = processor
            .run_blocking_crypto(move || panic!("{secret}"))
            .await;

        assert!(result.is_err());
        let panics = "transponder_event_processing_panicked_total";
        assert_eq!(counter_value(&metrics, panics, &[]), 1.0);
        assert!(!log.text().contains(secret), "{}", log.text());
    }

    /// The server could not recognize a copy of this trigger, so it sends
    /// nothing rather than the same push twice.
    #[tokio::test]
    async fn a_trigger_is_not_sent_while_unfinished_ones_fill_the_cache() {
        let server_keys = Keys::generate();
        let event = apns_trigger(&server_keys, DEVICE).await;
        let (processor, metrics) =
            processor_with(&server_keys, |server| server.max_dedup_cache_size = 1);
        let unfinished = processor.try_reserve(TriggerKey::v1([7; 32])).await;

        assert_eq!(processor.process(&event).await, Failed);

        drop(unfinished);
        assert_eq!(processor.process(&event).await, Processed);
        assert_eq!(queued(&metrics, "apns"), 1.0);
    }

    // === Triggers that come again ===

    /// In that case it gets another chance when a relay delivers it again (#195).
    #[tokio::test(start_paused = true)]
    async fn a_trigger_is_done_unless_a_limit_kept_it_from_sending_anything() {
        let server_keys = Keys::generate();
        let at_its_limit = encrypt(&server_keys, &TestToken::apns(DEVICE));
        let other = encrypt(&server_keys, &TestToken::apns(OTHER_DEVICE));

        for (chunks, first, second) in [
            (vec![at_its_limit.clone()], RateLimited, Processed),
            (
                vec![at_its_limit.clone(), padding()],
                RateLimited,
                Processed,
            ),
            (vec![at_its_limit, other], Processed, Duplicate),
            (vec![padding()], Processed, Duplicate),
        ] {
            let (processor, _) = processor_with(&server_keys, |server| {
                server.device_token_rate_limit_per_minute = 1;
            });
            let earlier = apns_trigger(&server_keys, DEVICE).await;
            assert_eq!(processor.process(&earlier).await, Processed);

            let event = trigger(&server_keys, &chunks).await;
            assert_eq!(processor.process(&event).await, first);
            tokio::time::advance(Duration::from_secs(70)).await;
            assert_eq!(processor.process(&event).await, second);
        }
    }

    /// Nor does it count against any limit.
    #[tokio::test]
    async fn a_trigger_that_no_queue_takes_is_not_remembered() {
        let server_keys = Keys::generate();
        let token = encrypt(&server_keys, &TestToken::apns(DEVICE));
        let at_its_limit = encrypt(&server_keys, &TestToken::apns(OTHER_DEVICE));

        for chunks in [vec![token.clone()], vec![token, at_its_limit]] {
            let (processor, metrics) = processor_with(&server_keys, |server| {
                server.encrypted_token_rate_limit_per_minute = 1;
                server.device_token_rate_limit_per_minute = 1;
            });
            let earlier = apns_trigger(&server_keys, OTHER_DEVICE).await;
            assert_eq!(processor.process(&earlier).await, Processed);
            // Let `earlier`'s background push task finish and return its queue
            // slot before `fill_queue_for_test` snapshots `available_permits()`,
            // otherwise it would release that slot while `process(&event)`
            // yields on `spawn_blocking`.
            loop {
                processor.push_dispatcher.publish_gauges();
                if gauge_value(
                    &metrics,
                    "transponder_push_queue_size",
                    &[("platform", "apns")],
                ) == 0.0
                {
                    break;
                }
                tokio::task::yield_now().await;
            }

            let event = trigger(&server_keys, &chunks).await;
            let full = processor
                .push_dispatcher
                .fill_queue_for_test(Platform::Apns);
            assert_eq!(processor.process(&event).await, Failed);

            // Only the earlier one is remembered, and only its push was admitted.
            let remembered = gauge_value(&metrics, "transponder_dedup_cache_size", &[]);
            assert_eq!(remembered, 1.0);
            assert_eq!(timed(&metrics, "push_dispatch_admission", "failed"), 1);
            let admitted = "transponder_notifications_admitted_per_event";
            assert_eq!(histogram_sample_count(&metrics, admitted, &[]), 2);
            assert_eq!(histogram_sample_sum(&metrics, admitted, &[]), 1.0);

            drop(full);
            assert_eq!(processor.process(&event).await, Processed);
        }
    }

    /// A panic ends the processing of one event. When a relay delivers that event
    /// again, it is processed (#370).
    #[test]
    fn a_panic_is_counted_and_gives_up_the_trigger() {
        let runtime = single_blocking_thread_runtime();
        let server_keys = Keys::generate();
        let event = runtime.block_on(apns_trigger(&server_keys, DEVICE));
        let (processor, metrics) = processor(&server_keys);

        // Advance past `parse_trigger` inside the runtime so the delivery
        // pauses right before `try_reserve`.
        let lock = runtime.block_on(processor.seen_events());
        let mut delivery = Box::pin(processor.process(&event));
        runtime.block_on(async {
            let blocker = BlockingPoolBlocker::occupy().await;
            let (poll, wake) = poll_once(&mut delivery);
            assert_pending!(poll);
            blocker.release().await;
            wake.0.notified().await;
            assert_pending!(poll_once(&mut delivery).0);
        });
        drop(lock);

        // Now poll OUTSIDE the runtime: `try_reserve` acquires the reservation,
        // `queue_pushes` charges the encrypted-token limiter, and then
        // `spawn_blocking` panics without a runtime. Unwinding must drop the
        // reservation guard (abandoning it so a retry reclaims it), refund the
        // pending limiter charge, decrement in-flight, and count the panic.
        let panic = catch_unwind(AssertUnwindSafe(|| {
            let _ = poll_once(&mut delivery);
        }));
        assert!(panic.is_err());
        assert_eq!(
            runtime.block_on(processor.seen_events()).len(),
            1,
            "the reservation must have been acquired before the panic"
        );
        assert!(
            processor.encrypted_token_limiter.stored_keys().is_empty(),
            "unwinding must refund pending encrypted-token charges"
        );
        let panics = "transponder_event_processing_panicked_total";
        assert_eq!(counter_value(&metrics, panics, &[]), 1.0);
        let in_flight = gauge_value(&metrics, "transponder_events_in_flight", &[]);
        assert_eq!(in_flight, 0.0);

        // A redelivery reclaims the abandoned reservation and succeeds.
        assert_eq!(runtime.block_on(processor.process(&event)), Processed);
    }

    /// Otherwise it would wait forever, and take up one of the places for events
    /// in progress (#370).
    #[test]
    fn a_duplicate_takes_over_when_the_first_delivery_vanishes() {
        let runtime = single_blocking_thread_runtime();
        runtime.block_on(async {
            let server_keys = Keys::generate();
            let event = apns_trigger(&server_keys, DEVICE).await;
            let (processor, metrics) = processor(&server_keys);
            let (content_hash, _) = processor
                .parse_trigger(&event, Timestamp::now())
                .await
                .unwrap();
            let first_delivery = processor.try_reserve(content_hash).await.acquired();

            let mut duplicate = Box::pin(processor.process(&event));
            // Poll 1: occupy the blocking pool so `parse_trigger` cannot finish
            // before its `JoinHandle` registers `wake`.
            let blocker = BlockingPoolBlocker::occupy().await;
            let (poll, wake) = poll_once(&mut duplicate);
            assert_pending!(poll);
            blocker.release().await;
            wake.0.notified().await;
            // Poll 2: `parse_trigger` finishes and `try_reserve` gets `Wait(_)`.
            let (poll, wake) = poll_once(&mut duplicate);
            assert_pending!(poll);
            let in_flight = gauge_value(&metrics, "transponder_events_in_flight", &[]);
            assert_eq!(in_flight, 1.0);

            drop(first_delivery);
            wake.0.notified().await;
            assert_eq!(duplicate.await, Processed);
        });
    }

    // === Limits ===

    #[tokio::test]
    async fn a_device_at_its_limit_does_not_affect_others() {
        let server_keys = Keys::generate();
        let (processor, metrics) = processor_with(&server_keys, |server| {
            server.device_token_rate_limit_per_minute = 2;
        });

        for (device, outcome) in [
            (DEVICE, Processed),
            (DEVICE, Processed),
            (DEVICE, RateLimited),
            (OTHER_DEVICE, Processed),
        ] {
            let event = apns_trigger(&server_keys, device).await;
            assert_eq!(processor.process(&event).await, outcome);
        }

        let limited = counter_value(&metrics, "transponder_events_rate_limited_total", &[]);
        assert_eq!(limited, 1.0);
        assert_eq!(timed(&metrics, "event_processing", "rate_limited"), 1);
        let admitted = "transponder_notifications_admitted_per_event";
        assert_eq!(histogram_sample_count(&metrics, admitted, &[]), 4);
        assert_eq!(histogram_sample_sum(&metrics, admitted, &[]), 3.0);
        // There was nothing to queue for the third.
        assert_eq!(timed(&metrics, "push_dispatch_admission", "success"), 3);
    }

    #[tokio::test]
    async fn each_refusal_is_counted_with_its_reason() {
        let server_keys = Keys::generate();
        let token = encrypt(&server_keys, &TestToken::apns(DEVICE));
        let limits: [(_, _, fn(&mut ServerConfig)); 4] = [
            ("encrypted_token", "minute", |server| {
                server.encrypted_token_rate_limit_per_minute = 1;
            }),
            ("encrypted_token", "hour", |server| {
                server.encrypted_token_rate_limit_per_hour = 1;
            }),
            ("device_token", "minute", |server| {
                server.device_token_rate_limit_per_minute = 1;
            }),
            ("device_token", "hour", |server| {
                server.device_token_rate_limit_per_hour = 1;
            }),
        ];

        for (limiter, reason, limit) in limits {
            let (processor, metrics) = processor_with(&server_keys, limit);
            // The same token in two triggers.
            for (chunks, outcome) in [
                (vec![token.clone()], Processed),
                (vec![token.clone(), padding()], RateLimited),
            ] {
                let event = trigger(&server_keys, &chunks).await;
                assert_eq!(processor.process(&event).await, outcome);
            }
            let labels = [("type", limiter), ("reason", reason)];
            let refused = counter_value(&metrics, "transponder_tokens_rate_limited_total", &labels);
            assert_eq!(refused, 1.0, "{limiter} {reason}");
        }
    }

    /// Otherwise it would look like a replay when the trigger comes again (#170).
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn the_device_limit_refuses_a_token_without_counting_it() {
        const DEVICE_LIMIT: u32 = 3;
        let server_keys = Keys::generate();
        let (processor, _) = processor_with(&server_keys, |server| {
            server.device_token_rate_limit_per_minute = DEVICE_LIMIT;
        });
        let processor = Arc::new(processor);
        // Each has another encrypted token for the same device.
        let mut events = Vec::new();
        for _ in 0..40 {
            events.push(apns_trigger(&server_keys, DEVICE).await);
        }

        let mut deliveries = JoinSet::new();
        for event in events {
            let processor = processor.clone();
            deliveries.spawn(async move { processor.process(&event).await });
        }
        deliveries.join_all().await;

        let device = hex::decode(DEVICE).unwrap();
        let device = (Platform::Apns.as_byte(), &device);
        assert_eq!(
            processor.device_token_limiter.counts(device).0,
            DEVICE_LIMIT
        );
        let counted = processor.encrypted_token_limiter.tracked_keys();
        assert_eq!(counted, DEVICE_LIMIT as usize);
    }

    #[tokio::test]
    async fn a_rejected_provider_share_is_refunded_while_the_rest_is_dispatched() {
        let server_keys = Keys::generate();
        let (processor, metrics) = processor(&server_keys);
        let _full = processor.push_dispatcher.fill_queue_for_test(Platform::Fcm);
        let apns_token = TestToken::apns_random();
        let fcm_token = TestToken::fcm_random();
        let apns_encrypted = encrypt(&server_keys, &apns_token);
        let fcm_encrypted = encrypt(&server_keys, &fcm_token);
        let event = trigger(
            &server_keys,
            &[apns_encrypted.clone(), fcm_encrypted.clone()],
        )
        .await;

        assert_eq!(processor.process(&event).await, Processed);

        assert_eq!(queued(&metrics, "apns"), 1.0);
        assert_eq!(queued(&metrics, "fcm"), 0.0);
        // Only the queued APNs token keeps its rate-limit charges; the rejected
        // FCM token's charges are refunded.
        for (encrypted, platform, token, expected) in [
            (&apns_encrypted, Platform::Apns, apns_token, (1, 1)),
            (&fcm_encrypted, Platform::Fcm, fcm_token, (0, 0)),
        ] {
            assert_eq!(
                processor.encrypted_token_limiter.counts(encrypted),
                expected
            );
            assert_eq!(
                processor
                    .device_token_limiter
                    .counts((platform.as_byte(), &token.device_token)),
                expected
            );
        }
    }

    /// Otherwise a sender could make a full limiter forget real tokens as fast as
    /// the server decrypts made-up ones, because no provider is asked about them
    /// (#177).
    #[tokio::test]
    async fn a_token_that_cannot_be_sent_takes_no_room_in_the_limiters() {
        let server_keys = Keys::generate();
        let (mut processor, metrics) = processor(&server_keys);
        let fcm_only = PushDispatcher::with_metrics(None, Some(mock_fcm()), metrics.clone());
        processor.push_dispatcher = Arc::new(fcm_only);
        // FCM cannot have issued these.
        let [not_utf8, with_space] =
            [vec![0xff, 0xfe, 0, 1], b"token with space".to_vec()].map(|device_token| TestToken {
                platform: PLATFORM_FCM,
                device_token,
            });
        let chunks = [TestToken::apns(DEVICE), not_utf8, with_space]
            .map(|token| encrypt(&server_keys, &token));
        let event = trigger(&server_keys, &chunks).await;

        assert_eq!(processor.process(&event).await, Processed);

        for (name, limiter) in processor.token_limiters() {
            assert_eq!(limiter.tracked_keys(), 0, "{name}");
        }
        for (platform, reason, count) in [
            ("apns", "unconfigured", 1.0),
            ("fcm", "invalid_encoding", 2.0),
        ] {
            let labels = [("platform", platform), ("reason", reason)];
            let dropped = counter_value(&metrics, "transponder_push_failed_total", &labels);
            assert_eq!(dropped, count, "{platform}");
        }
    }

    #[tokio::test]
    async fn the_metrics_follow_what_the_token_limiters_remember() {
        let server_keys = Keys::generate();
        let (processor, metrics) = processor(&server_keys);
        let limiters = ["encrypted_token", "device_token"];
        let sizes = || {
            let name = "transponder_rate_limit_cache_size";
            limiters.map(|limiter| gauge_value(&metrics, name, &[("type", limiter)]))
        };

        // The sizes are up to date without waiting for a cleanup (#125).
        for _ in 0..2 {
            // Each has another encrypted token for the same device.
            let event = apns_trigger(&server_keys, DEVICE).await;
            assert_eq!(processor.process(&event).await, Processed);
        }
        assert_eq!(sizes(), [2.0, 1.0]);

        // A token that could not be queued is not remembered.
        processor.push_dispatcher.wait_for_completion().await;
        let unsent = apns_trigger(&server_keys, OTHER_DEVICE).await;
        assert_eq!(processor.process(&unsent).await, Failed);
        assert_eq!(sizes(), [2.0, 1.0]);

        // After 70 minutes the uses are out of every window.
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(70 * 60)).await;
        processor.cleanup().await;
        assert_eq!(sizes(), [0.0, 0.0]);
        let forgotten = limiters.map(|limiter| {
            let name = "transponder_rate_limit_evictions_total";
            counter_value(&metrics, name, &[("type", limiter)])
        });
        assert_eq!(forgotten, [2.0, 1.0]);
    }

    #[tokio::test]
    async fn a_token_that_a_full_limiter_forgets_for_another_is_counted() {
        let server_keys = Keys::generate();
        let (processor, metrics) =
            processor_with(&server_keys, |server| server.max_rate_limit_cache_size = 3);

        // Each has another encrypted token for the same device.
        for _ in 0..4 {
            let event = apns_trigger(&server_keys, DEVICE).await;
            assert_eq!(processor.process(&event).await, Processed);
        }

        for (limiter, count) in [("encrypted_token", 1.0), ("device_token", 0.0)] {
            let name = "transponder_rate_limit_admission_evictions_total";
            let forgotten = counter_value(&metrics, name, &[("type", limiter)]);
            assert_eq!(forgotten, count, "{limiter}");
        }
    }

    // === Junk ===

    #[tokio::test]
    async fn junk_does_not_keep_valid_triggers_out() {
        let server_keys = Keys::generate();
        let unreadable = apns_trigger(&Keys::generate(), DEVICE).await;
        let (processor, metrics) = processor(&server_keys);

        for _ in 0..2_000 {
            assert_eq!(processor.process(&unreadable).await, Failed);
        }

        let event = apns_trigger(&server_keys, DEVICE).await;
        assert_eq!(processor.process(&event).await, Processed);
        assert_eq!(queued(&metrics, "apns"), 1.0);
    }

    #[tokio::test]
    async fn a_random_chunk_does_not_make_a_full_limiter_forget_a_token() {
        let server_keys = Keys::generate();
        let token = encrypt(&server_keys, &TestToken::apns(DEVICE));
        let processor =
            processor_with(&server_keys, |server| server.max_rate_limit_cache_size = 1).0;

        for chunk in [token.clone(), padding()] {
            let event = trigger(&server_keys, &[chunk]).await;
            assert_eq!(processor.process(&event).await, Processed);
        }

        assert_eq!(processor.encrypted_token_limiter.counts(&token), (1, 1));
    }

    #[tokio::test]
    async fn a_sender_cannot_fill_the_log() {
        let server_keys = Keys::generate();
        let unreadable = apns_trigger(&Keys::generate(), DEVICE).await;
        let not_a_trigger = GiftWrapBuilder::new(server_keys.clone(), Keys::generate())
            .build("hello")
            .await;
        let random_chunk = trigger(&server_keys, &[padding()]).await;
        let undeliverable = apns_trigger(&server_keys, DEVICE).await;
        // This dispatcher takes no push, as if its queues were full.
        let (processor, _) = processor(&server_keys);
        processor.push_dispatcher.wait_for_completion().await;

        let log = LogCapture::start(tracing::Level::INFO);
        for event in [unreadable, not_a_trigger, random_chunk, undeliverable] {
            processor.process(&event).await;
        }

        assert_eq!(log.text(), "");
    }

    #[tokio::test]
    async fn neither_the_logs_nor_the_metrics_identify_a_token() {
        use base64::prelude::*;

        let log = LogCapture::start(tracing::Level::TRACE);
        let server_keys = Keys::generate();
        let sent = encrypt(&server_keys, &TestToken::apns(DEVICE));
        let mut broken = sent.clone();
        broken[ENCRYPTED_TOKEN_SIZE - 1] ^= 1;
        let (processor, metrics) = processor_with(&server_keys, |server| {
            server.encrypted_token_rate_limit_per_minute = 1;
        });

        // The second trigger holds a token at its limit and one that is broken.
        for chunks in [vec![sent.clone()], vec![sent.clone(), broken]] {
            let event = trigger(&server_keys, &chunks).await;
            processor.process(&event).await;
        }
        processor.push_dispatcher.wait_for_completion().await;
        let [encrypted, device] = processor
            .token_limiters()
            .map(|(_, limiter)| limiter.stored_keys()[0]);
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(70 * 60)).await;
        processor.cleanup().await;

        let log = log.text();
        for logged in [
            "Processed notification event",
            "Rate limited token",
            "Failed to decrypt token",
            "Cleaned up rate limiter",
        ] {
            assert!(log.contains(logged), "{logged} is not in the log:\n{log}");
        }
        let output = log + &format!("{:?}", metrics.gather());
        for secret in [
            &DEVICE[..16],
            "170, 187, 204, 221",
            &hex::encode(&sent[..8]),
            &BASE64_STANDARD.encode(&sent[..9]),
            &format!("{:?}", &sent[..8]).replace(['[', ']'], ""),
            &encrypted.to_string(),
            &format!("{encrypted:x}"),
            &device.to_string(),
            &format!("{device:x}"),
        ] {
            assert!(!output.contains(secret), "{secret} is in:\n{output}");
        }
    }

    // === marmot-push-v2 ===

    mod push_v2 {
        use super::*;
        use crate::crypto::ServerKemKeypair;
        use crate::crypto::token_v2::ENCRYPTED_TOKEN_V2_SIZE;
        use crate::test_support::{devices_asked_for, dispatcher_sending_to, provider_server};
        use crate::test_vectors::{TokenEncryptorV2, random_v2_padding_chunk};

        const APNS_A: &str = "aa11aa11aa11aa11aa11aa11aa11aa11aa11aa11aa11aa11aa11aa11aa11aa11";
        const APNS_B: &str = "bb22bb22bb22bb22bb22bb22bb22bb22bb22bb22bb22bb22bb22bb22bb22bb22";

        /// A processor that can also decrypt `marmot-push-v2` tokens for `keys`.
        fn processor(server_keys: &Keys, keys: Vec<ServerKemKeypair>) -> (EventProcessor, Metrics) {
            let (mut processor, metrics) = super::processor(server_keys);
            let keyring = PushV2Keyring::new(server_keys.public_key().to_bytes(), keys);
            processor.push_v2_keyring = Some(Arc::new(keyring.unwrap()));
            (processor, metrics)
        }

        fn decrypt_attempts(metrics: &Metrics) -> f64 {
            counter_value(metrics, "transponder_tokens_decrypted_total", &[])
                + counter_value(metrics, "transponder_tokens_decryption_failed_total", &[])
        }

        #[tokio::test]
        async fn mixed_trigger_dispatches_only_valid_tokens() {
            let server_keys = Keys::generate();
            let active = ServerKemKeypair::generate();
            let stranger = ServerKemKeypair::generate();
            let encryptor = TokenEncryptorV2::new(&server_keys, &active);

            let valid_a = encryptor.encrypt(&TestToken::apns(APNS_A));
            let valid_b = encryptor.encrypt(&TestToken::apns(APNS_B));
            let mut wrong_kem = encryptor.encrypt(&TestToken::apns_random());
            wrong_kem[1] ^= 0x01;
            let unknown_key_id =
                TokenEncryptorV2::new(&server_keys, &stranger).encrypt(&TestToken::apns_random());
            let chunks = vec![
                valid_a,
                random_v2_padding_chunk(),
                wrong_kem,
                valid_b,
                unknown_key_id,
            ];

            let (processor, metrics) = processor(&server_keys, vec![active]);
            let event = GiftWrapBuilder::new(server_keys.clone(), Keys::generate())
                .build_v2(&trigger_content(&chunks))
                .await;

            assert_eq!(processor.process(&event).await, Processed);
            assert_eq!(queued(&metrics, "apns"), 2.0);
            assert_eq!(
                counter_value(&metrics, "transponder_tokens_decrypted_total", &[]),
                2.0
            );
            assert_eq!(
                counter_value(&metrics, "transponder_tokens_decryption_failed_total", &[]),
                3.0
            );
            assert_eq!(timed(&metrics, "token_decrypt", "failed"), 3);
            // The per-token limiter tracks only the two real tokens, so fresh
            // random padding on every trigger cannot churn its bounded cache.
            assert_eq!(processor.encrypted_token_limiter.tracked_keys(), 2);
            assert_eq!(
                counter_value(
                    &metrics,
                    "transponder_triggers_parsed_total",
                    &[("version", "v2")]
                ),
                1.0
            );
        }

        #[tokio::test]
        async fn rewrapped_v2_trigger_is_deduplicated() {
            let server_keys = Keys::generate();
            let active = ServerKemKeypair::generate();
            let token =
                TokenEncryptorV2::new(&server_keys, &active).encrypt(&TestToken::apns(APNS_A));
            let content = trigger_content(&[token, random_v2_padding_chunk()]);

            let (processor, metrics) = processor(&server_keys, vec![active]);
            // A replayer re-wraps the same rumor content under a fresh outer
            // event (and even a different seal key).
            let first = GiftWrapBuilder::new(server_keys.clone(), Keys::generate())
                .build_v2(&content)
                .await;
            let second = GiftWrapBuilder::new(server_keys.clone(), Keys::generate())
                .build_v2(&content)
                .await;
            assert_ne!(first.id, second.id);

            assert_eq!(processor.process(&first).await, Processed);
            assert_eq!(processor.process(&second).await, Duplicate);
            assert_eq!(queued(&metrics, "apns"), 1.0);
            assert_eq!(
                counter_value(&metrics, "transponder_events_deduplicated_total", &[]),
                1.0
            );
        }

        #[tokio::test]
        async fn grace_retained_key_still_dispatches() {
            let server_keys = Keys::generate();
            let old = ServerKemKeypair::generate();
            let new = ServerKemKeypair::generate();
            let cached =
                TokenEncryptorV2::new(&server_keys, &old).encrypt(&TestToken::apns(APNS_A));
            let fresh = TokenEncryptorV2::new(&server_keys, &new).encrypt(&TestToken::apns(APNS_B));

            let (processor, metrics) = processor(&server_keys, vec![new, old]);
            let event = GiftWrapBuilder::new(server_keys.clone(), Keys::generate())
                .build_v2(&trigger_content(&[
                    cached,
                    fresh,
                    random_v2_padding_chunk(),
                ]))
                .await;

            assert_eq!(processor.process(&event).await, Processed);
            assert_eq!(queued(&metrics, "apns"), 2.0);
        }

        #[tokio::test]
        async fn bad_lengths_are_rejected_before_any_hpke_work() {
            let server_keys = Keys::generate();
            let active = ServerKemKeypair::generate();
            let token =
                TokenEncryptorV2::new(&server_keys, &active).encrypt(&TestToken::apns(APNS_A));
            let (processor, metrics) = processor(&server_keys, vec![active]);
            let builder = GiftWrapBuilder::new(server_keys.clone(), Keys::generate());

            let mut truncated = token.clone();
            truncated.pop();
            let mut extended = token.clone();
            extended.extend_from_slice(&[0u8; 7]);
            let too_many: Vec<Vec<u8>> = std::iter::once(token.clone())
                .chain((0..32).map(|_| random_v2_padding_chunk()))
                .collect();
            let v1_sized = vec![0x5au8; ENCRYPTED_TOKEN_SIZE];

            let contents = [
                String::new(),
                trigger_content(&[truncated]),
                trigger_content(&[extended]),
                trigger_content(&too_many),
                trigger_content(&[v1_sized]),
            ];
            for content in &contents {
                let event = builder.build_v2(content).await;
                assert_eq!(processor.process(&event).await, Failed);
            }

            // Every trigger failed parsing; none of them, not even the valid
            // token riding in an over-long trigger, reached decryption.
            assert_eq!(
                counter_value(&metrics, "transponder_events_failed_total", &[]),
                contents.len() as f64
            );
            assert_eq!(decrypt_attempts(&metrics), 0.0);
            assert_eq!(queued(&metrics, "apns"), 0.0);
            assert_eq!(processor.seen_events().await.len(), 0);
        }

        #[tokio::test]
        async fn v2_trigger_is_rejected_when_v2_is_disabled() {
            let server_keys = Keys::generate();
            let active = ServerKemKeypair::generate();
            let token =
                TokenEncryptorV2::new(&server_keys, &active).encrypt(&TestToken::apns(APNS_A));

            let (processor, metrics) = super::processor(&server_keys);
            let event = GiftWrapBuilder::new(server_keys.clone(), Keys::generate())
                .build_v2(&trigger_content(&[token, random_v2_padding_chunk()]))
                .await;

            assert_eq!(processor.process(&event).await, Failed);
            assert_eq!(queued(&metrics, "apns"), 0.0);
            assert_eq!(decrypt_attempts(&metrics), 0.0);
        }

        #[tokio::test]
        async fn unknown_versions_are_rejected() {
            let server_keys = Keys::generate();
            let active = ServerKemKeypair::generate();
            let token =
                TokenEncryptorV2::new(&server_keys, &active).encrypt(&TestToken::apns(APNS_A));
            let (processor, metrics) = processor(&server_keys, vec![active]);
            let builder = GiftWrapBuilder::new(server_keys.clone(), Keys::generate());

            // v2 chunks under a v1 tag, and under an unknown version.
            for version in ["marmot-push-v1", "marmot-push-v3"] {
                let event = builder.build_with_version_tag(
                    &trigger_content(std::slice::from_ref(&token)),
                    version,
                );
                assert_eq!(processor.process(&event).await, Failed);
            }
            assert_eq!(queued(&metrics, "apns"), 0.0);
        }

        #[tokio::test]
        async fn v1_triggers_still_dispatch_with_v2_enabled() {
            let server_keys = Keys::generate();
            let active = ServerKemKeypair::generate();
            let (processor, metrics) = processor(&server_keys, vec![active]);

            let event = apns_trigger(&server_keys, APNS_A).await;
            assert_eq!(processor.process(&event).await, Processed);
            assert_eq!(queued(&metrics, "apns"), 1.0);
            assert_eq!(
                counter_value(
                    &metrics,
                    "transponder_triggers_parsed_total",
                    &[("version", "v1")]
                ),
                1.0
            );
        }

        #[tokio::test]
        async fn chunk_layout_matches_spec() {
            assert_eq!(ENCRYPTED_TOKEN_V2_SIZE, 2_170);
            assert_eq!(PushVersion::V2.chunk_size(), 2_170);
            assert_eq!(PushVersion::V1.chunk_size(), 1_084);
        }

        /// Cross-implementation vector: a trigger built end to end by MDK's
        /// `marmot-push-v2` sender (sealed tokens, padding chunk, rumor, and
        /// NIP-59 wrap). See the fixture's `_comment` for provenance.
        #[tokio::test]
        async fn mdk_built_trigger_reaches_both_devices() {
            let fixture: serde_json::Value = serde_json::from_str(include_str!(
                "../../crypto/fixtures/mdk_push_v2_interop.json"
            ))
            .unwrap();
            let field = |name: &str| fixture[name].as_str().unwrap().to_string();

            let server_keys = Keys::parse(&field("server_nostr_secret_hex")).unwrap();
            assert_eq!(server_keys.public_key().to_hex(), field("server_pubkey"));
            let keypair = ServerKemKeypair::from_seed_hex(&field("kem_sk")).unwrap();
            assert_eq!(hex::encode(keypair.key_id()), field("key_id"));
            assert_eq!(
                hex::encode(Sha256::digest(keypair.public_key())),
                field("kem_pk_sha256")
            );

            let (mut processor, metrics) = processor(&server_keys, vec![keypair]);
            let keyring = processor.push_v2_keyring.as_ref().unwrap();
            let apns = keyring
                .decrypt_bytes(&hex::decode(field("apns_blob")).unwrap())
                .unwrap();
            assert_eq!(apns.platform, Platform::Apns);
            assert_eq!(hex::encode(&apns.device_token), field("apns_token_hex"));
            let fcm = keyring
                .decrypt_bytes(&hex::decode(field("fcm_blob")).unwrap())
                .unwrap();
            assert_eq!(fcm.platform, Platform::Fcm);
            assert_eq!(*fcm.device_token, field("fcm_token").into_bytes());

            let event = Event::from_json(fixture["gift_wrap"].to_string()).unwrap();
            // Fixture generated at 2026-12-12T09:00:03Z (1h47m before commit
            // `d2476045` froze it). Its outer gift-wrap `created_at` (1796997025)
            // is NIP-59 randomized ~19h earlier, while the inner MDK-built
            // rumor carries the real send time and must pass the production
            // freshness window when evaluated at a fixed receive timestamp.
            const FIXTURE_RECEIVED_AT: u64 = 1_797_066_008;
            assert!(
                FIXTURE_RECEIVED_AT >= event.created_at.as_secs()
                    && FIXTURE_RECEIVED_AT
                        <= event.created_at.as_secs()
                            + crate::defaults::NIP59_TIMESTAMP_TWEAK_WINDOW_SECS
            );
            let provider = provider_server(Duration::ZERO).await;
            let dispatcher = dispatcher_sending_to(&provider, &provider, metrics.clone()).await;
            processor.push_dispatcher = Arc::new(dispatcher);
            assert_eq!(
                processor
                    .process_at(&event, Timestamp::from_secs(FIXTURE_RECEIVED_AT))
                    .await,
                Processed
            );
            processor.push_dispatcher.wait_for_completion().await;
            assert_eq!(
                devices_asked_for(&provider).await,
                [
                    format!("/3/device/{}", field("apns_token_hex")),
                    field("fcm_token"),
                ]
            );
            // MDK's padding chunk was discarded through the per-chunk path.
            assert_eq!(
                counter_value(&metrics, "transponder_tokens_decryption_failed_total", &[]),
                1.0
            );
        }

        #[tokio::test]
        async fn v2_header_rejections_bypass_encrypted_token_rate_limiter() {
            let server_keys = Keys::generate();
            let active = ServerKemKeypair::generate();
            let stranger = ServerKemKeypair::generate();
            let encryptor = TokenEncryptorV2::new(&server_keys, &active);

            let padding = random_v2_padding_chunk();
            let mut wrong_kem = encryptor.encrypt(&TestToken::apns_random());
            wrong_kem[1] ^= 0x01;
            let unknown_key_id =
                TokenEncryptorV2::new(&server_keys, &stranger).encrypt(&TestToken::apns_random());
            let valid = encryptor.encrypt(&TestToken::apns(APNS_A));

            let (mut processor, metrics) = processor_with(&server_keys, |server| {
                server.encrypted_token_rate_limit_per_minute = 1;
            });
            processor.push_v2_keyring = Some(Arc::new(
                PushV2Keyring::new(server_keys.public_key().to_bytes(), vec![active]).unwrap(),
            ));

            // Exhaust the encrypted-token limit for every rejected chunk and
            // for the valid chunk. Rejected v2 headers must never consult the
            // limiter, while a matching header must still be rate-limited
            // before HPKE decryption runs.
            for chunk in [&padding, &wrong_kem, &unknown_key_id, &valid] {
                processor
                    .encrypted_token_limiter
                    .charge(chunk.as_slice())
                    .unwrap()
                    .keep();
            }

            let rejected_event = GiftWrapBuilder::new(server_keys.clone(), Keys::generate())
                .build_v2(&trigger_content(&[padding, wrong_kem, unknown_key_id]))
                .await;
            assert_eq!(processor.process(&rejected_event).await, Processed);
            assert_eq!(
                counter_value(&metrics, "transponder_tokens_decryption_failed_total", &[]),
                3.0
            );
            assert_eq!(timed(&metrics, "token_decrypt", "failed"), 3);
            assert!(!has_family(
                &metrics,
                "transponder_tokens_rate_limited_total"
            ));

            let limited_valid_event = GiftWrapBuilder::new(server_keys.clone(), Keys::generate())
                .build_v2(&trigger_content(&[valid]))
                .await;
            assert_eq!(processor.process(&limited_valid_event).await, RateLimited);
            assert_eq!(
                counter_value(
                    &metrics,
                    "transponder_tokens_rate_limited_total",
                    &[("type", "encrypted_token"), ("reason", "minute")]
                ),
                1.0
            );
            assert_eq!(
                counter_value(&metrics, "transponder_tokens_decrypted_total", &[]),
                0.0
            );
            assert_eq!(
                counter_value(&metrics, "transponder_tokens_decryption_failed_total", &[]),
                3.0
            );
        }

        #[test]
        fn v2_padding_only_trigger_skips_blocking_pool() {
            let runtime = single_blocking_thread_runtime();

            runtime.block_on(async {
                let server_keys = Keys::generate();
                let active = ServerKemKeypair::generate();
                let (processor, metrics) = processor(&server_keys, vec![active]);
                let event = GiftWrapBuilder::new(server_keys.clone(), Keys::generate())
                    .build_v2(&trigger_content(&[
                        random_v2_padding_chunk(),
                        random_v2_padding_chunk(),
                    ]))
                    .await;
                let (_, parsed_trigger) = processor
                    .parse_trigger(&event, Timestamp::now())
                    .await
                    .unwrap();

                // Occupy the only blocking thread. A padding-only v2 trigger
                // fails header prechecks synchronously and must not touch the
                // blocking pool.
                let blocker = BlockingPoolBlocker::occupy().await;

                assert_eq!(processor.queue_pushes(parsed_trigger).await, Processed);
                assert_eq!(
                    counter_value(&metrics, "transponder_tokens_decryption_failed_total", &[]),
                    2.0
                );

                blocker.release().await;
            });
        }
    }
}
