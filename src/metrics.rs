//! Prometheus metrics for operational visibility.
//!
//! This module provides metrics for monitoring the health and performance of
//! the Transponder server without exposing any sensitive information like
//! device tokens, user identifiers, or message content.
//!
//! # Security Considerations
//!
//! All metrics are designed to be safe for exposure:
//! - No device tokens, user IDs, or message content
//! - No relay URLs (could reveal server topology)
//! - Only aggregate counts and operational statistics

use std::time::{SystemTime, UNIX_EPOCH};

use prometheus::core::Collector;
use prometheus::{
    Gauge, Histogram, HistogramOpts, HistogramVec, IntCounter, IntCounterVec, IntGauge,
    IntGaugeVec, Opts, Registry,
};

/// All metrics for the Transponder server.
#[derive(Debug, Clone)]
pub struct Metrics {
    registry: Registry,
    events_received_total: IntCounter,
    events_processed_total: IntCounter,
    events_deduplicated_total: IntCounter,
    events_failed_total: IntCounter,
    event_processing_panicked_total: IntCounter,
    events_rate_limited_total: IntCounter,
    events_in_flight: IntGauge,
    event_processing_duration_seconds: HistogramVec,
    gift_wrap_unwrap_duration_seconds: HistogramVec,
    notification_parse_duration_seconds: HistogramVec,
    tokens_per_event: Histogram,
    notification_content_size_bytes: Histogram,
    dedup_cache_size: IntGauge,
    dedup_cache_evictions_total: IntCounter,
    triggers_parsed_total: IntCounterVec,
    tokens_rate_limited_total: IntCounterVec,
    rate_limit_cache_size: IntGaugeVec,
    rate_limit_evictions_total: IntCounterVec,
    rate_limit_admission_evictions_total: IntCounterVec,
    tokens_decrypted_total: IntCounter,
    tokens_decryption_failed_total: IntCounter,
    token_decrypt_duration_seconds: HistogramVec,
    notifications_admitted_per_event: Histogram,
    push_dispatched_total: IntCounterVec,
    push_success_total: IntCounterVec,
    push_failed_total: IntCounterVec,
    push_send_task_panicked_total: IntCounter,
    push_queue_size: IntGaugeVec,
    push_queue_capacity: IntGaugeVec,
    push_semaphore_available: IntGaugeVec,
    push_concurrency_limit: IntGaugeVec,
    push_queue_rejected_total: IntCounter,
    push_dispatch_admission_duration_seconds: HistogramVec,
    push_retries_total: IntCounterVec,
    push_request_duration_seconds: HistogramVec,
    push_response_status_total: IntCounterVec,
    auth_token_refreshes_total: IntCounterVec,
    relays_connected: IntGaugeVec,
    relay_live_subscriptions: IntGauge,
    relays_configured: IntGaugeVec,
    relay_backlog_events_ignored_total: IntCounter,
    relay_subscription_lookback_seconds: IntGauge,
    inbox_relay_publish_failed_total: IntCounter,
    server_start_time_seconds: Gauge,
    server_info: IntGaugeVec,
}

/// How processing an event ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EventOutcome {
    /// The event could not be used, or no provider's queue took its pushes.
    Failed,
    /// Its pushes were queued, or it had only tokens that can never be used.
    Processed,
    /// Its trigger was processed before.
    Duplicate,
    /// Its usable tokens were all rate limited.
    RateLimited,
}

impl EventOutcome {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Failed => "failed",
            Self::Processed => "processed",
            Self::Duplicate => "duplicate",
            Self::RateLimited => "rate_limited",
        }
    }
}

/// Fixed set of outcome label values used by sub-operation histograms.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OperationOutcome {
    /// Operation completed successfully.
    Success,
    /// Operation failed.
    Failed,
}

impl OperationOutcome {
    /// The outcome of an operation that returned `result`.
    #[must_use]
    pub const fn of<T, E>(result: &Result<T, E>) -> Self {
        match result {
            Ok(_) => Self::Success,
            Err(_) => Self::Failed,
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Success => "success",
            Self::Failed => "failed",
        }
    }
}

const EVENT_DURATION_BUCKETS: [f64; 12] = [
    0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0,
];
const PARSE_DURATION_BUCKETS: [f64; 10] = [
    0.0001, 0.00025, 0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1,
];
const TOKEN_DECRYPT_DURATION_BUCKETS: [f64; 10] = [
    0.00005, 0.0001, 0.00025, 0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05,
];
const PUSH_ADMISSION_DURATION_BUCKETS: [f64; 8] =
    [0.00005, 0.0001, 0.00025, 0.0005, 0.001, 0.0025, 0.005, 0.01];
const PER_EVENT_COUNT_BUCKETS: [f64; 9] = [1.0, 2.0, 4.0, 8.0, 16.0, 32.0, 64.0, 128.0, 256.0];
const NOTIFICATION_CONTENT_SIZE_BUCKETS: [f64; 9] = [
    128.0, 256.0, 512.0, 1024.0, 2048.0, 4096.0, 8192.0, 16384.0, 32768.0,
];

fn observe_label_value(histogram: &HistogramVec, label: &str, value: f64) {
    histogram.with_label_values(&[label]).observe(value);
}

fn set_usize_gauge(gauge: &IntGauge, value: usize) {
    gauge.set(value as i64);
}

/// The metrics that `/metrics` will show.
struct Definitions(Registry);

impl Definitions {
    /// Register a metric.
    ///
    /// # Panics
    ///
    /// Panics if the definition is invalid or its name is taken. All definitions
    /// are constants, so that is a mistake in this file, which any test shows.
    fn add<M: Collector + Clone + 'static>(&self, metric: prometheus::Result<M>) -> M {
        let metric = metric.expect("the definition is valid");
        let registered = self.0.register(Box::new(metric.clone()));
        registered.expect("the name is not taken");
        metric
    }
}

impl Metrics {
    /// Create the metrics of a server that starts now.
    #[expect(
        clippy::new_without_default,
        reason = "a default does not depend on the time"
    )]
    #[must_use]
    pub fn new() -> Self {
        let definitions = Definitions(Registry::new());
        let metrics = Self {
            // === Event Processing Metrics ===
            events_received_total: definitions.add(IntCounter::new(
                "transponder_events_received_total",
                "Total number of events received from relays",
            )),
            events_processed_total: definitions.add(IntCounter::new(
                "transponder_events_processed_total",
                "Total number of events successfully processed",
            )),
            events_deduplicated_total: definitions.add(IntCounter::new(
                "transponder_events_deduplicated_total",
                "Total number of events skipped due to deduplication",
            )),
            events_failed_total: definitions.add(IntCounter::new(
                "transponder_events_failed_total",
                "Total number of events that failed processing",
            )),
            event_processing_panicked_total: definitions.add(IntCounter::new(
                "transponder_event_processing_panicked_total",
                "Total number of per-event processing tasks that panicked",
            )),
            events_rate_limited_total: definitions.add(IntCounter::new(
                "transponder_events_rate_limited_total",
                "Total number of events whose usable tokens were all rate limited",
            )),
            events_in_flight: definitions.add(IntGauge::new(
                "transponder_events_in_flight",
                "Current number of events actively being processed",
            )),
            event_processing_duration_seconds: definitions.add(HistogramVec::new(
                HistogramOpts::new(
                    "transponder_event_processing_duration_seconds",
                    "End-to-end duration of event processing by outcome",
                )
                .buckets(EVENT_DURATION_BUCKETS.to_vec()),
                &["outcome"],
            )),
            gift_wrap_unwrap_duration_seconds: definitions.add(HistogramVec::new(
                HistogramOpts::new(
                    "transponder_gift_wrap_unwrap_duration_seconds",
                    "Duration of gift-wrap unwrap operations by outcome",
                )
                .buckets(EVENT_DURATION_BUCKETS.to_vec()),
                &["outcome"],
            )),
            notification_parse_duration_seconds: definitions.add(HistogramVec::new(
                HistogramOpts::new(
                    "transponder_notification_parse_duration_seconds",
                    "Duration of notification parsing operations by outcome",
                )
                .buckets(PARSE_DURATION_BUCKETS.to_vec()),
                &["outcome"],
            )),
            tokens_per_event: definitions.add(Histogram::with_opts(
                HistogramOpts::new(
                    "transponder_tokens_per_event",
                    "Number of encrypted tokens carried by each parsed event",
                )
                .buckets(PER_EVENT_COUNT_BUCKETS.to_vec()),
            )),
            notification_content_size_bytes: definitions.add(Histogram::with_opts(
                HistogramOpts::new(
                    "transponder_notification_content_size_bytes",
                    "Size in bytes of the raw base64 token content received in kind 446 \
                     notification requests",
                )
                .buckets(NOTIFICATION_CONTENT_SIZE_BUCKETS.to_vec()),
            )),
            dedup_cache_size: definitions.add(IntGauge::new(
                "transponder_dedup_cache_size",
                "Current number of entries in the deduplication cache",
            )),
            dedup_cache_evictions_total: definitions.add(IntCounter::new(
                "transponder_dedup_cache_evictions_total",
                "Total number of entries evicted from deduplication cache",
            )),
            triggers_parsed_total: definitions.add(IntCounterVec::new(
                Opts::new(
                    "transponder_triggers_parsed_total",
                    "Total structurally valid notification triggers parsed, by Marmot \
                     Push version",
                ),
                &["version"],
            )),

            // === Token Rate Limiting Metrics ===
            tokens_rate_limited_total: definitions.add(IntCounterVec::new(
                Opts::new(
                    "transponder_tokens_rate_limited_total",
                    "Total number of tokens skipped due to rate limiting",
                ),
                &["type", "reason"],
            )),
            rate_limit_cache_size: definitions.add(IntGaugeVec::new(
                Opts::new(
                    "transponder_rate_limit_cache_size",
                    "Current number of entries in rate limit caches",
                ),
                &["type"],
            )),
            rate_limit_evictions_total: definitions.add(IntCounterVec::new(
                Opts::new(
                    "transponder_rate_limit_evictions_total",
                    "Total number of stale rate limit entries removed during cleanup",
                ),
                &["type"],
            )),
            rate_limit_admission_evictions_total: definitions.add(IntCounterVec::new(
                Opts::new(
                    "transponder_rate_limit_admission_evictions_total",
                    "Total number of rate limit entries evicted on the admission hot path \
                     to admit a new key",
                ),
                &["type"],
            )),
            tokens_decrypted_total: definitions.add(IntCounter::new(
                "transponder_tokens_decrypted_total",
                "Total number of tokens successfully decrypted",
            )),
            tokens_decryption_failed_total: definitions.add(IntCounter::new(
                "transponder_tokens_decryption_failed_total",
                "Total number of token decryption failures",
            )),
            token_decrypt_duration_seconds: definitions.add(HistogramVec::new(
                HistogramOpts::new(
                    "transponder_token_decrypt_duration_seconds",
                    "Duration of individual token decrypt operations by outcome",
                )
                .buckets(TOKEN_DECRYPT_DURATION_BUCKETS.to_vec()),
                &["outcome"],
            )),
            notifications_admitted_per_event: definitions.add(Histogram::with_opts(
                HistogramOpts::new(
                    "transponder_notifications_admitted_per_event",
                    "Number of notifications admitted to the push dispatcher per event",
                )
                .buckets(PER_EVENT_COUNT_BUCKETS.to_vec()),
            )),

            // === Push Dispatcher Metrics ===
            push_dispatched_total: definitions.add(IntCounterVec::new(
                Opts::new(
                    "transponder_push_dispatched_total",
                    "Total number of notifications dispatched to push services",
                ),
                &["platform"],
            )),
            push_success_total: definitions.add(IntCounterVec::new(
                Opts::new(
                    "transponder_push_success_total",
                    "Total number of successful push notifications",
                ),
                &["platform"],
            )),
            push_failed_total: definitions.add(IntCounterVec::new(
                Opts::new(
                    "transponder_push_failed_total",
                    "Total number of failed push notifications",
                ),
                &["platform", "reason"],
            )),
            push_send_task_panicked_total: definitions.add(IntCounter::new(
                "transponder_push_send_task_panicked_total",
                "Total number of push send tasks that panicked",
            )),
            push_queue_size: definitions.add(IntGaugeVec::new(
                Opts::new(
                    "transponder_push_queue_size",
                    "Number of pushes that wait for their turn or for another try",
                ),
                &["platform"],
            )),
            push_queue_capacity: definitions.add(IntGaugeVec::new(
                Opts::new(
                    "transponder_push_queue_capacity",
                    "Maximum number of pushes the server holds, whether they wait or are \
                     being sent",
                ),
                &["platform"],
            )),
            push_semaphore_available: definitions.add(IntGaugeVec::new(
                Opts::new(
                    "transponder_push_semaphore_available",
                    "Number of available permits for concurrent push requests",
                ),
                &["platform"],
            )),
            push_concurrency_limit: definitions.add(IntGaugeVec::new(
                Opts::new(
                    "transponder_push_concurrency_limit",
                    "Maximum number of concurrent outbound push requests",
                ),
                &["platform"],
            )),
            push_queue_rejected_total: definitions.add(IntCounter::new(
                "transponder_push_queue_rejected_total",
                "Total number of notifications rejected because the push queue was \
                 full or the dispatcher was shutting down",
            )),
            push_dispatch_admission_duration_seconds: definitions.add(HistogramVec::new(
                HistogramOpts::new(
                    "transponder_push_dispatch_admission_duration_seconds",
                    "Duration of push dispatcher admission by outcome",
                )
                .buckets(PUSH_ADMISSION_DURATION_BUCKETS.to_vec()),
                &["outcome"],
            )),
            push_retries_total: definitions.add(IntCounterVec::new(
                Opts::new(
                    "transponder_push_retries_total",
                    "Total number of push notification retry attempts",
                ),
                &["platform", "kind"],
            )),

            // === Push Client Metrics ===
            push_request_duration_seconds: definitions.add(HistogramVec::new(
                HistogramOpts::new(
                    "transponder_push_request_duration_seconds",
                    "Seconds from accepting a push to its end, including all waits",
                )
                // A push is given up when it is five minutes old.
                .buckets(vec![
                    0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0, 60.0, 120.0,
                    300.0,
                ]),
                &["platform"],
            )),
            push_response_status_total: definitions.add(IntCounterVec::new(
                Opts::new(
                    "transponder_push_response_status_total",
                    "Total number of push responses by HTTP status code",
                ),
                &["platform", "status"],
            )),
            auth_token_refreshes_total: definitions.add(IntCounterVec::new(
                Opts::new(
                    "transponder_auth_token_refreshes_total",
                    "Total number of authentication token refreshes",
                ),
                &["service"],
            )),

            // === Relay Connection Metrics ===
            relays_connected: definitions.add(IntGaugeVec::new(
                Opts::new(
                    "transponder_relays_connected",
                    "Number of currently connected relays",
                ),
                &["type"],
            )),
            relay_live_subscriptions: definitions.add(IntGauge::new(
                "transponder_relay_live_subscriptions",
                "Number of relays with a live gift-wrap subscription delivering triggers",
            )),
            relays_configured: definitions.add(IntGaugeVec::new(
                Opts::new(
                    "transponder_relays_configured",
                    "Number of configured relays",
                ),
                &["type"],
            )),
            relay_backlog_events_ignored_total: definitions.add(IntCounter::new(
                "transponder_relay_backlog_events_ignored_total",
                "Total number of stored or stale relay events ignored before live admission",
            )),
            relay_subscription_lookback_seconds: definitions.add(IntGauge::new(
                "transponder_relay_subscription_lookback_seconds",
                "Relay subscription timestamp-filter lookback in seconds",
            )),
            inbox_relay_publish_failed_total: definitions.add(IntCounter::new(
                "transponder_inbox_relay_publish_failed_total",
                "Total number of kind-10050 inbox-relay-list publications that failed \
                 to reach any relay",
            )),

            // === Server Metrics ===
            server_start_time_seconds: definitions.add(Gauge::new(
                "transponder_server_start_time_seconds",
                "Unix timestamp when the server started",
            )),
            server_info: definitions.add(IntGaugeVec::new(
                Opts::new(
                    "transponder_server_info",
                    "Server version and build information",
                ),
                &["version"],
            )),

            registry: definitions.0,
        };
        let version = env!("CARGO_PKG_VERSION");
        metrics.server_info.with_label_values(&[version]).set(1);
        let started_at = SystemTime::now().duration_since(UNIX_EPOCH);
        let started_at = started_at.unwrap_or_default().as_secs_f64();
        metrics.server_start_time_seconds.set(started_at);
        metrics
    }

    /// Set the configured relay counts.
    pub fn set_relay_counts(&self, clearnet: usize, onion: usize) {
        self.relays_configured
            .with_label_values(&["clearnet"])
            .set(clearnet as i64);
        self.relays_configured
            .with_label_values(&["onion"])
            .set(onion as i64);
    }

    /// Record an event received from relays.
    pub fn record_event_received(&self) {
        self.events_received_total.inc();
    }

    /// Record how processing an event ended, and how long it took.
    pub fn record_event_outcome(&self, outcome: EventOutcome, duration_secs: f64) {
        let total = match outcome {
            EventOutcome::Failed => &self.events_failed_total,
            EventOutcome::Processed => &self.events_processed_total,
            EventOutcome::Duplicate => &self.events_deduplicated_total,
            EventOutcome::RateLimited => &self.events_rate_limited_total,
        };
        total.inc();
        observe_label_value(
            &self.event_processing_duration_seconds,
            outcome.as_str(),
            duration_secs,
        );
    }

    /// Record a panic in a per-event processing task.
    pub fn record_event_processing_panic(&self) {
        self.event_processing_panicked_total.inc();
    }

    /// Increment the number of in-flight events.
    pub fn inc_events_in_flight(&self) {
        self.events_in_flight.inc();
    }

    /// Decrement the number of in-flight events.
    pub fn dec_events_in_flight(&self) {
        self.events_in_flight.dec();
    }

    /// Observe gift-wrap unwrap duration.
    pub fn observe_gift_wrap_unwrap_duration(&self, outcome: OperationOutcome, duration_secs: f64) {
        observe_label_value(
            &self.gift_wrap_unwrap_duration_seconds,
            outcome.as_str(),
            duration_secs,
        );
    }

    /// Observe notification parse duration.
    pub fn observe_notification_parse_duration(
        &self,
        outcome: OperationOutcome,
        duration_secs: f64,
    ) {
        observe_label_value(
            &self.notification_parse_duration_seconds,
            outcome.as_str(),
            duration_secs,
        );
    }

    /// Observe encrypted token count per event.
    pub fn observe_tokens_per_event(&self, count: usize) {
        self.tokens_per_event.observe(count as f64);
    }

    /// Observe the as-received size in bytes of the raw base64 token content.
    pub fn observe_notification_content_size_bytes(&self, size: usize) {
        self.notification_content_size_bytes.observe(size as f64);
    }

    /// Update dedup cache size.
    pub fn set_dedup_cache_size(&self, size: usize) {
        set_usize_gauge(&self.dedup_cache_size, size);
    }

    /// Record dedup cache evictions.
    pub fn record_dedup_evictions(&self, count: usize) {
        self.dedup_cache_evictions_total.inc_by(count as u64);
    }

    /// Record a structurally valid trigger by Marmot Push version label.
    pub fn record_trigger_version(&self, version: &str) {
        self.triggers_parsed_total
            .with_label_values(&[version])
            .inc();
    }

    /// Record a rate limited token.
    ///
    /// `cache_type` should be "encrypted_token" or "device_token".
    /// `reason` should be "minute" or "hour".
    pub fn record_rate_limited(&self, cache_type: &str, reason: &str) {
        self.tokens_rate_limited_total
            .with_label_values(&[cache_type, reason])
            .inc();
    }

    /// Update rate limit cache size.
    ///
    /// `cache_type` should be "encrypted_token" or "device_token".
    pub fn set_rate_limit_cache_size(&self, cache_type: &str, size: usize) {
        self.rate_limit_cache_size
            .with_label_values(&[cache_type])
            .set(size as i64);
    }

    /// Record rate limit cache evictions during cleanup.
    ///
    /// `cache_type` should be "encrypted_token" or "device_token".
    pub fn record_rate_limit_evictions(&self, cache_type: &str, count: usize) {
        self.rate_limit_evictions_total
            .with_label_values(&[cache_type])
            .inc_by(count as u64);
    }

    /// Record a single admission-path rate limit cache eviction.
    ///
    /// `cache_type` should be "encrypted_token" or "device_token".
    pub fn record_rate_limit_admission_eviction(&self, cache_type: &str) {
        self.rate_limit_admission_evictions_total
            .with_label_values(&[cache_type])
            .inc();
    }

    /// Record how decrypting a token ended, and how long it took.
    pub fn record_token_decryption(&self, outcome: OperationOutcome, duration_secs: f64) {
        let total = match outcome {
            OperationOutcome::Success => &self.tokens_decrypted_total,
            OperationOutcome::Failed => &self.tokens_decryption_failed_total,
        };
        total.inc();
        observe_label_value(
            &self.token_decrypt_duration_seconds,
            outcome.as_str(),
            duration_secs,
        );
    }

    /// Observe the number of notifications admitted to the push dispatcher per event.
    pub fn observe_notifications_admitted_per_event(&self, count: usize) {
        self.notifications_admitted_per_event.observe(count as f64);
    }

    /// Record a notification dispatched to push queue.
    pub fn record_push_dispatched(&self, platform: &str) {
        self.push_dispatched_total
            .with_label_values(&[platform])
            .inc();
    }

    /// Record a panic in a push send task without retaining its payload.
    pub fn record_push_send_task_panic(&self) {
        self.push_send_task_panicked_total.inc();
    }

    /// Record a successful push notification.
    pub fn record_push_success(&self, platform: &str) {
        self.push_success_total.with_label_values(&[platform]).inc();
    }

    /// Record a failed push notification.
    pub fn record_push_failed(&self, platform: &str, reason: &str) {
        self.push_failed_total
            .with_label_values(&[platform, reason])
            .inc();
    }

    /// Set the push queue size, which `/metrics` is about to show.
    pub fn set_push_queue_size(&self, platform: &str, size: usize) {
        set_usize_gauge(&self.push_queue_size.with_label_values(&[platform]), size);
    }

    /// Update the push queue capacity.
    pub fn set_push_queue_capacity(&self, platform: &str, size: usize) {
        set_usize_gauge(
            &self.push_queue_capacity.with_label_values(&[platform]),
            size,
        );
    }

    /// Set the available semaphore permits, which `/metrics` is about to show.
    pub fn set_push_semaphore_available(&self, platform: &str, available: usize) {
        set_usize_gauge(
            &self.push_semaphore_available.with_label_values(&[platform]),
            available,
        );
    }

    /// Update the push concurrency limit.
    pub fn set_push_concurrency_limit(&self, platform: &str, limit: usize) {
        set_usize_gauge(
            &self.push_concurrency_limit.with_label_values(&[platform]),
            limit,
        );
    }

    /// Record a push queue rejection.
    pub fn record_push_queue_rejected(&self, count: u64) {
        self.push_queue_rejected_total.inc_by(count);
    }

    /// Observe push dispatcher admission duration.
    pub fn observe_push_dispatch_admission_duration(
        &self,
        outcome: OperationOutcome,
        duration_secs: f64,
    ) {
        observe_label_value(
            &self.push_dispatch_admission_duration_seconds,
            outcome.as_str(),
            duration_secs,
        );
    }

    /// Record a push retry attempt.
    pub fn record_push_retry(&self, platform: &str, kind: &str) {
        self.push_retries_total
            .with_label_values(&[platform, kind])
            .inc();
    }

    /// Observe the time from accepting a push to its end.
    pub fn observe_push_duration(&self, platform: &str, duration_secs: f64) {
        self.push_request_duration_seconds
            .with_label_values(&[platform])
            .observe(duration_secs);
    }

    /// Record push response status.
    pub fn record_push_response_status(&self, platform: &str, status: u16) {
        self.push_response_status_total
            .with_label_values(&[platform, &status.to_string()])
            .inc();
    }

    /// Record an auth token refresh.
    pub fn record_auth_token_refresh(&self, service: &str) {
        self.auth_token_refreshes_total
            .with_label_values(&[service])
            .inc();
    }

    /// Update connected relay count.
    pub fn set_relays_connected(&self, relay_type: &str, count: usize) {
        self.relays_connected
            .with_label_values(&[relay_type])
            .set(count as i64);
    }

    /// Update the number of relays with a live gift-wrap subscription.
    pub fn set_relay_live_subscriptions(&self, count: usize) {
        self.relay_live_subscriptions.set(count as i64);
    }

    /// Record a stored or stale relay event ignored before live admission.
    pub fn record_relay_backlog_event_ignored(&self) {
        self.relay_backlog_events_ignored_total.inc();
    }

    /// Set the relay subscription timestamp-filter lookback.
    pub fn set_relay_subscription_lookback(&self, seconds: u64) {
        self.relay_subscription_lookback_seconds.set(seconds as i64);
    }

    /// Record a kind-10050 inbox-relay-list publication that reached no relays.
    ///
    /// Publishing the inbox relay list is best-effort and non-fatal at startup;
    /// this counter lets operators alert on the routing breakage it implies.
    pub fn record_inbox_relay_publish_failed(&self) {
        self.inbox_relay_publish_failed_total.inc();
    }

    /// Gather all metrics for export.
    pub fn gather(&self) -> Vec<prometheus::proto::MetricFamily> {
        self.registry.gather()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_metrics::gauge_value;

    #[test]
    fn the_metrics_say_which_version_runs_and_since_when() {
        let metrics = Metrics::new();

        let version = [("version", env!("CARGO_PKG_VERSION"))];
        assert_eq!(
            gauge_value(&metrics, "transponder_server_info", &version),
            1.0
        );
        let started_at = gauge_value(&metrics, "transponder_server_start_time_seconds", &[]);
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
        assert!(
            (now.as_secs_f64() - started_at).abs() < 60.0,
            "{started_at}"
        );
    }
}
