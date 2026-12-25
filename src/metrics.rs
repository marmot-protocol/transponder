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

use prometheus::core::Collector;
use prometheus::{
    Gauge, Histogram, HistogramOpts, HistogramVec, IntCounter, IntCounterVec, IntGauge,
    IntGaugeVec, Opts, Registry,
};

/// All metrics for the Transponder server.
#[derive(Debug, Clone)]
pub struct Metrics {
    /// When false, recording methods are no-ops.
    enabled: bool,

    /// The Prometheus registry containing all metrics.
    pub registry: Registry,

    // === Event Processing Metrics ===
    /// Total number of events received from relays.
    pub events_received_total: IntCounter,

    /// Total number of events successfully processed.
    pub events_processed_total: IntCounter,

    /// Total number of events skipped due to deduplication.
    pub events_deduplicated_total: IntCounter,

    /// Total number of events that failed processing.
    pub events_failed_total: IntCounter,

    /// Total number of per-event processing tasks that panicked.
    pub event_processing_panicked_total: IntCounter,

    /// Total number of events whose every carried token was shed purely by the
    /// per-token rate limiters, admitting zero notifications. This is transient
    /// back-pressure: the event is left retryable and is not counted as processed.
    pub events_rate_limited_total: IntCounter,

    /// Current number of events actively being processed.
    pub events_in_flight: IntGauge,

    /// End-to-end duration of event processing by outcome.
    pub event_processing_duration_seconds: HistogramVec,

    /// Duration of gift-wrap unwrap operations by outcome.
    pub gift_wrap_unwrap_duration_seconds: HistogramVec,

    /// Duration of notification parsing operations by outcome.
    pub notification_parse_duration_seconds: HistogramVec,

    /// Number of encrypted tokens carried by each parsed event.
    pub tokens_per_event: Histogram,

    /// Size in bytes of the raw base64 token content received in kind 446
    /// notification requests (as-received size, including encoding overhead).
    pub notification_content_size_bytes: Histogram,

    /// Current size of the deduplication cache.
    pub dedup_cache_size: IntGauge,

    /// Total number of entries evicted from dedup cache during cleanup.
    pub dedup_cache_evictions_total: IntCounter,

    /// Total structurally valid triggers parsed, by Marmot Push version
    /// (`v1` or `v2`).
    pub triggers_parsed_total: IntCounterVec,

    // === Token Rate Limiting Metrics ===
    /// Total number of tokens rate limited (by cache type and reason).
    pub tokens_rate_limited_total: IntCounterVec,

    /// Current size of rate limit caches (by type).
    pub rate_limit_cache_size: IntGaugeVec,

    /// Total number of entries evicted from rate limit caches (by type).
    pub rate_limit_evictions_total: IntCounterVec,

    /// Total number of entries evicted during admission when caches are at capacity.
    pub rate_limit_admission_evictions_total: IntCounterVec,

    /// Total number of tokens successfully decrypted.
    pub tokens_decrypted_total: IntCounter,

    /// Total number of token decryption failures.
    pub tokens_decryption_failed_total: IntCounter,

    /// Duration of individual token decrypt operations by outcome.
    pub token_decrypt_duration_seconds: HistogramVec,

    /// Number of notifications admitted to the push dispatcher per event.
    pub notifications_admitted_per_event: Histogram,

    // === Push Dispatcher Metrics ===
    /// Total number of notifications dispatched to push services.
    pub push_dispatched_total: IntCounterVec,

    /// Total number of successful push notifications.
    pub push_success_total: IntCounterVec,

    /// Total number of failed push notifications (by platform and reason).
    pub push_failed_total: IntCounterVec,

    /// Total number of push send tasks that panicked.
    pub push_send_task_panicked_total: IntCounter,

    /// Pushes that wait for their turn or for another try, for each provider.
    pub push_queue_size: IntGaugeVec,

    /// Maximum number of pushes the server holds for each provider.
    pub push_queue_capacity: IntGaugeVec,

    /// Number of available semaphore permits for concurrent pushes.
    pub push_semaphore_available: IntGaugeVec,

    /// Maximum number of concurrent outbound push requests.
    pub push_concurrency_limit: IntGaugeVec,

    /// Total number of notifications rejected because the push queue was full or
    /// the dispatcher was shutting down.
    pub push_queue_rejected_total: IntCounter,

    /// Duration of push dispatcher admission by outcome.
    pub push_dispatch_admission_duration_seconds: HistogramVec,

    /// Total number of push retries attempted.
    pub push_retries_total: IntCounterVec,

    // === Push Client Metrics ===
    /// Duration of push notification requests in seconds.
    pub push_request_duration_seconds: HistogramVec,

    /// Total number of push responses by status code.
    pub push_response_status_total: IntCounterVec,

    /// Total number of JWT/OAuth token refreshes.
    pub auth_token_refreshes_total: IntCounterVec,

    // === Relay Connection Metrics ===
    /// Number of currently connected relays.
    pub relays_connected: IntGaugeVec,

    /// Number of relays with a live gift-wrap subscription (EOSE received).
    pub relay_live_subscriptions: IntGauge,

    /// Total number of configured relays.
    pub relays_configured: IntGaugeVec,

    /// Total stored or stale relay events ignored before live admission.
    pub relay_backlog_events_ignored_total: IntCounter,

    /// Relay subscription timestamp-filter lookback in seconds.
    pub relay_subscription_lookback_seconds: IntGauge,

    /// Total number of kind-10050 inbox-relay-list publications that failed to
    /// reach any relay (best-effort publish; non-fatal at startup).
    pub inbox_relay_publish_failed_total: IntCounter,

    // === Server Metrics ===
    /// Timestamp when the server started (Unix seconds).
    pub server_start_time_seconds: Gauge,

    /// Server version information.
    pub server_info: IntGaugeVec,
}

/// Fixed set of outcome label values used by the event-level processing histogram.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EventOutcome {
    /// Event processing failed.
    Failed,
    /// Event was processed successfully.
    Processed,
    /// Event was skipped because it was already seen.
    Duplicate,
    /// Every token the event carried was shed by the per-token rate limiters,
    /// so no notification was admitted. Transient: the event stays retryable.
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

impl Default for Metrics {
    fn default() -> Self {
        Self::new()
    }
}

impl Metrics {
    /// Create a new metrics instance with all metrics registered.
    #[must_use]
    pub fn new() -> Self {
        let definitions = Definitions(Registry::new());
        Self {
            enabled: true,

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
                "Total number of events whose every carried token was shed purely by \
                 the per-token rate limiters, admitting zero notifications",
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
                    "Duration of push notification requests in seconds",
                )
                // A logical push includes retry backoff, which for FCM can run to
                // the five-minute delivery deadline.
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
        }
    }

    /// Return a copy with recording enabled or disabled.
    #[must_use]
    pub fn with_enabled(mut self, enabled: bool) -> Self {
        self.enabled = enabled;
        self
    }

    /// Whether metric recording is active.
    #[must_use]
    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    /// Return a metrics handle that never records (for tests and fallback init).
    #[must_use]
    pub fn disabled() -> Self {
        Self::new().with_enabled(false)
    }

    /// Initialize server startup metrics.
    pub fn init_server_info(&self, version: &str) {
        if !self.enabled {
            return;
        }
        self.server_start_time_seconds.set(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs_f64())
                .unwrap_or(0.0),
        );
        self.server_info.with_label_values(&[version]).set(1);
    }

    /// Set the configured relay counts.
    pub fn set_relay_counts(&self, clearnet: usize, onion: usize) {
        if !self.enabled {
            return;
        }
        self.relays_configured
            .with_label_values(&["clearnet"])
            .set(clearnet as i64);
        self.relays_configured
            .with_label_values(&["onion"])
            .set(onion as i64);
    }

    /// Record an event received from relays.
    pub fn record_event_received(&self) {
        if !self.enabled {
            return;
        }
        self.events_received_total.inc();
    }

    /// Record a successfully processed event.
    pub fn record_event_processed(&self) {
        if !self.enabled {
            return;
        }
        self.events_processed_total.inc();
    }

    /// Record a deduplicated event.
    pub fn record_event_deduplicated(&self) {
        if !self.enabled {
            return;
        }
        self.events_deduplicated_total.inc();
    }

    /// Record a failed event.
    pub fn record_event_failed(&self) {
        if !self.enabled {
            return;
        }
        self.events_failed_total.inc();
    }

    /// Record a panic in a per-event processing task.
    pub fn record_event_processing_panic(&self) {
        if !self.enabled {
            return;
        }
        self.event_processing_panicked_total.inc();
    }

    /// Record an event whose every token was shed by the per-token rate
    /// limiters, admitting zero notifications.
    pub fn record_event_rate_limited(&self) {
        if !self.enabled {
            return;
        }
        self.events_rate_limited_total.inc();
    }

    /// Increment the number of in-flight events.
    pub fn inc_events_in_flight(&self) {
        if !self.enabled {
            return;
        }
        self.events_in_flight.inc();
    }

    /// Decrement the number of in-flight events.
    pub fn dec_events_in_flight(&self) {
        if !self.enabled {
            return;
        }
        self.events_in_flight.dec();
    }

    /// Observe end-to-end event processing duration.
    pub fn observe_event_processing_duration(&self, outcome: EventOutcome, duration_secs: f64) {
        if !self.enabled {
            return;
        }
        observe_label_value(
            &self.event_processing_duration_seconds,
            outcome.as_str(),
            duration_secs,
        );
    }

    /// Observe gift-wrap unwrap duration.
    pub fn observe_gift_wrap_unwrap_duration(&self, outcome: OperationOutcome, duration_secs: f64) {
        if !self.enabled {
            return;
        }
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
        if !self.enabled {
            return;
        }
        observe_label_value(
            &self.notification_parse_duration_seconds,
            outcome.as_str(),
            duration_secs,
        );
    }

    /// Observe encrypted token count per event.
    pub fn observe_tokens_per_event(&self, count: usize) {
        if !self.enabled {
            return;
        }
        self.tokens_per_event.observe(count as f64);
    }

    /// Observe the as-received size in bytes of the raw base64 token content.
    pub fn observe_notification_content_size_bytes(&self, size: usize) {
        if !self.enabled {
            return;
        }
        self.notification_content_size_bytes.observe(size as f64);
    }

    /// Update dedup cache size.
    pub fn set_dedup_cache_size(&self, size: usize) {
        if !self.enabled {
            return;
        }
        set_usize_gauge(&self.dedup_cache_size, size);
    }

    /// Record dedup cache evictions.
    pub fn record_dedup_evictions(&self, count: usize) {
        if !self.enabled {
            return;
        }
        self.dedup_cache_evictions_total.inc_by(count as u64);
    }

    /// Record a structurally valid trigger by Marmot Push version label.
    pub fn record_trigger_version(&self, version: &str) {
        if !self.enabled {
            return;
        }
        self.triggers_parsed_total
            .with_label_values(&[version])
            .inc();
    }

    /// Record a rate limited token.
    ///
    /// `cache_type` should be "encrypted_token" or "device_token".
    /// `reason` should be "minute" or "hour".
    pub fn record_rate_limited(&self, cache_type: &str, reason: &str) {
        if !self.enabled {
            return;
        }
        self.tokens_rate_limited_total
            .with_label_values(&[cache_type, reason])
            .inc();
    }

    /// Update rate limit cache size.
    ///
    /// `cache_type` should be "encrypted_token" or "device_token".
    pub fn set_rate_limit_cache_size(&self, cache_type: &str, size: usize) {
        if !self.enabled {
            return;
        }
        self.rate_limit_cache_size
            .with_label_values(&[cache_type])
            .set(size as i64);
    }

    /// Record rate limit cache evictions during cleanup.
    ///
    /// `cache_type` should be "encrypted_token" or "device_token".
    pub fn record_rate_limit_evictions(&self, cache_type: &str, count: usize) {
        if !self.enabled {
            return;
        }
        self.rate_limit_evictions_total
            .with_label_values(&[cache_type])
            .inc_by(count as u64);
    }

    /// Record a single admission-path rate limit cache eviction.
    ///
    /// `cache_type` should be "encrypted_token" or "device_token".
    pub fn record_rate_limit_admission_eviction(&self, cache_type: &str) {
        if !self.enabled {
            return;
        }
        self.rate_limit_admission_evictions_total
            .with_label_values(&[cache_type])
            .inc();
    }

    /// Record a successful token decryption.
    pub fn record_token_decrypted(&self) {
        if !self.enabled {
            return;
        }
        self.tokens_decrypted_total.inc();
    }

    /// Record a failed token decryption.
    pub fn record_token_decryption_failed(&self) {
        if !self.enabled {
            return;
        }
        self.tokens_decryption_failed_total.inc();
    }

    /// Observe per-token decryption duration.
    pub fn observe_token_decrypt_duration(&self, outcome: OperationOutcome, duration_secs: f64) {
        if !self.enabled {
            return;
        }
        observe_label_value(
            &self.token_decrypt_duration_seconds,
            outcome.as_str(),
            duration_secs,
        );
    }

    /// Observe the number of notifications admitted to the push dispatcher per event.
    pub fn observe_notifications_admitted_per_event(&self, count: usize) {
        if !self.enabled {
            return;
        }
        self.notifications_admitted_per_event.observe(count as f64);
    }

    /// Record a notification dispatched to push queue.
    pub fn record_push_dispatched(&self, platform: &str) {
        if !self.enabled {
            return;
        }
        self.push_dispatched_total
            .with_label_values(&[platform])
            .inc();
    }

    /// Record a panic in a push send task without retaining its payload.
    pub fn record_push_send_task_panic(&self) {
        if !self.enabled {
            return;
        }
        self.push_send_task_panicked_total.inc();
    }

    /// Record a successful push notification.
    pub fn record_push_success(&self, platform: &str) {
        if !self.enabled {
            return;
        }
        self.push_success_total.with_label_values(&[platform]).inc();
    }

    /// Record a failed push notification.
    pub fn record_push_failed(&self, platform: &str, reason: &str) {
        if !self.enabled {
            return;
        }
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
        if !self.enabled {
            return;
        }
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
        if !self.enabled {
            return;
        }
        set_usize_gauge(
            &self.push_concurrency_limit.with_label_values(&[platform]),
            limit,
        );
    }

    /// Record a push queue rejection.
    pub fn record_push_queue_rejected(&self, count: u64) {
        if !self.enabled {
            return;
        }
        self.push_queue_rejected_total.inc_by(count);
    }

    /// Observe push dispatcher admission duration.
    pub fn observe_push_dispatch_admission_duration(
        &self,
        outcome: OperationOutcome,
        duration_secs: f64,
    ) {
        if !self.enabled {
            return;
        }
        observe_label_value(
            &self.push_dispatch_admission_duration_seconds,
            outcome.as_str(),
            duration_secs,
        );
    }

    /// Record a push retry attempt.
    pub fn record_push_retry(&self, platform: &str, kind: &str) {
        if !self.enabled {
            return;
        }
        self.push_retries_total
            .with_label_values(&[platform, kind])
            .inc();
    }

    /// Observe the time from accepting a push to its end.
    pub fn observe_push_duration(&self, platform: &str, duration_secs: f64) {
        if !self.enabled {
            return;
        }
        self.push_request_duration_seconds
            .with_label_values(&[platform])
            .observe(duration_secs);
    }

    /// Record push response status.
    pub fn record_push_response_status(&self, platform: &str, status: u16) {
        if !self.enabled {
            return;
        }
        self.push_response_status_total
            .with_label_values(&[platform, &status.to_string()])
            .inc();
    }

    /// Record an auth token refresh.
    pub fn record_auth_token_refresh(&self, service: &str) {
        if !self.enabled {
            return;
        }
        self.auth_token_refreshes_total
            .with_label_values(&[service])
            .inc();
    }

    /// Update connected relay count.
    pub fn set_relays_connected(&self, relay_type: &str, count: usize) {
        if !self.enabled {
            return;
        }
        self.relays_connected
            .with_label_values(&[relay_type])
            .set(count as i64);
    }

    /// Update the number of relays with a live gift-wrap subscription.
    pub fn set_relay_live_subscriptions(&self, count: usize) {
        if !self.enabled {
            return;
        }
        self.relay_live_subscriptions.set(count as i64);
    }

    /// Record a stored or stale relay event ignored before live admission.
    pub fn record_relay_backlog_event_ignored(&self) {
        if !self.enabled {
            return;
        }
        self.relay_backlog_events_ignored_total.inc();
    }

    /// Set the relay subscription timestamp-filter lookback.
    pub fn set_relay_subscription_lookback(&self, seconds: u64) {
        if !self.enabled {
            return;
        }
        self.relay_subscription_lookback_seconds
            .set(i64::try_from(seconds).unwrap_or(i64::MAX));
    }

    /// Record a kind-10050 inbox-relay-list publication that reached no relays.
    ///
    /// Publishing the inbox relay list is best-effort and non-fatal at startup;
    /// this counter lets operators alert on the routing breakage it implies.
    pub fn record_inbox_relay_publish_failed(&self) {
        if !self.enabled {
            return;
        }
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
    use crate::test_metrics::{
        counter_value, gauge_value, histogram_sample_count, histogram_sample_sum,
    };

    #[test]
    fn test_metrics_creation() {
        let metrics = Metrics::new();
        assert!(!metrics.registry.gather().is_empty());
    }

    #[test]
    fn test_disabled_metrics_observers_are_no_ops() {
        let metrics = Metrics::new().with_enabled(false);
        assert!(!metrics.is_enabled());
        metrics.record_push_send_task_panic();
        assert_eq!(metrics.push_send_task_panicked_total.get(), 0);

        metrics.observe_notification_parse_duration(OperationOutcome::Success, 0.001);
        metrics.observe_push_dispatch_admission_duration(OperationOutcome::Success, 0.001);

        assert_eq!(
            metrics
                .notification_parse_duration_seconds
                .with_label_values(&[OperationOutcome::Success.as_str()])
                .get_sample_count(),
            0
        );
        assert_eq!(
            metrics
                .push_dispatch_admission_duration_seconds
                .with_label_values(&[OperationOutcome::Success.as_str()])
                .get_sample_count(),
            0
        );
    }

    #[test]
    fn test_event_metrics() {
        let metrics = Metrics::new();

        metrics.record_event_received();
        metrics.record_event_processed();
        metrics.record_event_deduplicated();
        metrics.record_event_failed();
        metrics.record_event_rate_limited();
        metrics.record_event_processing_panic();
        metrics.inc_events_in_flight();
        metrics.observe_event_processing_duration(EventOutcome::Processed, 0.01);
        metrics.observe_gift_wrap_unwrap_duration(OperationOutcome::Success, 0.005);
        metrics.observe_notification_parse_duration(OperationOutcome::Success, 0.001);
        metrics.observe_tokens_per_event(3);
        metrics.observe_notification_content_size_bytes(512);
        metrics.dec_events_in_flight();

        assert_eq!(
            counter_value(&metrics, "transponder_events_received_total", &[]),
            1.0
        );
        assert_eq!(
            counter_value(&metrics, "transponder_events_processed_total", &[]),
            1.0
        );
        assert_eq!(
            counter_value(&metrics, "transponder_events_deduplicated_total", &[]),
            1.0
        );
        assert_eq!(
            counter_value(&metrics, "transponder_events_failed_total", &[]),
            1.0
        );
        assert_eq!(
            counter_value(&metrics, "transponder_events_rate_limited_total", &[]),
            1.0
        );
        let panicked = "transponder_event_processing_panicked_total";
        assert_eq!(counter_value(&metrics, panicked, &[]), 1.0);
        assert_eq!(
            gauge_value(&metrics, "transponder_events_in_flight", &[]),
            0.0
        );
        assert_eq!(
            histogram_sample_count(
                &metrics,
                "transponder_event_processing_duration_seconds",
                &[("outcome", EventOutcome::Processed.as_str())],
            ),
            1
        );
        assert_eq!(
            histogram_sample_count(
                &metrics,
                "transponder_gift_wrap_unwrap_duration_seconds",
                &[("outcome", OperationOutcome::Success.as_str())],
            ),
            1
        );
        assert_eq!(
            histogram_sample_count(
                &metrics,
                "transponder_notification_parse_duration_seconds",
                &[("outcome", OperationOutcome::Success.as_str())],
            ),
            1
        );
        assert_eq!(
            histogram_sample_count(&metrics, "transponder_tokens_per_event", &[]),
            1
        );
        assert_eq!(
            histogram_sample_sum(&metrics, "transponder_tokens_per_event", &[]),
            3.0
        );
        assert_eq!(
            histogram_sample_count(&metrics, "transponder_notification_content_size_bytes", &[]),
            1
        );
        assert_eq!(
            histogram_sample_sum(&metrics, "transponder_notification_content_size_bytes", &[]),
            512.0
        );
    }

    #[test]
    fn test_push_metrics() {
        let metrics = Metrics::new();

        metrics.record_push_dispatched("apns");
        metrics.record_push_dispatched("fcm");
        metrics.record_push_success("apns");
        metrics.record_push_failed("fcm", "invalid_token");
        metrics.set_push_queue_size("apns", 100);
        metrics.set_push_queue_capacity("apns", 10_000);
        metrics.set_push_semaphore_available("apns", 95);
        metrics.set_push_concurrency_limit("apns", 100);
        metrics.record_push_queue_rejected(2);
        metrics.observe_push_dispatch_admission_duration(OperationOutcome::Success, 0.001);
        metrics.observe_notifications_admitted_per_event(2);

        assert_eq!(
            counter_value(
                &metrics,
                "transponder_push_dispatched_total",
                &[("platform", "apns")]
            ),
            1.0
        );
        assert_eq!(
            counter_value(
                &metrics,
                "transponder_push_dispatched_total",
                &[("platform", "fcm")]
            ),
            1.0
        );
        assert_eq!(
            counter_value(
                &metrics,
                "transponder_push_success_total",
                &[("platform", "apns")]
            ),
            1.0
        );
        assert_eq!(
            counter_value(
                &metrics,
                "transponder_push_failed_total",
                &[("platform", "fcm"), ("reason", "invalid_token")],
            ),
            1.0
        );
        assert_eq!(
            gauge_value(
                &metrics,
                "transponder_push_queue_size",
                &[("platform", "apns")]
            ),
            100.0
        );
        assert_eq!(
            gauge_value(
                &metrics,
                "transponder_push_queue_capacity",
                &[("platform", "apns")]
            ),
            10_000.0
        );
        assert_eq!(
            gauge_value(
                &metrics,
                "transponder_push_semaphore_available",
                &[("platform", "apns")]
            ),
            95.0
        );
        assert_eq!(
            gauge_value(
                &metrics,
                "transponder_push_concurrency_limit",
                &[("platform", "apns")]
            ),
            100.0
        );
        assert_eq!(
            counter_value(&metrics, "transponder_push_queue_rejected_total", &[]),
            2.0
        );
        assert_eq!(
            histogram_sample_count(
                &metrics,
                "transponder_push_dispatch_admission_duration_seconds",
                &[("outcome", OperationOutcome::Success.as_str())],
            ),
            1
        );
        assert_eq!(
            histogram_sample_count(
                &metrics,
                "transponder_notifications_admitted_per_event",
                &[]
            ),
            1
        );
        assert_eq!(
            histogram_sample_sum(
                &metrics,
                "transponder_notifications_admitted_per_event",
                &[]
            ),
            2.0
        );
    }

    #[test]
    fn test_push_client_metrics() {
        let metrics = Metrics::new();

        metrics.observe_push_duration("apns", 0.125);
        metrics.record_push_response_status("apns", 200);
        metrics.record_push_retry("fcm", "provider");
        metrics.record_auth_token_refresh("apns_jwt");

        assert_eq!(
            histogram_sample_count(
                &metrics,
                "transponder_push_request_duration_seconds",
                &[("platform", "apns")],
            ),
            1
        );
        assert_eq!(
            counter_value(
                &metrics,
                "transponder_push_response_status_total",
                &[("platform", "apns"), ("status", "200")],
            ),
            1.0
        );
        assert_eq!(
            counter_value(
                &metrics,
                "transponder_push_retries_total",
                &[("platform", "fcm"), ("kind", "provider")]
            ),
            1.0
        );
        assert_eq!(
            counter_value(
                &metrics,
                "transponder_auth_token_refreshes_total",
                &[("service", "apns_jwt")],
            ),
            1.0
        );
    }

    #[test]
    fn test_relay_metrics() {
        let metrics = Metrics::new();

        metrics.set_relay_counts(3, 2);
        metrics.set_relays_connected("clearnet", 2);
        metrics.set_relays_connected("onion", 1);
        metrics.record_relay_backlog_event_ignored();
        metrics.set_relay_subscription_lookback(172_800);
        metrics.record_inbox_relay_publish_failed();

        assert_eq!(
            gauge_value(
                &metrics,
                "transponder_relays_configured",
                &[("type", "clearnet")]
            ),
            3.0
        );
        assert_eq!(
            gauge_value(
                &metrics,
                "transponder_relays_configured",
                &[("type", "onion")]
            ),
            2.0
        );
        assert_eq!(
            gauge_value(
                &metrics,
                "transponder_relays_connected",
                &[("type", "clearnet")]
            ),
            2.0
        );
        assert_eq!(
            gauge_value(
                &metrics,
                "transponder_relays_connected",
                &[("type", "onion")]
            ),
            1.0
        );
        assert_eq!(
            counter_value(
                &metrics,
                "transponder_relay_backlog_events_ignored_total",
                &[]
            ),
            1.0
        );
        assert_eq!(
            gauge_value(
                &metrics,
                "transponder_relay_subscription_lookback_seconds",
                &[]
            ),
            172_800.0
        );
        assert_eq!(
            counter_value(
                &metrics,
                "transponder_inbox_relay_publish_failed_total",
                &[]
            ),
            1.0
        );
    }

    #[test]
    fn test_relay_subscription_lookback_saturates_large_values() {
        let metrics = Metrics::new();

        metrics.set_relay_subscription_lookback(u64::MAX);

        assert_eq!(
            gauge_value(
                &metrics,
                "transponder_relay_subscription_lookback_seconds",
                &[]
            ),
            i64::MAX as f64
        );
    }

    #[test]
    fn test_server_info() {
        let metrics = Metrics::new();

        metrics.init_server_info("0.1.0");

        assert!(gauge_value(&metrics, "transponder_server_start_time_seconds", &[]) > 0.0);
        assert_eq!(
            gauge_value(&metrics, "transponder_server_info", &[("version", "0.1.0")]),
            1.0
        );
    }

    #[test]
    fn test_dedup_cache_metrics() {
        let metrics = Metrics::new();

        metrics.set_dedup_cache_size(50000);
        metrics.record_dedup_evictions(100);

        assert_eq!(
            gauge_value(&metrics, "transponder_dedup_cache_size", &[]),
            50_000.0
        );
        assert_eq!(
            counter_value(&metrics, "transponder_dedup_cache_evictions_total", &[]),
            100.0
        );
    }

    #[test]
    fn test_token_metrics() {
        let metrics = Metrics::new();

        metrics.record_token_decrypted();
        metrics.record_token_decryption_failed();
        metrics.observe_token_decrypt_duration(OperationOutcome::Success, 0.0005);
        metrics.observe_token_decrypt_duration(OperationOutcome::Failed, 0.0007);

        assert_eq!(
            counter_value(&metrics, "transponder_tokens_decrypted_total", &[]),
            1.0
        );
        assert_eq!(
            counter_value(&metrics, "transponder_tokens_decryption_failed_total", &[]),
            1.0
        );
        assert_eq!(
            histogram_sample_count(
                &metrics,
                "transponder_token_decrypt_duration_seconds",
                &[("outcome", OperationOutcome::Success.as_str())],
            ),
            1
        );
        assert_eq!(
            histogram_sample_count(
                &metrics,
                "transponder_token_decrypt_duration_seconds",
                &[("outcome", OperationOutcome::Failed.as_str())],
            ),
            1
        );
    }

    #[test]
    fn test_rate_limit_metrics_creation() {
        let metrics = Metrics::new();

        // Verify rate limit metrics exist by exercising them
        metrics.record_rate_limited("encrypted_token", "minute");
        metrics.record_rate_limited("device_token", "hour");

        let families = metrics.registry.gather();
        let rate_limit_metric = families
            .iter()
            .find(|f| f.name() == "transponder_tokens_rate_limited_total");
        assert!(rate_limit_metric.is_some());
    }

    #[test]
    fn test_record_rate_limited() {
        let metrics = Metrics::new();

        metrics.record_rate_limited("encrypted_token", "minute");
        metrics.record_rate_limited("encrypted_token", "minute");
        metrics.record_rate_limited("encrypted_token", "hour");
        metrics.record_rate_limited("device_token", "minute");

        // Verify counters incremented correctly
        let encrypted_minute = metrics
            .tokens_rate_limited_total
            .with_label_values(&["encrypted_token", "minute"])
            .get();
        let encrypted_hour = metrics
            .tokens_rate_limited_total
            .with_label_values(&["encrypted_token", "hour"])
            .get();
        let device_minute = metrics
            .tokens_rate_limited_total
            .with_label_values(&["device_token", "minute"])
            .get();

        assert_eq!(encrypted_minute, 2);
        assert_eq!(encrypted_hour, 1);
        assert_eq!(device_minute, 1);
    }

    #[test]
    fn test_set_rate_limit_cache_size() {
        let metrics = Metrics::new();

        metrics.set_rate_limit_cache_size("encrypted_token", 5000);
        metrics.set_rate_limit_cache_size("device_token", 3000);

        let encrypted_size = metrics
            .rate_limit_cache_size
            .with_label_values(&["encrypted_token"])
            .get();
        let device_size = metrics
            .rate_limit_cache_size
            .with_label_values(&["device_token"])
            .get();

        assert_eq!(encrypted_size, 5000);
        assert_eq!(device_size, 3000);
    }

    #[test]
    fn test_record_rate_limit_evictions() {
        let metrics = Metrics::new();

        metrics.record_rate_limit_evictions("encrypted_token", 100);
        metrics.record_rate_limit_evictions("device_token", 50);
        metrics.record_rate_limit_evictions("encrypted_token", 25);

        let encrypted_evictions = metrics
            .rate_limit_evictions_total
            .with_label_values(&["encrypted_token"])
            .get();
        let device_evictions = metrics
            .rate_limit_evictions_total
            .with_label_values(&["device_token"])
            .get();

        assert_eq!(encrypted_evictions, 125);
        assert_eq!(device_evictions, 50);
    }

    #[test]
    fn test_rate_limit_admission_evictions_metric_registered() {
        let metrics = Metrics::new();

        metrics.record_rate_limit_admission_eviction("encrypted_token");
        metrics.record_rate_limit_admission_eviction("device_token");

        let families = metrics.registry.gather();
        let admission_evictions = families
            .iter()
            .find(|f| f.name() == "transponder_rate_limit_admission_evictions_total");
        assert!(admission_evictions.is_some());
    }

    #[test]
    fn test_record_rate_limit_admission_evictions() {
        let metrics = Metrics::new();

        metrics.record_rate_limit_admission_eviction("encrypted_token");
        metrics.record_rate_limit_admission_eviction("encrypted_token");
        metrics.record_rate_limit_admission_eviction("device_token");

        let encrypted = metrics
            .rate_limit_admission_evictions_total
            .with_label_values(&["encrypted_token"])
            .get();
        let device = metrics
            .rate_limit_admission_evictions_total
            .with_label_values(&["device_token"])
            .get();

        assert_eq!(encrypted, 2);
        assert_eq!(device, 1);
    }
}
