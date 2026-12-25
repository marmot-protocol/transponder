//! Event processing helpers.

use std::time::Instant as StdInstant;

use crate::crypto::Platform;
use crate::metrics::Metrics;

#[must_use]
pub(crate) struct InFlightEventGuard<'a> {
    metrics: &'a Metrics,
}

impl<'a> InFlightEventGuard<'a> {
    pub(crate) fn new(metrics: &'a Metrics) -> Self {
        metrics.inc_events_in_flight();
        Self { metrics }
    }
}

impl Drop for InFlightEventGuard<'_> {
    fn drop(&mut self) {
        self.metrics.dec_events_in_flight();
    }
}

pub(crate) struct StageTimer(StdInstant);

impl StageTimer {
    pub(crate) fn start() -> Self {
        Self(StdInstant::now())
    }

    pub(crate) fn elapsed_secs(&self) -> f64 {
        self.0.elapsed().as_secs_f64()
    }
}

/// Outcome of the event processor's inner processing path.
///
/// Distinguishes a terminal result (notifications admitted, or the event
/// genuinely carried nothing dispatchable) from a purely transient per-token
/// rate-limit shed, which must be treated like the global-limiter shed:
/// retryable, not marked terminally seen, and not counted as processed.
pub(crate) enum ProcessOutcome {
    /// The event reached a terminal state: its admitted notifications (possibly
    /// zero when every token was invalid or targeted an unconfigured platform)
    /// were handed to the dispatcher; the per-event count is recorded via
    /// `observe_notifications_admitted_per_event`. Replays should
    /// short-circuit as duplicates.
    Admitted,
    /// Every token the event carried was shed purely by the per-token rate
    /// limiters, admitting zero notifications and dropping nothing terminally.
    /// This is transient back-pressure: the event stays retryable once budget
    /// recovers.
    RateLimitedShed,
}

/// Metrics label for a push platform (matches the dispatcher's `platform`
/// label values so drop counters aggregate with send counters).
pub(crate) fn platform_metric_label(platform: Platform) -> &'static str {
    match platform {
        Platform::Apns => "apns",
        Platform::Fcm => "fcm",
    }
}
