//! Passive per-provider delivery health tracking.

use std::sync::atomic::{AtomicU32, Ordering};

/// Accumulated hard-failure score after which a provider is reported as not
/// delivering (see [`DeliveryHealth`]).
///
/// "Hard" failures are requests that the provider itself refused or failed:
/// permanent send errors (which include authentication rejections such as a
/// revoked APNs signing key or an expired FCM service account), server errors
/// and missing connections. Each try counts, also when the push gets another
/// one. Otherwise an outage would show only once the pushes are given up, which
/// takes minutes. Being throttled or asked to sign in again does NOT count,
/// because it proves the provider is reachable. Invalid device tokens do NOT
/// count either — a definitive invalid-token verdict proves the provider
/// authenticated and processed the request. The threshold trades detection
/// speed against flapping: five hard failures without enough processed requests
/// to decay the score is a sustained outage signal, not an isolated transient
/// blip.
pub(super) const DELIVERY_FAILURE_STREAK_THRESHOLD: u32 = 9;

/// Maximum retained failure score.
///
/// Bounding the score keeps recovery time independent of outage duration: once
/// a provider recovers, at most `DELIVERY_FAILURE_STREAK_THRESHOLD + 1`
/// processed requests return it to delivering.
const DELIVERY_FAILURE_SCORE_MAX: u32 = DELIVERY_FAILURE_STREAK_THRESHOLD * 2;

/// Passive delivery-health signal of one provider, derived from real send
/// outcomes.
///
/// Tracks a bounded leaky failure score. A hard failure adds two
/// points while a demonstrably processed request removes one. This retains a
/// fast signal for total outages while also detecting sustained brownouts;
/// interleaved successes can no longer reset all accumulated evidence. The
/// readiness endpoint uses [`DeliveryHealth::is_delivering`] to gate `/ready`
/// on live delivery capability instead of static configuration alone.
///
/// The signal is passive: it observes outcomes of real traffic and never
/// probes the providers. If push traffic stops entirely, the last observed
/// state is retained until the next send.
#[derive(Debug, Default)]
pub(super) struct DeliveryHealth {
    failure_score: AtomicU32,
}

impl DeliveryHealth {
    /// Record that the provider processed a request (successful send, or a
    /// definitive invalid-token verdict), decaying the failure score.
    pub(super) fn record_processed(&self) {
        let _ = self
            .failure_score
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |score| {
                Some(score.saturating_sub(1))
            });
    }

    /// Record that the provider refused or failed a request.
    ///
    /// Caps the score so an arbitrarily long outage cannot wrap it or make
    /// recovery time grow with the outage duration.
    pub(super) fn record_hard_failure(&self) {
        let _ = self
            .failure_score
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |score| {
                Some(score.saturating_add(2).min(DELIVERY_FAILURE_SCORE_MAX))
            });
    }

    /// Whether the provider's accumulated hard-failure score is below
    /// [`DELIVERY_FAILURE_STREAK_THRESHOLD`].
    #[must_use]
    pub(super) fn is_delivering(&self) -> bool {
        self.failure_score.load(Ordering::SeqCst) < DELIVERY_FAILURE_STREAK_THRESHOLD
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn delivery_health_defaults_to_delivering() {
        let health = DeliveryHealth::default();

        assert!(health.is_delivering());
    }

    #[test]
    fn delivery_health_flags_provider_after_sustained_hard_failure_score() {
        let health = DeliveryHealth::default();
        let failures_to_trip = DELIVERY_FAILURE_STREAK_THRESHOLD.div_ceil(2);

        for _ in 0..failures_to_trip - 1 {
            health.record_hard_failure();
        }
        assert!(
            health.is_delivering(),
            "a score below the threshold must not flag the provider"
        );

        health.record_hard_failure();
        assert!(
            !health.is_delivering(),
            "reaching the threshold must flag the provider as not delivering"
        );
    }

    #[test]
    fn delivery_health_processed_request_decays_score() {
        let health = DeliveryHealth::default();

        for _ in 0..DELIVERY_FAILURE_STREAK_THRESHOLD.div_ceil(2) {
            health.record_hard_failure();
        }
        assert!(!health.is_delivering());

        health.record_processed();
        assert!(
            !health.is_delivering(),
            "one processed request must not erase accumulated outage evidence"
        );
        for _ in 0..DELIVERY_FAILURE_STREAK_THRESHOLD {
            health.record_processed();
        }
        assert!(health.is_delivering());
    }

    #[test]
    fn delivery_health_recovery_is_bounded_after_long_outage() {
        let health = DeliveryHealth::default();

        for _ in 0..10_000 {
            health.record_hard_failure();
        }
        assert!(!health.is_delivering());

        for _ in 0..DELIVERY_FAILURE_STREAK_THRESHOLD {
            health.record_processed();
        }
        assert!(
            !health.is_delivering(),
            "the bounded score must retain outage evidence through the threshold"
        );

        health.record_processed();
        assert!(
            health.is_delivering(),
            "recovery must be bounded independently of outage duration"
        );
    }
}
