//! Push notification dispatcher.
//!
//! Hands each push to the service that reaches its device (APNs or FCM).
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

use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;
use tracing::{debug, trace};
use zeroize::Zeroizing;

use crate::crypto::{Platform, TokenPayload};
use crate::error::Result;
use crate::metrics::Metrics;
use crate::push::{ApnsClient, FcmClient};

mod health;
mod lane;

pub use health::{DELIVERY_FAILURE_STREAK_THRESHOLD, DeliveryHealth};
use lane::Lane;

/// A push that its provider can be asked to send.
///
/// Only [`PushDispatcher::prepare`] makes one.
#[derive(Debug)]
pub struct Push {
    platform: Platform,
    token: Zeroizing<String>,
}

/// Push notification dispatcher.
pub struct PushDispatcher {
    /// One lane per configured provider client.
    lanes: Vec<Lane>,
    /// The queue loops and send tasks of all lanes.
    tasks: TaskTracker,
    /// Tells the lanes to finish.
    shutdown: CancellationToken,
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
        let tasks = TaskTracker::new();
        let shutdown = CancellationToken::new();
        let apns = apns_client.map(|client| Lane::open(client, &tasks, &shutdown, &metrics));
        let fcm = fcm_client.map(|client| Lane::open(client, &tasks, &shutdown, &metrics));

        Self {
            lanes: apns.into_iter().chain(fcm).collect(),
            tasks,
            shutdown,
            metrics,
        }
    }

    fn lane(&self, platform: Platform) -> Option<&Lane> {
        self.lanes.iter().find(|lane| lane.platform() == platform)
    }

    /// Turn a decrypted token into a push, unless it cannot be sent at all.
    ///
    /// That is so if its provider is not configured or cannot have issued the
    /// token. Call this before the token counts against a rate limit (#177).
    /// Otherwise senders could fill the limiters with made-up tokens as fast as
    /// the server decrypts them, since no provider is asked about them.
    #[must_use]
    pub fn prepare(&self, payload: &TokenPayload) -> Option<Push> {
        let platform = payload.platform;
        let token = match self.lane(platform) {
            Some(lane) => lane
                .encode_token(&payload.device_token)
                .ok_or("invalid_encoding"),
            None => Err("unconfigured"),
        };
        token
            .map(|token| Push { platform, token })
            .inspect_err(|reason| {
                trace!(platform = platform.label(), reason, "Dropping token");
                self.metrics.record_push_failed(platform.label(), reason);
            })
            .ok()
    }

    /// Queue pushes for delivery.
    ///
    /// Each provider lane admits its share of the batch atomically: either all
    /// of that provider's notifications are queued or none are. A full lane
    /// rejects only its own share, so a backed-up provider cannot block the
    /// other provider's notifications in the same batch. Returns `Err` when no
    /// notification could be queued (shutdown, or every lane with work
    /// rejected); otherwise [`DispatchAdmission::rejected`] names the providers
    /// whose share was dropped.
    pub fn dispatch(&self, mut pushes: Vec<Push>) -> Result<DispatchAdmission> {
        let mut admission = DispatchAdmission::default();
        let mut last_error = None;
        for lane in &self.lanes {
            let share: Vec<_> = pushes
                .extract_if(.., |push| push.platform == lane.platform())
                .map(|push| push.token)
                .collect();
            if share.is_empty() {
                continue;
            }
            let requested = share.len();
            match lane.queue(share) {
                Ok(()) => admission.admitted += requested,
                Err(error) => {
                    admission.rejected.push(lane.platform());
                    last_error = Some(error);
                }
            }
        }
        match last_error {
            Some(error) if admission.admitted == 0 => Err(error),
            _ => Ok(admission),
        }
    }

    /// Whether `platform`'s provider is configured.
    #[must_use]
    pub fn is_configured(&self, platform: Platform) -> bool {
        self.lane(platform).is_some()
    }

    /// Whether at least one provider is configured.
    #[must_use]
    pub fn is_ready(&self) -> bool {
        !self.lanes.is_empty()
    }

    /// Whether `platform`'s provider is configured and delivers what it gets.
    ///
    /// A configured provider counts as delivering until enough pushes failed
    /// (see [`DeliveryHealth`]).
    #[must_use]
    pub fn is_delivering(&self, platform: Platform) -> bool {
        self.lane(platform).is_some_and(Lane::is_delivering)
    }

    /// Set the gauges for the queues and permits to their current values.
    ///
    /// Call this just before the metrics are read.
    pub fn publish_gauges(&self) {
        for lane in &self.lanes {
            lane.publish_gauges();
        }
    }

    /// Send what is queued, and wait until every push has ended.
    ///
    /// This is used during graceful shutdown. The queues close, and the pushes
    /// in them are still sent. A push that would have to wait for another try
    /// is given up instead: FCM can ask for minutes of backoff, far more than
    /// the shutdown timeout.
    pub async fn wait_for_completion(&self) {
        self.shutdown.cancel();
        // This waits for the tasks and not for their permits, since a task that
        // sleeps before its next try holds none for a request.
        self.tasks.close();
        self.tasks.wait().await;
        debug!("All queued push notifications drained");
    }

    /// Test access to what [`Self::is_delivering`] reads.
    #[cfg(test)]
    pub(crate) fn delivery_health(&self, platform: Platform) -> &DeliveryHealth {
        &self.test_lane(platform).state.health
    }

    /// Returns the queue capacity still available in `platform`'s lane.
    #[cfg(test)]
    #[must_use]
    pub fn queue_capacity(&self, platform: Platform) -> usize {
        self.test_lane(platform).sender.capacity()
    }

    /// Leave no room in `platform`'s queue until the result is dropped, so that
    /// this lane rejects pushes while the others take them.
    #[cfg(test)]
    pub(crate) fn fill_queue_for_test(&self, platform: Platform) -> impl Sized + '_ {
        let sender = &self.test_lane(platform).sender;
        sender
            .try_reserve_many(sender.capacity())
            .expect("the queue should be open")
    }

    /// `platform`'s lane, which tests expect to be configured.
    #[cfg(test)]
    fn test_lane(&self, platform: Platform) -> &Lane {
        self.lane(platform)
            .expect("provider lane should be configured")
    }
}

#[cfg(test)]
mod tests {
    use super::lane::{MAX_CONCURRENT_PUSHES, MAX_LIVE_SEND_TASKS, MAX_PENDING_QUEUE_SIZE};
    use super::*;
    use crate::error::Error;
    use crate::push::retry::PushSendOutcome;
    use crate::test_metrics::{
        counter_value as metric_counter_value, gauge_value as metric_gauge_value,
    };
    use crate::test_support::LogCapture;
    use std::sync::Arc;
    use std::sync::atomic::Ordering;
    use std::time::Duration;

    impl PushDispatcher {
        /// Hand over decrypted tokens as the event processor does.
        fn dispatch_tokens(&self, tokens: Vec<TokenPayload>) -> Result<DispatchAdmission> {
            self.dispatch(
                tokens
                    .iter()
                    .filter_map(|token| self.prepare(token))
                    .collect(),
            )
        }

        /// Available live-task permits in `platform`'s lane (test inspection for
        /// the #160 bound).
        fn available_live_task_permits(&self, platform: Platform) -> usize {
            let state = &self.test_lane(platform).state;
            state.live_task_semaphore.available_permits()
        }
    }

    /// Read one of the APNs lane's capacity gauges.
    fn gauge_metric_value(metrics: &crate::metrics::Metrics, name: &str) -> i64 {
        metric_gauge_value(metrics, name, &[("platform", "apns")]) as i64
    }

    fn counter_metric_value(metrics: &crate::metrics::Metrics, name: &str) -> u64 {
        metric_counter_value(metrics, name, &[]) as u64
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

    fn mock_fcm_config() -> crate::config::FcmConfig {
        crate::config::FcmConfig {
            enabled: true,
            service_account_path: String::new(),
            project_id: "test-project".to_string(),
        }
    }

    /// A dispatcher with mock clients for both providers.
    fn dispatcher_with_both_providers(metrics: Metrics) -> PushDispatcher {
        PushDispatcher::with_metrics(
            Some(ApnsClient::mock(mock_apns_config(), true)),
            Some(FcmClient::mock(mock_fcm_config(), true)),
            metrics,
        )
    }

    /// A dispatcher whose clients send to these servers.
    async fn dispatcher_sending_to(
        apns: &wiremock::MockServer,
        fcm: &wiremock::MockServer,
        metrics: Metrics,
    ) -> PushDispatcher {
        let expires_at = std::time::SystemTime::now() + Duration::from_secs(3600);
        let mut apns_client = ApnsClient::mock(mock_apns_config(), true);
        apns_client.test_base_url = Some(apns.uri());
        apns_client.seed_token("cached", expires_at).await;
        let mut fcm_client = FcmClient::mock(mock_fcm_config(), true);
        fcm_client.test_fcm_api_base_url = Some(fcm.uri());
        fcm_client.seed_token("cached", expires_at).await;
        PushDispatcher::with_metrics(Some(apns_client), Some(fcm_client), metrics)
    }

    async fn metrics_after_mock_send(panic_on_send: bool) -> Metrics {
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
                .dispatch_tokens(vec![apns_test_payload()])
                .unwrap()
                .admitted,
            1
        );
        tokio::time::timeout(Duration::from_secs(2), dispatcher.wait_for_completion())
            .await
            .expect("shutdown should complete after a send panic");
        assert_eq!(
            dispatcher
                .test_lane(Platform::Apns)
                .state
                .semaphore
                .available_permits(),
            MAX_CONCURRENT_PUSHES
        );
        assert_eq!(
            dispatcher.available_live_task_permits(Platform::Apns),
            MAX_LIVE_SEND_TASKS
        );
        metrics
    }

    #[tokio::test]
    async fn a_send_task_that_ends_with_an_error_is_not_counted_as_a_panic() {
        // The mock has no encoding key, so authentication returns an error
        // before contacting a provider.
        let metrics = metrics_after_mock_send(false).await;
        assert_eq!(
            counter_metric_value(&metrics, "transponder_push_send_task_panicked_total"),
            0,
        );
        assert_eq!(push_failed_metric_value(&metrics, "apns", "error"), 1);
    }

    #[tokio::test]
    async fn send_task_panic_records_dedicated_metric() {
        let metrics = metrics_after_mock_send(true).await;
        assert_eq!(
            counter_metric_value(&metrics, "transponder_push_send_task_panicked_total"),
            1,
        );
    }

    #[tokio::test]
    async fn a_token_the_provider_rejects_is_counted_as_invalid() {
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

        let dispatcher = PushDispatcher::with_metrics(None, Some(client), metrics.clone());
        dispatcher.dispatch_tokens(fcm_test_payloads(1)).unwrap();
        dispatcher.wait_for_completion().await;

        assert_eq!(
            push_failed_metric_value(&metrics, "fcm", "invalid_token"),
            1
        );
    }

    #[tokio::test]
    async fn test_send_outcome_metrics_distinguish_invalid_token_and_retries_exhausted() {
        let metrics = Metrics::new().unwrap();
        let dispatcher = dispatcher_with_both_providers(metrics.clone());
        let apns = &dispatcher.test_lane(Platform::Apns).state;
        let fcm = &dispatcher.test_lane(Platform::Fcm).state;

        apns.record(Ok(PushSendOutcome::InvalidToken));
        apns.record(Ok(PushSendOutcome::RetriesExhausted));
        apns.record(Ok(PushSendOutcome::Throttled));
        fcm.record(Ok(PushSendOutcome::Sent));

        assert_eq!(
            push_failed_metric_value(&metrics, "apns", "invalid_token"),
            1
        );
        assert_eq!(
            push_failed_metric_value(&metrics, "apns", "retries_exhausted"),
            1
        );
        assert_eq!(push_failed_metric_value(&metrics, "apns", "throttled"), 1);
        assert_eq!(push_success_metric_value(&metrics, "fcm"), 1);
    }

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

    #[tokio::test]
    async fn the_outcomes_of_pushes_decide_whether_a_provider_is_delivering() {
        use PushSendOutcome::{InvalidToken, RetriesExhausted, Sent, Throttled};

        let dispatcher = apns_only_dispatcher(Metrics::disabled());
        let is_delivering_after = |outcome: fn() -> Result<PushSendOutcome>| {
            for _ in 0..=DELIVERY_FAILURE_STREAK_THRESHOLD {
                dispatcher.test_lane(Platform::Apns).state.record(outcome());
            }
            dispatcher.is_delivering(Platform::Apns)
        };

        assert!(!is_delivering_after(|| Ok(RetriesExhausted)));
        assert!(is_delivering_after(|| Ok(Sent)));
        // For example, the provider does not accept the credentials.
        assert!(!is_delivering_after(|| Err(Error::Apns("403".into()))));
        // A provider that asks to wait may or may not deliver.
        assert!(!is_delivering_after(|| Ok(Throttled)));
        // It processed the request, or it would not know that.
        assert!(is_delivering_after(|| Ok(InvalidToken)));
        assert!(is_delivering_after(|| Ok(Throttled)));
    }

    #[tokio::test]
    async fn a_failed_push_is_logged_without_the_url_that_contains_the_token() {
        let request = reqwest::Client::new().post("http://127.0.0.1:9/3/device/aabbcc");
        let error = Error::Http(request.send().await.unwrap_err());
        assert!(error.to_string().contains("aabbcc"));
        let dispatcher = apns_only_dispatcher(Metrics::disabled());

        let log = LogCapture::start(tracing::Level::TRACE);
        dispatcher
            .test_lane(Platform::Apns)
            .state
            .record(Err(error));

        let log = log.text();
        assert!(log.contains("push send error"), "{log}");
        assert!(!log.contains("aabbcc"), "{log}");
    }

    #[tokio::test]
    async fn dispatcher_reports_delivering_by_default() {
        let dispatcher = dispatcher_with_both_providers(Metrics::disabled());

        assert!(dispatcher.is_delivering(Platform::Apns));
        assert!(dispatcher.is_delivering(Platform::Fcm));

        for _ in 0..DELIVERY_FAILURE_STREAK_THRESHOLD {
            dispatcher
                .delivery_health(Platform::Apns)
                .record_hard_failure();
        }

        assert!(!dispatcher.is_delivering(Platform::Apns));
        assert!(dispatcher.is_delivering(Platform::Fcm));
    }

    #[tokio::test]
    async fn test_dispatcher_no_clients() {
        let dispatcher = PushDispatcher::new(None, None);
        assert!(!dispatcher.is_configured(Platform::Apns));
        assert!(!dispatcher.is_configured(Platform::Fcm));
        assert!(!dispatcher.is_ready());
    }

    #[tokio::test]
    async fn test_dispatch_empty_payloads() {
        let dispatcher = PushDispatcher::new(None, None);

        // Should not panic with empty payloads
        assert_eq!(dispatcher.dispatch_tokens(vec![]).unwrap().admitted, 0);
    }

    #[tokio::test]
    async fn only_tokens_of_a_configured_provider_are_prepared() {
        let fcm_payload = fcm_test_payloads(1).remove(0);

        let none = PushDispatcher::new(None, None);
        assert!(none.prepare(&apns_test_payload()).is_none());
        assert!(none.prepare(&fcm_payload).is_none());

        let apns_only = apns_only_dispatcher(Metrics::disabled());
        assert!(apns_only.prepare(&apns_test_payload()).is_some());
        assert!(apns_only.prepare(&fcm_payload).is_none());
    }

    #[tokio::test]
    async fn only_tokens_the_provider_can_have_issued_are_prepared() {
        let dispatcher = dispatcher_with_both_providers(Metrics::disabled());
        let prepared = |platform, device_token: &[u8]| {
            let device_token = device_token.to_vec().into();
            let push = dispatcher.prepare(&TokenPayload {
                platform,
                device_token,
            });
            push.map(|push| push.token.to_string())
        };

        // APNs tokens are any bytes, and are sent as hexadecimal digits.
        assert_eq!(
            prepared(Platform::Apns, &[0xff, 0x00, 0x01]).as_deref(),
            Some("ff0001")
        );
        assert_eq!(
            prepared(Platform::Fcm, b"fcm-token-123").as_deref(),
            Some("fcm-token-123")
        );
        // Bytes that are not UTF-8, and text that no FCM token contains.
        for token in [&[0xff, 0xfe, 0x00, 0x01][..], b"token with space"] {
            assert_eq!(prepared(Platform::Fcm, token), None);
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
        assert_eq!(dispatcher.dispatch_tokens(payloads).unwrap().admitted, 0);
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

        assert!(dispatcher.is_configured(Platform::Apns));
        assert!(!dispatcher.is_configured(Platform::Fcm));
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

        assert!(!dispatcher.is_configured(Platform::Apns));
        assert!(dispatcher.is_configured(Platform::Fcm));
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

        assert_eq!(dispatcher.dispatch_tokens(payloads).unwrap().admitted, 0);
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

        assert_eq!(dispatcher.dispatch_tokens(payloads).unwrap().admitted, 0);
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

        assert_eq!(dispatcher.dispatch_tokens(payloads).unwrap().admitted, 0);
        // Should not panic, just skip the notification
    }

    #[tokio::test]
    async fn each_push_reaches_the_device_it_is_for() {
        use wiremock::matchers::any;
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let (apns, fcm) = (MockServer::start().await, MockServer::start().await);
        for server in [&apns, &fcm] {
            let accept = Mock::given(any()).respond_with(ResponseTemplate::new(200));
            accept.mount(server).await;
        }
        let metrics = Metrics::new().unwrap();
        let dispatcher = dispatcher_sending_to(&apns, &fcm, metrics.clone()).await;

        let to = |platform, device_token: &[u8]| TokenPayload {
            platform,
            device_token: device_token.to_vec().into(),
        };
        let tokens = vec![
            to(Platform::Fcm, b"fcm-1"),
            to(Platform::Apns, &[0xaa]),
            to(Platform::Fcm, b"fcm-2"),
            to(Platform::Apns, &[0xbb]),
            to(Platform::Fcm, b"fcm-3"),
        ];
        assert_eq!(dispatcher.dispatch_tokens(tokens).unwrap().admitted, 5);
        dispatcher.wait_for_completion().await;

        let mut devices = Vec::new();
        for request in apns.received_requests().await.unwrap() {
            devices.push(request.url.path().to_string());
        }
        for request in fcm.received_requests().await.unwrap() {
            let body: serde_json::Value = request.body_json().unwrap();
            devices.push(body["message"]["token"].as_str().unwrap().to_string());
        }
        devices.sort();
        assert_eq!(
            devices,
            ["/3/device/aa", "/3/device/bb", "fcm-1", "fcm-2", "fcm-3"]
        );
        for (platform, pushes) in [("apns", 2), ("fcm", 3)] {
            assert_eq!(push_success_metric_value(&metrics, platform), pushes);
        }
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

        assert!(dispatcher.is_configured(Platform::Apns));
        assert!(dispatcher.is_configured(Platform::Fcm));
        assert!(dispatcher.is_ready());
    }

    #[tokio::test]
    async fn a_lane_closes_its_semaphore_as_soon_as_its_own_loop_stops() {
        let dispatcher = Arc::new(dispatcher_with_both_providers(Metrics::disabled()));
        let [apns, fcm] = [Platform::Apns, Platform::Fcm]
            .map(|platform| dispatcher.test_lane(platform).state.semaphore.clone());

        // APNs has no permit left for the push it still has to send.
        let permits = apns.acquire_many(MAX_CONCURRENT_PUSHES as u32).await;
        dispatcher
            .dispatch_tokens(vec![apns_test_payload()])
            .unwrap();
        let shutdown = {
            let dispatcher = dispatcher.clone();
            tokio::spawn(async move { dispatcher.wait_for_completion().await })
        };

        // FCM's parked retries must not get another permit meanwhile.
        tokio::time::timeout(Duration::from_secs(2), async {
            while !fcm.is_closed() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the FCM lane has nothing to wait for");
        assert!(!apns.is_closed());

        drop(permits);
        shutdown.await.unwrap();
        assert!(apns.is_closed());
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

        let error = dispatcher.dispatch_tokens(payloads).unwrap_err();
        assert!(matches!(error, Error::Dispatch(_)));
    }

    #[tokio::test]
    async fn the_gauges_show_what_is_queued_and_free_now() {
        let metrics = Metrics::new().unwrap();
        let dispatcher = dispatcher_with_both_providers(metrics.clone());
        let gauges = || {
            dispatcher.publish_gauges();
            ["apns", "fcm"].map(|platform| {
                [
                    "transponder_push_queue_size",
                    "transponder_push_semaphore_available",
                    "transponder_push_live_tasks_available",
                ]
                .map(|name| metric_gauge_value(&metrics, name, &[("platform", platform)]))
            })
        };
        let idle = [
            0.0,
            MAX_CONCURRENT_PUSHES as f64,
            MAX_LIVE_SEND_TASKS as f64,
        ];
        assert_eq!(gauges(), [idle, idle]);

        // Without a request permit the loop waits with the first push in hand.
        let semaphore = &dispatcher.test_lane(Platform::Fcm).state.semaphore;
        let permits = semaphore.acquire_many(MAX_CONCURRENT_PUSHES as u32).await;
        dispatcher.dispatch_tokens(fcm_test_payloads(3)).unwrap();
        while dispatcher.available_live_task_permits(Platform::Fcm) == MAX_LIVE_SEND_TASKS {
            tokio::task::yield_now().await;
        }
        assert_eq!(
            gauges(),
            [idle, [2.0, 0.0, MAX_LIVE_SEND_TASKS as f64 - 1.0]]
        );

        drop(permits);
        dispatcher.wait_for_completion().await;
        assert_eq!(gauges(), [idle, idle]);
    }

    #[tokio::test]
    async fn only_configured_providers_export_their_limits() {
        let metrics = Metrics::new().unwrap();
        let _dispatcher = apns_only_dispatcher(metrics.clone());

        assert_eq!(
            gauge_metric_value(&metrics, "transponder_push_queue_capacity"),
            MAX_PENDING_QUEUE_SIZE as i64
        );
        assert_eq!(
            gauge_metric_value(&metrics, "transponder_push_concurrency_limit"),
            MAX_CONCURRENT_PUSHES as i64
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

        let error = dispatcher.dispatch_tokens(payloads).unwrap_err();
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

        let error = dispatcher.dispatch_tokens(payloads).unwrap_err();
        assert!(matches!(error, Error::Dispatch(_)));
        assert_eq!(
            counter_metric_value(&metrics, "transponder_push_queue_rejected_total"),
            1
        );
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
            .state
            .semaphore
            .acquire_many(MAX_CONCURRENT_PUSHES as u32)
            .await
            .unwrap();

        let payloads = repeated_apns_payloads(MAX_CONCURRENT_PUSHES + 2);
        assert_eq!(
            dispatcher.dispatch_tokens(payloads).unwrap().admitted,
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
                .state
                .semaphore
                .available_permits(),
            MAX_CONCURRENT_PUSHES
        );

        // Saturate the semaphore as if MAX_CONCURRENT_PUSHES sends are already
        // in flight. The next queued push is the 101st send and must block in
        // the dispatcher until a permit is released.
        let saturated_permits = dispatcher
            .test_lane(Platform::Apns)
            .state
            .semaphore
            .acquire_many(MAX_CONCURRENT_PUSHES as u32)
            .await
            .unwrap();

        assert_eq!(
            dispatcher
                .dispatch_tokens(vec![TokenPayload {
                    platform: Platform::Apns,
                    device_token: vec![0xaa, 0xbb, 0xcc].into(),
                }])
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
                .state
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

        let error = dispatcher.dispatch_tokens(payloads).unwrap_err();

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
                        .dispatch_tokens(repeated_apns_payloads(2))
                        .is_err()
                );
            }
            assert_eq!(log.text().matches("Push queue full").count(), times_full);

            drop(places);
            assert!(
                dispatcher
                    .dispatch_tokens(repeated_apns_payloads(1))
                    .is_ok()
            );
        }
    }

    /// Regression for transponder#65: graceful shutdown must wait for send tasks
    /// that are sitting in a retry backoff sleep, even though such a task has
    /// released its concurrency permit (so "all permits acquired" would wrongly
    /// declare the pool drained). The drain guarantee is enforced by the
    /// task tracker, not by permit accounting.
    #[tokio::test]
    async fn test_wait_for_completion_waits_for_retry_task_during_backoff() {
        use crate::push::retry::{BackoffPermit, RetryConfig, SendAttemptResult, with_retry};
        use std::sync::atomic::AtomicU32;

        let dispatcher = Arc::new(apns_only_dispatcher(Metrics::disabled()));

        // Acquire one real permit from the dispatcher's semaphore and wrap it,
        // mirroring exactly what spawn_workers does for a send task.
        let permit = dispatcher
            .test_lane(Platform::Apns)
            .state
            .semaphore
            .clone()
            .acquire_owned()
            .await
            .expect("semaphore should grant a permit");
        let mut backoff_permit = BackoffPermit::new(
            dispatcher.test_lane(Platform::Apns).state.semaphore.clone(),
            permit,
        );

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

        // Spawn the simulated send task: a retriable result forces a backoff
        // sleep (during which the permit is released).
        let send_task = dispatcher.tasks.spawn(async move {
            let result = with_retry(
                &config,
                "test",
                || {
                    attempts_op.fetch_add(1, Ordering::SeqCst);
                    async {
                        SendAttemptResult::Retriable {
                            status_code: 429,
                            retry_after: None,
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
                .state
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

        let dispatcher =
            dispatcher_sending_to(&apns_server, &fcm_server, Metrics::disabled()).await;

        let fcm_batch = MAX_LIVE_SEND_TASKS + 50;
        assert_eq!(
            dispatcher
                .dispatch_tokens(fcm_test_payloads(fcm_batch))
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
                .dispatch_tokens(vec![apns_test_payload()])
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
                .dispatch_tokens(fcm_test_payloads(room))
                .unwrap()
                .admitted,
            room
        );

        let mut mixed = fcm_test_payloads(2);
        mixed.push(apns_test_payload());
        assert_eq!(
            dispatcher.dispatch_tokens(mixed).unwrap(),
            DispatchAdmission {
                admitted: 1,
                rejected: vec![Platform::Fcm],
            }
        );
        assert!(
            dispatcher.dispatch_tokens(fcm_test_payloads(1)).is_err(),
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
                .dispatch_tokens(repeated_apns_payloads(batch))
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
                    .state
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
                .state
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
        let dispatcher = PushDispatcher::new(Some(client), None);

        // Queue far more messages than the live-task ceiling.
        let batch = MAX_LIVE_SEND_TASKS + 300;
        assert_eq!(
            dispatcher
                .dispatch_tokens(repeated_apns_payloads(batch))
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
