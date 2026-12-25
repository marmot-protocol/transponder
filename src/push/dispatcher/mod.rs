//! Push notification dispatcher.
//!
//! Hands each push to the service that reaches its device (APNs or FCM).
//!
//! # Provider Lanes
//!
//! Each configured provider gets its own lane, with its own limits on the
//! requests in progress and on the pushes it holds. A provider that is
//! throttling, slow or down fills only its own lane, so the other provider
//! keeps delivering.
//!
//! A push that waits for another try, which can take minutes, has no request in
//! progress. So it does not hold up new pushes to the same provider either.
//!
//! When a lane is full, that lane's share of a new batch is rejected. Without
//! that limit, senders could use up the server's memory.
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
    /// The pushes of all lanes.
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
    #[allow(dead_code)]
    pub fn new(apns_client: Option<ApnsClient>, fcm_client: Option<FcmClient>) -> Self {
        Self::with_metrics(apns_client, fcm_client, Metrics::disabled())
    }

    /// Create a new push dispatcher with metrics.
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
    ///
    /// # Panics
    ///
    /// Panics outside of a Tokio runtime, on which the pushes run.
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
    /// (see `DeliveryHealth`).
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
    /// is given up instead, because that can take minutes, far more than the
    /// shutdown timeout.
    pub async fn wait_for_completion(&self) {
        self.shutdown.cancel();
        self.tasks.close();
        self.tasks.wait().await;
        debug!("All queued push notifications drained");
    }
}

#[cfg(test)]
impl PushDispatcher {
    /// Leave no room in `platform`'s queue until the result is dropped, so that
    /// this lane rejects pushes while the others take them.
    pub(crate) fn fill_queue_for_test(&self, platform: Platform) -> impl Sized + '_ {
        self.test_lane(platform).fill_queue_for_test()
    }

    /// Make it look as if `platform`'s provider had failed for a while.
    pub(crate) fn fail_provider_for_test(&self, platform: Platform) {
        self.test_lane(platform).fail_provider_for_test();
    }

    fn test_lane(&self, platform: Platform) -> &Lane {
        self.lane(platform).expect("the provider is configured")
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, SystemTime};

    use tokio::time::{sleep, timeout};
    use wiremock::matchers::any;
    use wiremock::{Mock, MockServer, ResponseTemplate};

    use super::*;
    use crate::test_metrics::{counter_value, gauge_value};
    use crate::test_support::{LogCapture, mock_apns, mock_fcm};

    impl PushDispatcher {
        /// Hand over decrypted tokens as the event processor does.
        fn dispatch_tokens(&self, tokens: &[TokenPayload]) -> Result<DispatchAdmission> {
            self.dispatch(tokens.iter().filter_map(|t| self.prepare(t)).collect())
        }
    }

    fn apns(device_token: &[u8]) -> TokenPayload {
        TokenPayload {
            platform: Platform::Apns,
            device_token: device_token.to_vec().into(),
        }
    }

    fn fcm(device_token: &[u8]) -> TokenPayload {
        TokenPayload {
            platform: Platform::Fcm,
            device_token: device_token.to_vec().into(),
        }
    }

    /// A server that accepts every push after `delay`.
    async fn provider_server(delay: Duration) -> MockServer {
        let server = MockServer::start().await;
        let accept = ResponseTemplate::new(200).set_delay(delay);
        Mock::given(any()).respond_with(accept).mount(&server).await;
        server
    }

    /// A dispatcher whose clients send to these servers.
    async fn dispatcher_sending_to(
        apns: &MockServer,
        fcm: &MockServer,
        metrics: Metrics,
    ) -> PushDispatcher {
        let expires_at = SystemTime::now() + Duration::from_secs(3600);
        let mut apns_client = mock_apns();
        apns_client.metrics = metrics.clone();
        apns_client.test_base_url = Some(apns.uri());
        apns_client.seed_token("cached", expires_at).await;
        let mut fcm_client = mock_fcm();
        fcm_client.metrics = metrics.clone();
        fcm_client.test_fcm_api_base_url = Some(fcm.uri());
        fcm_client.seed_token("cached", expires_at).await;
        PushDispatcher::with_metrics(Some(apns_client), Some(fcm_client), metrics)
    }

    #[tokio::test]
    async fn only_providers_with_a_client_are_configured() {
        for (apns, fcm) in [(false, false), (true, false), (false, true), (true, true)] {
            let dispatcher = PushDispatcher::new(apns.then(mock_apns), fcm.then(mock_fcm));

            for (platform, configured) in [(Platform::Apns, apns), (Platform::Fcm, fcm)] {
                assert_eq!(dispatcher.is_configured(platform), configured);
                assert_eq!(dispatcher.is_delivering(platform), configured);
            }
            assert_eq!(dispatcher.is_ready(), apns || fcm);
        }
    }

    #[tokio::test]
    async fn only_tokens_of_a_configured_provider_are_prepared() {
        let dispatcher = PushDispatcher::new(Some(mock_apns()), None);

        assert!(dispatcher.prepare(&apns(&[0xaa])).is_some());
        assert!(dispatcher.prepare(&fcm(b"fcm-1")).is_none());
    }

    #[tokio::test]
    async fn only_tokens_the_provider_can_have_issued_are_prepared() {
        let dispatcher = PushDispatcher::new(Some(mock_apns()), Some(mock_fcm()));
        let prepared = |token| Some(dispatcher.prepare(&token)?.token.to_string());

        // APNs tokens are any bytes, and are sent as hexadecimal digits.
        assert_eq!(prepared(apns(&[0xff, 0, 1])).as_deref(), Some("ff0001"));
        assert_eq!(prepared(fcm(b"fcm-1")).as_deref(), Some("fcm-1"));
        // Bytes that are not UTF-8, and text that no FCM token contains.
        assert_eq!(prepared(fcm(&[0xff, 0xfe, 0, 1])), None);
        assert_eq!(prepared(fcm(b"token with space")), None);
    }

    #[tokio::test]
    async fn each_push_reaches_the_device_it_is_for() {
        let apns_server = provider_server(Duration::ZERO).await;
        let fcm_server = provider_server(Duration::ZERO).await;
        let dispatcher =
            dispatcher_sending_to(&apns_server, &fcm_server, Metrics::disabled()).await;

        let tokens = [
            fcm(b"fcm-1"),
            apns(&[0xaa]),
            fcm(b"fcm-2"),
            apns(&[0xbb]),
            fcm(b"fcm-3"),
        ];
        assert_eq!(dispatcher.dispatch_tokens(&tokens).unwrap().admitted, 5);
        dispatcher.wait_for_completion().await;

        let mut devices = Vec::new();
        for request in apns_server.received_requests().await.unwrap() {
            devices.push(request.url.path().to_string());
        }
        for request in fcm_server.received_requests().await.unwrap() {
            let body: serde_json::Value = request.body_json().unwrap();
            devices.push(body["message"]["token"].as_str().unwrap().to_string());
        }
        devices.sort();
        assert_eq!(
            devices,
            ["/3/device/aa", "/3/device/bb", "fcm-1", "fcm-2", "fcm-3"]
        );
    }

    /// Whatever a provider answers, the push is counted by how it ended, and the
    /// log does not say who it was for.
    #[tokio::test]
    async fn answers_are_counted_and_logged_without_the_device_token() {
        let secret = "deadbeefdeadbeef";
        let server = MockServer::start().await;
        // Every token says with which status its push is answered. FCM could
        // repeat the token wherever it sends text.
        let answer = move |request: &wiremock::Request| {
            let body = String::from_utf8_lossy(&request.body);
            let text = format!("{}{body}", request.url.path()).to_lowercase();
            let token = &text[text.find(secret).unwrap() - 4..][..4 + secret.len()];
            let status = token[..4].parse::<u16>().unwrap();
            // Capital letters make it look like a code.
            let code = token.to_uppercase();
            let google = "type.googleapis.com/google";
            let error = serde_json::json!({
                "code": status,
                "status": if status == 400 { "INVALID_ARGUMENT" } else { &text },
                "message": text,
                "details": [
                    { "@type": "other", "errorCode": code, "reason": code },
                    { "@type": format!("{google}.firebase.fcm.v1.FcmError"), "errorCode": token },
                    { "@type": format!("{google}.rpc.ErrorInfo"), "reason": token },
                ],
            });
            ResponseTemplate::new(status).set_body_json(serde_json::json!({ "error": error }))
        };
        Mock::given(any()).respond_with(answer).mount(&server).await;
        let metrics = Metrics::new();
        let dispatcher = dispatcher_sending_to(&server, &server, metrics.clone()).await;
        let log = LogCapture::start(tracing::Level::TRACE);

        let mut tokens = Vec::new();
        let statuses = [200, 400, 403, 404, 408, 410, 429, 503];
        for status in statuses {
            let token = format!("{status:04}{secret}");
            tokens.push(apns(&hex::decode(&token).unwrap()));
            tokens.push(fcm(token.to_uppercase().as_bytes()));
        }
        dispatcher.dispatch_tokens(&tokens).unwrap();
        dispatcher.wait_for_completion().await;

        assert_eq!(
            server.received_requests().await.unwrap().len(),
            tokens.len()
        );
        let log = log.text();
        assert!(log.contains("Sending APNs notification"), "{log}");
        assert!(!log.to_lowercase().contains(secret), "{log}");

        for platform in ["apns", "fcm"] {
            let sent = "transponder_push_success_total";
            let sent = counter_value(&metrics, sent, &[("platform", platform)]);
            assert_eq!(sent, 1.0, "{platform}");
            // The server stops, so it does not try again after 408, 429 and 503.
            for (reason, count) in [
                ("invalid_token", 1.0),
                ("error", 3.0),
                ("throttled", 1.0),
                ("retries_exhausted", 2.0),
            ] {
                let labels = [("platform", platform), ("reason", reason)];
                let failed = counter_value(&metrics, "transponder_push_failed_total", &labels);
                assert_eq!(failed, count, "{platform} {reason}");
            }
            for status in statuses {
                let labels = [("platform", platform), ("status", &status.to_string())];
                let name = "transponder_push_response_status_total";
                assert_eq!(counter_value(&metrics, name, &labels), 1.0, "{labels:?}");
            }
        }
    }

    #[tokio::test]
    async fn a_full_queue_rejects_only_the_pushes_of_its_provider() {
        let dispatcher = PushDispatcher::new(Some(mock_apns()), Some(mock_fcm()));
        let _full = dispatcher.fill_queue_for_test(Platform::Fcm);

        let admission = dispatcher.dispatch_tokens(&[fcm(b"1"), apns(&[1]), fcm(b"2")]);
        assert_eq!(
            admission.unwrap(),
            DispatchAdmission {
                admitted: 1,
                rejected: vec![Platform::Fcm],
            }
        );
        assert!(
            dispatcher.dispatch_tokens(&[fcm(b"1")]).is_err(),
            "a batch no lane can admit is an error"
        );
        let nothing = dispatcher.dispatch_tokens(&[]).unwrap();
        assert_eq!(nothing, DispatchAdmission::default());
    }

    #[tokio::test]
    async fn a_provider_that_does_not_answer_holds_up_only_its_own_pushes() {
        let apns_server = provider_server(Duration::ZERO).await;
        let fcm_server = provider_server(Duration::from_secs(60)).await;
        let metrics = Metrics::new();
        let dispatcher = dispatcher_sending_to(&apns_server, &fcm_server, metrics.clone()).await;
        let fcm_is_stuck = || {
            dispatcher.publish_gauges();
            let name = "transponder_push_semaphore_available";
            gauge_value(&metrics, name, &[("platform", "fcm")]) == 0.0
        };

        let apns_delivers = async {
            // Every request that FCM may have in progress waits for an answer.
            let stuck = [b"fcm-1"; lane::MAX_CONCURRENT_PUSHES].map(|token| fcm(token));
            dispatcher.dispatch_tokens(&stuck).unwrap();
            while !fcm_is_stuck() {
                sleep(Duration::from_millis(5)).await;
            }
            dispatcher.dispatch_tokens(&[apns(&[0xaa])]).unwrap();
            while apns_server.received_requests().await.unwrap().is_empty() {
                sleep(Duration::from_millis(5)).await;
            }
        };
        let limit = Duration::from_secs(20);
        timeout(limit, apns_delivers).await.expect("no push came");
        assert!(fcm_is_stuck());
    }

    #[tokio::test]
    async fn a_failing_provider_does_not_affect_the_other() {
        let dispatcher = PushDispatcher::new(Some(mock_apns()), Some(mock_fcm()));

        dispatcher.fail_provider_for_test(Platform::Apns);

        assert!(!dispatcher.is_delivering(Platform::Apns));
        assert!(dispatcher.is_delivering(Platform::Fcm));
    }
}
