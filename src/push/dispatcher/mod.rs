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
use tracing::{debug, info, trace};
use zeroize::Zeroizing;

use crate::config::{ApnsConfig, FcmConfig};
use crate::crypto::{Platform, TokenPayload};
use crate::error::Result;
use crate::metrics::Metrics;
use crate::push::{ApnsClient, FcmClient};

mod health;
mod invalid_tokens;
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
    /// Create a dispatcher for the providers that are enabled.
    ///
    /// # Errors
    ///
    /// Returns an error if the settings of one of them cannot work, such as a
    /// key file that holds no key.
    pub async fn from_config(apns: &ApnsConfig, fcm: &FcmConfig, metrics: Metrics) -> Result<Self> {
        let apns_client = if apns.enabled {
            let client = ApnsClient::new(apns.clone(), metrics.clone()).await?;
            info!(
                environment = %apns.environment,
                payload_mode = %apns.payload_mode,
                "APNs push service configured"
            );
            Some(client)
        } else {
            info!("APNs push service disabled");
            None
        };
        let fcm_client = if fcm.enabled {
            let client = FcmClient::new(fcm, metrics.clone()).await?;
            info!("FCM push service configured");
            Some(client)
        } else {
            info!("FCM push service disabled");
            None
        };
        Ok(Self::with_metrics(apns_client, fcm_client, metrics))
    }

    /// Create a dispatcher that sends with these clients.
    pub(crate) fn with_metrics(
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
    /// That is so if its provider is not configured, cannot have issued the
    /// token, or recently rejected the token as invalid. Call this before the
    /// token counts against a rate limit (#177). Otherwise senders could fill
    /// the limiters with made-up tokens as fast as the server decrypts them,
    /// since no provider is asked about them.
    #[must_use]
    pub fn prepare(&self, payload: &TokenPayload) -> Option<Push> {
        let platform = payload.platform;
        let token = match self.lane(platform) {
            Some(lane) => lane
                .encode_token(&payload.device_token)
                .ok_or("invalid_encoding")
                .and_then(|token| {
                    if lane.is_recently_invalid(&token) {
                        Err("invalid_token")
                    } else {
                        Ok(token)
                    }
                }),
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
    /// other provider's notifications in the same batch.
    ///
    /// # Panics
    ///
    /// Panics outside of a Tokio runtime, on which the pushes run.
    #[must_use]
    pub fn dispatch(&self, mut pushes: Vec<Push>) -> DispatchAdmission {
        let mut admission = DispatchAdmission::default();
        for lane in &self.lanes {
            let share: Vec<_> = pushes
                .extract_if(.., |push| push.platform == lane.platform())
                .map(|push| push.token)
                .collect();
            if share.is_empty() {
                continue;
            }
            let requested = share.len();
            if lane.queue(share) {
                admission.admitted += requested;
            } else {
                admission.rejected.push(lane.platform());
            }
        }
        admission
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
    /// Create a dispatcher whose metrics are not read.
    pub(crate) fn new(apns_client: Option<ApnsClient>, fcm_client: Option<FcmClient>) -> Self {
        Self::with_metrics(apns_client, fcm_client, Metrics::new())
    }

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
    use std::time::Duration;

    use tempfile::NamedTempFile;
    use tokio::time::{sleep, timeout};
    use wiremock::matchers::any;
    use wiremock::{Mock, MockServer, ResponseTemplate};

    use super::*;
    use crate::test_metrics::{counter_value, gauge_value};
    use crate::test_support::{
        APNS_KEY, LogCapture, apns_config, devices_asked_for, dispatcher_sending_to, file_with,
        mock_apns, mock_fcm, provider_server, service_account_file,
    };

    impl PushDispatcher {
        /// Hand over decrypted tokens as the event processor does.
        fn dispatch_tokens(&self, tokens: &[TokenPayload]) -> DispatchAdmission {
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

    #[tokio::test]
    async fn only_enabled_providers_are_configured() {
        let apns_key = file_with(APNS_KEY);
        let fcm_account = service_account_file("");
        // A provider that is not enabled needs no file.
        let path_if = |enabled: bool, file: &NamedTempFile| {
            let path = enabled.then(|| file.path().to_string_lossy().to_string());
            path.unwrap_or_default()
        };
        for (apns, fcm) in [(false, false), (true, false), (false, true), (true, true)] {
            let mut apns_config = apns_config();
            apns_config.enabled = apns;
            apns_config.private_key_path = path_if(apns, &apns_key);
            let fcm_config = FcmConfig {
                enabled: fcm,
                service_account_path: path_if(fcm, &fcm_account),
                project_id: String::new(),
            };
            let dispatcher = PushDispatcher::from_config(&apns_config, &fcm_config, Metrics::new())
                .await
                .unwrap();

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
        let dispatcher = dispatcher_sending_to(&apns_server, &fcm_server, Metrics::new()).await;

        let tokens = [
            fcm(b"fcm-1"),
            apns(&[0xaa]),
            fcm(b"fcm-2"),
            apns(&[0xbb]),
            fcm(b"fcm-3"),
        ];
        assert_eq!(dispatcher.dispatch_tokens(&tokens).admitted, 5);
        dispatcher.wait_for_completion().await;

        let devices = devices_asked_for(&apns_server).await;
        assert_eq!(devices, ["/3/device/aa", "/3/device/bb"]);
        let devices = devices_asked_for(&fcm_server).await;
        assert_eq!(devices, ["fcm-1", "fcm-2", "fcm-3"]);
    }

    /// Whatever a provider answers, the push is counted by how it ended, and the
    /// log does not say who it was for.
    #[tokio::test]
    async fn answers_are_counted_and_logged_without_the_device_token() {
        let secret = "deadbeefdeadbeef";
        let server = MockServer::builder().start().await;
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
        dispatcher.dispatch_tokens(&tokens);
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
                ("shutdown", 3.0),
                ("throttled", 0.0),
                ("retries_exhausted", 0.0),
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
            admission,
            DispatchAdmission {
                admitted: 1,
                rejected: vec![Platform::Fcm],
            }
        );
    }

    #[tokio::test]
    async fn a_closed_queue_rejects_every_push() {
        let dispatcher = PushDispatcher::new(Some(mock_apns()), Some(mock_fcm()));
        dispatcher.wait_for_completion().await;

        let admission = dispatcher.dispatch_tokens(&[apns(&[1])]);

        let rejected = vec![Platform::Apns];
        assert_eq!(
            admission,
            DispatchAdmission {
                admitted: 0,
                rejected
            }
        );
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
            dispatcher.dispatch_tokens(&stuck);
            while !fcm_is_stuck() {
                sleep(Duration::from_millis(5)).await;
            }
            dispatcher.dispatch_tokens(&[apns(&[0xaa])]);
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

    #[tokio::test]
    async fn provider_rejected_token_is_suppressed_at_prepare_until_ttl_expires() {
        let apns_server = MockServer::builder().start().await;
        Mock::given(any())
            .respond_with(
                ResponseTemplate::new(410)
                    .set_body_json(serde_json::json!({ "reason": "Unregistered" })),
            )
            .mount(&apns_server)
            .await;
        let fcm_server = provider_server(Duration::ZERO).await;
        let metrics = Metrics::new();
        let dispatcher = dispatcher_sending_to(&apns_server, &fcm_server, metrics.clone()).await;
        let invalid_failed = || {
            counter_value(
                &metrics,
                "transponder_push_failed_total",
                &[("platform", "apns"), ("reason", "invalid_token")],
            )
        };

        let token = || apns(&[0xde, 0xad, 0xbe, 0xef]);
        assert_eq!(dispatcher.dispatch_tokens(&[token()]).admitted, 1);
        timeout(Duration::from_secs(5), async {
            while !dispatcher.tasks.is_empty() {
                sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("initial push task did not finish");
        assert_eq!(apns_server.received_requests().await.unwrap().len(), 1);
        assert_eq!(invalid_failed(), 1.0);

        // Immediately after rejection, prepare suppresses the token without
        // sending another request to APNs.
        assert!(dispatcher.prepare(&token()).is_none());
        assert_eq!(invalid_failed(), 2.0);
        assert_eq!(apns_server.received_requests().await.unwrap().len(), 1);

        // Advance virtual time close to the 5-minute TTL boundary: still suppressed
        // (leave a 10s margin for the 5s-bounded real-clock HTTP round-trip before pausing).
        tokio::time::pause();
        tokio::time::advance(invalid_tokens::INVALID_TOKEN_TTL - Duration::from_secs(10)).await;
        assert!(dispatcher.prepare(&token()).is_none());
        assert_eq!(invalid_failed(), 3.0);

        // Crossing the 5-minute TTL expires the entry; prepare accepts it again
        // and the provider receives a new HTTP request.
        tokio::time::advance(Duration::from_secs(10)).await;
        tokio::time::resume();
        let push = dispatcher
            .prepare(&token())
            .expect("token must be accepted again once the 5-minute TTL expires");
        assert_eq!(dispatcher.dispatch(vec![push]).admitted, 1);
        dispatcher.wait_for_completion().await;

        assert_eq!(apns_server.received_requests().await.unwrap().len(), 2);
        assert_eq!(invalid_failed(), 4.0);
    }

    #[tokio::test]
    async fn apns_rejection_does_not_suppress_identical_fcm_token() {
        let apns_server = MockServer::builder().start().await;
        Mock::given(any())
            .respond_with(
                ResponseTemplate::new(410)
                    .set_body_json(serde_json::json!({ "reason": "Unregistered" })),
            )
            .mount(&apns_server)
            .await;
        let fcm_server = provider_server(Duration::ZERO).await;
        let dispatcher = dispatcher_sending_to(&apns_server, &fcm_server, Metrics::new()).await;

        // APNs encodes `[0xaa, 0xbb]` as `"aabb"`, matching the FCM UTF-8 token `b"aabb"`.
        let apns_token = || apns(&[0xaa, 0xbb]);
        let fcm_token = fcm(b"aabb");
        assert_eq!(dispatcher.dispatch_tokens(&[apns_token()]).admitted, 1);
        timeout(Duration::from_secs(5), async {
            while !dispatcher.tasks.is_empty() {
                sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("APNs push task did not finish");

        assert!(dispatcher.prepare(&apns_token()).is_none());
        let fcm_push = dispatcher
            .prepare(&fcm_token)
            .expect("APNs rejection must not suppress the identical token string on FCM");
        assert_eq!(dispatcher.dispatch(vec![fcm_push]).admitted, 1);
        dispatcher.wait_for_completion().await;

        assert_eq!(devices_asked_for(&apns_server).await, ["/3/device/aabb"]);
        assert_eq!(devices_asked_for(&fcm_server).await, ["aabb"]);
    }
}
