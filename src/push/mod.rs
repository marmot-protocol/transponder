//! Push notification clients and dispatching.

pub mod apns;
pub mod auth;
pub mod dispatcher;
pub mod fcm;
pub mod retry;

pub use apns::ApnsClient;
pub use dispatcher::PushDispatcher;
pub use fcm::FcmClient;

use std::future::Future;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::de::DeserializeOwned;
use tokio::time::Instant;
use zeroize::Zeroizing;

use crate::crypto::Platform;
use retry::SendAttemptResult;

/// Longest wait for a provider connection to open: DNS, TCP and TLS.
///
/// The time is divided between the provider's addresses, so a dead one does not
/// use it all up. Nothing has been sent yet when it runs out, so the push gets
/// another try.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Longest wait for a provider request, including the connection.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// Maximum number of bytes read from a provider error response before JSON
/// parsing.
///
/// Legitimate APNs/FCM error payloads are tiny (a `reason`/`status` plus a
/// short message). The response body is provider/network-controlled and the
/// HTTP client imposes no size cap, so a hostile or buggy endpoint could stream
/// an arbitrarily large body on an error status. Reading only a bounded prefix
/// keeps a single failing request from buffering an unbounded body into memory.
const MAX_ERROR_BODY_BYTES: usize = 8 * 1024;

/// Clock-skew allowance (seconds) subtracted from `iat` when minting provider
/// auth JWTs.
///
/// A host clock running slightly ahead of the provider's clock makes an `iat`
/// stamped at the exact local second look like it is in the future, which APNs
/// rejects as `403 InvalidProviderToken` (and caches the bad token) and Google
/// OAuth rejects as an assertion issued in the future. Backdating `iat` by this
/// small standard leeway absorbs that skew without meaningfully shortening the
/// usable token lifetime.
const AUTH_JWT_CLOCK_SKEW_LEEWAY_SECS: u64 = 30;

/// A service that delivers pushes to the devices of one platform.
///
/// This is all the dispatcher knows about a service. Queues, limits, further
/// tries, metrics and shutdown are the same for each of them (see
/// [`dispatcher`]).
pub(crate) trait Provider: Send + Sync + 'static {
    /// The platform whose devices the service reaches.
    const PLATFORM: Platform;

    /// Write a device token as the service expects it.
    ///
    /// Returns `None` if the service cannot have issued the token.
    fn encode_token(device_token: &[u8]) -> Option<Zeroizing<String>>;

    /// Try once to send a push to a device.
    ///
    /// `device_token` comes from [`Self::encode_token`]. A service that cannot
    /// reach the device may keep trying until `expires_at`.
    fn send(
        &self,
        device_token: &str,
        expires_at: Instant,
    ) -> impl Future<Output = SendAttemptResult> + Send;
}

#[derive(Debug)]
pub(crate) enum BoundedJsonBodyError {
    TooLarge,
    Read(reqwest::Error),
    Parse,
}

/// Start building a provider's HTTP client with the timeouts both share.
fn http_client_builder() -> reqwest::ClientBuilder {
    reqwest::Client::builder()
        .connect_timeout(CONNECT_TIMEOUT)
        .timeout(REQUEST_TIMEOUT)
}

/// Read at most `max_bytes` of a response body and deserialize the bounded
/// prefix as JSON.
///
/// If the server declares a body larger than the cap, the helper returns before
/// reading it. Otherwise the body is streamed chunk by chunk and reading stops
/// as soon as the cap is reached, so the full body is never buffered. Returns
/// Returns an explicit error for body-read IO, over-cap, and parse failures so
/// callers can distinguish transient transport failure from permanent malformed
/// provider payloads.
///
/// The intermediate buffer is zeroized on drop because some callers parse
/// credential-bearing bodies through it (the FCM OAuth token success body).
async fn parse_bounded_json_body<T: DeserializeOwned>(
    mut response: reqwest::Response,
    max_bytes: usize,
) -> Result<T, BoundedJsonBodyError> {
    if response
        .content_length()
        .is_some_and(|len| len > max_bytes as u64)
    {
        return Err(BoundedJsonBodyError::TooLarge);
    }

    let mut body = zeroize::Zeroizing::new(Vec::new());

    loop {
        match response.chunk().await {
            Ok(Some(chunk)) => {
                if body.len() + chunk.len() > max_bytes {
                    // The body is larger than any legitimate payload for this
                    // call site; stop reading and fall back to the default.
                    return Err(BoundedJsonBodyError::TooLarge);
                }
                body.extend_from_slice(&chunk);
            }
            Ok(None) => break,
            Err(error) => return Err(BoundedJsonBodyError::Read(error)),
        }
    }

    serde_json::from_slice(&body).map_err(|_| BoundedJsonBodyError::Parse)
}

/// Read at most [`MAX_ERROR_BODY_BYTES`] of a provider error response and
/// deserialize the bounded prefix as JSON. See [`parse_bounded_json_body`].
async fn parse_bounded_error_body<T: DeserializeOwned>(response: reqwest::Response) -> Option<T> {
    parse_bounded_json_body(response, MAX_ERROR_BODY_BYTES)
        .await
        .ok()
}

/// Unix time in whole seconds. A clock from before 1970 counts as 1970; no TLS
/// connection opens with it anyway.
#[must_use]
fn unix_seconds(time: SystemTime) -> u64 {
    let since_1970 = time.duration_since(UNIX_EPOCH);
    since_1970.unwrap_or_default().as_secs()
}

/// Compute the `iat`/`exp` claims for a provider auth JWT from the current Unix
/// time `now_secs`.
///
/// `iat` is backdated by [`AUTH_JWT_CLOCK_SKEW_LEEWAY_SECS`] to tolerate a fast
/// host clock, and `exp` is derived from the backdated `iat` plus
/// `max_lifetime_secs` so the token stays within the provider's maximum lifetime
/// (APNs and Google both cap it at 3600 seconds). `iat` saturates at 0 to stay
/// robust for clocks reporting a time within the leeway of the Unix epoch.
#[must_use]
fn auth_jwt_iat_exp(now_secs: u64, max_lifetime_secs: u64) -> (u64, u64) {
    let iat = now_secs.saturating_sub(AUTH_JWT_CLOCK_SKEW_LEEWAY_SECS);
    (iat, iat + max_lifetime_secs)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::metrics::Metrics;
    use crate::test_support::{mock_apns, mock_fcm};
    use serde::Deserialize;
    use tokio::net::TcpListener;
    use tokio::time::timeout;
    use wiremock::matchers::{any, method};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    #[derive(Debug, Deserialize, PartialEq, Eq)]
    struct TestError {
        reason: String,
    }

    async fn parse_body(body: String) -> Option<TestError> {
        let mock_server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(400).set_body_string(body))
            .expect(1)
            .mount(&mock_server)
            .await;

        let response = reqwest::Client::new()
            .get(mock_server.uri())
            .send()
            .await
            .unwrap();

        parse_bounded_error_body::<TestError>(response).await
    }

    #[tokio::test]
    async fn test_parses_small_error_body() {
        let parsed = parse_body(r#"{"reason":"BadDeviceToken"}"#.to_string()).await;
        assert_eq!(
            parsed,
            Some(TestError {
                reason: "BadDeviceToken".to_string()
            })
        );
    }

    #[tokio::test]
    async fn test_returns_none_for_non_json_body() {
        let parsed = parse_body("not json at all".to_string()).await;
        assert_eq!(parsed, None);
    }

    #[tokio::test]
    async fn test_returns_none_for_empty_body() {
        let parsed = parse_body(String::new()).await;
        assert_eq!(parsed, None);
    }

    #[tokio::test]
    async fn test_oversized_body_falls_back_without_parsing_whole_body() {
        // A hostile/buggy endpoint returns a valid-JSON error whose `reason`
        // value alone is far larger than any legitimate payload. The helper
        // must refuse to buffer/parse the whole body and fall back to `None`
        // rather than materializing the multi-megabyte string.
        let padding = "A".repeat(4 * 1024 * 1024);
        let huge_body = format!(r#"{{"reason":"{padding}"}}"#);
        assert!(huge_body.len() > MAX_ERROR_BODY_BYTES);

        let parsed = parse_body(huge_body).await;
        assert_eq!(parsed, None);
    }

    #[tokio::test]
    async fn test_body_at_limit_is_still_parsed() {
        // A body up to the cap is read and parsed normally.
        let reason_len = MAX_ERROR_BODY_BYTES - r#"{"reason":""}"#.len();
        let reason = "A".repeat(reason_len);
        let body = format!(r#"{{"reason":"{reason}"}}"#);
        assert_eq!(body.len(), MAX_ERROR_BODY_BYTES);

        let parsed = parse_body(body).await;
        assert_eq!(parsed, Some(TestError { reason }));
    }

    #[tokio::test]
    async fn the_provider_learns_when_a_push_expires() {
        let server = MockServer::start().await;
        let accept = Mock::given(any()).respond_with(ResponseTemplate::new(200));
        accept.mount(&server).await;
        let expiry = SystemTime::now() + Duration::from_secs(3600);
        let mut apns = mock_apns();
        apns.test_base_url = Some(server.uri());
        apns.seed_token("token", expiry).await;
        let mut fcm = mock_fcm();
        fcm.test_fcm_api_base_url = Some(server.uri());
        fcm.seed_token("token", expiry).await;

        let expires_at = Instant::now() + Duration::from_secs(600);
        apns.send("aabbcc", expires_at).await;
        fcm.send("aabbcc", expires_at).await;

        // APNs wants a point in time, and FCM the time that is left.
        let requests = server.received_requests().await.unwrap();
        let apns = requests[0].headers["apns-expiration"].to_str().unwrap();
        let apns = apns.parse::<u64>().unwrap() - unix_seconds(SystemTime::now());
        let fcm: serde_json::Value = requests[1].body_json().unwrap();
        let fcm = fcm["message"]["android"]["ttl"].as_str().unwrap();
        let fcm = fcm.strip_suffix('s').unwrap().parse().unwrap();
        for seconds_left in [apns, fcm] {
            assert!((540..=600).contains(&seconds_left), "{seconds_left}");
        }
    }

    #[tokio::test]
    async fn a_provider_that_does_not_answer_is_given_up() {
        let provider = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = provider.local_addr().unwrap();
        let metrics = Metrics::new();
        let expiry = SystemTime::now() + Duration::from_secs(3600);
        let config = serde_json::from_str("{}").unwrap();
        let mut apns = ApnsClient::with_metrics(config, metrics.clone())
            .await
            .unwrap();
        apns.seed_token("token", expiry).await;
        let config = serde_json::from_str(r#"{"project_id": "project"}"#).unwrap();
        let mut fcm = FcmClient::with_metrics(config, metrics.clone())
            .await
            .unwrap();
        fcm.seed_token("token", expiry).await;

        // The request gets no answer, and then the TLS connection never opens.
        for (scheme, was_sent) in [("http", true), ("https", false)] {
            apns.test_base_url = Some(format!("{scheme}://{address}"));
            fcm.test_fcm_api_base_url = Some(format!("{scheme}://{address}"));
            let pushes = async {
                let expires_at = Instant::now();
                tokio::join!(
                    apns.send("aabbcc", expires_at),
                    fcm.send("aabbcc", expires_at)
                )
            };
            // With a paused clock, the timeouts pass at once. It must not stop
            // before both have sent something, or connecting could time out.
            let pause = async {
                let (first, _) = provider.accept().await.unwrap();
                let (second, _) = provider.accept().await.unwrap();
                first.readable().await.unwrap();
                second.readable().await.unwrap();
                tokio::time::pause();
                (first, second)
            };
            let both = async { tokio::join!(pushes, pause) };
            let ((apns, fcm), _connections) = timeout(Duration::from_secs(60), both)
                .await
                .expect("both give up");
            tokio::time::resume();

            for result in [apns, fcm] {
                // Only what was not sent can be sent again without a doubt.
                let error = match result {
                    SendAttemptResult::Permanent(error) if was_sent => error.to_string(),
                    SendAttemptResult::Retriable(failure) if !was_sent => failure.error,
                    result => panic!("{scheme}: {result:?}"),
                };
                assert!(error.contains("timed out"), "{error}");
                // The URL of an APNs request contains the device token (#172).
                assert!(!error.contains("aabbcc"), "{error}");
            }
        }
    }

    #[test]
    fn auth_jwt_iat_is_backdated_by_the_clock_skew_leeway() {
        let now = 1_700_000_000;
        let (iat, _exp) = auth_jwt_iat_exp(now, 3600);
        assert_eq!(iat, now - AUTH_JWT_CLOCK_SKEW_LEEWAY_SECS);
    }

    #[test]
    fn auth_jwt_exp_is_max_lifetime_after_the_backdated_iat() {
        let now = 1_700_000_000;
        let (iat, exp) = auth_jwt_iat_exp(now, 3600);
        // exp must stay within the provider max lifetime measured from iat,
        // not from now, so the whole window fits under the 3600s cap.
        assert_eq!(exp - iat, 3600);
        assert_eq!(exp, now - AUTH_JWT_CLOCK_SKEW_LEEWAY_SECS + 3600);
    }

    #[test]
    fn auth_jwt_iat_saturates_at_epoch() {
        // A clock reporting a time within the leeway of the Unix epoch must not
        // underflow; iat saturates at 0.
        let (iat, exp) = auth_jwt_iat_exp(5, 3600);
        assert_eq!(iat, 0);
        assert_eq!(exp, 3600);
    }
}
