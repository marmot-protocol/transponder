//! Apple Push Notification Service (APNs) client.
//!
//! Uses token-based (JWT) authentication with a .p8 key file.

use std::sync::Once;
use std::time::{Duration, SystemTime};

use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
use reqwest::Client;
use serde::{Deserialize, Serialize};
use tokio::time::Instant;
use tracing::{debug, trace, warn};
use zeroize::Zeroizing;

use crate::config::ApnsConfig;
use crate::crypto::Platform;
use crate::error::{Error, Result};
use crate::metrics::Metrics;
use crate::push::Provider;
use crate::push::auth::{AuthTokenGenerator, MintedToken, TokenAcquisitionError, TokenCache};
use crate::push::retry::{SendAttemptResult, TemporaryFailure};

/// APNs JWT token lifetime (50 minutes, less than the 1 hour max).
const TOKEN_LIFETIME: Duration = Duration::from_secs(50 * 60);

/// APNs JWT expiration time (1 hour, Apple's maximum).
const TOKEN_EXPIRATION_SECS: u64 = 3600;

/// Youngest JWT that may be replaced when APNs rejects it.
///
/// Apple: "Update the authentication token no more than once every 20 minutes."
/// A younger one is not stale: the key, key ID or team ID is wrong, and APNs
/// would reject a new JWT too.
const MIN_REPLACEABLE_JWT_AGE: Duration = Duration::from_secs(20 * 60);

/// JWT claims for APNs authentication.
#[derive(Debug, Serialize)]
struct ApnsClaims {
    /// Issuer (Team ID).
    iss: String,
    /// Issued at timestamp.
    iat: u64,
    /// Expiration timestamp.
    exp: u64,
}

/// APNs error response.
#[derive(Debug, Deserialize)]
struct ApnsErrorResponse {
    reason: String,
}

/// Whether an APNs `403` `reason` indicates the provider *token* (JWT) is the
/// problem, as opposed to a configuration/environment fault that also returns
/// `403`.
///
/// APNs returns `403` for several unrelated conditions: `ExpiredProviderToken`
/// and `InvalidProviderToken` mean the JWT is stale/wrong and re-minting can
/// recover, but `BadCertificateEnvironment`, `Forbidden`, `TopicDisallowed`,
/// etc. are static misconfigurations. Evicting (and re-signing) the JWT on
/// every non-JWT 403 turns a static misconfiguration into a per-notification
/// ES256 re-sign stampede, so only the JWT reasons trigger eviction and a
/// fresh-token retry (issues #145, #85).
#[must_use]
fn is_apns_jwt_reason(reason: &str) -> bool {
    matches!(reason, "ExpiredProviderToken" | "InvalidProviderToken")
}

/// APNs credential generator: local ES256 signing of a short-lived JWT.
pub(crate) struct ApnsTokenGenerator {
    encoding_key: EncodingKey,
    team_id: String,
    key_id: String,
    metrics: Metrics,
}

impl AuthTokenGenerator for ApnsTokenGenerator {
    async fn mint(&self) -> std::result::Result<MintedToken, TokenAcquisitionError> {
        let now = crate::push::unix_seconds(SystemTime::now());

        // Backdate `iat` by the clock-skew leeway so a fast host clock does not
        // yield an `iat` in APNs's future (403 InvalidProviderToken); `exp`
        // stays within Apple's 1-hour max measured from the backdated `iat`.
        let (iat, exp) = crate::push::auth_jwt_iat_exp(now, TOKEN_EXPIRATION_SECS);

        let claims = ApnsClaims {
            iss: self.team_id.clone(),
            iat,
            exp,
        };

        let mut header = Header::new(Algorithm::ES256);
        header.kid = Some(self.key_id.clone());

        let token = Zeroizing::new(
            encode(&header, &claims, &self.encoding_key)
                .map_err(|e| TokenAcquisitionError::permanent(Error::from(e)))?,
        );

        self.metrics.record_auth_token_refresh("apns_jwt");

        trace!("Generated new APNs JWT token");
        Ok(MintedToken {
            token,
            expires_at: SystemTime::now() + TOKEN_LIFETIME,
        })
    }
}

/// APNs client for sending push notifications.
pub struct ApnsClient {
    http_client: Client,
    /// Where APNs is, which tests change.
    pub(crate) base_url: String,
    config: ApnsConfig,
    /// The same for every push (see [`ApnsConfig::payload`]).
    payload: serde_json::Value,
    pub(crate) token_cache: TokenCache<ApnsTokenGenerator>,
    pub(crate) metrics: Metrics,
    /// For a warning that senders can cause with a device token of another app.
    /// It is logged once, or they would decide how much is logged.
    other_app_warning: Once,
}

impl ApnsClient {
    /// Create a client that signs in with the key file that `config` names.
    ///
    /// # Errors
    ///
    /// Returns an error if the file cannot be read or holds no key that can
    /// sign. It names the setting and not its value, because someone may have
    /// put the key itself there.
    pub async fn new(config: ApnsConfig, metrics: Metrics) -> Result<Self> {
        let pem = tokio::fs::read(&config.private_key_path).await;
        // `jsonwebtoken::EncodingKey` owns parsed key material internally and
        // exposes no zeroize hook; the avoidable local PEM buffer is wiped on
        // drop.
        let pem = Zeroizing::new(pem.map_err(|e| {
            Error::Apns(format!(
                "Failed to read the file in apns.private_key_path: {e}"
            ))
        })?);
        let encoding_key = EncodingKey::from_ec_pem(&pem)
            // A key for another curve can be read as well.
            .and_then(|key| encode(&Header::new(Algorithm::ES256), &(), &key).map(|_| key))
            .map_err(|e| {
                Error::Apns(format!(
                    "Failed to sign with the key in apns.private_key_path: {e}"
                ))
            })?;
        Self::with_key(config, encoding_key, metrics)
    }

    /// Create a client that signs in with `encoding_key`.
    pub(crate) fn with_key(
        config: ApnsConfig,
        encoding_key: EncodingKey,
        metrics: Metrics,
    ) -> Result<Self> {
        let token_cache = TokenCache::new(ApnsTokenGenerator {
            encoding_key,
            team_id: config.team_id.clone(),
            key_id: config.key_id.clone(),
            metrics: metrics.clone(),
        });

        Ok(Self {
            http_client: crate::push::http_client_builder()
                .http2_prior_knowledge()
                .build()?,
            base_url: config.base_url().to_string(),
            payload: config.payload(),
            config,
            token_cache,
            metrics,
            other_app_warning: Once::new(),
        })
    }

    /// Build the request for a push.
    ///
    /// reqwest owns the serialized header/body buffers, so the `bearer` token
    /// and JSON payload are materialized into non-zeroized memory it controls.
    /// This is the accepted defense-in-depth posture for issue #126: the
    /// upstream `Zeroizing` wrapping bounds the token's own copies, but the
    /// serialized HTTP request cannot be zeroized without reimplementing the
    /// client.
    fn build_request(
        &self,
        url: &str,
        auth_token: &str,
        expires_at: SystemTime,
    ) -> reqwest::RequestBuilder {
        let authorization = Zeroizing::new(format!("bearer {auth_token}"));
        let mut request = self
            .http_client
            .post(url)
            .header("apns-push-type", self.config.payload_mode.push_type())
            .header("apns-priority", self.config.payload_mode.priority())
            .header("apns-topic", &self.config.bundle_id)
            .header("apns-expiration", crate::push::unix_seconds(expires_at))
            .header("authorization", authorization.as_str());
        if !self.config.collapse_id.is_empty() {
            request = request.header("apns-collapse-id", &self.config.collapse_id);
        }
        request.json(&self.payload)
    }

    async fn handle_response(
        &self,
        response: reqwest::Response,
        auth_token: &str,
    ) -> SendAttemptResult {
        let status = response.status();

        self.metrics
            .record_push_response_status("apns", status.as_u16());

        if let Some(failure) = TemporaryFailure::from_response(&response) {
            return SendAttemptResult::Retriable(failure);
        }
        match status.as_u16() {
            200 => {
                debug!(
                    payload_mode = %self.config.payload_mode,
                    status = status.as_u16(),
                    "APNs notification accepted"
                );
                SendAttemptResult::Sent
            }
            400 => {
                let error = crate::push::parse_bounded_error_body::<ApnsErrorResponse>(response)
                    .await
                    .unwrap_or(ApnsErrorResponse {
                        reason: "Unknown".to_string(),
                    });
                match error.reason.as_str() {
                    // A sender picks the device token, so an error about it says
                    // nothing about this server and must not count against
                    // readiness.
                    reason @ ("BadDeviceToken" | "Unregistered") => {
                        debug!(
                            payload_mode = %self.config.payload_mode,
                            reason,
                            "APNs bad device token"
                        );
                        SendAttemptResult::InvalidToken
                    }
                    "DeviceTokenNotForTopic" => {
                        self.other_app_warning.call_once(|| {
                            warn!(
                                topic = %self.config.bundle_id,
                                "APNs rejected a device token of another app (logged once). If most pushes fail with invalid_token, check apns.bundle_id"
                            );
                        });
                        SendAttemptResult::InvalidToken
                    }
                    reason => {
                        // Configuration/request error (e.g. BadTopic, MissingTopic,
                        // BadPriority): surface as a permanent error instead of
                        // silently dropping the notification.
                        SendAttemptResult::Permanent(Error::Apns(format!("Bad request: {reason}")))
                    }
                }
            }
            403 => {
                // Parse the reason BEFORE deciding whether to evict. Only a
                // genuine provider-token reason (ExpiredProviderToken /
                // InvalidProviderToken) means the JWT is the problem; every
                // other 403 (BadCertificateEnvironment, Forbidden, ...) is a
                // static misconfiguration, and evicting the freshly-minted JWT
                // on those would cause a per-notification re-sign stampede
                // (issue #145).
                let error = crate::push::parse_bounded_error_body::<ApnsErrorResponse>(response)
                    .await
                    .unwrap_or(ApnsErrorResponse {
                        reason: "Unknown".to_string(),
                    });
                let apns_error = Error::Apns(format!("Authentication error: {}", error.reason));
                if is_apns_jwt_reason(&error.reason)
                    && self
                        .token_cache
                        .invalidate_if_matches(auth_token, MIN_REPLACEABLE_JWT_AGE)
                        .await
                {
                    // The JWT may be stale: ask for one more try with a freshly
                    // minted one (issue #85).
                    SendAttemptResult::AuthRejected(apns_error)
                } else {
                    // Another JWT cannot help: surface as a permanent error so a
                    // config fault is not mistaken for a recoverable rejection.
                    SendAttemptResult::Permanent(apns_error)
                }
            }
            410 => {
                // Token is no longer valid (device unregistered)
                debug!(
                    payload_mode = %self.config.payload_mode,
                    "APNs token no longer valid"
                );
                SendAttemptResult::InvalidToken
            }
            _ => {
                // Unknown statuses are provider/protocol errors, not evidence
                // that the device token is dead. Keep them out of the
                // invalid-token path so operators do not prune live tokens.
                SendAttemptResult::Permanent(Error::Apns(format!(
                    "Unexpected APNs response status: {status}"
                )))
            }
        }
    }
}

impl Provider for ApnsClient {
    const PLATFORM: Platform = Platform::Apns;

    /// APNs tokens are bytes that are sent as hexadecimal digits, and Apple
    /// does not say how many there are, so any bytes could be one.
    fn encode_token(device_token: &[u8]) -> Option<Zeroizing<String>> {
        Some(Zeroizing::new(hex::encode(device_token)))
    }

    /// Send the configured content-free push notification.
    async fn send(&self, device_token: &str, expires_at: Instant) -> SendAttemptResult {
        // The device-token URL is a zeroizing buffer (issue #126); reqwest still
        // materializes the serialized body/headers into non-zeroized buffers it
        // owns, which is the accepted #126 posture (see build_request).
        let url = Zeroizing::new(format!("{}/3/device/{device_token}", self.base_url));

        debug!(
            payload_mode = %self.config.payload_mode,
            push_type = self.config.payload_mode.push_type(),
            priority = self.config.payload_mode.priority(),
            topic = %self.config.bundle_id,
            "Sending APNs notification"
        );

        let token = match self.token_cache.get().await {
            Ok(token) => token,
            Err(error) => return error.into_send_attempt(),
        };
        let expires_at = SystemTime::now() + expires_at.saturating_duration_since(Instant::now());
        let request = self.build_request(&url, &token, expires_at);
        match request.send().await {
            Ok(response) => self.handle_response(response, &token).await,
            Err(error) => SendAttemptResult::without_answer(error),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::UNIX_EPOCH;

    use jsonwebtoken::{DecodingKey, Validation, decode};
    use tokio::io::AsyncReadExt;
    use tokio::net::TcpListener;
    use wiremock::matchers::method;
    use wiremock::{Mock, MockServer, ResponseTemplate};

    use super::*;
    use crate::config::ApnsPayloadMode;
    use crate::test_metrics::counter_value;
    use crate::test_support::{
        APNS_KEY, LogCapture, apns_config, file_with, mock_apns, mock_apns_with,
    };

    /// The public half of [`APNS_KEY`], which Apple would have.
    const APNS_PUBLIC_KEY: &str = "-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEEVs/o5+uQbTjL3chynL4wXgUg2R9
q9UU8I5mEovUf86QZ7kOBIjJwqnzD1omageEHWwHdBO6B+dFabmdT9POxg==
-----END PUBLIC KEY-----";

    async fn client_with_key_file(path: &std::path::Path) -> Result<ApnsClient> {
        let mut config = apns_config();
        config.private_key_path = path.to_string_lossy().to_string();
        ApnsClient::new(config, Metrics::new()).await
    }

    /// The request for a push that is valid until second 1,800,000,000.
    fn built_request(config: ApnsConfig) -> reqwest::Request {
        let client = mock_apns_with(config);
        let url = "https://api.push.apple.com/3/device/aabbccdd11223344";
        let expires_at = UNIX_EPOCH + Duration::from_millis(1_800_000_000_999);
        client
            .build_request(url, "test-token", expires_at)
            .build()
            .unwrap()
    }

    fn header_value<'a>(request: &'a reqwest::Request, name: &str) -> &'a str {
        request.headers().get(name).unwrap().to_str().unwrap()
    }

    fn request_json(request: &reqwest::Request) -> serde_json::Value {
        let body = request.body().and_then(reqwest::Body::as_bytes).unwrap();
        serde_json::from_slice(body).unwrap()
    }

    #[test]
    fn test_silent_mode_builds_background_headers_and_payload() {
        let mut config = apns_config();
        config.payload_mode = ApnsPayloadMode::Silent;
        config.bundle_id = "com.example.app".to_string();
        let request = built_request(config);

        assert_eq!(header_value(&request, "apns-push-type"), "background");
        assert_eq!(header_value(&request, "apns-priority"), "5");
        assert_eq!(header_value(&request, "apns-topic"), "com.example.app");
        assert_eq!(header_value(&request, "apns-expiration"), "1800000000");
        assert!(request.headers().get("apns-collapse-id").is_none());
        assert_eq!(
            request_json(&request),
            serde_json::json!({
                "aps": {
                    "content-available": 1
                }
            })
        );
    }

    #[test]
    fn test_generic_alert_mode_builds_product_neutral_payload() {
        let mut config = apns_config();
        config.payload_mode = ApnsPayloadMode::GenericAlert;
        config.alert_title = "New activity".to_string();
        config.alert_body = "You have a new notification".to_string();
        let request = built_request(config);

        assert_eq!(header_value(&request, "apns-push-type"), "alert");
        assert_eq!(header_value(&request, "apns-priority"), "10");
        assert_eq!(header_value(&request, "apns-topic"), "com.example.app");
        assert_eq!(header_value(&request, "apns-expiration"), "1800000000");
        assert_eq!(
            request_json(&request),
            serde_json::json!({
                "aps": {
                    "alert": {
                        "title": "New activity",
                        "body": "You have a new notification"
                    },
                    "sound": "default"
                }
            })
        );
    }

    #[test]
    fn test_mutable_alert_mode_builds_service_extension_payload() {
        let mut config = apns_config();
        config.payload_mode = ApnsPayloadMode::MutableAlert;
        config.alert_title = "New activity".to_string();
        config.alert_body = "You have a new notification".to_string();
        let request = built_request(config);

        assert_eq!(header_value(&request, "apns-push-type"), "alert");
        assert_eq!(header_value(&request, "apns-priority"), "10");
        assert_eq!(header_value(&request, "apns-topic"), "com.example.app");
        assert_eq!(header_value(&request, "apns-expiration"), "1800000000");
        assert_eq!(
            request_json(&request),
            serde_json::json!({
                "aps": {
                    "alert": {
                        "title": "New activity",
                        "body": "You have a new notification"
                    },
                    "mutable-content": 1,
                    "sound": "default"
                }
            })
        );
    }

    #[test]
    fn test_generic_alert_mode_omits_empty_body() {
        let mut config = apns_config();
        config.payload_mode = ApnsPayloadMode::GenericAlert;
        config.alert_title = "New activity".to_string();
        let request = built_request(config);

        assert_eq!(
            request_json(&request),
            serde_json::json!({
                "aps": {
                    "alert": { "title": "New activity" },
                    "sound": "default"
                }
            })
        );
    }

    #[test]
    fn test_generic_alert_mode_omits_empty_title() {
        let mut config = apns_config();
        config.payload_mode = ApnsPayloadMode::GenericAlert;
        config.alert_body = "You have a new notification".to_string();
        let request = built_request(config);

        assert_eq!(
            request_json(&request),
            serde_json::json!({
                "aps": {
                    "alert": { "body": "You have a new notification" },
                    "sound": "default"
                }
            })
        );
    }

    #[test]
    fn test_collapse_id_header_applies_to_any_payload_mode() {
        let mut config = apns_config();
        config.payload_mode = ApnsPayloadMode::Silent;
        config.collapse_id = "sync".to_string();
        let request = built_request(config);

        assert_eq!(header_value(&request, "apns-collapse-id"), "sync");
    }

    #[tokio::test]
    async fn pushes_are_signed_with_the_key_from_the_file() {
        let apple = MockServer::builder().start().await;
        let accept = Mock::given(method("POST")).respond_with(ResponseTemplate::new(200));
        accept.mount(&apple).await;
        let key_file = file_with(APNS_KEY);
        let mut client = client_with_key_file(key_file.path()).await.unwrap();
        assert_eq!(client.base_url, "https://api.sandbox.push.apple.com");
        client.base_url = apple.uri();

        for _ in 0..2 {
            let result = client.send("aabbcc", Instant::now()).await;
            assert!(matches!(result, SendAttemptResult::Sent), "{result:?}");
        }

        // Apple rejects a server that signs a new token for every push.
        let name = "transponder_auth_token_refreshes_total";
        let signed = counter_value(&client.metrics, name, &[("service", "apns_jwt")]);
        assert_eq!(signed, 1.0);
        let requests = apple.received_requests().await.unwrap();
        let authorization = requests[1].headers["authorization"].to_str().unwrap();
        let jwt = authorization.strip_prefix("bearer ").unwrap();
        let key = DecodingKey::from_ec_pem(APNS_PUBLIC_KEY.as_bytes()).unwrap();
        let jwt: jsonwebtoken::TokenData<serde_json::Value> =
            decode(jwt, &key, &Validation::new(Algorithm::ES256)).unwrap();
        assert_eq!(jwt.header.kid.as_deref(), Some("KEY123"));
        let iat = jwt.claims["iat"].as_u64().unwrap();
        assert_eq!(
            jwt.claims,
            serde_json::json!({ "iss": "TEAM456", "iat": iat, "exp": iat + 3600 })
        );
        let age = crate::push::unix_seconds(SystemTime::now()) - iat;
        assert!((30..90).contains(&age), "{age}");
    }

    #[tokio::test]
    async fn a_key_file_that_cannot_be_used_is_an_error() {
        // APNs only takes signatures with P-256.
        let p384_key = file_with(
            "-----BEGIN PRIVATE KEY-----
MIG2AgEAMBAGByqGSM49AgEGBSuBBAAiBIGeMIGbAgEBBDC3Ah3ATv9ynbKCO0Qu
xB1e0v8L7Sg67/5SUGp7efeC3Z985Kj0SIEiSNPf9WTfj9ehZANiAAQVkXytFHDG
8HALgoTmaDn+L40mBytqKKcZD6WHwiVGRCQiaLufnUE5w7IwFGnMGgQ6207AMWgk
h/+6xmqgmXA4782f8DyTf9SnUN3JtsEEwVPm9gT1Ym5TEJ9PzvglhX4=
-----END PRIVATE KEY-----",
        );
        for (path, expected) in [
            // The key itself instead of its path.
            (std::path::Path::new(APNS_KEY), "Failed to read"),
            (p384_key.path(), "Failed to sign"),
        ] {
            let error = client_with_key_file(path).await.err().unwrap().to_string();
            assert!(error.contains(expected), "{error}");
            assert!(error.contains("apns.private_key_path"), "{error}");
            assert!(!error.contains("KEY-----"), "{error}");
        }
    }

    /// Apple takes nothing else.
    #[tokio::test]
    async fn pushes_go_out_over_http_2() {
        let apple = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut client = mock_apns();
        client.base_url = format!("http://{}", apple.local_addr().unwrap());
        let expires_at = SystemTime::now() + TOKEN_LIFETIME;
        client.token_cache.seed("jwt", expires_at).await;

        let first_bytes = async {
            let (mut connection, _) = apple.accept().await.unwrap();
            let mut bytes = [0; 14];
            connection.read_exact(&mut bytes).await.unwrap();
            bytes
        };
        let (_, bytes) = tokio::join!(client.send("aabbcc", Instant::now()), first_bytes);
        assert_eq!(&bytes, b"PRI * HTTP/2.0");
    }

    /// An APNs error response.
    fn rejection(status: u16, reason: &str) -> reqwest::Response {
        let body = serde_json::json!({ "reason": reason }).to_string();
        let response = axum::http::Response::builder().status(status);
        response.body(body).unwrap().into()
    }

    #[tokio::test]
    async fn errors_about_the_device_token_are_not_provider_failures() {
        let client = mock_apns();
        let log = LogCapture::start(tracing::Level::INFO);
        for reason in ["BadDeviceToken", "Unregistered", "DeviceTokenNotForTopic"].repeat(2) {
            let result = client.handle_response(rejection(400, reason), "jwt").await;
            assert!(
                matches!(result, SendAttemptResult::InvalidToken),
                "{reason}: {result:?}"
            );
        }
        let log = log.text();
        assert_eq!(log.matches("a device token of another app").count(), 1);
        assert_eq!(log.lines().count(), 1, "{log}");
    }

    #[tokio::test(start_paused = true)]
    async fn errors_about_the_server_are_provider_failures() {
        let client = mock_apns();
        let expires_at = SystemTime::now() + TOKEN_LIFETIME;
        client.token_cache.seed("jwt", expires_at).await;
        tokio::time::advance(MIN_REPLACEABLE_JWT_AGE).await;
        let too_long = "A".repeat(4 * 1024 * 1024);
        for (status, reason, expected) in [
            (400, "BadTopic", "Bad request: BadTopic"),
            (400, &too_long, "Bad request: Unknown"),
            (403, "Forbidden", "Authentication error: Forbidden"),
            (403, &too_long, "Authentication error: Unknown"),
            (
                404,
                "BadPath",
                "Unexpected APNs response status: 404 Not Found",
            ),
        ] {
            let result = client
                .handle_response(rejection(status, reason), "jwt")
                .await;

            let expected = format!("APNs error: {expected}");
            assert!(
                matches!(&result, SendAttemptResult::Permanent(error) if error.to_string() == expected),
                "{expected}: {result:?}"
            );
        }
        // The JWT is old enough to be replaced, but that would not help (#145).
        let jwt = client.token_cache.cached_token_value().await;
        assert_eq!(jwt.as_deref(), Some("jwt"));
    }

    #[tokio::test(start_paused = true)]
    async fn too_many_new_jwts_do_not_lead_to_another_one() {
        let client = mock_apns();
        let expires_at = SystemTime::now() + TOKEN_LIFETIME;
        client.token_cache.seed("jwt", expires_at).await;
        tokio::time::advance(MIN_REPLACEABLE_JWT_AGE).await;

        let rejection = rejection(429, "TooManyProviderTokenUpdates");
        let result = client.handle_response(rejection, "jwt").await;

        assert!(
            matches!(result, SendAttemptResult::Retriable(_)),
            "{result:?}"
        );
        let jwt = client.token_cache.cached_token_value().await;
        assert_eq!(jwt.as_deref(), Some("jwt"));
    }

    #[tokio::test(start_paused = true)]
    async fn a_rejected_jwt_is_replaced_once_it_is_20_minutes_old() {
        for reason in ["InvalidProviderToken", "ExpiredProviderToken"] {
            let client = mock_apns();
            for jwt in ["first", "replacement"] {
                let expires_at = SystemTime::now() + TOKEN_LIFETIME;
                client.token_cache.seed(jwt, expires_at).await;
                for (minutes_later, replaced) in [(0, false), (19, false), (1, true)] {
                    tokio::time::advance(Duration::from_secs(minutes_later * 60)).await;

                    let result = client.handle_response(rejection(403, reason), jwt).await;

                    let retried = matches!(result, SendAttemptResult::AuthRejected(_));
                    assert_eq!(retried, replaced, "{reason}: {result:?}");
                    assert_eq!(
                        client.token_cache.cached_token_value().await.is_none(),
                        replaced
                    );
                }
            }
        }
    }

    #[tokio::test]
    async fn a_newer_jwt_survives_the_rejection_of_an_older_one() {
        let client = mock_apns();
        let expires_at = SystemTime::now() + TOKEN_LIFETIME;
        client.token_cache.seed("newer", expires_at).await;

        let rejection = rejection(403, "ExpiredProviderToken");
        let result = client.handle_response(rejection, "older").await;

        assert!(
            matches!(result, SendAttemptResult::AuthRejected(_)),
            "{result:?}"
        );
        let jwt = client.token_cache.cached_token_value().await;
        assert_eq!(jwt.as_deref(), Some("newer"));
    }
}
