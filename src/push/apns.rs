//! Apple Push Notification Service (APNs) client.
//!
//! Uses token-based (JWT) authentication with a .p8 key file.

use std::sync::Once;
use std::time::{Duration, SystemTime};

use bytes::Bytes;
use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
use reqwest::Client;
use reqwest::header::{AUTHORIZATION, CONTENT_TYPE, HeaderName, HeaderValue};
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

/// Maximum byte length accepted for an APNs error `reason` identifier.
///
/// Apple's documented APNs reason codes are short ASCII CamelCase identifiers
/// (such as `BadTopic`, `ExpiredProviderToken`, `TooManyProviderTokenUpdates`).
/// Anything longer or containing unexpected characters is replaced with
/// `"Unknown"` before it can reach logs or error reports.
const MAX_APNS_REASON_BYTES: usize = 64;

const APNS_PUSH_TYPE: HeaderName = HeaderName::from_static("apns-push-type");
const APNS_PRIORITY: HeaderName = HeaderName::from_static("apns-priority");
const APNS_TOPIC: HeaderName = HeaderName::from_static("apns-topic");
const APNS_EXPIRATION: HeaderName = HeaderName::from_static("apns-expiration");
const APNS_COLLAPSE_ID: HeaderName = HeaderName::from_static("apns-collapse-id");
const CONTENT_TYPE_JSON: HeaderValue = HeaderValue::from_static("application/json");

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

/// Sanitize an APNs error `reason` before logging or formatting it.
///
/// Accepts non-empty ASCII alphanumeric identifiers (allowing `_` and `-`) up to
/// [`MAX_APNS_REASON_BYTES`] bytes, rejecting all-hex strings so a hex-encoded
/// APNs device token echoed in `reason` can never reach logs; any other value
/// is replaced with `"Unknown"`.
#[must_use]
fn sanitize_apns_reason(reason: String) -> String {
    let valid = !reason.is_empty()
        && reason.len() <= MAX_APNS_REASON_BYTES
        && !reason.bytes().all(|byte| byte.is_ascii_hexdigit())
        && reason
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'));
    if valid { reason } else { "Unknown".to_string() }
}

/// Parse and sanitize the `reason` field from a bounded APNs error response.
async fn parse_apns_error_reason(response: reqwest::Response) -> String {
    crate::push::parse_bounded_error_body::<ApnsErrorResponse>(response)
        .await
        .map(|error| sanitize_apns_reason(error.reason))
        .unwrap_or_else(|| "Unknown".to_string())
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

        let jwt = Zeroizing::new(
            encode(&header, &claims, &self.encoding_key)
                .map_err(|e| TokenAcquisitionError::permanent(Error::from(e)))?,
        );
        // Pre-format the Authorization header value once at mint time so the
        // per-push hot path never allocates a bearer string. `jwt` is wiped
        // on drop when this function returns.
        let token = Zeroizing::new(format!("bearer {}", jwt.as_str()));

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
    /// Pre-parsed static headers cloned cheaply on every push.
    apns_push_type: HeaderValue,
    apns_priority: HeaderValue,
    apns_topic: HeaderValue,
    apns_collapse_id: Option<HeaderValue>,
    /// Pre-serialized JSON payload shared across every push (see [`ApnsConfig::payload`]).
    payload: Bytes,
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
    /// Returns an error if the file cannot be read, has unsafe permissions,
    /// exceeds the credential size limit, or holds no key that can sign. It
    /// names the setting and not its value, because someone may have put the
    /// key itself there.
    pub async fn new(config: ApnsConfig, metrics: Metrics) -> Result<Self> {
        // `jsonwebtoken::EncodingKey` owns parsed key material internally and
        // exposes no zeroize hook; the avoidable local PEM buffer is wiped on
        // drop.
        let pem =
            crate::push::read_credential_file(&config.private_key_path, "apns.private_key_path")
                .await
                .map_err(Error::Apns)?;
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
        let apns_topic = ApnsConfig::parse_header_value("apns.bundle_id", &config.bundle_id)
            .map_err(Error::Apns)?;
        let apns_collapse_id = (!config.collapse_id.is_empty())
            .then(|| ApnsConfig::parse_header_value("apns.collapse_id", &config.collapse_id))
            .transpose()
            .map_err(Error::Apns)?;
        let apns_push_type = HeaderValue::from_static(config.payload_mode.push_type());
        let apns_priority = HeaderValue::from_static(config.payload_mode.priority());
        let payload = Bytes::from(config.payload().to_string());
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
            config,
            apns_push_type,
            apns_priority,
            apns_topic,
            apns_collapse_id,
            payload,
            token_cache,
            metrics,
            other_app_warning: Once::new(),
        })
    }

    /// Build the request for a push.
    ///
    /// `authorization` is the pre-formatted `Authorization` header value
    /// (`bearer <jwt>`) cached by [`TokenCache`]. reqwest owns the serialized
    /// header/body buffers, so the bearer token and JSON payload are
    /// materialized into non-zeroized memory it controls. This is the accepted
    /// defense-in-depth posture for issue #126: the upstream `Zeroizing`
    /// wrapping bounds the token's own copies, but the serialized HTTP request
    /// cannot be zeroized without reimplementing the client.
    fn build_request(
        &self,
        url: &str,
        authorization: &str,
        expires_at: SystemTime,
    ) -> reqwest::RequestBuilder {
        let mut request = self
            .http_client
            .post(url)
            .header(APNS_PUSH_TYPE, self.apns_push_type.clone())
            .header(APNS_PRIORITY, self.apns_priority.clone())
            .header(APNS_TOPIC, self.apns_topic.clone())
            .header(APNS_EXPIRATION, crate::push::unix_seconds(expires_at))
            .header(AUTHORIZATION, authorization)
            .header(CONTENT_TYPE, CONTENT_TYPE_JSON);
        if let Some(collapse_id) = &self.apns_collapse_id {
            request = request.header(APNS_COLLAPSE_ID, collapse_id.clone());
        }
        request.body(self.payload.clone())
    }

    async fn handle_response(
        &self,
        response: reqwest::Response,
        authorization: &str,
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
                let reason = parse_apns_error_reason(response).await;
                match reason.as_str() {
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
                let retry_after = crate::push::retry::retry_after_from_headers(response.headers());
                // Parse the reason BEFORE deciding whether to evict. Only a
                // genuine provider-token reason (ExpiredProviderToken /
                // InvalidProviderToken) means the JWT is the problem;
                // TooManyProviderTokenUpdates means APNs is throttling token
                // refreshes, so retry with backoff without re-minting; every
                // other 403 (BadCertificateEnvironment, Forbidden, ...) is a
                // static misconfiguration, and evicting the freshly-minted JWT
                // on those would cause a per-notification re-sign stampede
                // (issue #145).
                let reason = parse_apns_error_reason(response).await;
                if reason == "TooManyProviderTokenUpdates" {
                    return SendAttemptResult::Retriable(TemporaryFailure::throttled(
                        status,
                        retry_after,
                        format!("{status}: {reason}"),
                    ));
                }
                let apns_error = Error::Apns(format!("Authentication error: {reason}"));
                if is_apns_jwt_reason(&reason)
                    && self
                        .token_cache
                        .invalidate_if_matches(authorization, MIN_REPLACEABLE_JWT_AGE)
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

        let authorization = match self.token_cache.get().await {
            Ok(token) => token,
            Err(error) => return error.into_send_attempt(),
        };
        let expires_at = SystemTime::now() + expires_at.saturating_duration_since(Instant::now());
        let request = self.build_request(&url, authorization.as_str(), expires_at);
        match request.send().await {
            Ok(response) => self.handle_response(response, authorization.as_str()).await,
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
            .build_request(url, "bearer test-token", expires_at)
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
        assert_eq!(header_value(&request, "authorization"), "bearer test-token");
        assert_eq!(header_value(&request, "content-type"), "application/json");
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
        Mock::given(method("POST"))
            .and(wiremock::matchers::path("/3/device/aabbcc"))
            .respond_with(ResponseTemplate::new(200))
            .mount(&apple)
            .await;
        Mock::given(method("POST"))
            .and(wiremock::matchers::path("/3/device/expired"))
            .respond_with(
                ResponseTemplate::new(403)
                    .set_body_json(serde_json::json!({ "reason": "ExpiredProviderToken" })),
            )
            .mount(&apple)
            .await;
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
        for request in &requests {
            assert_eq!(request.headers["content-type"], "application/json");
            assert_eq!(
                request.body_json::<serde_json::Value>().unwrap(),
                serde_json::json!({ "aps": { "content-available": 1 } })
            );
        }
        let authorization = requests[1].headers["authorization"].to_str().unwrap();
        assert_eq!(
            client.token_cache.cached_token_value().await.as_deref(),
            Some(authorization)
        );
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

        // A 403 ExpiredProviderToken on a real send matches the pre-formatted
        // cached Authorization value and evicts it once old enough.
        tokio::time::pause();
        tokio::time::advance(MIN_REPLACEABLE_JWT_AGE).await;
        tokio::time::resume();
        let result = client.send("expired", Instant::now()).await;
        assert!(
            matches!(result, SendAttemptResult::AuthRejected(_)),
            "{result:?}"
        );
        assert_eq!(client.token_cache.cached_token_value().await, None);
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

    #[cfg(unix)]
    #[tokio::test]
    async fn key_file_permissions_enforce_owner_and_group_policy() {
        use std::fs::{Permissions, set_permissions};
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("secret-apns-key-marker.p8");
        std::fs::write(&path, APNS_KEY).unwrap();
        let path_str = path.to_string_lossy().into_owned();

        // World-readable/accessible modes are rejected without leaking the path.
        for mode in [0o644, 0o604, 0o666, 0o601] {
            set_permissions(&path, Permissions::from_mode(mode)).unwrap();
            let err = client_with_key_file(&path)
                .await
                .err()
                .unwrap_or_else(|| panic!("mode {mode:03o} must be rejected"));
            let msg = err.to_string();
            assert!(
                matches!(&err, Error::Apns(_)),
                "mode {mode:03o}: expected Error::Apns, got {err:?}"
            );
            assert!(
                msg.contains("apns.private_key_path"),
                "mode {mode:03o}: {msg}"
            );
            assert!(
                msg.contains(&format!("{mode:03o}")),
                "mode {mode:03o}: {msg}"
            );
            assert!(msg.contains("chmod 600"), "mode {mode:03o}: {msg}");
            assert!(
                !msg.contains("secret-apns-key-marker"),
                "mode {mode:03o} leaked filename: {msg}"
            );
            assert!(
                !msg.contains(&path_str),
                "mode {mode:03o} leaked path: {msg}"
            );
        }

        // Group-accessible modes succeed and emit a WARN naming the setting without the path.
        for mode in [0o640, 0o660, 0o440] {
            set_permissions(&path, Permissions::from_mode(mode)).unwrap();
            let log = LogCapture::start(tracing::Level::WARN);
            let client = client_with_key_file(&path).await;
            assert!(
                client.is_ok(),
                "mode {mode:03o} should succeed: {:?}",
                client.err()
            );
            let output = log.text();
            assert!(output.contains("WARN"), "mode {mode:03o}: {output}");
            assert!(
                output.contains("apns.private_key_path"),
                "mode {mode:03o}: {output}"
            );
            assert!(
                output.contains(&format!("{mode:03o}")),
                "mode {mode:03o}: {output}"
            );
            assert!(
                !output.contains("secret-apns-key-marker"),
                "mode {mode:03o} leaked filename in warning: {output}"
            );
            assert!(
                !output.contains(&path_str),
                "mode {mode:03o} leaked path in warning: {output}"
            );
        }

        // Owner-only modes succeed silently with zero warnings.
        for mode in [0o600, 0o400] {
            set_permissions(&path, Permissions::from_mode(mode)).unwrap();
            let log = LogCapture::start(tracing::Level::WARN);
            let client = client_with_key_file(&path).await;
            assert!(
                client.is_ok(),
                "mode {mode:03o} should succeed: {:?}",
                client.err()
            );
            assert!(
                log.text().is_empty(),
                "mode {mode:03o} must not warn: {}",
                log.text()
            );
        }
    }

    #[tokio::test]
    async fn key_file_rejects_oversized_empty_and_missing_files_without_leaking_path() {
        let dir = tempfile::tempdir().unwrap();
        let oversized = dir.path().join("oversized-apns-key-marker.p8");
        let empty = dir.path().join("empty-apns-key-marker.p8");
        let missing = dir.path().join("missing-apns-key-marker.p8");

        let oversized_content = format!(
            "{APNS_KEY}\n{}",
            " ".repeat(crate::push::MAX_CREDENTIAL_FILE_BYTES)
        );
        std::fs::write(&oversized, &oversized_content).unwrap();
        std::fs::write(&empty, "").unwrap();
        #[cfg(unix)]
        {
            use std::fs::{Permissions, set_permissions};
            use std::os::unix::fs::PermissionsExt;
            set_permissions(&oversized, Permissions::from_mode(0o600)).unwrap();
            set_permissions(&empty, Permissions::from_mode(0o600)).unwrap();
        }

        for (path, marker, expected) in [
            (&oversized, "oversized-apns-key-marker", "size exceeds"),
            (&empty, "empty-apns-key-marker", "is empty"),
            (&missing, "missing-apns-key-marker", "Failed to read"),
        ] {
            let err = client_with_key_file(path)
                .await
                .err()
                .unwrap_or_else(|| panic!("{marker} must fail"));
            let msg = err.to_string();
            assert!(matches!(&err, Error::Apns(_)), "{marker}: {err:?}");
            assert!(msg.contains("apns.private_key_path"), "{marker}: {msg}");
            assert!(msg.contains(expected), "{marker}: {msg}");
            assert!(!msg.contains(marker), "{marker} leaked filename: {msg}");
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

    #[test]
    fn with_key_rejects_invalid_header_values() {
        for invalid in [
            "com.example\r\napp",
            "com.example\napp",
            "com.example\tapp",
            "com.example\0app",
            "com.example.\u{00e9}",
        ] {
            let mut bad_bundle = apns_config();
            bad_bundle.bundle_id = invalid.to_string();
            let err = ApnsClient::with_key(
                bad_bundle,
                EncodingKey::from_secret(b"test"),
                Metrics::new(),
            )
            .err()
            .expect("invalid bundle_id must fail");
            assert!(
                matches!(&err, Error::Apns(msg) if msg.contains("apns.bundle_id") && msg.contains("HTTP header")),
                "{invalid:?}: {err}"
            );

            let mut bad_collapse = apns_config();
            bad_collapse.collapse_id = invalid.to_string();
            let err = ApnsClient::with_key(
                bad_collapse,
                EncodingKey::from_secret(b"test"),
                Metrics::new(),
            )
            .err()
            .expect("invalid collapse_id must fail");
            assert!(
                matches!(&err, Error::Apns(msg) if msg.contains("apns.collapse_id") && msg.contains("HTTP header")),
                "{invalid:?}: {err}"
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn apns_403_too_many_provider_token_updates_is_throttled_and_preserves_jwt() {
        let client = mock_apns();
        let expires_at = SystemTime::now() + TOKEN_LIFETIME;
        client.token_cache.seed("bearer jwt", expires_at).await;
        tokio::time::advance(MIN_REPLACEABLE_JWT_AGE).await;

        let result = client
            .handle_response(rejection(403, "TooManyProviderTokenUpdates"), "bearer jwt")
            .await;
        assert!(
            matches!(
                &result,
                SendAttemptResult::Retriable(failure)
                    if failure.status == Some(reqwest::StatusCode::FORBIDDEN)
                        && failure.is_throttled()
                        && failure.retry_after.is_none()
            ),
            "{result:?}"
        );
        assert_eq!(
            client.token_cache.cached_token_value().await.as_deref(),
            Some("bearer jwt"),
            "TooManyProviderTokenUpdates must not evict the cached JWT"
        );

        // Retry-After header on 403 TooManyProviderTokenUpdates is preserved.
        let body = serde_json::json!({ "reason": "TooManyProviderTokenUpdates" }).to_string();
        let response: reqwest::Response = axum::http::Response::builder()
            .status(403)
            .header("retry-after", "90")
            .body(body)
            .unwrap()
            .into();
        let result = client.handle_response(response, "bearer jwt").await;
        assert!(
            matches!(
                &result,
                SendAttemptResult::Retriable(failure)
                    if failure.status == Some(reqwest::StatusCode::FORBIDDEN)
                        && failure.is_throttled()
                        && failure.retry_after == Some(Duration::from_secs(90))
            ),
            "{result:?}"
        );
    }

    #[tokio::test]
    async fn apns_sanitizes_malformed_or_oversized_reason_strings() {
        let client = mock_apns();
        let exact_max = "Z".repeat(64);
        let over_max = "Z".repeat(65);
        let hex_token_lower = "deadbeef".repeat(8);
        let hex_token_upper = "A".repeat(64);
        // Fits inside MAX_ERROR_BODY_BYTES (8 KiB) so JSON parsing succeeds,
        // proving sanitization — not the body-size cap — strips oversized reasons.
        let within_body_cap_oversized = "Z".repeat(7 * 1024);

        for (status, prefix) in [(400, "Bad request"), (403, "Authentication error")] {
            for valid in [exact_max.as_str(), "Custom_Reason-1"] {
                let result = client
                    .handle_response(rejection(status, valid), "jwt")
                    .await;
                let expected = format!("APNs error: {prefix}: {valid}");
                assert!(
                    matches!(&result, SendAttemptResult::Permanent(err) if err.to_string() == expected),
                    "{status} {valid:?}: {result:?}"
                );
            }

            for invalid in [
                "",
                "Bad\nTopic",
                "Bad\rTopic",
                "Bad\0Topic",
                "Bad\tTopic",
                "Bad Topic",
                "Bad:Topic",
                "Bad\u{00e9}",
                hex_token_lower.as_str(),
                hex_token_upper.as_str(),
                "aabbccddeeff0011",
                over_max.as_str(),
                within_body_cap_oversized.as_str(),
            ] {
                let result = client
                    .handle_response(rejection(status, invalid), "jwt")
                    .await;
                let expected = format!("APNs error: {prefix}: Unknown");
                assert!(
                    matches!(&result, SendAttemptResult::Permanent(err) if err.to_string() == expected),
                    "{status} {invalid:?}: {result:?}"
                );
            }
        }
    }
}
