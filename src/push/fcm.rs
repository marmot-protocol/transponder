//! Firebase Cloud Messaging (FCM) v1 API client.
//!
//! Uses service account credentials for OAuth2 authentication.

use std::sync::Once;
use std::time::{Duration, SystemTime};

use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
use reqwest::header::AUTHORIZATION;
use reqwest::{Client, Response};
use serde::{Deserialize, Serialize};
use tokio::time::Instant;
use tracing::{debug, trace, warn};
use zeroize::Zeroizing;

use crate::config::FcmConfig;
use crate::crypto::Platform;
use crate::error::{Error, Result};
use crate::metrics::Metrics;
use crate::push::Provider;
use crate::push::auth::{AuthTokenGenerator, MintedToken, TokenAcquisitionError, TokenCache};
use crate::push::retry::{SendAttemptResult, TemporaryFailure};

/// FCM OAuth2 token endpoint.
const OAUTH_TOKEN_URL: &str = "https://oauth2.googleapis.com/token";

/// Allowed Google OAuth2 host for service-account token exchange.
const OAUTH_TOKEN_HOST: &str = "oauth2.googleapis.com";

/// Allowed path on [`OAUTH_TOKEN_HOST`] for service-account token exchange.
const OAUTH_TOKEN_PATH: &str = "/token";

/// FCM OAuth2 scope.
const FCM_SCOPE: &str = "https://www.googleapis.com/auth/firebase.messaging";

/// Fallback access token lifetime (50 minutes) used when the provider omits expiry.
const TOKEN_LIFETIME: Duration = Duration::from_secs(50 * 60);

/// Safety margin subtracted from provider-reported OAuth token lifetimes.
const TOKEN_REFRESH_SAFETY_MARGIN_SECS: u64 = 60;

/// Preferred minimum cache lifetime after applying the safety margin, capped
/// by the provider's reported lifetime.
const TOKEN_LIFETIME_MIN: Duration = Duration::from_secs(30);

/// Maximum cache lifetime accepted from provider-reported OAuth token expiry.
const TOKEN_LIFETIME_MAX: Duration = Duration::from_secs(60 * 60);

/// What the server needs from the JSON file of a service account.
// Debug intentionally omitted: private_key is credential material.
#[derive(Deserialize)]
pub(crate) struct ServiceAccount {
    pub(crate) project_id: String,
    pub(crate) private_key: Zeroizing<String>,
    pub(crate) client_email: String,
    pub(crate) token_uri: String,
}

/// JWT claims for OAuth2.
#[derive(Debug, Serialize)]
struct OAuthClaims {
    iss: String,
    scope: String,
    aud: String,
    iat: u64,
    exp: u64,
}

/// OAuth2 token request.
// Debug intentionally omitted: assertion contains credential material.
#[derive(Serialize)]
struct TokenRequest {
    grant_type: String,
    assertion: Zeroizing<String>,
}

/// OAuth2 token response.
// Debug intentionally omitted: access_token contains credential material.
#[derive(Deserialize)]
struct TokenResponse {
    access_token: Zeroizing<String>,
    expires_in: Option<u64>,
}

/// Return how long an FCM OAuth token should stay cached, or `None` if the
/// provider reports an already-expired (`0`) lifetime.
///
/// Use the provider-reported lifetime as an upper bound. Prefer a 60s expiry
/// margin and a 30s cache lifetime, reducing the margin for short-lived tokens
/// instead of extending their lifetime. The shared cache separately schedules
/// proactive refresh before this local eviction deadline.
#[must_use]
fn token_cache_lifetime(expires_in: Option<u64>) -> Option<Duration> {
    match expires_in {
        Some(0) => None,
        Some(seconds) => Some(
            Duration::from_secs(seconds.saturating_sub(TOKEN_REFRESH_SAFETY_MARGIN_SECS))
                .max(TOKEN_LIFETIME_MIN)
                .min(TOKEN_LIFETIME_MAX)
                .min(Duration::from_secs(seconds)),
        ),
        None => Some(TOKEN_LIFETIME),
    }
}

/// Validate and normalize the service account's `token_uri`.
///
/// Accepts an empty string (defaulting to [`OAUTH_TOKEN_URL`]) or the
/// canonical Google OAuth2 token endpoint over HTTPS with no userinfo,
/// non-default port, query, or fragment. Never includes `raw` in the error
/// message in case a secret was pasted into the field.
fn validate_token_uri(raw: &str) -> Result<String> {
    if raw.is_empty() {
        return Ok(OAUTH_TOKEN_URL.to_string());
    }
    if let Ok(url) = reqwest::Url::parse(raw)
        && url.scheme() == "https"
        && url.username().is_empty()
        && url.password().is_none()
        && url.host_str() == Some(OAUTH_TOKEN_HOST)
        && url.port().is_none()
        && url.path() == OAUTH_TOKEN_PATH
        && url.query().is_none()
        && url.fragment().is_none()
    {
        return Ok(url.into());
    }
    Err(Error::Fcm(
        "Invalid token_uri in fcm.service_account_path: must be https://oauth2.googleapis.com/token (or empty)"
            .to_string(),
    ))
}

/// FCM message payload.
#[derive(Serialize)]
struct FcmRequest<'a> {
    message: FcmMessage<'a>,
}

#[derive(Serialize)]
struct FcmMessage<'a> {
    /// Borrowed, so that there is no copy that is not wiped (issue #126).
    token: &'a str,
    android: AndroidConfig,
    data: FcmData,
}

#[derive(Debug, Serialize)]
struct AndroidConfig {
    priority: &'static str,
    /// How long FCM may try to reach the device, such as `86400s`.
    ttl: String,
}

/// What the app gets: only that there may be something new.
#[derive(Debug, Serialize)]
struct FcmData {
    content_available: &'static str,
}

/// FCM error response.
#[derive(Debug, Deserialize)]
struct FcmErrorResponse {
    error: FcmError,
}

/// An error by its codes. FCM also sends a `message`, which is free text and
/// could repeat the device token, so it is not read.
#[derive(Debug, Deserialize)]
struct FcmError {
    status: String,
    #[serde(default, deserialize_with = "details_with_codes")]
    details: Vec<FcmErrorDetail>,
}

/// A detail that names the error by a code.
#[derive(Debug, Deserialize)]
#[serde(tag = "@type")]
enum FcmErrorDetail {
    /// FCM's own code, such as `UNREGISTERED`.
    #[serde(rename = "type.googleapis.com/google.firebase.fcm.v1.FcmError")]
    Fcm {
        #[serde(rename = "errorCode")]
        code: String,
    },
    /// Google's code for what is not about the push, such as `SERVICE_DISABLED`.
    #[serde(rename = "type.googleapis.com/google.rpc.ErrorInfo")]
    Google {
        #[serde(rename = "reason")]
        code: String,
    },
}

/// Read the details with codes, and leave out the others, whatever they hold.
fn details_with_codes<'de, D: serde::Deserializer<'de>>(
    details: D,
) -> std::result::Result<Vec<FcmErrorDetail>, D::Error> {
    let details = Vec::<serde_json::Value>::deserialize(details)?;
    let known = details.into_iter().map(serde_json::from_value);
    Ok(known.filter_map(std::result::Result::ok).collect())
}

/// FCM's own error code, which says more than the HTTP status or the generic
/// `status`: both are the same for an unregistered token and a wrong project ID.
fn fcm_provider_error_code(error: &FcmError) -> Option<&str> {
    error.details.iter().find_map(|detail| match detail {
        FcmErrorDetail::Fcm { code } => Some(code.as_str()),
        FcmErrorDetail::Google { .. } => None,
    })
}

/// The codes of an error, for the log. What does not look like a code is left
/// out, because it could be text that repeats the device token.
fn fcm_error_codes(error: &FcmError) -> String {
    let is_code = |text: &&str| {
        let mut bytes = text.bytes();
        !text.is_empty() && bytes.all(|byte| matches!(byte, b'A'..=b'Z' | b'0'..=b'9' | b'_'))
    };
    let details = error.details.iter().map(|detail| match detail {
        FcmErrorDetail::Fcm { code } | FcmErrorDetail::Google { code } => code,
    });
    let texts = std::iter::once(&error.status).chain(details);
    let codes = texts.map(String::as_str).filter(is_code);
    codes.collect::<Vec<_>>().join(" ")
}

/// Read an answer to the OAuth token request that is not a success.
///
/// The error only names the status. Google's error bodies can repeat parts of
/// the signed assertion, which must not reach the log.
fn oauth_error_from_response(response: &Response) -> TokenAcquisitionError {
    match TemporaryFailure::from_response(response) {
        Some(failure) => temporary_oauth_error(failure),
        None => TokenAcquisitionError::permanent(Error::Fcm(format!(
            "OAuth token request failed: {}",
            response.status()
        ))),
    }
}

fn temporary_oauth_error(failure: TemporaryFailure) -> TokenAcquisitionError {
    let error = format!("OAuth token request failed: {}", failure.error);
    TokenAcquisitionError::Retriable(TemporaryFailure { error, ..failure })
}

/// Maximum bytes read from the OAuth token success body before parsing.
///
/// An OAuth token response is a small JSON object (an access token plus expiry
/// metadata); a few KiB is ample. Bounding the read keeps a hijacked or
/// misconfigured `token_uri` from streaming an unbounded `200` body into
/// memory (issue #154). Reused via [`crate::push::parse_bounded_json_body`],
/// whose intermediate buffer is zeroized on drop since this body carries a
/// bearer credential.
const MAX_OAUTH_BODY_BYTES: usize = 8 * 1024;

/// FCM credential generator: mints an OAuth2 access token from the service
/// account via a JWT-bearer grant.
pub(crate) struct FcmTokenGenerator {
    http_client: Client,
    client_email: String,
    /// Where to ask for the token. The request is signed for this same URL, or
    /// Google would reject it (issue #153).
    token_uri: String,
    encoding_key: EncodingKey,
    metrics: Metrics,
}

impl FcmTokenGenerator {
    fn new(
        http_client: Client,
        account: ServiceAccount,
        encoding_key: EncodingKey,
        metrics: Metrics,
    ) -> Result<Self> {
        let token_uri = validate_token_uri(&account.token_uri)?;
        Ok(Self {
            http_client,
            client_email: account.client_email,
            token_uri,
            encoding_key,
            metrics,
        })
    }
}

impl AuthTokenGenerator for FcmTokenGenerator {
    async fn mint(&self) -> std::result::Result<MintedToken, TokenAcquisitionError> {
        let now = crate::push::unix_seconds(SystemTime::now());

        // Backdate `iat` by the clock-skew leeway so a fast host clock does not
        // produce an assertion Google sees as issued in the future; `exp` stays
        // within Google's 1-hour max measured from the backdated `iat`.
        let (iat, exp) = crate::push::auth_jwt_iat_exp(now, 3600);

        let claims = OAuthClaims {
            iss: self.client_email.clone(),
            scope: FCM_SCOPE.to_string(),
            aud: self.token_uri.clone(),
            iat,
            exp,
        };

        let header = Header::new(Algorithm::RS256);
        let jwt = Zeroizing::new(
            encode(&header, &claims, &self.encoding_key)
                .map_err(|e| TokenAcquisitionError::permanent(Error::from(e)))?,
        );

        let request = TokenRequest {
            grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer".to_string(),
            assertion: jwt,
        };

        let response = self
            .http_client
            .post(&self.token_uri)
            .form(&request)
            .send()
            .await
            .map_err(|error| temporary_oauth_error(TemporaryFailure::without_answer(error)))?;

        if !response.status().is_success() {
            return Err(oauth_error_from_response(&response));
        }

        // Bounded, zeroizing read of the success body (issue #154).
        let token_response: TokenResponse =
            match crate::push::parse_bounded_json_body(response, MAX_OAUTH_BODY_BYTES).await {
                Ok(token_response) => token_response,
                Err(crate::push::BoundedJsonBodyError::Read(error)) => {
                    return Err(temporary_oauth_error(TemporaryFailure::without_answer(
                        error,
                    )));
                }
                Err(crate::push::BoundedJsonBodyError::TooLarge) => {
                    return Err(TokenAcquisitionError::permanent(Error::Fcm(
                        "OAuth token response exceeded the size cap".to_string(),
                    )));
                }
                Err(crate::push::BoundedJsonBodyError::Parse) => {
                    return Err(TokenAcquisitionError::permanent(Error::Fcm(
                        "OAuth token response was malformed JSON".to_string(),
                    )));
                }
            };

        let Some(ttl) = token_cache_lifetime(token_response.expires_in)
            .filter(|_| !token_response.access_token.is_empty())
        else {
            return Err(TokenAcquisitionError::permanent(Error::Fcm(
                "OAuth token response held an unusable or already-expired token".to_string(),
            )));
        };

        // Pre-format the Authorization header value once at mint time so the
        // per-push hot path never allocates a bearer string.
        // `token_response.access_token` is wiped on drop when this function
        // returns.
        let token = Zeroizing::new(format!("Bearer {}", token_response.access_token.as_str()));

        self.metrics.record_auth_token_refresh("fcm_oauth");

        trace!("Refreshed FCM access token");
        Ok(MintedToken {
            token,
            expires_at: SystemTime::now() + ttl,
        })
    }
}

/// FCM client for sending push notifications.
pub struct FcmClient {
    http_client: Client,
    /// Where FCM takes the pushes of the Firebase project, which tests change.
    pub(crate) send_url: String,
    pub(crate) token_cache: TokenCache<FcmTokenGenerator>,
    pub(crate) metrics: Metrics,
    /// For warnings that senders can cause with a device token of another
    /// project or platform. Each is logged once, or they would decide how much
    /// is logged.
    other_project_warning: Once,
    other_platform_warning: Once,
}

impl FcmClient {
    /// Create a client that signs in with the service account file that `config`
    /// names.
    ///
    /// # Errors
    ///
    /// Returns an error if the file cannot be read, has unsafe permissions,
    /// exceeds the credential size limit, or holds no service account with a
    /// key that can sign, or if the project ID or `token_uri` is invalid. It
    /// names the setting and not its value, because someone may have put the
    /// content of the file there.
    pub async fn new(config: &FcmConfig, metrics: Metrics) -> Result<Self> {
        // The raw JSON bytes and parsed private-key string are zeroizing; the
        // `jsonwebtoken::EncodingKey` copy is dependency-owned and has no
        // zeroize hook short of replacing the signer.
        let json = crate::push::read_credential_file(
            &config.service_account_path,
            "fcm.service_account_path",
        )
        .await
        .map_err(Error::Fcm)?;
        let account: ServiceAccount = serde_json::from_slice(&json).map_err(|e| {
            // The error itself can repeat what is in the file, and so the key.
            Error::Fcm(format!(
                "The file in fcm.service_account_path holds no service account in JSON (line {}, column {})",
                e.line(),
                e.column()
            ))
        })?;
        let encoding_key = EncodingKey::from_rsa_pem(account.private_key.as_bytes())
            // A public key can be read as well.
            .and_then(|key| encode(&Header::new(Algorithm::RS256), &(), &key).map(|_| key))
            .map_err(|e| {
                Error::Fcm(format!(
                    "Failed to sign with the key in fcm.service_account_path: {e}"
                ))
            })?;
        Self::with_key(config, account, encoding_key, metrics)
    }

    /// Create a client that signs in as `account` with `encoding_key`.
    pub(crate) fn with_key(
        config: &FcmConfig,
        account: ServiceAccount,
        encoding_key: EncodingKey,
        metrics: Metrics,
    ) -> Result<Self> {
        let project_id = if config.project_id.is_empty() {
            &account.project_id
        } else {
            &config.project_id
        };
        validate_project_id(project_id)?;
        let send_url = format!("https://fcm.googleapis.com/v1/projects/{project_id}/messages:send");
        let http_client = crate::push::http_client_builder().build()?;
        let generator =
            FcmTokenGenerator::new(http_client.clone(), account, encoding_key, metrics.clone())?;

        Ok(Self {
            http_client,
            send_url,
            token_cache: TokenCache::new(generator),
            metrics,
            other_project_warning: Once::new(),
            other_platform_warning: Once::new(),
        })
    }

    /// Build the body of a push.
    fn build_message(device_token: &str, time_to_live: Duration) -> FcmRequest<'_> {
        FcmRequest {
            message: FcmMessage {
                token: device_token,
                android: AndroidConfig {
                    priority: "high",
                    ttl: format!("{}s", time_to_live.as_secs()),
                },
                data: FcmData {
                    content_available: "true",
                },
            },
        }
    }

    /// Handle a rejected request.
    ///
    /// A sender picks the device token, so an error about the token says nothing
    /// about this server and must not count against readiness. Only FCM's own
    /// error code (or a parsed `400 INVALID_ARGUMENT` JSON error body) tells the
    /// two apart: a token of another Firebase project gets the same `403` as a
    /// service account without permission, and an unparseable/empty/oversized
    /// `400` indicates a proxy or payload fault rather than a dead token.
    async fn handle_rejection(
        &self,
        response: reqwest::Response,
        authorization: &str,
    ) -> SendAttemptResult {
        let status = response.status();
        let http_status = status.as_u16();
        let parsed = crate::push::parse_bounded_error_body::<FcmErrorResponse>(response)
            .await
            .map(|body| body.error);

        if let Some(error) = parsed.as_ref() {
            match fcm_provider_error_code(error) {
                Some("UNREGISTERED") => {
                    debug!("FCM token unregistered");
                    return SendAttemptResult::InvalidToken;
                }
                Some("SENDER_ID_MISMATCH") => {
                    self.other_project_warning.call_once(|| {
                        warn!(
                            "FCM rejected a device token of another Firebase project (logged once). If most pushes fail with invalid_token, check the service account and fcm.project_id"
                        );
                    });
                    return SendAttemptResult::InvalidToken;
                }
                Some("THIRD_PARTY_AUTH_ERROR") => {
                    self.other_platform_warning.call_once(|| {
                        warn!(
                            "FCM rejected an iOS or web device token (logged once). To push to those through FCM, add APNs or web push credentials to the Firebase project"
                        );
                    });
                    return SendAttemptResult::InvalidToken;
                }
                _ if http_status == 400 && error.status == "INVALID_ARGUMENT" => {
                    debug!("FCM rejected invalid token/request");
                    return SendAttemptResult::InvalidToken;
                }
                _ => {}
            }
        }

        match http_status {
            401 => {
                // Evict the rejected credential and ask for one more try with a
                // freshly minted one (issue #85).
                self.token_cache
                    .invalidate_if_matches(authorization, Duration::ZERO)
                    .await;
                SendAttemptResult::AuthRejected(Error::Fcm("Authentication error".to_string()))
            }
            403 => {
                // Project or service-account authorization failure: a
                // provider-wide configuration outage.
                let codes = parsed
                    .as_ref()
                    .map(fcm_error_codes)
                    .unwrap_or_else(|| "PERMISSION_DENIED".to_string());
                SendAttemptResult::Permanent(Error::Fcm(format!(
                    "FCM permission denied: {codes} (check Cloud Messaging API enablement / service-account IAM)"
                )))
            }
            400 => {
                let codes = parsed.as_ref().map(fcm_error_codes).unwrap_or_default();
                let detail = if codes.is_empty() {
                    status.to_string()
                } else {
                    codes
                };
                SendAttemptResult::Permanent(Error::Fcm(format!("Bad request: {detail}")))
            }
            _ => {
                let codes = parsed
                    .as_ref()
                    .map(fcm_error_codes)
                    .unwrap_or_else(|| "NOT_FOUND".to_string());
                SendAttemptResult::Permanent(Error::Fcm(format!("Bad request: {codes}")))
            }
        }
    }

    async fn handle_response(
        &self,
        response: reqwest::Response,
        authorization: &str,
    ) -> SendAttemptResult {
        let status = response.status();

        self.metrics
            .record_push_response_status("fcm", status.as_u16());

        if let Some(failure) = TemporaryFailure::from_response(&response) {
            return SendAttemptResult::Retriable(failure);
        }
        match status.as_u16() {
            200 => {
                debug!(status = status.as_u16(), "FCM notification accepted");
                SendAttemptResult::Sent
            }
            400 | 401 | 403 | 404 => self.handle_rejection(response, authorization).await,
            _ => {
                // Unknown statuses are provider/protocol errors, not evidence
                // that the device token is dead. Keep them out of the
                // invalid-token path so operators do not prune live tokens.
                SendAttemptResult::Permanent(Error::Fcm(format!(
                    "Unexpected FCM response status: {status}"
                )))
            }
        }
    }
}

impl Provider for FcmClient {
    const PLATFORM: Platform = Platform::Fcm;

    /// FCM tokens are text (see [`is_valid_fcm_token`]).
    fn encode_token(device_token: &[u8]) -> Option<Zeroizing<String>> {
        let token = std::str::from_utf8(device_token).ok()?;
        is_valid_fcm_token(token).then(|| Zeroizing::new(token.to_string()))
    }

    /// Send a silent push notification.
    async fn send(&self, device_token: &str, expires_at: Instant) -> SendAttemptResult {
        let authorization = match self.token_cache.get().await {
            Ok(token) => token,
            Err(error) => return error.into_send_attempt(),
        };
        let time_to_live = expires_at.saturating_duration_since(Instant::now());
        // reqwest serializes the device token into a buffer that is not wiped.
        // That is accepted: it cannot be avoided without another HTTP client
        // (issue #126).
        let request = self
            .http_client
            .post(&self.send_url)
            .header(AUTHORIZATION, authorization.as_str())
            .json(&Self::build_message(device_token, time_to_live));
        match request.send().await {
            Ok(response) => self.handle_response(response, authorization.as_str()).await,
            Err(error) => SendAttemptResult::without_answer(error),
        }
    }
}

/// Whether `token` consists of the characters that FCM's tokens use.
///
/// Google does not document what they look like. This only spares FCM requests
/// about what surely is not one.
#[must_use]
fn is_valid_fcm_token(token: &str) -> bool {
    let mut bytes = token.bytes();
    bytes.all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b':' | b'.'))
}

/// Check a project ID, which becomes a part of the URL for all pushes.
fn validate_project_id(project_id: &str) -> Result<()> {
    let mut bytes = project_id.bytes();
    if project_id.is_empty() || !bytes.all(|byte| byte.is_ascii_alphanumeric() || byte == b'-') {
        return Err(Error::Fcm(
            "Invalid FCM project ID: must contain only ASCII letters, digits, and hyphens"
                .to_string(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use jsonwebtoken::{DecodingKey, Validation, decode};
    use reqwest::StatusCode;
    use serde_json::{Value, json};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    use super::*;
    use crate::test_metrics::counter_value;
    use crate::test_support::{LogCapture, file_with, mock_fcm, service_account_file};

    /// The public half of the key in [`service_account_file`], which Google
    /// would have.
    const SERVICE_ACCOUNT_PUBLIC_KEY: &str = "-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAvnJOeSRslNYxUs5RlKyU
9XvVC/L6DQGFzEz9+L9zKNRoOILPAkJ7gbDukS5x6ELSGDXaKajROd+opc73J0Bg
ZEuIJ9cACY5vterEGWD78pMBTTZlgJHFiiH59qmXBNxgAtltlupJx+bHq09vtpqx
6xTHdYTC/CWB/oSbD7h9bTStiX0azZFCTphujVAKlPC0/D9myOBYuogBiEcxsWka
pgQSfe48encGpKhVPul0IiMUOcKtMmpDf2roT09ZSnzWtJsxNUJxtLdx7TH3O2++
06AO5h5JZ+vvShD7qVC7A9B/jtluOiryCMM3kupJNmpXiDzDFTFQMP1B5S2Glbkg
iwIDAQAB
-----END PUBLIC KEY-----";

    const FCM_ERROR: &str = "type.googleapis.com/google.firebase.fcm.v1.FcmError";

    async fn client_with_account_file(path: &Path) -> Result<FcmClient> {
        let config = json!({ "service_account_path": path });
        let config = serde_json::from_value(config).unwrap();
        FcmClient::new(&config, Metrics::new()).await
    }

    async fn client_signing_in_at(token_uri: &str) -> FcmClient {
        let account = service_account_file("");
        let mut client = client_with_account_file(account.path()).await.unwrap();
        client.token_cache.generator_mut().token_uri = token_uri.to_string();
        client
    }

    /// A Google that answers the sign-in like this and takes every push, and a
    /// client for it.
    async fn google(sign_in: ResponseTemplate) -> (MockServer, FcmClient) {
        let google = MockServer::builder().start().await;
        for (at, answer) in [("/token", sign_in), ("/send", ResponseTemplate::new(200))] {
            let post = Mock::given(method("POST")).and(path(at));
            post.respond_with(answer).mount(&google).await;
        }
        let mut client = client_signing_in_at(&format!("{}/token", google.uri())).await;
        client.send_url = format!("{}/send", google.uri());
        (google, client)
    }

    /// The answer to a sign-in that worked.
    fn access_token(expires_in: u64) -> ResponseTemplate {
        let answer = json!({ "access_token": "access-token", "expires_in": expires_in });
        ResponseTemplate::new(200).set_body_json(answer)
    }

    /// An FCM error response.
    fn rejection(status: u16, error: &Value) -> Response {
        let body = json!({ "error": error }).to_string();
        let response = axum::http::Response::builder().status(status);
        response.body(body).unwrap().into()
    }

    /// Compile-time guard: a plain `String` would not be wiped.
    #[test]
    fn credentials_and_device_tokens_are_not_held_in_plain_strings() {
        let _: fn(TokenRequest) -> Zeroizing<String> = |request| request.assertion;
        let _: fn(TokenResponse) -> Zeroizing<String> = |response| response.access_token;
        let _: for<'a> fn(FcmMessage<'a>) -> &'a str = |message| message.token;
    }

    #[tokio::test]
    async fn the_server_signs_in_as_the_service_account() {
        let (google, mut client) = google(access_token(3600)).await;

        for _ in 0..2 {
            let result = client.send("device-token", Instant::now()).await;
            assert!(matches!(result, SendAttemptResult::Sent), "{result:?}");
        }

        let name = "transponder_auth_token_refreshes_total";
        let signed_in = counter_value(&client.metrics, name, &[("service", "fcm_oauth")]);
        assert_eq!(signed_in, 1.0);
        assert_eq!(
            client.token_cache.cached_token_value().await.as_deref(),
            Some("Bearer access-token")
        );
        let requests = google.received_requests().await.unwrap();
        let [sign_in, first, second] = &requests[..] else {
            panic!("{requests:?}");
        };
        for push in [first, second] {
            assert_eq!(push.headers["authorization"], "Bearer access-token");
        }
        let sign_in = std::str::from_utf8(&sign_in.body).unwrap();
        let (grant_type, jwt) = sign_in.split_once("&assertion=").unwrap();
        assert_eq!(
            grant_type,
            "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer"
        );
        let key = DecodingKey::from_rsa_pem(SERVICE_ACCOUNT_PUBLIC_KEY.as_bytes()).unwrap();
        // Google only takes it at the URL it is signed for (#153).
        let token_uri = format!("{}/token", google.uri());
        let mut validation = Validation::new(Algorithm::RS256);
        validation.set_audience(&[&token_uri]);
        let claims = decode::<Value>(jwt, &key, &validation).unwrap().claims;
        let iat = claims["iat"].as_u64().unwrap();
        assert_eq!(
            claims,
            json!({
                "iss": "test@test.iam.gserviceaccount.com",
                "scope": "https://www.googleapis.com/auth/firebase.messaging",
                "aud": token_uri,
                "iat": iat,
                "exp": iat + 3600,
            })
        );
        let age = crate::push::unix_seconds(SystemTime::now()) - iat;
        assert!((30..90).contains(&age), "{age}");

        // A 401 on a real send matches the pre-formatted cached Authorization
        // header and evicts it so the next send re-mints.
        Mock::given(method("POST"))
            .and(path("/reject"))
            .respond_with(
                ResponseTemplate::new(401)
                    .set_body_json(json!({ "error": { "status": "UNAUTHENTICATED" } })),
            )
            .mount(&google)
            .await;
        client.send_url = format!("{}/reject", google.uri());
        let result = client.send("device-token", Instant::now()).await;
        assert!(
            matches!(result, SendAttemptResult::AuthRejected(_)),
            "{result:?}"
        );
        assert_eq!(client.token_cache.cached_token_value().await, None);
    }

    #[test]
    fn a_service_account_without_a_token_uri_signs_in_at_google() {
        let account = json!({
            "project_id": "", "private_key": "", "client_email": "", "token_uri": "",
        });
        let generator = FcmTokenGenerator::new(
            Client::new(),
            serde_json::from_value(account).unwrap(),
            EncodingKey::from_secret(b""),
            Metrics::new(),
        )
        .unwrap();
        assert_eq!(generator.token_uri, "https://oauth2.googleapis.com/token");
    }

    #[test]
    fn validate_token_uri_allows_only_google_oauth_over_https() {
        for valid in [
            "",
            "https://oauth2.googleapis.com/token",
            "https://OAUTH2.GOOGLEAPIS.COM/token",
            "https://oauth2.googleapis.com:443/token",
        ] {
            assert_eq!(
                validate_token_uri(valid).unwrap(),
                "https://oauth2.googleapis.com/token",
                "{valid:?}"
            );
        }

        for invalid in [
            "http://oauth2.googleapis.com/token",
            "http://127.0.0.1:8080/token",
            "https://evil.example/token",
            "https://oauth2.googleapis.com.evil.example/token",
            "https://sub.oauth2.googleapis.com/token",
            "https://user:pass@oauth2.googleapis.com/token",
            "https://user@oauth2.googleapis.com/token",
            "https://oauth2.googleapis.com:8443/token",
            "https://oauth2.googleapis.com/other",
            "https://oauth2.googleapis.com/token?x=1",
            "https://oauth2.googleapis.com/token#frag",
            "not-a-url",
            "   ",
        ] {
            let error = validate_token_uri(invalid).unwrap_err().to_string();
            assert!(error.contains("token_uri"), "{invalid:?}: {error}");
            assert!(!error.contains("pass"), "{invalid:?}: {error}");
            assert!(!error.contains("evil.example"), "{invalid:?}: {error}");
        }
    }

    #[test]
    fn an_access_token_is_replaced_before_it_expires() {
        for (expires_in, used_for) in [
            (Some(3600), 3540),
            (Some(120), 60),
            // The less time there is, the less of it is kept in reserve.
            (Some(90), 30),
            (Some(60), 30),
            (Some(30), 30),
            (Some(10), 10),
            // Google does not have to say when it expires.
            (None, 3000),
            (Some(u64::MAX), 3600),
        ] {
            let used_for = Duration::from_secs(used_for);
            assert_eq!(
                token_cache_lifetime(expires_in),
                Some(used_for),
                "{expires_in:?}"
            );
        }
        assert_eq!(token_cache_lifetime(Some(0)), None);
    }

    #[tokio::test]
    async fn an_unusable_oauth_success_body_is_a_permanent_failure() {
        let body = |body: &str| ResponseTemplate::new(200).set_body_string(body);
        // This one is refused rather than read to its end (#154).
        let padding = "A".repeat(MAX_OAUTH_BODY_BYTES);
        let too_long = format!(r#"{{"access_token":"{padding}"}}"#);
        let empty_token = ResponseTemplate::new(200)
            .set_body_json(json!({ "access_token": "", "expires_in": 3600 }));
        for (answer, expected) in [
            (body(&too_long), "exceeded the size cap"),
            (body("{}"), "malformed JSON"),
            (access_token(0), "unusable"),
            (empty_token, "unusable"),
        ] {
            let (google, client) = google(answer).await;

            for _ in 0..2 {
                let result = client.send("device-token", Instant::now()).await;
                assert!(
                    matches!(&result, SendAttemptResult::Permanent(Error::Fcm(msg)) if msg.contains(expected)),
                    "{expected}: {result:?}"
                );
            }
            // Permanent mint failures coalesce during cooldown and never hit /send.
            let requests = google.received_requests().await.unwrap();
            let paths: Vec<_> = requests.iter().map(|request| request.url.path()).collect();
            assert_eq!(paths, ["/token"], "{expected}");
        }
    }

    #[tokio::test]
    async fn a_push_is_sent_again_if_the_sign_in_may_work_later() {
        let unavailable = ResponseTemplate::new(503).insert_header("retry-after", "30");
        let (_google, client) = google(unavailable).await;

        let result = client.send("device-token", Instant::now()).await;

        let expected = TemporaryFailure {
            status: Some(StatusCode::SERVICE_UNAVAILABLE),
            retry_after: Some(Duration::from_secs(30)),
            throttled: false,
            error: "OAuth token request failed: 503 Service Unavailable".to_string(),
        };
        assert!(
            matches!(&result, SendAttemptResult::Retriable(failure) if *failure == expected),
            "{expected:?}: {result:?}"
        );
    }

    #[tokio::test]
    async fn a_push_is_sent_again_if_the_sign_in_gets_no_whole_answer() {
        let google = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = google.local_addr().unwrap();
        let break_off = async {
            let (mut connection, _) = google.accept().await.unwrap();
            connection.read_exact(&mut [0]).await.unwrap();
            let part = b"HTTP/1.1 200 OK\r\nContent-Length: 128\r\n\r\n{\"access_token\":";
            connection.write_all(part).await.unwrap();
            connection.shutdown().await.unwrap();
            // Bytes left unread would turn the end into a reset, and the client
            // would not see the part.
            connection.read_to_end(&mut Vec::new()).await.unwrap();
        };
        let answering = client_signing_in_at(&format!("http://{address}")).await;
        // Nothing can listen on port 0.
        let unreachable = client_signing_in_at("http://127.0.0.1:0").await;

        let (broken_off, ()) = tokio::join!(answering.send("t", Instant::now()), break_off);
        let no_connection = unreachable.send("t", Instant::now()).await;

        for result in [broken_off, no_connection] {
            assert!(
                matches!(&result, SendAttemptResult::Retriable(failure) if failure.status.is_none()),
                "{result:?}"
            );
        }
    }

    #[tokio::test]
    async fn a_rejected_sign_in_is_a_provider_failure() {
        // Google can repeat a part of the signed request.
        let error = json!({ "error": "invalid_grant", "error_description": "secret" });
        let (_google, client) = google(ResponseTemplate::new(400).set_body_json(error)).await;

        let result = client.send("device-token", Instant::now()).await;

        let expected = "FCM error: OAuth token request failed: 400 Bad Request";
        assert!(
            matches!(&result, SendAttemptResult::Permanent(error) if error.to_string() == expected),
            "{result:?}"
        );
    }

    #[test]
    fn a_message_only_wakes_the_app_and_expires() {
        let message = FcmClient::build_message("test-token", Duration::from_millis(86_399_999));

        assert_eq!(
            serde_json::to_value(&message).unwrap(),
            json!({
                "message": {
                    "token": "test-token",
                    "android": { "priority": "high", "ttl": "86399s" },
                    "data": { "content_available": "true" }
                }
            })
        );
    }

    #[tokio::test]
    async fn a_slow_sign_in_does_not_make_a_push_last_longer() {
        let slow = access_token(3600).set_delay(Duration::from_millis(100));
        let (google, client) = google(slow).await;

        let expires_at = Instant::now() + Duration::from_millis(1050);
        client.send("device-token", expires_at).await;

        let requests = google.received_requests().await.unwrap();
        let push: Value = requests[1].body_json().unwrap();
        assert_eq!(push["message"]["android"]["ttl"], "0s");
    }

    #[tokio::test]
    async fn errors_about_the_device_token_are_not_provider_failures() {
        let client = mock_fcm();
        let expires_at = SystemTime::now() + TOKEN_LIFETIME;
        client.token_cache.seed("access-token", expires_at).await;
        let log = LogCapture::start(tracing::Level::TRACE);
        let with_code = |code| {
            json!({ "status": "device-token", "details": [
                { "@type": "other", "errorCode": 1, "reason": 1 },
                { "@type": FCM_ERROR, "errorCode": code },
            ]})
        };
        let errors = [
            // Senders choose nothing else in the request.
            (400, json!({ "status": "INVALID_ARGUMENT" })),
            (400, with_code("UNREGISTERED")),
            (404, with_code("UNREGISTERED")),
            (403, with_code("SENDER_ID_MISMATCH")),
            (401, with_code("THIRD_PARTY_AUTH_ERROR")),
        ];
        for (status, error) in errors.iter().chain(&errors) {
            let rejection = rejection(*status, error);
            let result = client.handle_response(rejection, "access-token").await;

            assert!(
                matches!(result, SendAttemptResult::InvalidToken),
                "{error}: {result:?}"
            );
        }
        let access_token = client.token_cache.cached_token_value().await;
        assert_eq!(access_token.as_deref(), Some("access-token"));
        let log = log.text();
        for warning in ["a device token of another", "an iOS or web device token"] {
            assert_eq!(log.matches(warning).count(), 1, "{warning}");
        }
        assert_eq!(log.matches("WARN").count(), 2, "{log}");
        assert!(!log.contains("device-token"), "{log}");
    }

    #[tokio::test]
    async fn errors_about_the_server_are_provider_failures() {
        let with_detail = |status, kind, field: &str, code| {
            let detail = json!({ "@type": kind, field: code });
            json!({ "status": status, "details": [detail] })
        };
        let unregistered = with_detail("", FCM_ERROR, "errorCode", "UNREGISTERED");
        let mut too_long = unregistered.clone();
        too_long["message"] = "A".repeat(4 * 1024 * 1024).into();
        let google_code = "type.googleapis.com/google.rpc.ErrorInfo";
        for (status, error, expected) in [
            // The codes tell apart missing rights and an API that is turned off.
            (
                403,
                with_detail(
                    "PERMISSION_DENIED",
                    google_code,
                    "reason",
                    "SERVICE_DISABLED",
                ),
                "FCM permission denied: PERMISSION_DENIED SERVICE_DISABLED (check",
            ),
            (
                403,
                with_detail("", FCM_ERROR, "errorCode", "NEW_ERROR"),
                "FCM permission denied: NEW_ERROR (check",
            ),
            (
                403,
                too_long.clone(),
                "FCM permission denied: PERMISSION_DENIED (check",
            ),
            (
                403,
                json!({ "status": "INVALID_ARGUMENT" }),
                "FCM permission denied: INVALID_ARGUMENT (check",
            ),
            // Such as a wrong project ID. Only FCM's own code says that the
            // device token is not in use any more.
            (
                404,
                json!({ "status": "NOT_FOUND" }),
                "Bad request: NOT_FOUND",
            ),
            (
                404,
                json!({ "status": "INVALID_ARGUMENT" }),
                "Bad request: INVALID_ARGUMENT",
            ),
            (
                404,
                with_detail("UNREGISTERED", google_code, "reason", "UNREGISTERED"),
                "Bad request: UNREGISTERED UNREGISTERED",
            ),
            (404, too_long, "Bad request: NOT_FOUND"),
            (418, unregistered, "Unexpected FCM response status: 418"),
        ] {
            let rejection = rejection(status, &error);
            let result = mock_fcm().handle_response(rejection, "access-token").await;

            assert!(
                matches!(&result, SendAttemptResult::Permanent(error) if error.to_string().contains(expected)),
                "{expected}: {result:?}"
            );
        }
    }

    #[tokio::test]
    async fn unparseable_400_responses_are_permanent_provider_failures() {
        let client = mock_fcm();
        let oversized = format!(
            r#"{{"error":{{"status":"INVALID_ARGUMENT","message":"{}"}}}}"#,
            "A".repeat(4 * 1024 * 1024)
        );
        for raw_body in [
            String::new(),
            "<html>proxy secret-body-text</html>".to_string(),
            r#"{"error":{}}"#.to_string(),
            oversized,
        ] {
            let response: Response = axum::http::Response::builder()
                .status(400)
                .body(raw_body)
                .unwrap()
                .into();
            let result = client.handle_response(response, "access-token").await;
            assert!(
                matches!(
                    &result,
                    SendAttemptResult::Permanent(Error::Fcm(msg))
                        if msg.contains("400 Bad Request")
                            && !msg.contains("secret-body-text")
                            && !msg.contains("INVALID_ARGUMENT")
                ),
                "{result:?}"
            );
        }

        // A parsed 400 whose status is not INVALID_ARGUMENT is also permanent.
        let result = client
            .handle_response(
                rejection(400, &json!({ "status": "FAILED_PRECONDITION" })),
                "access-token",
            )
            .await;
        assert!(
            matches!(
                &result,
                SendAttemptResult::Permanent(Error::Fcm(msg)) if msg == "Bad request: FAILED_PRECONDITION"
            ),
            "{result:?}"
        );
    }

    #[tokio::test]
    async fn only_a_rejected_access_token_is_replaced() {
        let client = mock_fcm();
        let expires_at = SystemTime::now() + TOKEN_LIFETIME;
        client.token_cache.seed("newer", expires_at).await;
        for (status_str, rejected, cached) in [
            ("UNAUTHENTICATED", "older", Some("newer")),
            ("INVALID_ARGUMENT", "older", Some("newer")),
            ("UNAUTHENTICATED", "newer", None),
        ] {
            let rejection = rejection(401, &json!({ "status": status_str }));
            let result = client.handle_response(rejection, rejected).await;

            assert!(
                matches!(result, SendAttemptResult::AuthRejected(_)),
                "{status_str}: {result:?}"
            );
            let access_token = client.token_cache.cached_token_value().await;
            assert_eq!(access_token.as_deref(), cached);
        }
    }

    #[test]
    fn pushes_go_to_the_project_of_the_config_or_else_of_the_account() {
        let send_url = |config: &str, account: &str| {
            let config = json!({ "project_id": config });
            let account = json!({
                "project_id": account, "private_key": "", "client_email": "", "token_uri": "",
            });
            FcmClient::with_key(
                &serde_json::from_value(config).unwrap(),
                serde_json::from_value(account).unwrap(),
                EncodingKey::from_secret(b""),
                Metrics::new(),
            )
            .map(|client| client.send_url)
        };
        for (config, account, used) in [
            ("config-1", "account-1", "config-1"),
            ("", "account-1", "account-1"),
        ] {
            assert_eq!(
                send_url(config, account).unwrap(),
                format!("https://fcm.googleapis.com/v1/projects/{used}/messages:send")
            );
        }
        // It must not change where the pushes go.
        let elsewhere = "x/../../admin/v1";
        for (config, account) in [(elsewhere, "account-1"), ("", elsewhere), ("", "")] {
            let error = send_url(config, account).unwrap_err().to_string();
            assert!(error.contains("Invalid FCM project ID"), "{error}");
        }
    }

    #[tokio::test]
    async fn an_account_file_that_cannot_be_used_is_an_error() {
        let account = service_account_file("");
        let account = std::fs::read_to_string(account.path()).unwrap();
        // JSON in a JSON string. The parser would show it in its error.
        let encoded_twice = file_with(&Value::from(account.as_str()).to_string());
        let mut public_key: Value = serde_json::from_str(&account).unwrap();
        public_key["private_key"] = SERVICE_ACCOUNT_PUBLIC_KEY.into();
        let public_key = file_with(&public_key.to_string());
        let bad_token_uri = service_account_file("https://evil.example/token");
        for (path, expected) in [
            // The account itself instead of its path.
            (Path::new(&account), "Failed to read"),
            (encoded_twice.path(), "holds no service account"),
            (public_key.path(), "Failed to sign"),
            (bad_token_uri.path(), "token_uri"),
        ] {
            let error = client_with_account_file(path).await.err().unwrap();
            let error = error.to_string();
            assert!(error.contains(expected), "{error}");
            assert!(error.contains("fcm.service_account_path"), "{error}");
            assert!(!error.contains("KEY-----"), "{error}");
            assert!(!error.contains("evil.example"), "{error}");
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn account_file_permissions_enforce_owner_and_group_policy() {
        use std::fs::{Permissions, set_permissions};
        use std::os::unix::fs::PermissionsExt;

        let account = service_account_file("");
        let account_json = std::fs::read_to_string(account.path()).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("secret-fcm-account-marker.json");
        std::fs::write(&path, &account_json).unwrap();
        let path_str = path.to_string_lossy().into_owned();

        // World-readable/accessible modes are rejected without leaking the path.
        for mode in [0o644, 0o604, 0o666, 0o601] {
            set_permissions(&path, Permissions::from_mode(mode)).unwrap();
            let err = client_with_account_file(&path)
                .await
                .err()
                .unwrap_or_else(|| panic!("mode {mode:03o} must be rejected"));
            let msg = err.to_string();
            assert!(
                matches!(&err, Error::Fcm(_)),
                "mode {mode:03o}: expected Error::Fcm, got {err:?}"
            );
            assert!(
                msg.contains("fcm.service_account_path"),
                "mode {mode:03o}: {msg}"
            );
            assert!(
                msg.contains(&format!("{mode:03o}")),
                "mode {mode:03o}: {msg}"
            );
            assert!(msg.contains("chmod 600"), "mode {mode:03o}: {msg}");
            assert!(
                !msg.contains("secret-fcm-account-marker"),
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
            let client = client_with_account_file(&path).await;
            assert!(
                client.is_ok(),
                "mode {mode:03o} should succeed: {:?}",
                client.err()
            );
            let output = log.text();
            assert!(output.contains("WARN"), "mode {mode:03o}: {output}");
            assert!(
                output.contains("fcm.service_account_path"),
                "mode {mode:03o}: {output}"
            );
            assert!(
                output.contains(&format!("{mode:03o}")),
                "mode {mode:03o}: {output}"
            );
            assert!(
                !output.contains("secret-fcm-account-marker"),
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
            let client = client_with_account_file(&path).await;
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
    async fn account_file_rejects_oversized_empty_and_missing_files_without_leaking_path() {
        let account = service_account_file("");
        let account_json = std::fs::read_to_string(account.path()).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let oversized = dir.path().join("oversized-fcm-account-marker.json");
        let empty = dir.path().join("empty-fcm-account-marker.json");
        let missing = dir.path().join("missing-fcm-account-marker.json");

        // Trailing spaces keep the oversized file valid JSON so only the size cap rejects it.
        let oversized_content = format!(
            "{account_json}{}",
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
            (&oversized, "oversized-fcm-account-marker", "size exceeds"),
            (&empty, "empty-fcm-account-marker", "is empty"),
            (&missing, "missing-fcm-account-marker", "Failed to read"),
        ] {
            let err = client_with_account_file(path)
                .await
                .err()
                .unwrap_or_else(|| panic!("{marker} must fail"));
            let msg = err.to_string();
            assert!(matches!(&err, Error::Fcm(_)), "{marker}: {err:?}");
            assert!(msg.contains("fcm.service_account_path"), "{marker}: {msg}");
            assert!(msg.contains(expected), "{marker}: {msg}");
            assert!(!msg.contains(marker), "{marker} leaked filename: {msg}");
        }
    }

    #[test]
    fn only_text_that_could_be_an_fcm_token_is_sent() {
        let encoded = |text: &str| FcmClient::encode_token(text.as_bytes());

        let token = "cZx1AbC-dEf:APA91bH-Token_value.with-allowed_chars0123456789";
        assert_eq!(encoded(token).unwrap().as_str(), token);
        for text in ["a b", "a\tb", "a\nb", "a\0b", "tok\u{e9}n", "a/b", "a!b"] {
            assert!(encoded(text).is_none(), "{text:?}");
        }
    }
}
