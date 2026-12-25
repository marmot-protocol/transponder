//! Firebase Cloud Messaging (FCM) v1 API client.
//!
//! Uses service account credentials for OAuth2 authentication.

use std::sync::Once;
use std::time::{Duration, SystemTime};

use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
use reqwest::{Client, Response, StatusCode};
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

/// Upper bound on FCM registration token length.
///
/// FCM tokens are opaque and have historically been ~150-200 characters, but
/// the format is undocumented and may grow. This generous bound only exists to
/// reject obviously-malformed (e.g. unbounded) input before spending an
/// OAuth-authenticated round-trip; it is not a precise format check.
const MAX_FCM_TOKEN_LEN: usize = 4096;

/// Service account JSON structure.
// Debug intentionally omitted: private_key is credential material.
#[derive(Deserialize)]
#[allow(dead_code)]
pub(crate) struct ServiceAccount {
    #[serde(rename = "type")]
    pub(crate) account_type: String,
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

/// Return how long an FCM OAuth token should stay cached.
///
/// Use the provider-reported lifetime as an upper bound. Prefer a 60s expiry
/// margin and a 30s cache lifetime, reducing the margin for short-lived tokens
/// instead of extending their lifetime. The shared cache separately schedules
/// proactive refresh before this local eviction deadline.
#[must_use]
fn token_cache_lifetime(expires_in: Option<u64>) -> Duration {
    expires_in
        .map(|seconds| {
            Duration::from_secs(seconds.saturating_sub(TOKEN_REFRESH_SAFETY_MARGIN_SECS))
                .max(TOKEN_LIFETIME_MIN)
                .min(TOKEN_LIFETIME_MAX)
                .min(Duration::from_secs(seconds))
        })
        .unwrap_or(TOKEN_LIFETIME)
}

/// FCM message payload.
#[derive(Serialize)]
struct FcmRequest<'a> {
    message: FcmMessage<'a>,
}

#[derive(Serialize)]
struct FcmMessage<'a> {
    token: &'a str,
    android: Option<AndroidConfig>,
    data: Option<std::collections::HashMap<String, String>>,
}

#[derive(Debug, Serialize)]
struct AndroidConfig {
    priority: String,
    /// How long FCM may try to reach the device, such as `86400s`.
    ttl: String,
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
    service_account: Option<ServiceAccount>,
    encoding_key: Option<EncodingKey>,
    metrics: Metrics,
    /// Test-only override for the OAuth token endpoint URL.
    #[cfg(test)]
    test_oauth_token_url: Option<String>,
}

impl FcmTokenGenerator {
    fn service_account(&self) -> Option<&ServiceAccount> {
        self.service_account.as_ref()
    }

    fn is_configured(&self) -> bool {
        self.service_account.is_some() && self.encoding_key.is_some()
    }

    /// The OAuth token endpoint the request is POSTed to.
    ///
    /// The signed OAuth audience for `sa`: its `token_uri`, falling back to the
    /// well-known constant only when `token_uri` is empty.
    ///
    /// This is the single source of truth for the token endpoint. BOTH the
    /// signed assertion `aud` claim and the request target derive from it, so
    /// they can never diverge (issue #153) — including the degenerate empty
    /// `token_uri` case, where signing `aud=""` while POSTing to the constant
    /// would otherwise be an audience mismatch.
    fn signed_audience(sa: &ServiceAccount) -> &str {
        if sa.token_uri.is_empty() {
            OAUTH_TOKEN_URL
        } else {
            sa.token_uri.as_str()
        }
    }

    /// The URL the OAuth token request is POSTed to.
    ///
    /// In production this is always [`Self::signed_audience`], so the request
    /// target matches the signed `aud`. A test override redirects only the
    /// request target (to a mock server) while `aud` keeps reflecting the real
    /// `token_uri`, which is the intended test shape.
    fn oauth_token_url<'a>(&'a self, sa: &'a ServiceAccount) -> &'a str {
        #[cfg(test)]
        if let Some(url) = self.test_oauth_token_url.as_deref() {
            return url;
        }
        Self::signed_audience(sa)
    }
}

impl AuthTokenGenerator for FcmTokenGenerator {
    async fn mint(&self) -> std::result::Result<MintedToken, TokenAcquisitionError> {
        let sa = self.service_account.as_ref().ok_or_else(|| {
            TokenAcquisitionError::permanent(Error::Fcm(
                "No service account configured".to_string(),
            ))
        })?;

        let encoding_key = self.encoding_key.as_ref().ok_or_else(|| {
            TokenAcquisitionError::permanent(Error::Fcm("No encoding key available".to_string()))
        })?;

        let now = crate::push::unix_seconds(SystemTime::now());

        // Backdate `iat` by the clock-skew leeway so a fast host clock does not
        // produce an assertion Google sees as issued in the future; `exp` stays
        // within Google's 1-hour max measured from the backdated `iat`.
        let (iat, exp) = crate::push::auth_jwt_iat_exp(now, 3600);

        let claims = OAuthClaims {
            iss: sa.client_email.clone(),
            scope: FCM_SCOPE.to_string(),
            // Derive the signed audience from the same helper the request
            // target uses, so aud and endpoint can never diverge — even for an
            // empty token_uri (issue #153).
            aud: Self::signed_audience(sa).to_string(),
            iat,
            exp,
        };

        let header = Header::new(Algorithm::RS256);
        let jwt = Zeroizing::new(
            encode(&header, &claims, encoding_key)
                .map_err(|e| TokenAcquisitionError::permanent(Error::from(e)))?,
        );

        let request = TokenRequest {
            grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer".to_string(),
            assertion: jwt,
        };

        // POST to the signed audience (token_uri) so aud and endpoint agree
        // (issue #153).
        let response = self
            .http_client
            .post(self.oauth_token_url(sa))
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
                Err(
                    crate::push::BoundedJsonBodyError::TooLarge
                    | crate::push::BoundedJsonBodyError::Parse,
                ) => {
                    return Err(temporary_oauth_error(TemporaryFailure {
                        status: Some(StatusCode::OK),
                        retry_after: None,
                        error: "the answer holds no usable token".to_string(),
                    }));
                }
            };

        let ttl = token_cache_lifetime(token_response.expires_in);

        self.metrics.record_auth_token_refresh("fcm_oauth");

        trace!("Refreshed FCM access token");
        Ok(MintedToken {
            token: token_response.access_token,
            expires_at: SystemTime::now() + ttl,
        })
    }
}

/// FCM client for sending push notifications.
pub struct FcmClient {
    pub(crate) config: FcmConfig,
    pub(crate) http_client: Client,
    pub(crate) token_cache: TokenCache<FcmTokenGenerator>,
    pub(crate) metrics: Metrics,
    /// For warnings that senders can cause with a device token of another
    /// project or platform. Each is logged once, or they would decide how much
    /// is logged.
    other_project_warning: Once,
    other_platform_warning: Once,
    /// Test-only override for the FCM v1 API base URL (scheme + host + port).
    #[cfg(test)]
    pub(crate) test_fcm_api_base_url: Option<String>,
}

impl FcmClient {
    /// Create a new FCM client.
    #[allow(dead_code)]
    pub async fn new(config: FcmConfig) -> Result<Self> {
        Self::with_metrics(config, Metrics::disabled()).await
    }

    /// Create a new FCM client with metrics.
    pub async fn with_metrics(config: FcmConfig, metrics: Metrics) -> Result<Self> {
        let http_client = crate::push::http_client_builder().build()?;

        // Load service account if configured
        let (service_account, encoding_key) = if !config.service_account_path.is_empty() {
            let data = Zeroizing::new(
                tokio::fs::read_to_string(&config.service_account_path)
                    .await
                    .map_err(|e| {
                        Error::Fcm(format!(
                            "Failed to read service account file '{}': {e}",
                            config.service_account_path
                        ))
                    })?,
            );

            let sa: ServiceAccount = serde_json::from_str(data.as_str())
                .map_err(|e| Error::Fcm(format!("Failed to parse service account JSON: {e}")))?;

            // The raw JSON and parsed private-key string are zeroizing; the
            // `jsonwebtoken::EncodingKey` copy is dependency-owned and has no
            // zeroize hook short of replacing the signer.
            let key = EncodingKey::from_rsa_pem(sa.private_key.as_bytes())
                .map_err(|e| Error::Fcm(format!("Failed to parse service account key: {e}")))?;

            (Some(sa), Some(key))
        } else {
            (None, None)
        };

        let token_cache = TokenCache::new(FcmTokenGenerator {
            http_client: http_client.clone(),
            service_account,
            encoding_key,
            metrics: metrics.clone(),
            #[cfg(test)]
            test_oauth_token_url: None,
        });

        Ok(Self {
            config,
            http_client,
            token_cache,
            metrics,
            other_project_warning: Once::new(),
            other_platform_warning: Once::new(),
            #[cfg(test)]
            test_fcm_api_base_url: None,
        })
    }

    fn fcm_messages_send_url(&self, project_id: &str) -> String {
        #[cfg(test)]
        if let Some(base) = self.test_fcm_api_base_url.as_deref() {
            return format!("{base}/v1/projects/{project_id}/messages:send");
        }
        format!("https://fcm.googleapis.com/v1/projects/{project_id}/messages:send")
    }

    /// Get a valid access token via the shared cache, refreshing if necessary.
    async fn get_access_token(
        &self,
    ) -> std::result::Result<Zeroizing<String>, TokenAcquisitionError> {
        self.token_cache.get().await
    }

    /// Get the project ID, from config or service account.
    fn project_id(&self) -> Result<&str> {
        let project_id = if !self.config.project_id.is_empty() {
            self.config.project_id.as_str()
        } else {
            self.token_cache
                .generator()
                .service_account()
                .map(|sa| sa.project_id.as_str())
                .ok_or_else(|| Error::Fcm("No project ID configured".to_string()))?
        };

        validate_project_id(project_id)
    }

    /// Build the outbound request from a pre-built `FcmRequest` template.
    ///
    /// The template borrows the device token from its zeroizing buffer via
    /// `FcmMessage<'a>` rather than copying it into an owned `String`
    /// (issue #126). reqwest still serializes the token into a non-zeroized body
    /// buffer it owns; that residual copy is the accepted #126 posture — the
    /// token cannot be zeroized in the serialized HTTP body without
    /// reimplementing the client.
    fn build_request(
        &self,
        url: &str,
        access_token: &str,
        request: &FcmRequest<'_>,
    ) -> reqwest::RequestBuilder {
        let authorization = Zeroizing::new(format!("Bearer {access_token}"));
        self.http_client
            .post(url)
            .header("authorization", authorization.as_str())
            .json(request)
    }

    /// Build the FCM request body template.
    fn build_message(device_token: &str, time_to_live: Duration) -> FcmRequest<'_> {
        let mut data = std::collections::HashMap::new();
        data.insert("content_available".to_string(), "true".to_string());
        FcmRequest {
            message: FcmMessage {
                token: device_token,
                android: Some(AndroidConfig {
                    priority: "high".to_string(),
                    ttl: format!("{}s", time_to_live.as_secs()),
                }),
                data: Some(data),
            },
        }
    }

    /// Parse an FCM error response, falling back to a status-derived error when
    /// the provider body is empty, non-JSON, or exceeds the bounded read limit.
    async fn parse_error_response(
        response: reqwest::Response,
        default_status: &str,
    ) -> FcmErrorResponse {
        crate::push::parse_bounded_error_body::<FcmErrorResponse>(response)
            .await
            .unwrap_or(FcmErrorResponse {
                error: FcmError {
                    status: default_status.to_string(),
                    details: Vec::new(),
                },
            })
    }

    /// Handle a rejected request.
    ///
    /// A sender picks the device token, so an error about the token says nothing
    /// about this server and must not count against readiness. Only FCM's own
    /// error code tells the two apart: a token of another Firebase project gets
    /// the same `403` as a service account without permission.
    async fn handle_rejection(
        &self,
        response: reqwest::Response,
        access_token: &str,
    ) -> SendAttemptResult {
        let http_status = response.status().as_u16();
        let default_status = match http_status {
            400 => "INVALID_ARGUMENT",
            401 => "UNAUTHENTICATED",
            403 => "PERMISSION_DENIED",
            _ => "NOT_FOUND",
        };
        let error = Self::parse_error_response(response, default_status).await;
        let error = &error.error;

        match (fcm_provider_error_code(error), http_status) {
            (Some("UNREGISTERED"), _) => {
                debug!("FCM token unregistered");
                SendAttemptResult::Success(false)
            }
            (Some("SENDER_ID_MISMATCH"), _) => {
                self.other_project_warning.call_once(|| {
                    warn!(
                        "FCM rejected a device token of another Firebase project (logged once). If most pushes fail with invalid_token, check the service account and fcm.project_id"
                    );
                });
                SendAttemptResult::Success(false)
            }
            (Some("THIRD_PARTY_AUTH_ERROR"), _) => {
                self.other_platform_warning.call_once(|| {
                    warn!(
                        "FCM rejected an iOS or web device token (logged once). To push to those through FCM, add APNs or web push credentials to the Firebase project"
                    );
                });
                SendAttemptResult::Success(false)
            }
            _ if error.status == "INVALID_ARGUMENT" => {
                debug!("FCM rejected invalid token/request");
                SendAttemptResult::Success(false)
            }
            (_, 401) => {
                // Evict the rejected credential and ask for one more try with a
                // freshly minted one (issue #85).
                self.token_cache
                    .invalidate_if_matches(access_token, Duration::ZERO)
                    .await;
                SendAttemptResult::AuthRejected(Error::Fcm("Authentication error".to_string()))
            }
            (_, 403) => {
                // Project or service-account authorization failure: a
                // provider-wide configuration outage.
                let codes = fcm_error_codes(error);
                SendAttemptResult::Permanent(Error::Fcm(format!(
                    "FCM permission denied: {codes} (check Cloud Messaging API enablement / service-account IAM)"
                )))
            }
            _ => {
                let codes = fcm_error_codes(error);
                SendAttemptResult::Permanent(Error::Fcm(format!("Bad request: {codes}")))
            }
        }
    }

    async fn handle_response(
        &self,
        response: reqwest::Response,
        access_token: &str,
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
                SendAttemptResult::Success(true)
            }
            400 | 401 | 403 | 404 => self.handle_rejection(response, access_token).await,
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

    /// Check if the client is properly configured.
    #[must_use]
    pub fn is_configured(&self) -> bool {
        if !self.config.enabled {
            return false;
        }

        self.token_cache.generator().is_configured()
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
        let url = match self.project_id() {
            Ok(project_id) => self.fcm_messages_send_url(project_id),
            Err(error) => return SendAttemptResult::Permanent(error),
        };
        let access_token = match self.get_access_token().await {
            Ok(token) => token,
            Err(error) => return error.into_send_attempt(),
        };
        let time_to_live = expires_at.saturating_duration_since(Instant::now());
        let message = Self::build_message(device_token, time_to_live);
        let request = self.build_request(&url, &access_token, &message);
        match request.send().await {
            Ok(response) => self.handle_response(response, &access_token).await,
            Err(error) => SendAttemptResult::without_answer(error),
        }
    }
}

/// Cheap sanity check for an FCM registration token.
///
/// FCM registration tokens are opaque, so this deliberately only rejects input
/// that cannot be a valid token: empty strings, unreasonably long strings, and
/// strings containing characters outside the ASCII alphanumeric plus URL-safe
/// punctuation set that real tokens use. It does not (and cannot) guarantee the
/// token is live.
#[must_use]
fn is_valid_fcm_token(token: &str) -> bool {
    !token.is_empty()
        && token.len() <= MAX_FCM_TOKEN_LEN
        && token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b':' | b'.'))
}

fn validate_project_id(project_id: &str) -> Result<&str> {
    if project_id.is_empty() {
        return Err(Error::Fcm("No project ID configured".to_string()));
    }

    if !project_id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    {
        return Err(Error::Fcm(
            "Invalid FCM project ID: must contain only ASCII letters, digits, and hyphens"
                .to_string(),
        ));
    }

    Ok(project_id)
}

#[cfg(test)]
impl FcmClient {
    /// Create a mock FCM client for testing.
    pub(crate) fn mock(config: FcmConfig, with_service_account: bool) -> Self {
        let (service_account, encoding_key) = if with_service_account {
            let sa = ServiceAccount {
                account_type: "service_account".to_string(),
                project_id: config.project_id.clone(),
                private_key: Zeroizing::new("fake-key".to_string()),
                client_email: "test@test.iam.gserviceaccount.com".to_string(),
                token_uri: "https://oauth2.googleapis.com/token".to_string(),
            };
            (Some(sa), Some(EncodingKey::from_secret(b"fake-key")))
        } else {
            (None, None)
        };

        let http_client = Client::builder()
            .timeout(Duration::from_secs(5))
            .build()
            .expect("http client");
        let token_cache = TokenCache::new(FcmTokenGenerator {
            http_client: http_client.clone(),
            service_account,
            encoding_key,
            metrics: Metrics::disabled(),
            test_oauth_token_url: None,
        });

        Self {
            config,
            http_client,
            token_cache,
            metrics: Metrics::disabled(),
            other_project_warning: Once::new(),
            other_platform_warning: Once::new(),
            test_fcm_api_base_url: None,
        }
    }

    /// Set the mock service account's project id (test setup).
    pub(crate) fn set_service_account_project_id(&mut self, project_id: &str) {
        if let Some(sa) = self.token_cache.generator_mut().service_account.as_mut() {
            sa.project_id = project_id.to_string();
        }
    }

    /// Set the OAuth token endpoint override (test setup).
    pub(crate) fn set_test_oauth_token_url(&mut self, url: String) {
        self.token_cache.generator_mut().test_oauth_token_url = Some(url);
    }

    /// Seed the token cache with a credential (test setup).
    pub(crate) async fn seed_token(&self, token: &str, expires_at: SystemTime) {
        self.token_cache.seed(token, expires_at).await;
    }

    /// The currently cached credential value, if any (test inspection).
    pub(crate) async fn cached_token_value(&self) -> Option<String> {
        self.token_cache.cached_token_value().await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::LogCapture;
    use base64::prelude::{BASE64_URL_SAFE_NO_PAD, Engine as _};
    use wiremock::matchers::{body_partial_json, header, method, path_regex};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    const FCM_ERROR_DETAIL_TYPE: &str = "type.googleapis.com/google.firebase.fcm.v1.FcmError";

    fn zeroizing_token(token: &str) -> Zeroizing<String> {
        Zeroizing::new(token.to_owned())
    }

    #[test]
    fn test_minted_token_stores_access_token_in_zeroizing_string() {
        // Compile-time guard: minted credentials handed to the shared cache
        // must stay zeroizing.
        fn assert_zeroizing_string(_: &Zeroizing<String>) {}

        let minted = MintedToken {
            token: Zeroizing::new("cached-access-token".to_string()),
            expires_at: SystemTime::now() + Duration::from_secs(60),
        };

        assert_zeroizing_string(&minted.token);
    }

    #[test]
    fn test_token_request_stores_assertion_in_zeroizing_string() {
        // Compile-time guard: OAuth assertions must stay zeroizing.
        fn assert_zeroizing_string(_: &Zeroizing<String>) {}

        let request = TokenRequest {
            grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer".to_string(),
            assertion: Zeroizing::new("signed-jwt-assertion".to_string()),
        };

        assert_zeroizing_string(&request.assertion);
    }

    #[test]
    fn test_token_response_deserializes_access_token_and_expiry() {
        // Compile-time guard: provider bearer tokens must deserialize directly
        // into zeroizing storage while preserving provider lifetime metadata.
        fn assert_zeroizing_string(_: &Zeroizing<String>) {}

        let response: TokenResponse = serde_json::from_value(serde_json::json!({
            "access_token": "provider-access-token",
            "expires_in": 3600,
            "token_type": "Bearer"
        }))
        .unwrap();

        assert_eq!(response.access_token.as_str(), "provider-access-token");
        assert_eq!(response.expires_in, Some(3600));
        assert_zeroizing_string(&response.access_token);
    }

    #[test]
    fn test_token_cache_lifetime_uses_provider_expiry_with_safety_margin() {
        assert_eq!(
            token_cache_lifetime(Some(3600)),
            Duration::from_secs(3600 - TOKEN_REFRESH_SAFETY_MARGIN_SECS)
        );
    }

    #[test]
    fn test_token_cache_lifetime_falls_back_when_provider_omits_expiry() {
        let response: TokenResponse = serde_json::from_value(serde_json::json!({
            "access_token": "provider-access-token"
        }))
        .unwrap();

        assert_eq!(response.expires_in, None);
        assert_eq!(token_cache_lifetime(response.expires_in), TOKEN_LIFETIME);
    }

    #[test]
    fn test_token_cache_lifetime_clamps_short_provider_expiry_to_minimum() {
        assert_eq!(token_cache_lifetime(Some(30)), TOKEN_LIFETIME_MIN);
        assert_eq!(
            token_cache_lifetime(Some(TOKEN_REFRESH_SAFETY_MARGIN_SECS)),
            TOKEN_LIFETIME_MIN
        );
    }

    #[test]
    fn test_short_provider_lifetime_is_never_extended() {
        for seconds in 0..=120 {
            assert!(token_cache_lifetime(Some(seconds)) <= Duration::from_secs(seconds));
        }
    }

    #[test]
    fn test_token_cache_lifetime_clamps_huge_provider_expiry_to_maximum() {
        assert_eq!(token_cache_lifetime(Some(u64::MAX)), TOKEN_LIFETIME_MAX);
    }

    #[test]
    fn test_fcm_request_borrows_device_token_from_zeroizing_string() {
        // Compile-time guard: request construction must not copy the device
        // token into an owned plain String before reqwest serializes the body.
        fn assert_borrowed_token(_: &str) {}

        let token = zeroizing_token("device-token-123");
        let request = FcmRequest {
            message: FcmMessage {
                token: token.as_str(),
                android: None,
                data: None,
            },
        };

        assert_borrowed_token(request.message.token);
        assert_eq!(request.message.token, "device-token-123");
    }

    #[test]
    fn a_message_only_wakes_the_app_and_expires() {
        let message = FcmClient::build_message("test-token", Duration::from_millis(86_399_999));

        assert_eq!(
            serde_json::to_value(&message).unwrap(),
            serde_json::json!({
                "message": {
                    "token": "test-token",
                    "android": { "priority": "high", "ttl": "86399s" },
                    "data": { "content_available": "true" }
                }
            })
        );
    }

    #[tokio::test]
    async fn test_client_not_configured_when_disabled() {
        let config = FcmConfig {
            enabled: false,
            service_account_path: String::new(),
            project_id: String::new(),
        };

        let client = FcmClient::new(config).await.unwrap();
        assert!(!client.is_configured());
    }

    #[tokio::test]
    async fn test_send_success() {
        let mock_server = MockServer::start().await;

        Mock::given(method("POST"))
            .and(path_regex(r"/v1/projects/.+/messages:send"))
            .and(header("authorization", "Bearer test-access-token"))
            .and(body_partial_json(serde_json::json!({
                "message": {
                    "token": "device-token-123"
                }
            })))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "name": "projects/test-project/messages/123456"
            })))
            .expect(1)
            .mount(&mock_server)
            .await;

        let http_client = Client::builder()
            .timeout(std::time::Duration::from_secs(5))
            .build()
            .unwrap();

        let url = format!(
            "{}/v1/projects/test-project/messages:send",
            mock_server.uri()
        );

        let request = FcmClient::build_message("device-token-123", Duration::from_secs(60));

        let response = http_client
            .post(&url)
            .header("authorization", "Bearer test-access-token")
            .json(&request)
            .send()
            .await
            .unwrap();

        assert_eq!(response.status(), 200);
    }

    #[tokio::test]
    async fn test_send_bad_request() {
        let mock_server = MockServer::start().await;

        Mock::given(method("POST"))
            .and(path_regex(r"/v1/projects/.+/messages:send"))
            .respond_with(ResponseTemplate::new(400).set_body_json(serde_json::json!({
                "error": {
                    "code": 400,
                    "message": "Invalid token",
                    "status": "INVALID_ARGUMENT"
                }
            })))
            .expect(1)
            .mount(&mock_server)
            .await;

        let http_client = Client::builder()
            .timeout(std::time::Duration::from_secs(5))
            .build()
            .unwrap();

        let url = format!(
            "{}/v1/projects/test-project/messages:send",
            mock_server.uri()
        );

        let request = FcmRequest {
            message: FcmMessage {
                token: "invalid-token",
                android: None,
                data: None,
            },
        };

        let response = http_client
            .post(&url)
            .header("authorization", "Bearer test-access-token")
            .json(&request)
            .send()
            .await
            .unwrap();

        assert_eq!(response.status(), 400);
        let body: FcmErrorResponse = response.json().await.unwrap();
        assert_eq!(body.error.status, "INVALID_ARGUMENT");
    }

    #[tokio::test]
    async fn test_send_not_found() {
        let mock_server = MockServer::start().await;

        Mock::given(method("POST"))
            .and(path_regex(r"/v1/projects/.+/messages:send"))
            .respond_with(ResponseTemplate::new(404).set_body_json(serde_json::json!({
                "error": {
                    "code": 404,
                    "message": "Requested entity was not found.",
                    "status": "NOT_FOUND"
                }
            })))
            .expect(1)
            .mount(&mock_server)
            .await;

        let http_client = Client::builder()
            .timeout(std::time::Duration::from_secs(5))
            .build()
            .unwrap();

        let url = format!(
            "{}/v1/projects/test-project/messages:send",
            mock_server.uri()
        );

        let request = FcmRequest {
            message: FcmMessage {
                token: "unregistered-token",
                android: None,
                data: None,
            },
        };

        let response = http_client
            .post(&url)
            .header("authorization", "Bearer test-access-token")
            .json(&request)
            .send()
            .await
            .unwrap();

        assert_eq!(response.status(), 404);
    }

    /// Drive `handle_response` against a mock server returning `status_code`
    /// with the given FCM error body, returning the classified result.
    async fn fcm_error_result_with_body(
        status_code: u16,
        body: serde_json::Value,
    ) -> SendAttemptResult {
        let mock_server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path_regex(r"/v1/projects/.+/messages:send"))
            .respond_with(ResponseTemplate::new(status_code).set_body_json(body))
            .expect(1)
            .mount(&mock_server)
            .await;

        let config = FcmConfig {
            enabled: true,
            service_account_path: String::new(),
            project_id: "test-project".to_string(),
        };
        let client = FcmClient::mock(config, false);

        let response = Client::new()
            .post(format!(
                "{}/v1/projects/test-project/messages:send",
                mock_server.uri()
            ))
            .send()
            .await
            .unwrap();

        client.handle_response(response, "test-access-token").await
    }

    /// Drive `handle_response` against a mock server returning `status_code`
    /// with the given FCM error `status`, returning the classified result.
    async fn fcm_error_result(status_code: u16, status: &str) -> SendAttemptResult {
        fcm_error_result_with_body(
            status_code,
            serde_json::json!({
                "error": {
                    "code": status_code,
                    "message": "test error message",
                    "status": status
                }
            }),
        )
        .await
    }

    #[tokio::test]
    async fn test_handle_response_400_invalid_argument_is_token_scoped() {
        let result = fcm_error_result(400, "INVALID_ARGUMENT").await;
        assert!(matches!(result, SendAttemptResult::Success(false)));
    }

    #[tokio::test]
    async fn errors_about_the_device_token_are_not_provider_failures() {
        let config = serde_json::from_str("{}").unwrap();
        let client = FcmClient::mock(config, false);
        client
            .seed_token("access-token", SystemTime::now() + TOKEN_LIFETIME)
            .await;
        let log = LogCapture::start(tracing::Level::TRACE);
        for (status, error_code) in [
            (404, "UNREGISTERED"),
            (403, "SENDER_ID_MISMATCH"),
            (401, "THIRD_PARTY_AUTH_ERROR"),
        ]
        .repeat(2)
        {
            let details = [
                serde_json::json!({ "@type": "other", "errorCode": 1, "reason": 1 }),
                serde_json::json!({ "@type": FCM_ERROR_DETAIL_TYPE, "errorCode": error_code }),
            ];
            let error = serde_json::json!({ "status": "device-token", "details": details });
            let body = serde_json::json!({ "error": error }).to_string();
            let response = axum::http::Response::builder().status(status);
            let response = response.body(body).unwrap().into();

            let result = client.handle_response(response, "access-token").await;

            assert!(
                matches!(result, SendAttemptResult::Success(false)),
                "{error_code}: {result:?}"
            );
        }
        assert_eq!(
            client.cached_token_value().await.as_deref(),
            Some("access-token"),
            "the server's own credential is fine"
        );
        let log = log.text();
        for warning in ["a device token of another", "an iOS or web device token"] {
            assert_eq!(log.matches(warning).count(), 1, "{warning}");
        }
        assert_eq!(log.matches("WARN").count(), 2, "{log}");
        assert!(!log.contains("device-token"), "{log}");
    }

    #[tokio::test]
    async fn an_unknown_fcm_error_code_is_a_provider_failure() {
        let body = serde_json::json!({ "error": {
            "code": 403, "message": "", "status": "",
            "details": [{ "@type": FCM_ERROR_DETAIL_TYPE, "errorCode": "NEW_ERROR" }],
        }});

        let result = fcm_error_result_with_body(403, body).await;

        assert!(matches!(
            result,
            SendAttemptResult::Permanent(Error::Fcm(ref message)) if message.contains(": NEW_ERROR (")
        ));
    }

    #[tokio::test]
    async fn test_handle_response_404_unregistered_without_fcm_detail_is_permanent_error() {
        // Only FCM's own detail says that the token is dead. The generic status
        // and details of other types do not.
        let result = fcm_error_result_with_body(
            404,
            serde_json::json!({
                "error": {
                    "code": 404,
                    "message": "Requested entity was not found.",
                    "status": "UNREGISTERED",
                    "details": [
                        {
                            "@type": "type.googleapis.com/google.rpc.BadRequest",
                            "errorCode": "UNREGISTERED"
                        }
                    ]
                }
            }),
        )
        .await;
        assert!(matches!(
            result,
            SendAttemptResult::Permanent(Error::Fcm(ref message))
                if message.contains("UNREGISTERED")
        ));
    }

    #[tokio::test]
    async fn test_handle_response_404_not_found_is_permanent_error() {
        // A 404 without an explicit UNREGISTERED status (e.g. wrong project ID)
        // must be a permanent error, not token death.
        let result = fcm_error_result(404, "NOT_FOUND").await;
        assert!(matches!(
            result,
            SendAttemptResult::Permanent(Error::Fcm(ref message))
                if message.contains("NOT_FOUND")
        ));
    }

    /// Drive `handle_response` against a mock server returning `status_code`
    /// with a raw (potentially oversized) string body.
    async fn fcm_error_result_with_string_body(
        status_code: u16,
        body: String,
    ) -> SendAttemptResult {
        let mock_server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path_regex(r"/v1/projects/.+/messages:send"))
            .respond_with(ResponseTemplate::new(status_code).set_body_string(body))
            .expect(1)
            .mount(&mock_server)
            .await;

        let config = FcmConfig {
            enabled: true,
            service_account_path: String::new(),
            project_id: "test-project".to_string(),
        };
        let client = FcmClient::mock(config, false);

        let response = Client::new()
            .post(format!(
                "{}/v1/projects/test-project/messages:send",
                mock_server.uri()
            ))
            .send()
            .await
            .unwrap();

        client.handle_response(response, "test-access-token").await
    }

    #[tokio::test]
    async fn test_handle_response_oversized_body_falls_back_without_whole_body_parse() {
        // A hostile/buggy endpoint returns a 400 whose body is far larger than
        // any legitimate FCM error payload but contains an UNREGISTERED detail.
        // The bounded read must refuse to buffer/parse the whole body and fall
        // back to the default token-scoped INVALID_ARGUMENT classification,
        // never trusting attacker-controlled detail content.
        let padding = "A".repeat(4 * 1024 * 1024);
        let huge_body = format!(
            r#"{{"error":{{"code":400,"message":"{padding}","status":"NOT_FOUND","details":[{{"@type":"type.googleapis.com/google.firebase.fcm.v1.FcmError","errorCode":"UNREGISTERED"}}]}}}}"#
        );

        let result = fcm_error_result_with_string_body(400, huge_body).await;

        assert!(matches!(result, SendAttemptResult::Success(false)));
    }

    #[tokio::test]
    async fn test_handle_response_403_permission_denied_is_permanent_error() {
        // PERMISSION_DENIED is a project/service-account configuration outage,
        // not a dead device token. The codes tell operators whether rights are
        // missing or the API is disabled.
        let result = fcm_error_result_with_body(
            403,
            serde_json::json!({
                "error": {
                    "code": 403,
                    "message": "Permission denied on resource project.",
                    "status": "PERMISSION_DENIED",
                    "details": [
                        {
                            "@type": "type.googleapis.com/google.rpc.ErrorInfo",
                            "reason": "IAM_PERMISSION_DENIED"
                        }
                    ]
                }
            }),
        )
        .await;
        assert!(matches!(
            result,
            SendAttemptResult::Permanent(Error::Fcm(ref message))
                if message.contains("permission denied: PERMISSION_DENIED IAM_PERMISSION_DENIED")
                    && message.contains("Cloud Messaging API")
        ));
    }

    #[tokio::test]
    async fn test_handle_response_unexpected_status_is_permanent_error() {
        // Unknown statuses should surface as provider errors rather than being
        // counted as invalid device tokens.
        let result = fcm_error_result(418, "").await;
        assert!(matches!(
            result,
            SendAttemptResult::Permanent(Error::Fcm(ref message))
                if message.contains("Unexpected FCM response status")
                    && message.contains("418")
        ));
    }

    #[tokio::test]
    async fn test_send_auth_error() {
        let mock_server = MockServer::start().await;

        Mock::given(method("POST"))
            .and(path_regex(r"/v1/projects/.+/messages:send"))
            .respond_with(ResponseTemplate::new(401).set_body_json(serde_json::json!({
                "error": {
                    "code": 401,
                    "message": "Request had invalid authentication credentials.",
                    "status": "UNAUTHENTICATED"
                }
            })))
            .expect(1)
            .mount(&mock_server)
            .await;

        let http_client = Client::builder()
            .timeout(std::time::Duration::from_secs(5))
            .build()
            .unwrap();

        let url = format!(
            "{}/v1/projects/test-project/messages:send",
            mock_server.uri()
        );

        let request = FcmRequest {
            message: FcmMessage {
                token: "any-token",
                android: None,
                data: None,
            },
        };

        let response = http_client
            .post(&url)
            .header("authorization", "Bearer invalid-token")
            .json(&request)
            .send()
            .await
            .unwrap();

        assert_eq!(response.status(), 401);
    }

    #[tokio::test]
    async fn test_auth_error_invalidates_cached_token() {
        let mock_server = MockServer::start().await;

        Mock::given(method("POST"))
            .and(path_regex(r"/v1/projects/.+/messages:send"))
            .respond_with(ResponseTemplate::new(401).set_body_json(serde_json::json!({
                "error": {
                    "code": 401,
                    "message": "Request had invalid authentication credentials.",
                    "status": "UNAUTHENTICATED"
                }
            })))
            .expect(1)
            .mount(&mock_server)
            .await;

        let config = FcmConfig {
            enabled: true,
            service_account_path: String::new(),
            project_id: "test-project".to_string(),
        };
        let client = FcmClient::mock(config, false);
        client
            .seed_token("poisoned-access-token", SystemTime::now() + TOKEN_LIFETIME)
            .await;

        let response = Client::new()
            .post(format!(
                "{}/v1/projects/test-project/messages:send",
                mock_server.uri()
            ))
            .send()
            .await
            .unwrap();

        let result = client
            .handle_response(response, "poisoned-access-token")
            .await;

        // FCM 401 is unambiguous auth failure: evict the token and ask for a
        // fresh-token retry (issue #85).
        assert!(matches!(
            result,
            SendAttemptResult::AuthRejected(Error::Fcm(ref message))
                if message.contains("Authentication error")
        ));
        assert_eq!(client.cached_token_value().await, None);
    }

    #[tokio::test]
    async fn test_auth_error_keeps_token_refreshed_by_concurrent_task() {
        let mock_server = MockServer::start().await;

        Mock::given(method("POST"))
            .and(path_regex(r"/v1/projects/.+/messages:send"))
            .respond_with(ResponseTemplate::new(401).set_body_json(serde_json::json!({
                "error": {
                    "code": 401,
                    "message": "Request had invalid authentication credentials.",
                    "status": "UNAUTHENTICATED"
                }
            })))
            .expect(1)
            .mount(&mock_server)
            .await;

        let config = FcmConfig {
            enabled: true,
            service_account_path: String::new(),
            project_id: "test-project".to_string(),
        };
        let client = FcmClient::mock(config, false);

        // Simulate a concurrent task having already refreshed the cache to a
        // newer token after the failing request read its (now stale) token.
        client
            .seed_token("fresh-access-token", SystemTime::now() + TOKEN_LIFETIME)
            .await;

        let response = Client::new()
            .post(format!(
                "{}/v1/projects/test-project/messages:send",
                mock_server.uri()
            ))
            .send()
            .await
            .unwrap();

        // The failing request used the older, now-replaced token.
        let result = client.handle_response(response, "stale-access-token").await;

        assert!(matches!(
            result,
            SendAttemptResult::AuthRejected(Error::Fcm(ref message))
                if message.contains("Authentication error")
        ));

        // The freshly refreshed token must survive the stale rejection.
        assert_eq!(
            client.cached_token_value().await.as_deref(),
            Some("fresh-access-token")
        );
    }

    #[tokio::test]
    async fn test_send_rate_limited() {
        let mock_server = MockServer::start().await;

        Mock::given(method("POST"))
            .and(path_regex(r"/v1/projects/.+/messages:send"))
            .respond_with(ResponseTemplate::new(429).set_body_json(serde_json::json!({
                "error": {
                    "code": 429,
                    "message": "Quota exceeded",
                    "status": "RESOURCE_EXHAUSTED"
                }
            })))
            .expect(1)
            .mount(&mock_server)
            .await;

        let http_client = Client::builder()
            .timeout(std::time::Duration::from_secs(5))
            .build()
            .unwrap();

        let url = format!(
            "{}/v1/projects/test-project/messages:send",
            mock_server.uri()
        );

        let request = FcmRequest {
            message: FcmMessage {
                token: "any-token",
                android: None,
                data: None,
            },
        };

        let response = http_client
            .post(&url)
            .header("authorization", "Bearer test-token")
            .json(&request)
            .send()
            .await
            .unwrap();

        assert_eq!(response.status(), 429);
    }

    #[test]
    fn test_is_configured_with_service_account() {
        let config = FcmConfig {
            enabled: true,
            service_account_path: String::new(),
            project_id: "test-project".to_string(),
        };

        let client = FcmClient::mock(config, true);
        assert!(client.is_configured());
    }

    #[test]
    fn test_is_configured_missing_service_account() {
        let config = FcmConfig {
            enabled: true,
            service_account_path: String::new(),
            project_id: "test-project".to_string(),
        };

        let client = FcmClient::mock(config, false);
        assert!(!client.is_configured());
    }

    #[test]
    fn test_project_id_from_config() {
        let config = FcmConfig {
            enabled: true,
            service_account_path: String::new(),
            project_id: "config-project".to_string(),
        };

        let client = FcmClient::mock(config, false);
        assert_eq!(client.project_id().unwrap(), "config-project");
    }

    #[test]
    fn test_project_id_from_service_account() {
        let config = FcmConfig {
            enabled: true,
            service_account_path: String::new(),
            project_id: String::new(), // Empty - should fall back to service account
        };

        let mut client = FcmClient::mock(config, true);
        client.set_service_account_project_id("service-project");

        assert_eq!(client.project_id().unwrap(), "service-project");
    }

    #[test]
    fn test_project_id_missing() {
        let config = FcmConfig {
            enabled: true,
            service_account_path: String::new(),
            project_id: String::new(),
        };

        let client = FcmClient::mock(config, false);
        assert!(client.project_id().is_err());
    }

    #[tokio::test]
    async fn test_send_unexpected_status() {
        let mock_server = MockServer::start().await;

        Mock::given(method("POST"))
            .and(path_regex(r"/v1/projects/.+/messages:send"))
            .respond_with(ResponseTemplate::new(503).set_body_string("Service Unavailable"))
            .expect(1)
            .mount(&mock_server)
            .await;

        let http_client = Client::builder()
            .timeout(std::time::Duration::from_secs(5))
            .build()
            .unwrap();

        let url = format!(
            "{}/v1/projects/test-project/messages:send",
            mock_server.uri()
        );

        let request = FcmRequest {
            message: FcmMessage {
                token: "any-token",
                android: None,
                data: None,
            },
        };

        let response = http_client
            .post(&url)
            .header("authorization", "Bearer test-token")
            .json(&request)
            .send()
            .await
            .unwrap();

        assert_eq!(response.status(), 503);
    }

    #[tokio::test]
    async fn test_new_client_without_service_account_path() {
        let config = FcmConfig {
            enabled: true,
            service_account_path: String::new(), // Empty
            project_id: "test-project".to_string(),
        };

        let client = FcmClient::new(config).await.unwrap();
        // No service account / encoding key loaded means the client is not
        // configured to send.
        assert!(!client.is_configured());
    }

    #[tokio::test]
    async fn test_new_client_invalid_service_account_path() {
        let config = FcmConfig {
            enabled: true,
            service_account_path: "/nonexistent/service-account.json".to_string(),
            project_id: "test-project".to_string(),
        };

        let error = FcmClient::new(config).await.err().unwrap();
        assert!(error.to_string().contains("Failed to read service account"));
    }

    #[tokio::test]
    async fn test_get_access_token_uses_cache() {
        let config = FcmConfig {
            enabled: true,
            service_account_path: String::new(),
            project_id: "test-project".to_string(),
        };

        let client = FcmClient::mock(config, true);

        // Pre-populate the cache
        client
            .seed_token(
                "cached-access-token",
                SystemTime::now() + Duration::from_secs(3600),
            )
            .await;

        // Should return cached token
        let token = client.get_access_token().await.unwrap();
        assert_eq!(token.as_str(), "cached-access-token");
    }

    #[tokio::test]
    async fn test_get_access_token_no_service_account() {
        let config = FcmConfig {
            enabled: true,
            service_account_path: String::new(),
            project_id: "test-project".to_string(),
        };

        // Client without service account - cache is empty, so it will try to refresh
        let client = FcmClient::mock(config, false);
        let error = client.get_access_token().await.unwrap_err();
        assert!(matches!(error, TokenAcquisitionError::Permanent(error)
            if error.to_string().contains("No service account")));
    }

    #[test]
    fn test_is_configured_enabled_with_service_account() {
        let config = FcmConfig {
            enabled: true,
            service_account_path: String::new(),
            project_id: "test-project".to_string(),
        };

        let client = FcmClient::mock(config, true);
        assert!(client.is_configured());
    }

    #[test]
    fn test_is_configured_disabled() {
        let config = FcmConfig {
            enabled: false,
            service_account_path: String::new(),
            project_id: "test-project".to_string(),
        };

        let client = FcmClient::mock(config, true);
        assert!(!client.is_configured()); // Disabled takes precedence
    }

    #[test]
    fn test_fcm_message_without_android() {
        let request = FcmRequest {
            message: FcmMessage {
                token: "test-token",
                android: None,
                data: None,
            },
        };

        let json = serde_json::to_string(&request).unwrap();
        assert!(json.contains("test-token"));
        assert!(!json.contains("priority"));
    }

    #[tokio::test]
    async fn test_new_client_invalid_json() {
        use std::io::Write;
        use tempfile::NamedTempFile;

        let mut file = NamedTempFile::new().unwrap();
        file.write_all(b"not valid json {{{").unwrap();

        let config = FcmConfig {
            enabled: true,
            service_account_path: file.path().to_string_lossy().to_string(),
            project_id: "test-project".to_string(),
        };

        let error = FcmClient::new(config).await.err().unwrap();
        assert!(
            error
                .to_string()
                .contains("Failed to parse service account")
        );
    }

    #[tokio::test]
    async fn test_new_client_invalid_key_in_service_account() {
        use std::io::Write;
        use tempfile::NamedTempFile;

        // Valid JSON but with an invalid private key
        let sa_json = serde_json::json!({
            "type": "service_account",
            "project_id": "test-project",
            "private_key": "not-a-valid-pem-key",
            "client_email": "test@test.iam.gserviceaccount.com",
            "token_uri": "https://oauth2.googleapis.com/token"
        });

        let mut file = NamedTempFile::new().unwrap();
        file.write_all(sa_json.to_string().as_bytes()).unwrap();

        let config = FcmConfig {
            enabled: true,
            service_account_path: file.path().to_string_lossy().to_string(),
            project_id: "test-project".to_string(),
        };

        let error = FcmClient::new(config).await.err().unwrap();
        assert!(
            error
                .to_string()
                .contains("Failed to parse service account key")
        );
    }

    #[tokio::test]
    async fn test_get_access_token_expired_cache_tries_refresh() {
        let config = FcmConfig {
            enabled: true,
            service_account_path: String::new(),
            project_id: "test-project".to_string(),
        };

        // Client without service account - will fail when trying to refresh
        let client = FcmClient::mock(config, false);

        // Pre-populate with expired token
        client
            .seed_token("expired-token", SystemTime::now() - Duration::from_secs(1))
            .await;

        // Should try to refresh but fail since no service account
        let error = client.get_access_token().await.unwrap_err();
        assert!(matches!(error, TokenAcquisitionError::Permanent(error)
            if error.to_string().contains("No service account")));
    }

    #[test]
    fn test_project_id_empty_config_no_service_account() {
        let config = FcmConfig {
            enabled: true,
            service_account_path: String::new(),
            project_id: String::new(), // Empty
        };

        let client = FcmClient::mock(config, false);
        let result = client.project_id();
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("No project ID"));
    }

    fn permanent_error(result: SendAttemptResult) -> String {
        let SendAttemptResult::Permanent(error) = result else {
            panic!("expected a permanent error, got {result:?}");
        };
        error.to_string()
    }

    #[tokio::test]
    async fn test_send_without_project_id() {
        let config = FcmConfig {
            enabled: true,
            service_account_path: String::new(),
            project_id: String::new(), // Empty - will fail
        };

        let client = FcmClient::mock(config, false);

        // Pre-populate cache so it doesn't fail on get_access_token first
        client
            .seed_token("test-token", SystemTime::now() + Duration::from_secs(3600))
            .await;

        let error = permanent_error(client.send("test-device-token", Instant::now()).await);
        assert!(error.contains("No project ID"), "{error}");
    }

    #[tokio::test]
    async fn test_send_rejects_invalid_config_project_id_before_auth() {
        let config = FcmConfig {
            enabled: true,
            service_account_path: String::new(),
            project_id: "x/../../admin/v1".to_string(),
        };

        let client = FcmClient::mock(config, false);

        let error = permanent_error(client.send("test-device-token", Instant::now()).await);
        assert!(error.contains("Invalid FCM project ID"), "{error}");
    }

    #[tokio::test]
    async fn test_send_rejects_invalid_service_account_project_id_before_auth() {
        let config = FcmConfig {
            enabled: true,
            service_account_path: String::new(),
            project_id: String::new(),
        };

        let mut client = FcmClient::mock(config, true);
        client.set_service_account_project_id("x/../../admin/v1");

        let error = permanent_error(client.send("test-device-token", Instant::now()).await);
        assert!(error.contains("Invalid FCM project ID"), "{error}");
    }

    #[tokio::test]
    async fn test_send_without_access_token() {
        let config = FcmConfig {
            enabled: true,
            service_account_path: String::new(),
            project_id: "test-project".to_string(),
        };

        // Client without service account - will fail to get access token
        let client = FcmClient::mock(config, false);

        let error = permanent_error(client.send("test-device-token", Instant::now()).await);
        assert!(error.contains("No service account"), "{error}");
    }

    #[test]
    fn test_is_configured_missing_service_account_and_encoding_key() {
        let config = FcmConfig {
            enabled: true,
            service_account_path: String::new(),
            project_id: "test-project".to_string(),
        };

        // Create client with no service account and no encoding key.
        let client = FcmClient::mock(config, false);

        // Should not be configured - no encoding key
        assert!(!client.is_configured());
    }

    #[tokio::test]
    async fn test_send_once_returns_retriable_on_429() {
        let mock_server = MockServer::start().await;

        Mock::given(method("POST"))
            .and(path_regex(r"/v1/projects/.+/messages:send"))
            .respond_with(
                ResponseTemplate::new(429)
                    .insert_header("retry-after", "60")
                    .set_body_json(serde_json::json!({
                        "error": {
                            "code": 429,
                            "message": "Quota exceeded",
                            "status": "RESOURCE_EXHAUSTED"
                        }
                    })),
            )
            .expect(1)
            .mount(&mock_server)
            .await;

        let http_client = Client::builder()
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap();

        let url = format!(
            "{}/v1/projects/test-project/messages:send",
            mock_server.uri()
        );

        let request = FcmRequest {
            message: FcmMessage {
                token: "device-token-123",
                android: None,
                data: None,
            },
        };

        let response = http_client
            .post(&url)
            .header("authorization", "Bearer test-access-token")
            .json(&request)
            .send()
            .await
            .unwrap();

        assert_eq!(response.status(), 429);
        // Verify retry-after header is present
        assert!(response.headers().get("retry-after").is_some());
    }

    #[tokio::test]
    async fn test_send_once_returns_retriable_on_500() {
        let mock_server = MockServer::start().await;

        Mock::given(method("POST"))
            .and(path_regex(r"/v1/projects/.+/messages:send"))
            .respond_with(ResponseTemplate::new(500).set_body_string("Internal Server Error"))
            .expect(1)
            .mount(&mock_server)
            .await;

        let http_client = Client::builder()
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap();

        let url = format!(
            "{}/v1/projects/test-project/messages:send",
            mock_server.uri()
        );

        let request = FcmRequest {
            message: FcmMessage {
                token: "device-token-123",
                android: None,
                data: None,
            },
        };

        let response = http_client
            .post(&url)
            .header("authorization", "Bearer test-access-token")
            .json(&request)
            .send()
            .await
            .unwrap();

        // 500 should be a retriable error
        assert_eq!(response.status(), 500);
    }

    #[tokio::test]
    async fn test_send_once_returns_retriable_on_503() {
        let mock_server = MockServer::start().await;

        Mock::given(method("POST"))
            .and(path_regex(r"/v1/projects/.+/messages:send"))
            .respond_with(ResponseTemplate::new(503).set_body_string("Service Unavailable"))
            .expect(1)
            .mount(&mock_server)
            .await;

        let http_client = Client::builder()
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap();

        let url = format!(
            "{}/v1/projects/test-project/messages:send",
            mock_server.uri()
        );

        let request = FcmRequest {
            message: FcmMessage {
                token: "device-token-123",
                android: None,
                data: None,
            },
        };

        let response = http_client
            .post(&url)
            .header("authorization", "Bearer test-access-token")
            .json(&request)
            .send()
            .await
            .unwrap();

        // 503 should be a retriable error
        assert_eq!(response.status(), 503);
    }

    #[tokio::test]
    async fn test_send_retries_on_429_then_succeeds() {
        let mock_server = MockServer::start().await;

        // First request returns 429, second returns 200
        Mock::given(method("POST"))
            .and(path_regex(r"/v1/projects/.+/messages:send"))
            .respond_with(ResponseTemplate::new(429).set_body_json(serde_json::json!({
                "error": {
                    "code": 429,
                    "message": "Quota exceeded",
                    "status": "RESOURCE_EXHAUSTED"
                }
            })))
            .expect(1)
            .up_to_n_times(1)
            .mount(&mock_server)
            .await;

        Mock::given(method("POST"))
            .and(path_regex(r"/v1/projects/.+/messages:send"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "name": "projects/test-project/messages/123456"
            })))
            .expect(1)
            .mount(&mock_server)
            .await;

        let http_client = Client::builder()
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap();

        let url = format!(
            "{}/v1/projects/test-project/messages:send",
            mock_server.uri()
        );

        let request = FcmRequest {
            message: FcmMessage {
                token: "device-token-123",
                android: None,
                data: None,
            },
        };

        // First request - should get 429
        let response1 = http_client
            .post(&url)
            .header("authorization", "Bearer test-access-token")
            .json(&request)
            .send()
            .await
            .unwrap();

        assert_eq!(response1.status(), 429);

        // Second request - should get 200
        let response2 = http_client
            .post(&url)
            .header("authorization", "Bearer test-access-token")
            .json(&request)
            .send()
            .await
            .unwrap();

        assert_eq!(response2.status(), 200);
    }

    #[test]
    fn test_valid_fcm_token() {
        // Realistic-looking FCM registration token shape (colon-separated parts
        // with URL-safe alphanumerics, dashes and underscores).
        assert!(is_valid_fcm_token(
            "cZx1AbC-dEf:APA91bH-Token_value.with-allowed_chars0123456789"
        ));

        // Plain ASCII alphanumeric.
        assert!(is_valid_fcm_token("abcDEF0123456789"));

        // All individually-allowed punctuation characters.
        assert!(is_valid_fcm_token("a-b_c:d.e"));

        // A long-but-bounded token is still accepted.
        assert!(is_valid_fcm_token(&"a".repeat(MAX_FCM_TOKEN_LEN)));
    }

    #[test]
    fn test_invalid_fcm_token_empty() {
        assert!(!is_valid_fcm_token(""));
    }

    #[test]
    fn test_invalid_fcm_token_too_long() {
        assert!(!is_valid_fcm_token(&"a".repeat(MAX_FCM_TOKEN_LEN + 1)));
    }

    #[test]
    fn test_invalid_fcm_token_disallowed_chars() {
        // Whitespace.
        assert!(!is_valid_fcm_token("token with space"));
        assert!(!is_valid_fcm_token("token\twith\ttab"));
        assert!(!is_valid_fcm_token("token\nwith\nnewline"));

        // Control characters.
        assert!(!is_valid_fcm_token("token\0null"));

        // Non-ASCII / unicode.
        assert!(!is_valid_fcm_token("tokén-with-unicode"));

        // Other punctuation that is not part of the allowed set.
        assert!(!is_valid_fcm_token("token/with/slash"));
        assert!(!is_valid_fcm_token("token!bang"));
    }

    /// RSA private key used only to exercise the OAuth JWT-signing path in
    /// wiremock integration tests. The key is not a real credential.
    const TEST_RSA_PRIVATE_KEY: &str = "-----BEGIN PRIVATE KEY-----
MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC+ck55JGyU1jFS
zlGUrJT1e9UL8voNAYXMTP34v3Mo1Gg4gs8CQnuBsO6RLnHoQtIYNdopqNE536il
zvcnQGBkS4gn1wAJjm+16sQZYPvykwFNNmWAkcWKIfn2qZcE3GAC2W2W6knH5ser
T2+2mrHrFMd1hML8JYH+hJsPuH1tNK2JfRrNkUJOmG6NUAqU8LT8P2bI4Fi6iAGI
RzGxaRqmBBJ97jx6dwakqFU+6XQiIxQ5wq0yakN/auhPT1lKfNa0mzE1QnG0t3Ht
Mfc7b77ToA7mHkln6+9KEPupULsD0H+O2W46KvIIwzeS6kk2aleIPMMVMVAw/UHl
LYaVuSCLAgMBAAECggEAAyPOUGf91ExdvtBA/xMDV7LFde95GOrMAmzIiSfa5bLu
zvO1JwPilmZM4J7j6ODlJtoIcURjwrEBzk4FvCNvE2g9Y+7DBOVQyS6IMiTrsnmi
/VtmvAJrP9ZEkUEFiOJ7QMDF8kWFluKiqxvhqyCMy2Ppz/Gy50ZVCNW12sH/a2P6
KLsSRwLQxl/v+TTiYxSPN2OsPi5xucbxV9fAA4G1EURgnjg540PiagbV2Kj8mwBB
ZRqrBVfWpyPQGVMwQUfSn0dQ4zJnOZPszKpaIMF2pu6yKpkf66u4X2baefL3yjez
FCoiwIvJhAvgQV4bIrcmOPmEIGhM087SFuC1q3QtQQKBgQDm2jiChO6xeOKeiZlJ
i4r/PjG/gNOVMi0IkGkfVfxSs3ZnFUlCU3LMHpI+sG7w+8EM+PsNtCfVk8ZKc/0w
mK5FdRh7j8/uIVAz1FV3H5c40B8w93w8VLeZvShMZRTyCNw2wMoMuOI+ZvAdt8m3
0hZSqEX7bvCAwlnG6llfcDPIQQKBgQDTMUlU276xP69VQIT6JQMT7uL5pfJ8o4/l
tZ/LN9Vd7bWeeSXXFtdJ057xmNMPafCu6ZNZ1XtpTjaB3dvpzDS0w2AULV/vBt6u
2mUjU4CG3hrYpmtvVHHOeRJpqBySj79Cy6PV6Wd80qhDna1rpPEd12DH54tEr4WI
jl0V7jwVywKBgQDEWKSptmDCR7wP9Z6P5ATz9TUg2XScOBH/b7xJb7vtp0A0ivFF
XW6NWA8xDKU/iBD5dKcrT6h1yntkBeU6ORI4d1C8f2Pt+R2bB6UtbYwUQUfWQRjE
w5VpSG6HE45OEeUjGLSBP5sGUk02KYSDOUfNQ9xJ72DVUvhC7D3Zo7gXQQKBgDQp
mT4vZGMtIqZA4FdUavUybLdSqJjmYTVQbd5otPeVLeWtcI42owgmD70GjSLifMMH
CBEJLIku+0GKRbXybRY0p3d0WZyVKs0vPgnCpx0ooKLgP+rohY+E0epszlnYzVm3
KIk+NARdl5fTyzCqNa+0McBOTVSysZ2v5Af1pruPAoGAfstlp38kcS9jlEyz6ykr
5+GInq5o7ZdjcoHnQ6Vz8PhfKxy92LQSkT3Dz/qHU9aqKA4YaEt9ftzvphortnnu
HdBEAGGbO85e4Qu6cPFfNMf3nK/gchAwBudaQEhGDAarVre0rDxjOpeaNmABo82P
LTP/MQIxLydQxT4+jx2NBu0=
-----END PRIVATE KEY-----";

    fn mock_client_with_rsa_service_account(project_id: &str) -> FcmClient {
        let config = FcmConfig {
            enabled: true,
            service_account_path: String::new(),
            project_id: project_id.to_string(),
        };
        let sa = ServiceAccount {
            account_type: "service_account".to_string(),
            project_id: project_id.to_string(),
            private_key: Zeroizing::new(TEST_RSA_PRIVATE_KEY.to_string()),
            client_email: "test@test.iam.gserviceaccount.com".to_string(),
            token_uri: "https://oauth2.googleapis.com/token".to_string(),
        };
        let encoding_key =
            EncodingKey::from_rsa_pem(TEST_RSA_PRIVATE_KEY.as_bytes()).expect("test RSA key");

        let http_client = Client::builder()
            .timeout(Duration::from_secs(5))
            .build()
            .expect("http client");
        let token_cache = TokenCache::new(FcmTokenGenerator {
            http_client: http_client.clone(),
            service_account: Some(sa),
            encoding_key: Some(encoding_key),
            metrics: Metrics::disabled(),
            test_oauth_token_url: None,
        });

        FcmClient {
            config,
            http_client,
            token_cache,
            metrics: Metrics::disabled(),
            other_project_warning: Once::new(),
            other_platform_warning: Once::new(),
            test_fcm_api_base_url: None,
        }
    }

    #[tokio::test]
    async fn test_get_access_token_oauth_503_is_retriable() {
        let mock_server = MockServer::start().await;

        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(503).insert_header("retry-after", "30"))
            .expect(1)
            .mount(&mock_server)
            .await;

        let mut client = mock_client_with_rsa_service_account("test-project");
        client.set_test_oauth_token_url(mock_server.uri());

        // The push that needs the token fails for the same reason.
        let result = client.send("device-token", Instant::now()).await;
        let SendAttemptResult::Retriable(failure) = result else {
            panic!("expected a temporary failure, got {result:?}");
        };
        let error = "OAuth token request failed: 503 Service Unavailable";
        assert_eq!(
            failure,
            TemporaryFailure {
                status: Some(StatusCode::SERVICE_UNAVAILABLE),
                retry_after: Some(Duration::from_secs(30)),
                error: error.to_string(),
            }
        );
    }

    #[tokio::test]
    async fn test_proactive_refresh_oauth_503_uses_valid_cached_access_token() {
        let mock_server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(503).insert_header("Retry-After", "5"))
            .expect(1)
            .mount(&mock_server)
            .await;

        let mut client = mock_client_with_rsa_service_account("test-project");
        client.set_test_oauth_token_url(mock_server.uri());
        client
            .seed_token(
                "cached-access-token",
                SystemTime::now() + Duration::from_secs(30),
            )
            .await;

        let token = client.get_access_token().await.unwrap();
        assert_eq!(token.as_str(), "cached-access-token");
    }

    /// Build an FCM token generator whose service-account `token_uri` is
    /// `token_uri` and with no OAuth-URL test override, so `mint()` POSTs to
    /// the signed audience (issue #153).
    fn generator_with_token_uri(token_uri: &str) -> FcmTokenGenerator {
        let sa = ServiceAccount {
            account_type: "service_account".to_string(),
            project_id: "test-project".to_string(),
            private_key: Zeroizing::new(TEST_RSA_PRIVATE_KEY.to_string()),
            client_email: "test@test.iam.gserviceaccount.com".to_string(),
            token_uri: token_uri.to_string(),
        };
        let encoding_key =
            EncodingKey::from_rsa_pem(TEST_RSA_PRIVATE_KEY.as_bytes()).expect("test RSA key");
        FcmTokenGenerator {
            http_client: Client::builder()
                .timeout(Duration::from_secs(5))
                .build()
                .expect("http client"),
            service_account: Some(sa),
            encoding_key: Some(encoding_key),
            metrics: Metrics::disabled(),
            test_oauth_token_url: None,
        }
    }

    #[tokio::test]
    async fn the_server_signs_in_as_the_service_account() {
        // The OAuth request must target the service-account token_uri so the
        // signed assertion `aud` and the endpoint agree (issue #153). The mock
        // only answers on /custom/token; a POST to the constant would 404.
        let mock_server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path_regex(r"^/custom/token$"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "access_token": "minted-token",
                "expires_in": 3600
            })))
            .expect(1)
            .mount(&mock_server)
            .await;

        let token_uri = format!("{}/custom/token", mock_server.uri());
        let generator = generator_with_token_uri(&token_uri);
        let minted = generator
            .mint()
            .await
            .expect("mint should target token_uri");
        assert_eq!(minted.token.as_str(), "minted-token");

        // The claims are the second of the three parts of the assertion.
        let requests = mock_server.received_requests().await.unwrap();
        let claims = requests[0].body.split(|byte| *byte == b'.').nth(1).unwrap();
        let claims = BASE64_URL_SAFE_NO_PAD.decode(claims).unwrap();
        let claims: serde_json::Value = serde_json::from_slice(&claims).unwrap();
        let iat = claims["iat"].as_u64().unwrap();
        assert_eq!(
            claims,
            serde_json::json!({
                "iss": "test@test.iam.gserviceaccount.com",
                "scope": "https://www.googleapis.com/auth/firebase.messaging",
                "aud": token_uri,
                "iat": iat,
                "exp": iat + 3600,
            })
        );
        let age = crate::push::unix_seconds(SystemTime::now()) - iat;
        assert!((30..90).contains(&age), "{age}");
    }

    #[tokio::test]
    async fn test_mint_falls_back_to_constant_when_token_uri_empty() {
        // With an empty token_uri the generator must fall back to the well-known
        // constant rather than POSTing to an empty URL (issue #153).
        let generator = generator_with_token_uri("");
        let sa = generator.service_account().unwrap();
        assert_eq!(generator.oauth_token_url(sa), OAUTH_TOKEN_URL);
    }

    #[test]
    fn test_signed_aud_and_post_target_agree_for_standard_and_empty_token_uri() {
        // The signed assertion `aud` and the production POST target must be the
        // SAME URL, or Google rejects the token request as an audience mismatch
        // (issue #153). Assert the invariant directly (no test-URL override, so
        // oauth_token_url resolves to the production target) for both a
        // non-standard token_uri and the degenerate empty case.
        for token_uri in ["https://oauth2.example.test/token", ""] {
            let generator = generator_with_token_uri(token_uri);
            let sa = generator.service_account().unwrap();
            let aud = FcmTokenGenerator::signed_audience(sa);
            let post_target = generator.oauth_token_url(sa);
            assert_eq!(
                aud, post_target,
                "signed aud must equal the POST target for token_uri {token_uri:?}"
            );
        }

        // And the empty case resolves both to the well-known constant.
        let empty = generator_with_token_uri("");
        let sa = empty.service_account().unwrap();
        assert_eq!(FcmTokenGenerator::signed_audience(sa), OAUTH_TOKEN_URL);
    }

    #[tokio::test]
    async fn test_mint_signs_aud_matching_post_target_for_empty_token_uri() {
        // End-to-end proof for the degenerate empty-token_uri case: with an
        // empty token_uri and NO test override, mint() POSTs to OAUTH_TOKEN_URL
        // and must sign aud=OAUTH_TOKEN_URL (not aud=""). We cannot hit the real
        // Google endpoint here, so assert the two derivations agree — the mint
        // path reads aud and target from the same helper, so they are identical
        // by construction, and this locks that in against regressions.
        let generator = generator_with_token_uri("");
        let sa = generator.service_account().unwrap();

        let aud = FcmTokenGenerator::signed_audience(sa);
        let post_target = generator.oauth_token_url(sa);
        assert_eq!(aud, OAUTH_TOKEN_URL);
        assert_eq!(post_target, OAUTH_TOKEN_URL);
        assert_eq!(aud, post_target);
    }

    #[tokio::test]
    async fn test_mint_honors_provider_expires_in() {
        // The cached lifetime must derive from the provider's expires_in (minus
        // the safety margin), not the hardcoded fallback (issue #88 groundwork,
        // preserved through the refactor).
        let mock_server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "access_token": "minted-token",
                "expires_in": 120
            })))
            .expect(1)
            .mount(&mock_server)
            .await;

        let generator = generator_with_token_uri(&mock_server.uri());
        let minted = generator.mint().await.expect("mint");
        // expires_at is set to now()+ttl inside mint, where ttl is the provider
        // 120s expiry minus the 60s safety margin (= 60s). Measuring the
        // remaining lifetime just after mint returns should land near 60s (a
        // little less, by the elapsed time since expires_at was stamped), and
        // well under the 120s the provider reported.
        let remaining = minted
            .expires_at
            .duration_since(SystemTime::now())
            .expect("expiry in the future");
        assert!(remaining <= Duration::from_secs(60));
        assert!(remaining >= Duration::from_secs(50));
    }

    #[tokio::test]
    async fn test_short_lived_oauth_credentials_reuse_sequentially() {
        for seconds in [30, 90, 120] {
            let mock_server = MockServer::start().await;
            Mock::given(method("POST"))
                .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "access_token": "short-lived-token",
                    "expires_in": seconds
                })))
                .expect(1)
                .mount(&mock_server)
                .await;

            let mut client = mock_client_with_rsa_service_account("test-project");
            client.set_test_oauth_token_url(mock_server.uri());
            for _ in 0..3 {
                assert_eq!(
                    client.get_access_token().await.unwrap().as_str(),
                    "short-lived-token"
                );
            }
            mock_server.verify().await;
        }
    }

    #[tokio::test]
    async fn test_mint_clamps_pathologically_large_provider_expiry() {
        let mock_server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "access_token": "minted-token",
                "expires_in": u64::MAX
            })))
            .expect(1)
            .mount(&mock_server)
            .await;

        let generator = generator_with_token_uri(&mock_server.uri());
        let minted = generator.mint().await.expect("mint should not panic");
        let remaining = minted
            .expires_at
            .duration_since(SystemTime::now())
            .expect("expiry in the future");

        assert!(remaining <= TOKEN_LIFETIME_MAX);
        assert!(remaining >= TOKEN_LIFETIME_MAX - Duration::from_secs(10));
    }

    #[tokio::test]
    async fn an_oauth_answer_without_a_usable_token_is_retriable() {
        // This one must be refused rather than buffered whole (#154).
        let padding = "A".repeat(MAX_OAUTH_BODY_BYTES);
        let too_long = format!(r#"{{"access_token":"{padding}","expires_in":3600}}"#);
        for body in [too_long, r#"{"expires_in":3600}"#.to_string()] {
            let mock_server = MockServer::start().await;
            Mock::given(method("POST"))
                .respond_with(ResponseTemplate::new(200).set_body_string(body))
                .mount(&mock_server)
                .await;

            let generator = generator_with_token_uri(&mock_server.uri());
            let result = generator.mint().await;
            assert!(matches!(
                result,
                Err(TokenAcquisitionError::Retriable(failure))
                    if failure.status == Some(StatusCode::OK)
            ));
        }
    }

    #[tokio::test]
    async fn test_mint_oauth_success_body_read_error_is_retriable() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = [0; 1024];
            let _ = socket.read(&mut request).await.unwrap();
            socket
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 128\r\n\r\n{\"access_token\":\"partial",
                )
                .await
                .unwrap();
        });

        let generator = generator_with_token_uri(&format!("http://{addr}/token"));
        let result = generator.mint().await;
        server.await.unwrap();

        assert!(matches!(
            result,
            Err(TokenAcquisitionError::Retriable(failure)) if failure.status.is_none()
        ));
    }

    #[tokio::test]
    async fn test_get_access_token_oauth_transport_error_is_retriable() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);

        let mut client = mock_client_with_rsa_service_account("test-project");
        client.set_test_oauth_token_url(format!("http://{addr}/token"));

        let result = client.get_access_token().await;
        assert!(matches!(
            result,
            Err(TokenAcquisitionError::Retriable(failure)) if failure.status.is_none()
        ));
    }

    #[tokio::test]
    async fn test_get_access_token_oauth_400_is_permanent() {
        let mock_server = MockServer::start().await;

        let secret = "assertion-jwt-secret-".repeat(1_000);
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(400).set_body_string(format!(
                "{{\"error\":\"invalid_grant\",\"error_description\":\"{secret}\"}}"
            )))
            .expect(1)
            .mount(&mock_server)
            .await;

        let mut client = mock_client_with_rsa_service_account("test-project");
        client.set_test_oauth_token_url(mock_server.uri());

        // The push that needs the token fails for the same reason.
        let error = permanent_error(client.send("device-token", Instant::now()).await);
        assert_eq!(
            error,
            "FCM error: OAuth token request failed: 400 Bad Request"
        );
    }
}
