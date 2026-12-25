//! Error types for Transponder.

use thiserror::Error;

/// Main error type for Transponder operations.
#[derive(Debug, Error)]
pub enum Error {
    /// Configuration loading or parsing error.
    #[error("Configuration error: {0}")]
    Config(#[from] config::ConfigError),

    /// Cryptographic operation error.
    #[error("Crypto error: {0}")]
    Crypto(String),

    /// Nostr protocol or relay error.
    #[error("Nostr error: {0}")]
    Nostr(String),

    /// APNs push notification error.
    #[error("APNs error: {0}")]
    Apns(String),

    /// FCM push notification error.
    #[error("FCM error: {0}")]
    Fcm(String),

    /// Invalid or malformed token.
    #[error("Invalid token: {0}")]
    InvalidToken(String),

    /// HTTP request error.
    #[error("HTTP error: {}", with_causes(.0))]
    Http(#[from] reqwest::Error),

    /// JWT token error.
    #[error("JWT error: {0}")]
    Jwt(#[from] jsonwebtoken::errors::Error),
}

impl Error {
    /// Strip any URL embedded in an underlying HTTP transport error.
    ///
    /// `reqwest::Error`'s `Display` includes the request URL, and the APNs
    /// request URL embeds the raw device token (`/3/device/<token>`). Every
    /// transport error that can reach a log sink or be converted downstream
    /// must pass through this (or `reqwest::Error::without_url` directly)
    /// first so the token can never leak into logs (issue #172). No-op for
    /// non-HTTP errors.
    #[must_use]
    pub fn redact_transport_url(self) -> Self {
        match self {
            Self::Http(error) => Self::Http(error.without_url()),
            other => other,
        }
    }
}

/// An error followed by its causes. `reqwest` says only that a request failed,
/// and not, for example, that the name of the server could not be resolved.
fn with_causes(error: &dyn std::error::Error) -> String {
    let causes = std::iter::successors(Some(error), |error| error.source());
    let causes: Vec<_> = causes.map(ToString::to_string).collect();
    causes.join(": ")
}

/// Result type alias using our Error type.
pub type Result<T> = std::result::Result<T, Error>;

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_redact_transport_url_strips_device_token_from_http_error() {
        // The APNs URL embeds the device token in its path; redact_transport_url
        // must strip it so the error Display cannot leak the token (issue #172).
        let error = reqwest::Client::new()
            .post("http://127.0.0.1:9/3/device/aabbccddeeff00112233")
            .send()
            .await
            .unwrap_err();
        assert!(error.to_string().contains("aabbccddeeff00112233"));

        let redacted = Error::Http(error).redact_transport_url();
        assert!(
            !redacted.to_string().contains("aabbccddeeff00112233"),
            "device token leaked after redaction: {redacted}"
        );
    }

    #[test]
    fn test_redact_transport_url_is_noop_for_non_http_errors() {
        let err = Error::Apns("bad request".to_string()).redact_transport_url();
        assert_eq!(err.to_string(), "APNs error: bad request");
    }
}
