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

    /// Push dispatch or queueing error.
    #[error("Push dispatch error: {0}")]
    Dispatch(String),

    /// IO error.
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),

    /// HTTP request error.
    #[error("HTTP error: {}", with_causes(.0))]
    Http(#[from] reqwest::Error),

    /// JSON serialization/deserialization error.
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),

    /// JWT token error.
    #[error("JWT error: {0}")]
    Jwt(#[from] jsonwebtoken::errors::Error),

    /// Base64 decoding error.
    #[error("Base64 decode error: {0}")]
    Base64(#[from] base64::DecodeError),

    /// Hex decoding error.
    #[error("Hex decode error: {0}")]
    Hex(#[from] hex::FromHexError),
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

    #[test]
    fn test_error_display_crypto() {
        let err = Error::Crypto("test crypto error".to_string());
        assert_eq!(err.to_string(), "Crypto error: test crypto error");
    }

    #[test]
    fn test_error_display_nostr() {
        let err = Error::Nostr("relay disconnected".to_string());
        assert_eq!(err.to_string(), "Nostr error: relay disconnected");
    }

    #[test]
    fn test_error_display_apns() {
        let err = Error::Apns("bad device token".to_string());
        assert_eq!(err.to_string(), "APNs error: bad device token");
    }

    #[test]
    fn test_error_display_fcm() {
        let err = Error::Fcm("invalid registration".to_string());
        assert_eq!(err.to_string(), "FCM error: invalid registration");
    }

    #[test]
    fn test_error_display_invalid_token() {
        let err = Error::InvalidToken("malformed token data".to_string());
        assert_eq!(err.to_string(), "Invalid token: malformed token data");
    }

    #[test]
    fn test_error_display_dispatch() {
        let err = Error::Dispatch("queue full".to_string());
        assert_eq!(err.to_string(), "Push dispatch error: queue full");
    }

    #[test]
    fn test_error_from_io() {
        let io_err = std::io::Error::new(std::io::ErrorKind::NotFound, "file not found");
        let err: Error = io_err.into();
        assert!(err.to_string().contains("IO error"));
        assert!(err.to_string().contains("file not found"));
    }

    #[test]
    fn test_error_from_json() {
        let json_err = serde_json::from_str::<String>("not valid json").unwrap_err();
        let err: Error = json_err.into();
        assert!(err.to_string().contains("JSON error"));
    }

    #[test]
    fn test_error_from_hex() {
        let hex_err = hex::decode("not hex!").unwrap_err();
        let err: Error = hex_err.into();
        assert!(err.to_string().contains("Hex decode error"));
    }

    #[test]
    fn test_error_from_base64() {
        use base64::prelude::*;
        let b64_err = BASE64_STANDARD.decode("not valid base64!!!").unwrap_err();
        let err: Error = b64_err.into();
        assert!(err.to_string().contains("Base64 decode error"));
    }

    #[test]
    fn test_error_debug_impl() {
        let err = Error::Crypto("test".to_string());
        let debug_str = format!("{:?}", err);
        assert!(debug_str.contains("Crypto"));
        assert!(debug_str.contains("test"));
    }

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
