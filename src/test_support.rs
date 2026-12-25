//! Shared test fixtures: common configuration shapes, mock provider clients and
//! log capture.

use std::sync::Arc;
use std::time::{Duration, SystemTime};

use jsonwebtoken::EncodingKey;
use tempfile::NamedTempFile;
use tracing::level_filters::LevelFilter;
use tracing::subscriber::{DefaultGuard, set_default};
use tracing::{Dispatch, Level};
use wiremock::matchers::any;
use wiremock::{Mock, MockServer, ResponseTemplate};
use zeroize::Zeroizing;

use crate::config::{ApnsConfig, ApnsEnvironment, RelayConfig, ServerConfig};
use crate::defaults::{
    DEFAULT_DEDUP_RETENTION_SECS, DEFAULT_MAX_DEDUP_CACHE_SIZE, DEFAULT_MAX_SIZE,
    DEFAULT_MAX_TOKENS_PER_EVENT, DEFAULT_RATE_LIMIT_PER_HOUR, DEFAULT_RATE_LIMIT_PER_MINUTE,
};
use crate::metrics::Metrics;
use crate::push::fcm::ServiceAccount;
use crate::push::{ApnsClient, FcmClient, PushDispatcher};

/// Return a [`ServerConfig`] populated with production-default tuning values.
#[must_use]
pub fn default_server_config() -> ServerConfig {
    ServerConfig {
        private_key: Zeroizing::new(String::new()),
        private_key_file: String::new(),
        push_v2_kem_keys: Zeroizing::new(String::new()),
        push_v2_kem_keys_file: String::new(),
        shutdown_timeout_secs: 10,
        max_dedup_cache_size: DEFAULT_MAX_DEDUP_CACHE_SIZE,
        dedup_retention_secs: DEFAULT_DEDUP_RETENTION_SECS,
        max_rate_limit_cache_size: DEFAULT_MAX_SIZE,
        max_tokens_per_event: DEFAULT_MAX_TOKENS_PER_EVENT,
        encrypted_token_rate_limit_per_minute: DEFAULT_RATE_LIMIT_PER_MINUTE,
        encrypted_token_rate_limit_per_hour: DEFAULT_RATE_LIMIT_PER_HOUR,
        device_token_rate_limit_per_minute: DEFAULT_RATE_LIMIT_PER_MINUTE,
        device_token_rate_limit_per_hour: DEFAULT_RATE_LIMIT_PER_HOUR,
        max_concurrent_event_processing: crate::defaults::DEFAULT_MAX_CONCURRENT_EVENT_PROCESSING,
        global_unwrap_rate_limit_per_minute: None,
        global_unwrap_rate_limit_per_hour: None,
        dedup_state_path: None,
    }
}

/// Apply overrides to a default [`ServerConfig`].
#[must_use]
pub fn server_config_with(
    mut config: ServerConfig,
    f: impl FnOnce(&mut ServerConfig),
) -> ServerConfig {
    f(&mut config);
    config
}

/// The configuration of a relay client for these relays.
#[must_use]
pub fn test_relay_config(clearnet: Vec<String>) -> RelayConfig {
    RelayConfig {
        clearnet,
        allow_unencrypted_clearnet_relays: true,
        onion: vec![],
        tor_data_dir: String::new(),
        reconnect_interval_secs: 5,
        max_reconnect_attempts: 10,
        connection_timeout_secs: 5,
    }
}

/// A key for APNs that only tests use.
pub const APNS_KEY: &str = "-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgevZzL1gdAFr88hb2
OF/2NxApJCzGCEDdfSp6VQO30hyhRANCAAQRWz+jn65BtOMvdyHKcvjBeBSDZH2r
1RTwjmYSi9R/zpBnuQ4EiMnCqfMPWiZqB4QdbAd0E7oH50VpuZ1P087G
-----END PRIVATE KEY-----";

/// The key of a service account that only tests use.
const SERVICE_ACCOUNT_KEY: &str = include_str!("push/fixtures/service_account_key.txt");

/// A file with this content.
#[must_use]
pub fn file_with(content: &str) -> NamedTempFile {
    let file = NamedTempFile::new().expect("a temporary file");
    std::fs::write(file.path(), content).expect("the file just created");
    file
}

/// The file of a service account that signs in at `token_uri`.
#[must_use]
pub fn service_account_file(token_uri: &str) -> NamedTempFile {
    let account = serde_json::json!({
        "type": "service_account",
        "project_id": "test-project",
        "private_key_id": "1234",
        "private_key": SERVICE_ACCOUNT_KEY,
        "client_email": "test@test.iam.gserviceaccount.com",
        "token_uri": token_uri,
    });
    file_with(&account.to_string())
}

/// Settings for APNs, but without a key.
#[must_use]
pub fn apns_config() -> ApnsConfig {
    ApnsConfig {
        enabled: true,
        key_id: "KEY123".to_string(),
        team_id: "TEAM456".to_string(),
        private_key_path: String::new(),
        environment: ApnsEnvironment::Sandbox,
        bundle_id: "com.example.app".to_string(),
        payload_mode: Default::default(),
        alert_title: String::new(),
        alert_body: String::new(),
        collapse_id: String::new(),
    }
}

/// An APNs client that never reaches Apple.
///
/// Its key cannot sign a token, so every push fails before it is sent. To see a
/// request, give the client a token and the address of a mock server.
#[must_use]
pub fn mock_apns() -> ApnsClient {
    mock_apns_with(apns_config())
}

/// Like [`mock_apns`], but with these settings.
#[must_use]
pub fn mock_apns_with(config: ApnsConfig) -> ApnsClient {
    let key = EncodingKey::from_secret(b"cannot sign for APNs");
    ApnsClient::with_key(config, key, Metrics::disabled()).expect("an APNs client")
}

/// An FCM client that never reaches Google (see [`mock_apns`]).
#[must_use]
pub fn mock_fcm() -> FcmClient {
    let account = ServiceAccount {
        project_id: "test-project".to_string(),
        private_key: Zeroizing::new(String::new()),
        client_email: String::new(),
        token_uri: String::new(),
    };
    let config = serde_json::from_str("{}").expect("no setting is required");
    let key = EncodingKey::from_secret(b"cannot sign for FCM");
    FcmClient::with_key(&config, account, key, Metrics::disabled()).expect("an FCM client")
}

/// A server that takes every push after `delay`.
pub async fn provider_server(delay: Duration) -> MockServer {
    let server = MockServer::builder().start().await;
    let accept = ResponseTemplate::new(200).set_delay(delay);
    Mock::given(any()).respond_with(accept).mount(&server).await;
    server
}

/// A dispatcher whose clients send to these servers.
pub async fn dispatcher_sending_to(
    apns: &MockServer,
    fcm: &MockServer,
    metrics: Metrics,
) -> PushDispatcher {
    let expires_at = SystemTime::now() + Duration::from_secs(3600);
    let mut apns_client = mock_apns();
    apns_client.metrics = metrics.clone();
    apns_client.base_url = apns.uri();
    apns_client.token_cache.seed("cached", expires_at).await;
    let mut fcm_client = mock_fcm();
    fcm_client.metrics = metrics.clone();
    fcm_client.send_url = fcm.uri();
    fcm_client.token_cache.seed("cached", expires_at).await;
    PushDispatcher::with_metrics(Some(apns_client), Some(fcm_client), metrics)
}

/// The devices for which this server got a push: from FCM's client the device
/// token, and from the one for APNs the path that ends with it.
pub async fn devices_asked_for(provider: &MockServer) -> Vec<String> {
    let requests = provider.received_requests().await;
    let requests = requests.expect("a mock server records the requests");
    let mut devices = Vec::from_iter(requests.iter().map(|request| {
        let body: serde_json::Value = request.body_json().expect("a push is JSON");
        let fcm_token = body["message"]["token"].as_str();
        fcm_token.unwrap_or(request.url.path()).to_string()
    }));
    devices.sort();
    devices
}

/// Collects what the current thread logs while it exists.
#[must_use]
pub struct LogCapture {
    file: NamedTempFile,
    _subscriber: DefaultGuard,
    _silent_subscriber: Dispatch,
}

impl LogCapture {
    /// Start to collect lines of `level` and above.
    pub fn start(level: Level) -> Self {
        // While only one subscriber exists, a log line that another test reaches
        // first stays off for good. With a second one, tracing asks both.
        let silent = tracing_subscriber::fmt().with_max_level(LevelFilter::OFF);
        let silent_subscriber = Dispatch::new(silent.finish());
        let file = NamedTempFile::new().expect("a temporary file");
        let writer = Arc::new(file.reopen().expect("the file just created"));
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(level)
            .with_writer(writer)
            .finish();
        Self {
            file,
            _subscriber: set_default(subscriber),
            _silent_subscriber: silent_subscriber,
        }
    }

    /// Everything collected so far.
    pub fn text(&self) -> String {
        std::fs::read_to_string(self.file.path()).expect("the log should be readable")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_server_config_has_no_zeroed_limits() {
        let config = default_server_config();
        assert_ne!(config.max_dedup_cache_size, 0);
        assert_ne!(config.max_rate_limit_cache_size, 0);
        assert_ne!(config.max_tokens_per_event, 0);
        assert_ne!(config.shutdown_timeout_secs, 0);
        assert_ne!(config.max_concurrent_event_processing, 0);
    }

    #[test]
    fn server_config_with_applies_override() {
        let config = server_config_with(default_server_config(), |c| {
            c.max_tokens_per_event = 12;
        });
        assert_eq!(config.max_tokens_per_event, 12);
    }
}
