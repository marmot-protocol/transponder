//! Shared test fixtures: common configuration shapes and log capture.

use std::sync::Arc;

use tempfile::NamedTempFile;
use tracing::level_filters::LevelFilter;
use tracing::subscriber::{DefaultGuard, set_default};
use tracing::{Dispatch, Level};
use zeroize::Zeroizing;

use crate::config::ServerConfig;
use crate::defaults::{
    DEFAULT_DEDUP_RETENTION_SECS, DEFAULT_MAX_DEDUP_CACHE_SIZE, DEFAULT_MAX_SIZE,
    DEFAULT_MAX_TOKENS_PER_EVENT, DEFAULT_RATE_LIMIT_PER_HOUR, DEFAULT_RATE_LIMIT_PER_MINUTE,
};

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
