//! Transponder - Marmot Push notification server.
//!
//! A privacy-preserving push notification server implementing the adopted
//! Marmot Push v1 feature and the draft Marmot Push v2 (post-quantum) surface.

pub mod app;
pub mod config;
pub mod crypto;
pub mod defaults;
pub mod error;
pub mod keys;
pub mod metrics;
pub mod nostr;
pub mod push;
pub mod rate_limiter;
pub mod redaction;
pub mod server;
pub mod shutdown;
pub mod telemetry;

#[cfg(test)]
pub(crate) mod test_metrics;
#[cfg(test)]
pub(crate) mod test_support;
#[cfg(test)]
pub(crate) mod test_vectors;

pub use app::run;
