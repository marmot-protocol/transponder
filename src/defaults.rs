//! Centralized default values for configuration and runtime components.
//!
//! Single source of truth for serde defaults in [`crate::config`] and for
//! runtime components that share the same tuning knobs.

/// Maximum NIP-59 timestamp randomization window for gift wraps (seconds).
/// NIP-59 specifies up to two days; the SDK 0.45 implementation constant is private.
pub const NIP59_TIMESTAMP_TWEAK_WINDOW_SECS: u64 = 48 * 60 * 60;

// === Rate limiting ===

/// Default maximum cache size (100,000 entries).
pub const DEFAULT_MAX_SIZE: usize = 100_000;

/// Default rate limit per minute (240 = 4 per second).
pub const DEFAULT_RATE_LIMIT_PER_MINUTE: u32 = 240;

/// Default rate limit per hour.
pub const DEFAULT_RATE_LIMIT_PER_HOUR: u32 = 5000;

// === Event processing / replay protection ===

/// Default maximum size for the volatile deduplication cache.
pub const DEFAULT_MAX_DEDUP_CACHE_SIZE: usize = 100_000;

/// Default duration to keep decoded trigger-content hashes in memory.
pub const DEFAULT_DEDUP_RETENTION_SECS: u64 = 300;

/// Marmot Push (v1 and v2) maximum number of encrypted-token or padding chunks in one trigger.
pub const MAX_TOKENS_PER_EVENT: usize = 32;

/// Default maximum number of encrypted tokens accepted in one notification event.
pub const DEFAULT_MAX_TOKENS_PER_EVENT: usize = MAX_TOKENS_PER_EVENT;

/// Default maximum number of events processed concurrently.
pub const DEFAULT_MAX_CONCURRENT_EVENT_PROCESSING: usize = 64;

// === Runtime and blocking-crypto concurrency ===

/// Upper bound on Tokio async worker threads for the server runtime.
///
/// Paired with [`MAX_RUNTIME_BLOCKING_THREADS`], this caps Tokio's total thread
/// count at `32 + 64 = 96` on hosts of any CPU count, leaving ample headroom
/// under Compose's `pids_limit: 256` for GlitchTip, optional Arti threads, and
/// `healthcheck` probes.
pub const MAX_RUNTIME_WORKER_THREADS: usize = 32;

/// Upper bound on Tokio blocking-pool threads for the server runtime.
///
/// Tokio defaults to 512 blocking threads, which exceeds Compose's
/// `pids_limit: 256`.
pub const MAX_RUNTIME_BLOCKING_THREADS: usize = 64;

/// Upper bound on concurrent blocking-pool crypto tasks in event processing.
pub const MAX_EVENT_CRYPTO_CONCURRENCY: usize = 32;

/// Upper bound on concurrent blocking-pool signature verifications at relay intake.
pub const MAX_INTAKE_VERIFY_CONCURRENCY: usize = 16;

// Keep worst-case Tokio threads well inside `pids_limit: 256` and reserve at
// least 16 blocking threads for DNS and file `spawn_blocking` callers.
const _: () = assert!(MAX_RUNTIME_WORKER_THREADS + MAX_RUNTIME_BLOCKING_THREADS <= 128);
const _: () = assert!(
    MAX_EVENT_CRYPTO_CONCURRENCY + MAX_INTAKE_VERIFY_CONCURRENCY + 16
        <= MAX_RUNTIME_BLOCKING_THREADS
);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dedup_retention_is_short_lived() {
        assert_eq!(DEFAULT_DEDUP_RETENTION_SECS, 5 * 60);
    }
}
