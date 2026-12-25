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

/// Default global limit on gift-wrap unwraps plus token decrypts per minute.
///
/// Admits at most 800 one-recipient triggers, or 48 full 32-chunk triggers, a
/// minute. Each `marmot-push-v1` padding chunk costs as much as a recipient.
pub const DEFAULT_GLOBAL_UNWRAP_LIMIT_PER_MINUTE: u32 = 1_600;

/// Default global limit on gift-wrap unwraps plus token decrypts per hour.
pub const DEFAULT_GLOBAL_UNWRAP_LIMIT_PER_HOUR: u32 = 100_000;

// The hourly limit counts work for an hour. If an hour at the per-minute limit
// did not fit in it, a flood could use it up and pushes would stay blocked long
// after the flood ended, instead of recovering within about a minute.
const _: () = assert!(
    60 * DEFAULT_GLOBAL_UNWRAP_LIMIT_PER_MINUTE <= DEFAULT_GLOBAL_UNWRAP_LIMIT_PER_HOUR,
    "the hourly global limit must cover an hour at the per-minute limit"
);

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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dedup_retention_is_short_lived() {
        assert_eq!(DEFAULT_DEDUP_RETENTION_SECS, 5 * 60);
    }
}
