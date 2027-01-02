//! Short-lived, bounded in-memory negative cache for provider-rejected device
//! tokens.
//!
//! Each provider lane keeps its own [`InvalidTokenCache`] so repeated triggers
//! carrying an already-rejected device token are dropped before consuming
//! rate-limit entries, queue slots, push tasks, or outbound provider requests.
//!
//! # Privacy
//!
//! Only a per-process 128-bit keyed MAC (`HMAC-SHA256` truncated to 16 bytes
//! with a random 32-byte key wiped on drop) is stored in memory. No device
//! token bytes are retained, nothing is persisted, and [`fmt::Debug`] exposes
//! only the entry count. Entries expire at lookup time after
//! [`INVALID_TOKEN_TTL`] and are swept periodically by [`InvalidTokenCache::cleanup`]
//! so idle rejections do not linger in memory without another lookup.

use std::fmt;
use std::num::NonZeroUsize;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use hmac::{Hmac, Mac};
use lru::LruCache;
use rand::RngCore;
use sha2::Sha256;
use tokio::time::Instant;
use zeroize::{Zeroize, Zeroizing};

/// Maximum number of rejected-token hashes remembered per provider lane.
const MAX_INVALID_TOKENS: NonZeroUsize =
    NonZeroUsize::new(100_000).expect("MAX_INVALID_TOKENS is non-zero");

/// How long a provider-rejected device token is suppressed before the lane
/// allows contacting the provider about it again.
pub(super) const INVALID_TOKEN_TTL: Duration = Duration::from_secs(5 * 60);

/// Per-lane negative cache of device tokens recently rejected by a push
/// provider.
pub(super) struct InvalidTokenCache {
    /// Random per-instance key so hashes cannot be precomputed or collided by
    /// an attacker and mean nothing outside this process.
    key: Zeroizing<[u8; 32]>,
    ttl: Duration,
    /// Entries ordered by `recorded_at` (oldest at the LRU tail, newest at the
    /// head). [`Self::contains`] peeks without promoting so that order stays
    /// monotonic and [`Self::cleanup`] can sweep from the tail in O(expired).
    entries: Mutex<LruCache<[u8; 16], Instant>>,
}

impl fmt::Debug for InvalidTokenCache {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let entries = self.entries.try_lock().ok().map(|guard| guard.len());
        f.debug_struct("InvalidTokenCache")
            .field("entries", &entries)
            .finish_non_exhaustive()
    }
}

impl InvalidTokenCache {
    /// Create a negative cache with the production capacity and TTL defaults.
    #[must_use]
    pub(super) fn new() -> Self {
        Self::with_limits(MAX_INVALID_TOKENS, INVALID_TOKEN_TTL)
    }

    /// Create a negative cache with explicit `capacity` and `ttl`.
    #[must_use]
    fn with_limits(capacity: NonZeroUsize, ttl: Duration) -> Self {
        let mut key = Zeroizing::new([0u8; 32]);
        rand::rng().fill_bytes(key.as_mut());
        Self {
            key,
            ttl,
            entries: Mutex::new(LruCache::new(capacity)),
        }
    }

    /// Record `token` as rejected by the provider right now.
    pub(super) fn insert(&self, token: &str) {
        let key = self.mac(token);
        let mut entries = self.lock();
        entries.put(key, Instant::now());
    }

    /// Return whether `token` is currently within its negative-cache TTL.
    ///
    /// Expired entries are popped immediately on lookup. Live hits peek without
    /// reordering the LRU so [`Self::cleanup`] can sweep expired entries from
    /// the tail without scanning the whole cache.
    #[must_use]
    pub(super) fn contains(&self, token: &str) -> bool {
        let key = self.mac(token);
        let mut entries = self.lock();
        let Some(&recorded_at) = entries.peek(&key) else {
            return false;
        };
        if Instant::now().saturating_duration_since(recorded_at) < self.ttl {
            true
        } else {
            entries.pop(&key);
            false
        }
    }

    /// Remove every entry whose TTL has elapsed, returning how many were
    /// removed.
    pub(super) fn cleanup(&self) -> usize {
        let mut entries = self.lock();
        let now = Instant::now();
        let mut removed = 0;
        while let Some((_, &recorded_at)) = entries.peek_lru()
            && now.saturating_duration_since(recorded_at) >= self.ttl
        {
            entries.pop_lru();
            removed += 1;
        }
        removed
    }

    /// How many entries are currently retained in memory.
    #[cfg(test)]
    #[must_use]
    pub(super) fn len(&self) -> usize {
        self.lock().len()
    }

    /// Compute the truncated 128-bit keyed MAC for an encoded device token.
    fn mac(&self, token: &str) -> [u8; 16] {
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(self.key.as_ref())
            .expect("HMAC-SHA256 accepts keys of any length");
        mac.update(token.as_bytes());
        let mut tag = mac.finalize().into_bytes();
        let mut digest = [0u8; 16];
        digest.copy_from_slice(&tag[..16]);
        tag.as_mut_slice().zeroize();
        digest
    }

    fn lock(&self) -> MutexGuard<'_, LruCache<[u8; 16], Instant>> {
        self.entries.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

#[cfg(test)]
mod tests {
    use tokio::time::advance;

    use super::*;

    #[tokio::test(start_paused = true)]
    async fn inserted_token_hits_until_ttl_and_pops_at_expiry() {
        let cache = InvalidTokenCache::new();
        assert!(!cache.contains("token-a"));

        cache.insert("token-a");
        assert!(cache.contains("token-a"));
        assert!(!cache.contains("token-b"));

        // Checking just before expiry hits without extending the 5-minute TTL.
        advance(INVALID_TOKEN_TTL - Duration::from_millis(1)).await;
        assert!(cache.contains("token-a"));

        // At the 5-minute boundary, the entry expires and is popped immediately.
        advance(Duration::from_millis(1)).await;
        assert!(!cache.contains("token-a"));
        assert_eq!(cache.len(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn cleanup_removes_expired_entries_without_lookup() {
        let cache = InvalidTokenCache::new();
        cache.insert("older");
        advance(Duration::from_secs(100)).await;
        cache.insert("newer");

        // Looking up the older entry must not move it past the newer entry and
        // hide it from tail-first cleanup.
        assert!(cache.contains("older"));

        advance(INVALID_TOKEN_TTL - Duration::from_secs(100)).await;
        assert_eq!(cache.cleanup(), 1);
        assert_eq!(cache.len(), 1);
        assert!(cache.contains("newer"));

        advance(Duration::from_secs(100)).await;
        assert_eq!(cache.cleanup(), 1);
        assert_eq!(cache.len(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn capacity_cap_evicts_oldest_entries_without_unbounded_growth() {
        let cap = NonZeroUsize::new(2).unwrap();
        let cache = InvalidTokenCache::with_limits(cap, INVALID_TOKEN_TTL);

        cache.insert("first");
        cache.insert("second");
        cache.insert("third");

        assert_eq!(cache.len(), 2);
        assert!(!cache.contains("first"));
        assert!(cache.contains("second"));
        assert!(cache.contains("third"));

        for idx in 0..50 {
            cache.insert(&format!("flood-{idx}"));
        }
        assert_eq!(cache.len(), 2);
    }

    #[test]
    fn distinct_tokens_do_not_collide_and_instances_use_independent_keys() {
        let cache_a = InvalidTokenCache::new();
        let cache_b = InvalidTokenCache::new();

        for idx in 0..100 {
            cache_a.insert(&format!("rejected-{idx}"));
        }
        for idx in 0..100 {
            assert!(cache_a.contains(&format!("rejected-{idx}")));
            assert!(!cache_a.contains(&format!("valid-{idx}")));
        }
        assert_ne!(cache_a.mac("same-token"), cache_b.mac("same-token"));
    }

    #[test]
    fn debug_output_redacts_keys_hashes_and_tokens() {
        let cache = InvalidTokenCache::new();
        let secret_token = "sensitive-device-token-0123456789abcdef";
        cache.insert(secret_token);

        let digest_hex = hex::encode(cache.mac(secret_token));
        let key_hex = hex::encode(*cache.key);
        let debug = format!("{cache:?}");

        assert_eq!(debug, "InvalidTokenCache { entries: Some(1), .. }");
        assert!(!debug.contains(secret_token));
        assert!(!debug.contains(&digest_hex));
        assert!(!debug.contains(&key_hex));
    }
}
