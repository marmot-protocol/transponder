//! Shared cached-credential machinery for the push provider clients.
//!
//! APNs and FCM each need a short-lived provider credential (an ES256 JWT and
//! an OAuth2 access token respectively) that is expensive to mint, safe to
//! reuse until expiry, and occasionally rejected by the provider. This module
//! owns the caching/invalidation semantics once so the two clients cannot
//! drift (issue #158):
//!
//! - `AuthTokenGenerator` is the provider-specific mint step.
//! - `TokenCache` wraps a generator with a read-lock fast path and a
//!   single-flight refresh that runs *outside* the cache write lock, so
//!   readers keep serving a still-valid token while a refresh is in flight
//!   (issue #86) and concurrent misses coalesce into a single mint.
//! - `TokenCache::invalidate_if_matches` evicts a provider-rejected
//!   credential only while it is still the cached one. *Whether* a rejection
//!   is credential-related is decided by the caller. It must read the provider's
//!   error code first: an APNs 403 (issue #145) and an FCM 401 can have other
//!   causes.

use std::sync::Arc;
use std::time::{Duration, SystemTime};

use tokio::sync::{Mutex, RwLock};
use tokio::time::Instant;
use tracing::debug;
use zeroize::Zeroizing;

use crate::error::Error;
use crate::push::retry::{SendAttemptResult, TemporaryFailure};

/// A freshly minted provider credential and the time it should be evicted
/// from the cache.
pub(crate) struct MintedToken {
    /// The ready-to-send credential material (e.g. a formatted `Authorization`
    /// header value).
    pub(crate) token: Zeroizing<String>,
    /// Cache eviction deadline after the provider-specific lifetime policy.
    /// Any expiry safety margin is applied by the generator; the cache also
    /// schedules proactive refresh separately from this deadline.
    pub(crate) expires_at: SystemTime,
}

/// Outcome of a credential mint attempt, classified for push retry handling.
///
/// Minting can fail permanently (misconfiguration, credential rejection) or
/// transiently (endpoint 429/5xx or a transport failure); the send path maps
/// the latter to a retriable attempt result instead of dropping the
/// notification (see PR #209 / issue #83).
#[derive(Debug)]
pub(crate) enum TokenAcquisitionError {
    /// Configuration, credential, or non-retriable provider rejection.
    Permanent(Error),
    /// Transient endpoint or transport failure.
    Retriable(TemporaryFailure),
}

impl TokenAcquisitionError {
    /// Build a permanent (non-retriable) acquisition failure.
    pub(crate) fn permanent(err: Error) -> Self {
        Self::Permanent(err)
    }

    /// Convert into the equivalent send-attempt classification.
    pub(crate) fn into_send_attempt(self) -> SendAttemptResult {
        match self {
            Self::Permanent(error) => SendAttemptResult::Permanent(error),
            Self::Retriable(failure) => SendAttemptResult::Retriable(failure),
        }
    }
}

/// Provider-specific credential mint step.
pub(crate) trait AuthTokenGenerator {
    /// Mint a fresh credential.
    ///
    /// Runs outside the cache write lock, so it may safely perform network
    /// IO; [`TokenCache`] guarantees at most one mint per cache is in flight
    /// at a time.
    async fn mint(&self) -> Result<MintedToken, TokenAcquisitionError>;
}

/// Cached provider credential.
struct CachedToken {
    token: Arc<Zeroizing<String>>,
    minted_at: Instant,
    expires_at: SystemTime,
    refresh_at: SystemTime,
}

impl CachedToken {
    fn new(minted: MintedToken, now: SystemTime) -> Self {
        let lifetime = minted.expires_at.duration_since(now).unwrap_or_default();
        // Keep at least half of a short credential's remaining lifetime
        // available for reuse. Long-lived credentials retain the 60s window.
        let window = PROACTIVE_REFRESH_WINDOW.min(lifetime / 2);
        Self {
            token: Arc::new(minted.token),
            minted_at: Instant::now(),
            expires_at: minted.expires_at,
            refresh_at: minted.expires_at.checked_sub(window).unwrap_or(now),
        }
    }
}

/// Cached-credential store shared by the push clients.
pub(crate) struct TokenCache<G> {
    generator: G,
    cached: RwLock<Option<CachedToken>>,
    /// Single-flight refresh guard.
    ///
    /// A refreshing task holds this mutex — NOT the `cached` write lock —
    /// across the mint (which may be a network round-trip), and takes the
    /// write lock only briefly to store the result. Readers therefore keep
    /// serving a still-valid cached token during a refresh (issue #86), and
    /// concurrent cache misses queue here and coalesce onto the refreshed
    /// value via the double-check instead of minting redundantly.
    refresh: Mutex<()>,
    /// Briefly coalesces failed mints (both transient and permanent) so queued
    /// waiters do not each hammer the auth endpoint.
    recent_failure: Mutex<Option<RecentMintFailure>>,
}

const PROACTIVE_REFRESH_WINDOW: Duration = Duration::from_secs(60);
const MINT_FAILURE_COOLDOWN: Duration = Duration::from_millis(100);
const MAX_RETRIABLE_MINT_FAILURE_COOLDOWN: Duration = Duration::from_secs(5 * 60);
const PERMANENT_MINT_FAILURE_COOLDOWN: Duration = Duration::from_secs(30);

struct RecentMintFailure {
    retry_at: Instant,
    failure: CachedFailure,
}

/// Cloneable subset of [`TokenAcquisitionError`] retained across the failure
/// cooldown. Only provider-error variants with static/redacted messages or
/// `jsonwebtoken` errors are cached; secrets are never stored here.
#[derive(Clone)]
enum CachedFailure {
    Retriable(TemporaryFailure),
    PermanentApns(String),
    PermanentFcm(String),
    PermanentJwt(jsonwebtoken::errors::Error),
}

impl CachedFailure {
    fn from_acquisition_error(error: &TokenAcquisitionError) -> Option<(Self, Duration)> {
        match error {
            TokenAcquisitionError::Retriable(failure) => {
                let cooldown = failure
                    .retry_after
                    .unwrap_or(MINT_FAILURE_COOLDOWN)
                    .clamp(MINT_FAILURE_COOLDOWN, MAX_RETRIABLE_MINT_FAILURE_COOLDOWN);
                Some((Self::Retriable(failure.clone()), cooldown))
            }
            TokenAcquisitionError::Permanent(Error::Apns(message)) => Some((
                Self::PermanentApns(message.clone()),
                PERMANENT_MINT_FAILURE_COOLDOWN,
            )),
            TokenAcquisitionError::Permanent(Error::Fcm(message)) => Some((
                Self::PermanentFcm(message.clone()),
                PERMANENT_MINT_FAILURE_COOLDOWN,
            )),
            TokenAcquisitionError::Permanent(Error::Jwt(error)) => Some((
                Self::PermanentJwt(error.clone()),
                PERMANENT_MINT_FAILURE_COOLDOWN,
            )),
            TokenAcquisitionError::Permanent(_) => None,
        }
    }

    fn to_acquisition_error(&self, remaining: Duration) -> TokenAcquisitionError {
        match self {
            Self::Retriable(failure) => {
                let mut replayed = failure.clone();
                // Report only the remaining cooldown so callers arriving late
                // in a long Retry-After window do not restart the full delay
                // and drop timely pushes in the dispatcher. Keep `None` as
                // `None` so 429 responses without Retry-After keep their
                // default backoff.
                replayed.retry_after = replayed.retry_after.map(|original| original.min(remaining));
                TokenAcquisitionError::Retriable(replayed)
            }
            Self::PermanentApns(message) => {
                TokenAcquisitionError::Permanent(Error::Apns(message.clone()))
            }
            Self::PermanentFcm(message) => {
                TokenAcquisitionError::Permanent(Error::Fcm(message.clone()))
            }
            Self::PermanentJwt(error) => {
                TokenAcquisitionError::Permanent(Error::Jwt(error.clone()))
            }
        }
    }
}

impl<G> TokenCache<G> {
    /// Create an empty cache around a provider-specific generator.
    pub(crate) fn new(generator: G) -> Self {
        Self {
            generator,
            cached: RwLock::new(None),
            refresh: Mutex::new(()),
            recent_failure: Mutex::new(None),
        }
    }

    /// Return a shared handle to the cached credential if it is still valid.
    async fn read_valid(&self) -> Option<Arc<Zeroizing<String>>> {
        let cached = self.cached.read().await;
        cached
            .as_ref()
            .filter(|token| token.expires_at > SystemTime::now())
            .map(|token| Arc::clone(&token.token))
    }

    async fn read_fresh(&self) -> Option<Arc<Zeroizing<String>>> {
        let now = SystemTime::now();
        let cached = self.cached.read().await;
        cached
            .as_ref()
            .filter(|token| token.expires_at > now && token.refresh_at > now)
            .map(|token| Arc::clone(&token.token))
    }

    async fn recent_failure(&self) -> Option<TokenAcquisitionError> {
        let mut failure = self.recent_failure.lock().await;
        let current = failure.as_ref()?;
        let now = Instant::now();
        if current.retry_at <= now {
            *failure = None;
            return None;
        }
        let remaining = current.retry_at.saturating_duration_since(now);
        Some(current.failure.to_acquisition_error(remaining))
    }

    async fn mint_and_store(&self) -> Result<Arc<Zeroizing<String>>, TokenAcquisitionError>
    where
        G: AuthTokenGenerator,
    {
        let minted = match self.generator.mint().await {
            Ok(minted) => minted,
            Err(error) => {
                if let Some((failure, cooldown)) = CachedFailure::from_acquisition_error(&error) {
                    *self.recent_failure.lock().await = Some(RecentMintFailure {
                        retry_at: Instant::now() + cooldown,
                        failure,
                    });
                }
                return Err(error);
            }
        };
        *self.recent_failure.lock().await = None;
        let entry = CachedToken::new(minted, SystemTime::now());
        let outbound = Arc::clone(&entry.token);
        let mut cached = self.cached.write().await;
        *cached = Some(entry);
        Ok(outbound)
    }

    /// Invalidate the cached credential if it is the one the provider rejected
    /// and at least `min_age` old.
    ///
    /// Returns whether a retry would use another credential. That is also so when
    /// another task has already replaced the rejected one. The fresh credential
    /// then stays: evicting it would force a redundant mint.
    pub(crate) async fn invalidate_if_matches(
        &self,
        failing_token: &str,
        min_age: Duration,
    ) -> bool {
        let mut cached = self.cached.write().await;
        if let Some(token) = cached.as_ref()
            && token.token.as_str() == failing_token
        {
            if token.minted_at.elapsed() < min_age {
                return false;
            }
            *cached = None;
            debug!("Invalidated cached provider credential after authentication rejection");
        }
        true
    }
}

impl<G: AuthTokenGenerator> TokenCache<G> {
    fn resolve_proactive_failure(
        error: TokenAcquisitionError,
        still_valid: Arc<Zeroizing<String>>,
    ) -> Result<Arc<Zeroizing<String>>, TokenAcquisitionError> {
        match error {
            TokenAcquisitionError::Retriable(_) => Ok(still_valid),
            TokenAcquisitionError::Permanent(_) => Err(error),
        }
    }

    /// Get a valid credential, minting a fresh one if the cache is empty or
    /// expired.
    ///
    /// A transient proactive-refresh failure falls back to a credential that
    /// remains cached and valid after the refresh attempt.
    /// The refresh window is at most 60 seconds and at most half the remaining
    /// lifetime when a credential is cached, allowing short lifetimes to be reused.
    ///
    /// The caller receives a shared `Arc<Zeroizing<String>>` handle without
    /// duplicating the credential buffer on the hot path; the underlying
    /// `Zeroizing<String>` wipes on drop once the cache and all in-flight
    /// callers release it.
    pub(crate) async fn get(&self) -> Result<Arc<Zeroizing<String>>, TokenAcquisitionError> {
        // Fast path: serve credentials outside the proactive refresh window.
        if let Some(token) = self.read_fresh().await {
            return Ok(token);
        }

        // Within the refresh window, one caller refreshes while concurrent
        // readers continue using the still-valid credential. Check cached
        // failures first so a concurrent reader losing `try_lock` cannot mask
        // an established permanent refresh failure with the stale credential.
        if let Some(still_valid) = self.read_valid().await {
            if let Some(error) = self.recent_failure().await {
                return Self::resolve_proactive_failure(error, still_valid);
            }
            let Ok(_refresh_guard) = self.refresh.try_lock() else {
                return Ok(still_valid);
            };
            if let Some(token) = self.read_fresh().await {
                return Ok(token);
            }
            if let Some(error) = self.recent_failure().await {
                return Self::resolve_proactive_failure(error, still_valid);
            }
            return match self.mint_and_store().await {
                // Re-read after the mint: the earlier clone may have expired
                // or been invalidated by a concurrent provider rejection.
                Err(error @ TokenAcquisitionError::Retriable(_)) => {
                    self.read_valid().await.ok_or(error)
                }
                result => result,
            };
        }

        // Slow path: single-flight refresh. Concurrent misses queue on the
        // refresh mutex; the mint itself runs without holding the cache
        // write lock so readers are never blocked behind network IO.
        let _refresh_guard = self.refresh.lock().await;

        // Double-check: a concurrent task may have finished a refresh while
        // this one waited for the refresh guard.
        if let Some(token) = self.read_valid().await {
            return Ok(token);
        }
        if let Some(error) = self.recent_failure().await {
            return Err(error);
        }
        self.mint_and_store().await
    }
}

#[cfg(test)]
impl<G> TokenCache<G> {
    /// Seed a credential using the standard 60s refresh window (test setup).
    /// This can represent an older credential already due for refresh.
    pub(crate) async fn seed(&self, token: &str, expires_at: SystemTime) {
        let mut cached = self.cached.write().await;
        *cached = Some(CachedToken {
            token: Arc::new(Zeroizing::new(token.to_owned())),
            minted_at: Instant::now(),
            expires_at,
            refresh_at: expires_at
                .checked_sub(PROACTIVE_REFRESH_WINDOW)
                .unwrap_or(SystemTime::UNIX_EPOCH),
        });
    }

    /// The currently cached credential value, if any (test inspection).
    pub(crate) async fn cached_token_value(&self) -> Option<String> {
        let cached = self.cached.read().await;
        cached.as_ref().map(|token| token.token.as_str().to_owned())
    }

    /// Mutable access to the underlying generator (test endpoint overrides).
    pub(crate) fn generator_mut(&mut self) -> &mut G {
        &mut self.generator
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use reqwest::StatusCode;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::time::Duration;
    use tokio::sync::Semaphore;

    /// Stub generator producing `token-1`, `token-2`, ... with a configurable
    /// TTL, an optional gate blocking the mint, and an optional number of
    /// initial failures.
    struct StubGenerator {
        mints: Arc<AtomicU32>,
        gate: Option<Arc<Semaphore>>,
        started: Option<Arc<Semaphore>>,
        fail_first: u32,
        retriable_failure: Option<TemporaryFailure>,
        permanent_error: Option<fn(u32) -> Error>,
        ttl: Duration,
    }

    fn unavailable() -> TemporaryFailure {
        TemporaryFailure {
            status: Some(StatusCode::SERVICE_UNAVAILABLE),
            retry_after: Some(Duration::from_secs(5)),
            throttled: false,
            error: "unavailable".to_string(),
        }
    }

    impl StubGenerator {
        fn new() -> Self {
            Self {
                mints: Arc::new(AtomicU32::new(0)),
                gate: None,
                started: None,
                fail_first: 0,
                retriable_failure: None,
                permanent_error: None,
                ttl: Duration::from_secs(3600),
            }
        }
    }

    impl AuthTokenGenerator for StubGenerator {
        async fn mint(&self) -> Result<MintedToken, TokenAcquisitionError> {
            if let Some(started) = &self.started {
                started.add_permits(1);
            }
            if let Some(gate) = &self.gate {
                let permit = gate.acquire().await.expect("gate closed");
                permit.forget();
            }
            let n = self.mints.fetch_add(1, Ordering::SeqCst) + 1;
            if n <= self.fail_first {
                if let Some(failure) = &self.retriable_failure {
                    return Err(TokenAcquisitionError::Retriable(failure.clone()));
                }
                let error = match self.permanent_error {
                    Some(make_error) => make_error(n),
                    None => Error::Fcm(format!("mint failure {n}")),
                };
                return Err(TokenAcquisitionError::permanent(error));
            }
            Ok(MintedToken {
                token: Zeroizing::new(format!("token-{n}")),
                expires_at: SystemTime::now() + self.ttl,
            })
        }
    }

    #[test]
    fn test_minted_and_cached_tokens_store_credentials_in_zeroizing_strings() {
        // Compile-time guard: cached credentials must stay zeroizing and shared via Arc.
        fn assert_zeroizing_string(_: &Zeroizing<String>) {}
        fn assert_shared_zeroizing_string(_: &Arc<Zeroizing<String>>) {}

        let minted = MintedToken {
            token: Zeroizing::new("minted-credential".to_string()),
            expires_at: SystemTime::now(),
        };
        let cached = CachedToken {
            token: Arc::new(Zeroizing::new("cached-credential".to_string())),
            minted_at: Instant::now(),
            expires_at: SystemTime::now(),
            refresh_at: SystemTime::now(),
        };

        assert_zeroizing_string(&minted.token);
        assert_shared_zeroizing_string(&cached.token);
        assert_zeroizing_string(&cached.token);
    }

    #[tokio::test]
    async fn test_get_mints_once_and_serves_cached_token() {
        let generator = StubGenerator::new();
        let mints = generator.mints.clone();
        let cache = TokenCache::new(generator);

        let first = cache.get().await.unwrap();
        let second = cache.get().await.unwrap();

        assert_eq!(first.as_str(), "token-1");
        assert_eq!(second.as_str(), "token-1");
        assert!(
            Arc::ptr_eq(&first, &second),
            "cache hits must share the same Arc without cloning the credential buffer"
        );
        assert_eq!(mints.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn test_get_remints_after_expiry() {
        let generator = StubGenerator::new();
        let mints = generator.mints.clone();
        let cache = TokenCache::new(generator);

        cache
            .seed("expired-token", SystemTime::now() - Duration::from_secs(1))
            .await;

        let token = cache.get().await.unwrap();

        assert_eq!(token.as_str(), "token-1");
        assert_eq!(mints.load(Ordering::SeqCst), 1);
        assert_eq!(cache.cached_token_value().await.as_deref(), Some("token-1"));
    }

    #[tokio::test]
    async fn test_short_lived_credentials_reuse_sequentially() {
        for seconds in [1, 30, 60, 90, 120] {
            let mut generator = StubGenerator::new();
            generator.ttl = Duration::from_secs(seconds);
            let mints = generator.mints.clone();
            let cache = TokenCache::new(generator);

            for _ in 0..3 {
                assert_eq!(cache.get().await.unwrap().as_str(), "token-1");
            }
            assert_eq!(mints.load(Ordering::SeqCst), 1, "TTL {seconds}s");
        }
    }

    #[test]
    fn test_refresh_window_is_capped_at_half_the_lifetime_and_sixty_seconds() {
        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(10_000);
        for (seconds, window_ms) in [
            (0, 0),
            (1, 500),
            (30, 15_000),
            (60, 30_000),
            (120, 60_000),
            (3600, 60_000),
        ] {
            let minted = MintedToken {
                token: Zeroizing::new("test-token".to_owned()),
                expires_at: now + Duration::from_secs(seconds),
            };
            let cached = CachedToken::new(minted, now);
            assert_eq!(cached.expires_at, now + Duration::from_secs(seconds));
            assert_eq!(
                cached.refresh_at,
                cached.expires_at - Duration::from_millis(window_ms)
            );
        }
    }

    #[tokio::test]
    async fn test_short_lived_proactive_refresh_serves_readers_and_reuses_result() {
        let mut generator = StubGenerator::new();
        generator.ttl = Duration::from_secs(30);
        let mints = generator.mints.clone();
        let mut cache = TokenCache::new(generator);
        assert_eq!(cache.get().await.unwrap().as_str(), "token-1");

        // Model arrival at this entry's refresh deadline, with time remaining
        // before expiry, and pause the second mint for concurrent readers.
        cache.cached.write().await.as_mut().unwrap().refresh_at =
            SystemTime::now() - Duration::from_secs(1);
        let gate = Arc::new(Semaphore::new(0));
        let started = Arc::new(Semaphore::new(0));
        cache.generator.gate = Some(gate.clone());
        cache.generator.started = Some(started.clone());
        let cache = Arc::new(cache);
        let refresher = {
            let cache = cache.clone();
            tokio::spawn(async move { cache.get().await })
        };
        wait_for_refresh_start(&started).await;
        assert_eq!(cache.get().await.unwrap().as_str(), "token-1");
        gate.add_permits(1);
        assert_eq!(refresher.await.unwrap().unwrap().as_str(), "token-2");
        let reused = tokio::time::timeout(Duration::from_secs(2), cache.get())
            .await
            .expect("the refreshed short-lived entry must not immediately mint again")
            .unwrap();
        assert_eq!(reused.as_str(), "token-2");
        assert_eq!(mints.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn test_short_lived_credential_is_reminted_at_actual_expiry() {
        let mut generator = StubGenerator::new();
        generator.ttl = Duration::from_secs(30);
        let mints = generator.mints.clone();
        let cache = TokenCache::new(generator);
        assert_eq!(cache.get().await.unwrap().as_str(), "token-1");
        assert_eq!(cache.get().await.unwrap().as_str(), "token-1");

        // SystemTime is not advanced by Tokio's test clock. Expire the actual
        // cached entry directly instead of waiting on the wall clock.
        cache.cached.write().await.as_mut().unwrap().expires_at =
            SystemTime::now() - Duration::from_secs(1);
        assert_eq!(cache.get().await.unwrap().as_str(), "token-2");
        assert_eq!(cache.get().await.unwrap().as_str(), "token-2");
        assert_eq!(mints.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn test_short_lived_concurrent_misses_and_later_reads_coalesce() {
        let gate = Arc::new(Semaphore::new(0));
        let started = Arc::new(Semaphore::new(0));
        let mut generator = StubGenerator::new();
        generator.ttl = Duration::from_secs(30);
        generator.gate = Some(gate.clone());
        generator.started = Some(started.clone());
        let mints = generator.mints.clone();
        let cache = Arc::new(TokenCache::new(generator));
        let mut tasks = Vec::new();
        for _ in 0..5 {
            let cache = cache.clone();
            tasks.push(tokio::spawn(async move { cache.get().await }));
        }
        wait_for_refresh_start(&started).await;
        gate.add_permits(5);
        for task in tasks {
            assert_eq!(task.await.unwrap().unwrap().as_str(), "token-1");
        }
        assert_eq!(cache.get().await.unwrap().as_str(), "token-1");
        assert_eq!(mints.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn test_concurrent_misses_coalesce_into_a_single_mint() {
        // Block the mint behind a gate, fire several concurrent gets, then
        // release the gate: exactly one mint must run, and every waiter must
        // resolve to that one minted token via the double-check.
        let gate = Arc::new(Semaphore::new(0));
        let mut generator = StubGenerator::new();
        generator.gate = Some(gate.clone());
        let mints = generator.mints.clone();
        let cache = Arc::new(TokenCache::new(generator));

        let mut tasks = Vec::new();
        for _ in 0..5 {
            let cache = cache.clone();
            tasks.push(tokio::spawn(async move {
                cache.get().await.map(|token| token.as_str().to_owned())
            }));
        }

        // Let every task reach either the mint gate or the refresh mutex.
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(mints.load(Ordering::SeqCst), 0, "mint should be gated");

        // Enough permits for every task to mint if single-flight were broken.
        gate.add_permits(5);

        for task in tasks {
            let token = task.await.unwrap().unwrap();
            assert_eq!(token, "token-1");
        }
        assert_eq!(
            mints.load(Ordering::SeqCst),
            1,
            "concurrent misses must coalesce into one mint"
        );
    }

    #[tokio::test]
    async fn test_readers_are_not_blocked_while_a_refresh_is_in_flight() {
        // Regression guard for issue #86: the mint must run WITHOUT holding
        // the cache write lock. Here a refresh is blocked mid-mint, and both
        // a cache write (seed) and a fast-path read must still complete.
        let gate = Arc::new(Semaphore::new(0));
        let mut generator = StubGenerator::new();
        generator.gate = Some(gate.clone());
        let mints = generator.mints.clone();
        let cache = Arc::new(TokenCache::new(generator));

        cache
            .seed("expired-token", SystemTime::now() - Duration::from_secs(1))
            .await;

        // Task A misses and blocks inside mint (holding only the refresh
        // mutex).
        let refresher = {
            let cache = cache.clone();
            tokio::spawn(async move { cache.get().await.map(|t| t.as_str().to_owned()) })
        };
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!refresher.is_finished());

        // If mint ran under the write lock, this seed (a write) and the
        // subsequent read would deadlock until the gate opened. Bound them
        // with timeouts to prove they complete during the in-flight refresh.
        tokio::time::timeout(
            Duration::from_millis(200),
            cache.seed("valid-token", SystemTime::now() + Duration::from_secs(3600)),
        )
        .await
        .expect("cache write must not block behind an in-flight mint");

        let served = tokio::time::timeout(Duration::from_millis(200), cache.get())
            .await
            .expect("fast-path read must not block behind an in-flight mint")
            .unwrap();
        assert_eq!(served.as_str(), "valid-token");

        // Release the refresher; it stores its minted token afterwards.
        gate.add_permits(1);
        let refreshed = refresher.await.unwrap().unwrap();
        assert_eq!(refreshed, "token-1");
        assert_eq!(mints.load(Ordering::SeqCst), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn test_mint_error_propagates_and_next_get_retries() {
        for (make_error, expected_display) in [
            (
                (|n| Error::Fcm(format!("mint failure {n}"))) as fn(u32) -> Error,
                "FCM error: mint failure 1",
            ),
            (
                |n| Error::Apns(format!("apns failure {n}")),
                "APNs error: apns failure 1",
            ),
            (
                |_| Error::Jwt(jsonwebtoken::errors::ErrorKind::InvalidKeyFormat.into()),
                "JWT error: InvalidKeyFormat",
            ),
        ] {
            let mut generator = StubGenerator::new();
            generator.fail_first = 1;
            generator.permanent_error = Some(make_error);
            let mints = generator.mints.clone();
            let cache = TokenCache::new(generator);

            for attempt in 0..2 {
                let error = cache.get().await.unwrap_err();
                assert!(
                    matches!(&error, TokenAcquisitionError::Permanent(err) if err.to_string() == expected_display),
                    "attempt {attempt}: {error:?}"
                );
            }
            assert_eq!(cache.cached_token_value().await, None);
            assert_eq!(
                mints.load(Ordering::SeqCst),
                1,
                "permanent failure must coalesce callers during cooldown"
            );

            // Still inside the permanent cooldown just before expiry.
            tokio::time::advance(PERMANENT_MINT_FAILURE_COOLDOWN - Duration::from_millis(1)).await;
            let error = cache.get().await.unwrap_err();
            assert!(
                matches!(&error, TokenAcquisitionError::Permanent(err) if err.to_string() == expected_display),
                "{error:?}"
            );
            assert_eq!(mints.load(Ordering::SeqCst), 1);

            // Once the permanent cooldown elapses, the next get retries cleanly.
            tokio::time::advance(Duration::from_millis(1)).await;
            let token = cache.get().await.unwrap();
            assert_eq!(token.as_str(), "token-2");
            assert_eq!(mints.load(Ordering::SeqCst), 2);
        }
    }

    /// Otherwise every push that needs a credential would ask for one.
    #[tokio::test(start_paused = true)]
    async fn a_temporary_failure_holds_for_all_for_a_moment() {
        for (retry_after, expected_cooldown, initial_replay_retry_after, late_replay_retry_after) in [
            (None, MINT_FAILURE_COOLDOWN, None, None),
            (
                Some(Duration::ZERO),
                MINT_FAILURE_COOLDOWN,
                Some(Duration::ZERO),
                Some(Duration::ZERO),
            ),
            (
                Some(Duration::from_secs(5)),
                Duration::from_secs(5),
                Some(Duration::from_secs(5)),
                Some(Duration::from_millis(1)),
            ),
            (
                Some(Duration::from_secs(3600)),
                MAX_RETRIABLE_MINT_FAILURE_COOLDOWN,
                Some(MAX_RETRIABLE_MINT_FAILURE_COOLDOWN),
                Some(Duration::from_millis(1)),
            ),
        ] {
            let origin_failure = TemporaryFailure {
                status: Some(StatusCode::SERVICE_UNAVAILABLE),
                retry_after,
                throttled: false,
                error: "unavailable".to_string(),
            };
            let mut generator = StubGenerator::new();
            generator.fail_first = 1;
            generator.retriable_failure = Some(origin_failure.clone());
            let mints = generator.mints.clone();
            let cache = TokenCache::new(generator);

            // First caller sees the failure returned by the provider.
            assert!(matches!(
                cache.get().await,
                Err(TokenAcquisitionError::Retriable(failure)) if failure == origin_failure
            ));
            // Immediate second caller sees the clamped cooldown, not an unclamped Retry-After.
            let initial_replay = TemporaryFailure {
                retry_after: initial_replay_retry_after,
                ..origin_failure.clone()
            };
            assert!(matches!(
                cache.get().await,
                Err(TokenAcquisitionError::Retriable(failure)) if failure == initial_replay
            ));
            assert_eq!(mints.load(Ordering::SeqCst), 1, "{retry_after:?}");

            // Just before expiry, replayed failures report only the remaining
            // cooldown so a late push does not restart a multi-minute wait.
            tokio::time::advance(expected_cooldown - Duration::from_millis(1)).await;
            let late_replay = TemporaryFailure {
                retry_after: late_replay_retry_after,
                ..origin_failure.clone()
            };
            assert!(matches!(
                cache.get().await,
                Err(TokenAcquisitionError::Retriable(failure)) if failure == late_replay
            ));
            assert_eq!(mints.load(Ordering::SeqCst), 1, "{retry_after:?}");

            tokio::time::advance(Duration::from_millis(1)).await;
            assert_eq!(cache.get().await.unwrap().as_str(), "token-2");
            assert_eq!(mints.load(Ordering::SeqCst), 2, "{retry_after:?}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn late_arrival_in_long_retry_after_cooldown_gets_remaining_wait() {
        let mut generator = StubGenerator::new();
        generator.fail_first = 1;
        generator.retriable_failure = Some(TemporaryFailure {
            status: Some(StatusCode::SERVICE_UNAVAILABLE),
            retry_after: Some(Duration::from_secs(300)),
            throttled: false,
            error: "unavailable".to_string(),
        });
        let cache = TokenCache::new(generator);

        assert!(matches!(
            cache.get().await,
            Err(TokenAcquisitionError::Retriable(failure))
                if failure.retry_after == Some(Duration::from_secs(300))
        ));

        // 290s later, only 10s remain in the cooldown: a newly accepted push
        // must get a 10s wait, not 300s (which would exceed its 5-minute budget).
        tokio::time::advance(Duration::from_secs(290)).await;
        assert!(matches!(
            cache.get().await,
            Err(TokenAcquisitionError::Retriable(failure))
                if failure.retry_after == Some(Duration::from_secs(10))
        ));
    }

    #[tokio::test(start_paused = true)]
    async fn test_proactive_refresh_retriable_failure_reuses_valid_cached_token() {
        let mut generator = StubGenerator::new();
        generator.fail_first = 1;
        generator.retriable_failure = Some(unavailable());
        let mints = generator.mints.clone();
        let cache = TokenCache::new(generator);
        cache
            .seed("cached-token", SystemTime::now() + Duration::from_secs(30))
            .await;

        let token = cache.get().await.unwrap();
        assert_eq!(token.as_str(), "cached-token");
        assert_eq!(mints.load(Ordering::SeqCst), 1);

        // The mint failure still enters cooldown; a subsequent reader also
        // reuses the valid cache instead of issuing another OAuth request.
        let token = cache.get().await.unwrap();
        assert_eq!(token.as_str(), "cached-token");
        assert_eq!(mints.load(Ordering::SeqCst), 1);
    }

    fn gated_retriable_refresh() -> (
        Arc<TokenCache<StubGenerator>>,
        Arc<Semaphore>,
        Arc<Semaphore>,
    ) {
        let gate = Arc::new(Semaphore::new(0));
        let started = Arc::new(Semaphore::new(0));
        let mut generator = StubGenerator::new();
        generator.gate = Some(gate.clone());
        generator.started = Some(started.clone());
        generator.fail_first = 1;
        generator.retriable_failure = Some(unavailable());
        (Arc::new(TokenCache::new(generator)), gate, started)
    }

    async fn wait_for_refresh_start(started: &Semaphore) {
        tokio::time::timeout(Duration::from_secs(2), started.acquire())
            .await
            .expect("refresh must reach the mint gate")
            .expect("start signal must remain open")
            .forget();
    }

    #[tokio::test]
    async fn test_proactive_refresh_failure_after_expiry_preserves_retry_error() {
        let (cache, gate, started) = gated_retriable_refresh();
        cache
            .seed("cached-token", SystemTime::now() + Duration::from_secs(30))
            .await;
        let refresher = {
            let cache = cache.clone();
            tokio::spawn(async move { cache.get().await })
        };
        wait_for_refresh_start(&started).await;

        // Move the cache deadline into the past while mint is paused. Cache
        // expiry uses SystemTime, so this avoids wall-clock sleeps.
        cache
            .seed("cached-token", SystemTime::now() - Duration::from_secs(1))
            .await;
        gate.add_permits(1);

        assert!(matches!(
            refresher.await.unwrap(),
            Err(TokenAcquisitionError::Retriable(failure)) if failure == unavailable()
        ));
        assert!(cache.read_valid().await.is_none());
    }

    #[tokio::test]
    async fn test_proactive_refresh_failure_does_not_reuse_invalidated_token() {
        let (cache, gate, started) = gated_retriable_refresh();
        cache
            .seed("cached-token", SystemTime::now() + Duration::from_secs(30))
            .await;
        let refresher = {
            let cache = cache.clone();
            tokio::spawn(async move { cache.get().await })
        };
        wait_for_refresh_start(&started).await;

        // Concurrent readers can use the credential during refresh, but a
        // provider rejection must remove it from the fallback path.
        assert_eq!(cache.get().await.unwrap().as_str(), "cached-token");
        cache
            .invalidate_if_matches("cached-token", Duration::ZERO)
            .await;
        gate.add_permits(1);

        assert!(matches!(
            refresher.await.unwrap(),
            Err(TokenAcquisitionError::Retriable(failure)) if failure == unavailable()
        ));
        assert_eq!(cache.cached_token_value().await, None);
    }

    #[tokio::test(start_paused = true)]
    async fn test_proactive_refresh_permanent_failure_is_not_masked() {
        let mut generator = StubGenerator::new();
        generator.fail_first = 1;
        let mints = generator.mints.clone();
        let cache = TokenCache::new(generator);
        cache
            .seed("cached-token", SystemTime::now() + Duration::from_secs(30))
            .await;

        for _ in 0..2 {
            assert!(matches!(
                cache.get().await,
                Err(TokenAcquisitionError::Permanent(Error::Fcm(msg))) if msg == "mint failure 1"
            ));
        }

        // Even while another task holds the refresh mutex during the permanent
        // cooldown, concurrent readers must see the cached permanent failure
        // rather than falling back to the stale credential.
        let _refresh_guard = cache.refresh.lock().await;
        assert!(matches!(
            cache.get().await,
            Err(TokenAcquisitionError::Permanent(Error::Fcm(msg))) if msg == "mint failure 1"
        ));
        assert_eq!(
            mints.load(Ordering::SeqCst),
            1,
            "permanent proactive-refresh failure must coalesce without being masked"
        );
    }

    #[tokio::test]
    async fn test_invalidate_if_matches_evicts_only_the_failing_token() {
        let cache = TokenCache::new(StubGenerator::new());
        cache
            .seed("fresh-token", SystemTime::now() + Duration::from_secs(3600))
            .await;

        // A stale rejection (for a token another task already replaced) must
        // NOT evict the fresh credential.
        let min_age = Duration::ZERO;
        assert!(cache.invalidate_if_matches("stale-token", min_age).await);
        assert_eq!(
            cache.cached_token_value().await.as_deref(),
            Some("fresh-token")
        );

        // A rejection for the cached credential itself evicts it.
        assert!(cache.invalidate_if_matches("fresh-token", min_age).await);
        assert_eq!(cache.cached_token_value().await, None);
    }

    #[tokio::test]
    async fn test_invalidate_on_empty_cache_is_a_no_op() {
        let cache = TokenCache::new(StubGenerator::new());
        cache
            .invalidate_if_matches("anything", Duration::ZERO)
            .await;
        assert_eq!(cache.cached_token_value().await, None);
    }

    #[tokio::test]
    async fn test_waiter_reuses_token_minted_by_the_refresh_it_waited_on() {
        // Two tasks race a miss. The second must not re-mint after the first
        // stores its token: the double-check under the refresh mutex serves
        // the fresh value.
        let gate = Arc::new(Semaphore::new(0));
        let mut generator = StubGenerator::new();
        generator.gate = Some(gate.clone());
        let mints = generator.mints.clone();
        let cache = Arc::new(TokenCache::new(generator));

        let first = {
            let cache = cache.clone();
            tokio::spawn(async move { cache.get().await.map(|t| t.as_str().to_owned()) })
        };
        tokio::time::sleep(Duration::from_millis(20)).await;
        let second = {
            let cache = cache.clone();
            tokio::spawn(async move { cache.get().await.map(|t| t.as_str().to_owned()) })
        };
        tokio::time::sleep(Duration::from_millis(20)).await;

        gate.add_permits(2);

        assert_eq!(first.await.unwrap().unwrap(), "token-1");
        assert_eq!(second.await.unwrap().unwrap(), "token-1");
        assert_eq!(mints.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn test_token_acquisition_error_converts_to_send_attempt() {
        let permanent = TokenAcquisitionError::permanent(Error::Apns("bad".to_string()));
        assert!(matches!(
            permanent.into_send_attempt(),
            SendAttemptResult::Permanent(Error::Apns(_))
        ));

        let retriable = TokenAcquisitionError::Retriable(unavailable());
        assert!(matches!(
            retriable.into_send_attempt(),
            SendAttemptResult::Retriable(failure) if failure == unavailable()
        ));
    }
}
