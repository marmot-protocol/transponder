//! Limits how often a key may be used per minute and per hour.
//!
//! A limit holds for any 60 seconds and any 60 minutes, wherever they start, so
//! a key must be remembered for an hour after its last use, unless a full limiter
//! needs the room. Little is remembered about it: a hash that means nothing
//! outside this process, and how many uses fell into each 10 seconds of its last
//! minute and each 10 minutes of its last hour. The types that hold this have no
//! `Debug`, so it cannot reach a log.

use std::hash::{BuildHasher, Hash, RandomState};
use std::num::NonZeroUsize;
use std::sync::{Mutex, MutexGuard};
use std::time::Duration;

use lru::LruCache;
use tokio::time::Instant;

/// How many slots a minute and an hour are cut into.
///
/// With fewer slots, less would be known about when a device was reached, but a
/// use would count for longer: up to one slot more than the window.
const SLOTS: usize = 6;

/// How many keys a full limiter looks at to find one it can forget.
const EVICTION_SCAN: usize = 32;

/// Configuration of a [`RateLimiter`].
#[derive(Debug, Clone, Copy)]
pub struct RateLimitConfig {
    /// Maximum uses of one key in any 60 seconds.
    pub max_per_minute: u32,
    /// Maximum uses of one key in any 60 minutes.
    pub max_per_hour: u32,
    /// Maximum keys remembered at once.
    pub max_entries: NonZeroUsize,
}

/// Why a key could not be used.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LimitReached {
    /// The key was used too often in the last minute.
    Minute,
    /// The key was used too often in the last hour.
    Hour,
    /// The key is new, and every key that could make room for it is at a limit.
    Capacity,
}

impl LimitReached {
    /// The `reason` label of the metrics.
    #[must_use]
    pub fn reason(self) -> &'static str {
        match self {
            Self::Minute => "minute",
            Self::Hour => "hour",
            Self::Capacity => "capacity",
        }
    }
}

/// The uses of one key in the last minute or hour.
///
/// A use counts until its whole slot has left the window. That is up to one slot
/// too long and never too short, so the limit holds in every window.
#[derive(Default)]
struct Window<const SLOT_SECS: u64> {
    /// The slot of the last use.
    latest: u64,
    /// `counts[n]` is the number of uses in slot `latest - n`.
    counts: [u32; SLOTS + 1],
}

impl<const SLOT_SECS: u64> Window<SLOT_SECS> {
    fn slot(time: Duration) -> u64 {
        time.as_secs() / SLOT_SECS
    }

    /// How many slots began since the last use, at most the number of counts.
    fn passed(&self, now: Duration) -> usize {
        let passed = Self::slot(now).saturating_sub(self.latest);
        passed.min(self.counts.len() as u64) as usize
    }

    fn count(&self, now: Duration) -> u32 {
        let in_window = self.counts.len() - self.passed(now);
        self.counts[..in_window].iter().sum()
    }

    fn add(&mut self, now: Duration) {
        let passed = self.passed(now);
        self.counts.rotate_right(passed);
        self.counts[..passed].fill(0);
        self.counts[0] += 1;
        self.latest = Self::slot(now);
    }
}

/// Everything that is remembered about a key.
#[derive(Default)]
struct Entry {
    /// Charges that are neither kept nor dropped yet. They count against the
    /// limits, and the key is not forgotten while it has any.
    pending: u32,
    minute: Window<{ 60 / SLOTS as u64 }>,
    hour: Window<{ 3600 / SLOTS as u64 }>,
}

/// Limits how often each key may be used per minute and per hour.
pub struct RateLimiter {
    max_per_minute: u32,
    max_per_hour: u32,
    started: Instant,
    /// Has a random secret, so the hash of a key differs in every process.
    hasher: RandomState,
    /// By hash of the key, in the order of their last use.
    ///
    /// Two keys with the same hash would share their limits. Among a million
    /// keys, the odds of one such pair are 1 in 37 million.
    entries: Mutex<LruCache<u64, Entry>>,
}

impl RateLimiter {
    /// Creates a rate limiter that remembers no key yet.
    #[must_use]
    pub fn new(config: RateLimitConfig) -> Self {
        Self {
            max_per_minute: config.max_per_minute,
            max_per_hour: config.max_per_hour,
            started: Instant::now(),
            hasher: RandomState::new(),
            entries: Mutex::new(LruCache::new(config.max_entries)),
        }
    }

    /// Reserves one use of `key`, unless that would exceed a limit.
    ///
    /// Call [`Charge::keep`] once the work is on its way. Dropping the charge
    /// instead leaves no trace of it.
    pub fn charge(&self, key: impl Hash) -> Result<Charge<'_>, LimitReached> {
        let key = self.hasher.hash_one(key);
        let (mut entries, now) = self.lock();

        let mut evicted = false;
        if let Some(entry) = entries.peek_mut(&key) {
            self.check(entry, now)?;
            entry.pending += 1;
        } else {
            let mut entry = Entry::default();
            self.check(&entry, now)?;
            if entries.len() == entries.cap().get() {
                self.evict(&mut entries, now)?;
                evicted = true;
            }
            entry.pending = 1;
            entries.put(key, entry);
        }

        Ok(Charge {
            limiter: self,
            key,
            evicted,
        })
    }

    fn check(&self, entry: &Entry, now: Duration) -> Result<(), LimitReached> {
        if entry.minute.count(now) + entry.pending >= self.max_per_minute {
            Err(LimitReached::Minute)
        } else if entry.hour.count(now) + entry.pending >= self.max_per_hour {
            Err(LimitReached::Hour)
        } else {
            Ok(())
        }
    }

    /// Forgets the key with the oldest last use that is below its limits.
    ///
    /// A key at a limit stays. Otherwise a flood of new keys could lift it.
    fn evict(&self, entries: &mut LruCache<u64, Entry>, now: Duration) -> Result<(), LimitReached> {
        let (&key, _) = entries
            .iter()
            .rev()
            .take(EVICTION_SCAN)
            .find(|(_, entry)| entry.pending == 0 && self.check(entry, now).is_ok())
            .ok_or(LimitReached::Capacity)?;
        entries.pop(&key);
        Ok(())
    }

    fn keep(&self, key: u64) {
        let (mut entries, now) = self.lock();
        if let Some(entry) = entries.get_mut(&key) {
            entry.pending -= 1;
            entry.minute.add(now);
            entry.hour.add(now);
        }
    }

    fn refund(&self, key: u64) {
        let (mut entries, now) = self.lock();
        if let Some(entry) = entries.peek_mut(&key) {
            entry.pending -= 1;
            if entry.pending == 0 && entry.hour.count(now) == 0 {
                entries.pop(&key);
            }
        }
    }

    /// Forgets every key without a use in the last hour, and returns how many
    /// there were.
    pub fn cleanup(&self) -> usize {
        let (mut entries, now) = self.lock();
        // They are at the end, because the keys are in the order of their last use.
        let unused: Vec<u64> = entries
            .iter()
            .rev()
            .take_while(|(_, entry)| entry.hour.count(now) == 0)
            .filter(|(_, entry)| entry.pending == 0)
            .map(|(&key, _)| key)
            .collect();
        for key in &unused {
            entries.pop(key);
        }
        unused.len()
    }

    /// How many keys are remembered.
    #[must_use]
    pub fn tracked_keys(&self) -> usize {
        self.lock().0.len()
    }

    /// The uses of `key` that count against its minute and hour limits.
    #[cfg(test)]
    pub(crate) fn counts(&self, key: impl Hash) -> (u32, u32) {
        let (entries, now) = self.lock();
        entries
            .peek(&self.hasher.hash_one(key))
            .map_or((0, 0), |entry| {
                (entry.minute.count(now), entry.hour.count(now))
            })
    }

    /// The time is read under the lock, so that the order of the entries is the
    /// order of their times.
    fn lock(&self) -> (MutexGuard<'_, LruCache<u64, Entry>>, Duration) {
        let entries = self
            .entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        (entries, self.started.elapsed())
    }
}

/// A reserved use of a key.
#[must_use = "dropping a charge gives the use back"]
pub struct Charge<'a> {
    limiter: &'a RateLimiter,
    key: u64,
    evicted: bool,
}

impl Charge<'_> {
    /// Counts the use.
    pub fn keep(self) {
        self.limiter.keep(self.key);
        std::mem::forget(self);
    }

    /// Whether another key was forgotten to make room for this one.
    #[must_use]
    pub fn evicted(&self) -> bool {
        self.evicted
    }
}

impl Drop for Charge<'_> {
    fn drop(&mut self) {
        self.limiter.refund(self.key);
    }
}

#[cfg(test)]
mod tests {
    use tokio::time::advance;

    use super::*;

    const MILLISECOND: Duration = Duration::from_millis(1);

    fn limiter(max_per_minute: u32, max_per_hour: u32, max_entries: usize) -> RateLimiter {
        RateLimiter::new(RateLimitConfig {
            max_per_minute,
            max_per_hour,
            max_entries: NonZeroUsize::new(max_entries).unwrap(),
        })
    }

    #[tokio::test(start_paused = true)]
    async fn a_use_counts_for_the_whole_window_and_at_most_a_slot_longer() {
        for (window, per_minute, per_hour) in [(60, 1, 100), (3600, 100, 1)] {
            let slot = window / 6;
            for start in [0, slot / 2, slot - 1] {
                let limiter = limiter(per_minute, per_hour, 1);
                advance(Duration::from_secs(start)).await;
                limiter.charge(1).unwrap().keep();

                advance(Duration::from_secs(window) - MILLISECOND).await;
                assert!(limiter.charge(1).is_err(), "{window} s, from {start}");

                advance(Duration::from_secs(slot) + MILLISECOND).await;
                assert!(limiter.charge(1).is_ok(), "{window} s, from {start}");
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn steady_traffic_never_exceeds_a_limit_in_any_window() {
        let limiter = limiter(10, 100, 1);
        let started = Instant::now();
        let mut uses = Vec::new();
        for step in 0.. {
            for _ in 0..step % 4 {
                if let Ok(charge) = limiter.charge(1) {
                    charge.keep();
                    uses.push(started.elapsed());
                }
            }
            advance(Duration::from_millis(1300)).await;
            if started.elapsed() > Duration::from_secs(4 * 3600) {
                break;
            }
        }

        for (limit, window) in [(10, 60), (100, 3600)] {
            for uses in uses.windows(limit + 1) {
                assert!(uses[limit] - uses[0] >= Duration::from_secs(window));
            }
        }
        // 70 minutes after the first use, the next hundred start.
        assert_eq!(uses.len(), 400);
    }

    #[test]
    fn a_charge_counts_from_the_start_until_it_is_dropped() {
        for (per_minute, per_hour, limit) in
            [(1, 9, LimitReached::Minute), (9, 1, LimitReached::Hour)]
        {
            let limiter = limiter(per_minute, per_hour, 1);

            let charge = limiter.charge(1).unwrap();
            assert_eq!(limiter.charge(1).err(), Some(limit));
            drop(charge);
            assert_eq!(limiter.tracked_keys(), 0);

            limiter.charge(1).unwrap().keep();
            assert_eq!(limiter.charge(1).err(), Some(limit));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_key_with_a_pending_charge_is_not_forgotten() {
        let limiter = limiter(10, 10, 1);
        let charge = limiter.charge(1).unwrap();
        drop(limiter.charge(1).unwrap());
        assert_eq!(limiter.charge(2).err(), Some(LimitReached::Capacity));
        advance(Duration::from_secs(2 * 3600)).await;
        assert_eq!(limiter.cleanup(), 0);

        charge.keep();
        assert_eq!(limiter.counts(1), (1, 1));
    }

    #[tokio::test(start_paused = true)]
    async fn cleanup_forgets_all_idle_keys_whatever_the_other_traffic() {
        const IDLE: u32 = 50_000;
        let limiter = limiter(10, 1000, 100_000);
        for key in 1..=IDLE {
            limiter.charge(key).unwrap().keep();
        }

        // A busy key does not keep the idle ones alive, or hide them.
        for _ in 1..70 {
            limiter.charge(0).unwrap().keep();
            advance(Duration::from_secs(60)).await;
        }
        assert_eq!(limiter.cleanup(), 0);

        limiter.charge(0).unwrap().keep();
        advance(Duration::from_secs(60)).await;
        assert_eq!(limiter.cleanup(), IDLE as usize);
        assert_eq!(limiter.tracked_keys(), 1);
        assert_eq!(limiter.counts(0), (1, 60));
    }

    #[tokio::test(start_paused = true)]
    async fn only_uses_that_count_make_a_key_stay() {
        let limiter = limiter(2, 2, 3);
        for key in [1, 1, 2] {
            limiter.charge(key).unwrap().keep();
        }
        advance(Duration::from_secs(30 * 60)).await;
        limiter.charge(3).unwrap().keep();
        assert!(limiter.charge(1).is_err());
        drop(limiter.charge(2).unwrap());
        assert_eq!(limiter.counts(2), (0, 1));

        advance(Duration::from_secs(40 * 60)).await;
        assert_eq!(limiter.cleanup(), 2);
        assert_eq!(limiter.counts(3), (0, 1));
    }

    #[tokio::test(start_paused = true)]
    async fn a_full_limiter_forgets_the_key_with_the_oldest_last_use() {
        let limiter = limiter(10, 10, 2);
        assert!(!limiter.charge(1).map(|charge| charge.evicted()).unwrap());
        limiter.charge(1).unwrap().keep();
        limiter.charge(2).unwrap().keep();
        limiter.charge(1).unwrap().keep();

        let charge = limiter.charge(3).unwrap();
        assert!(charge.evicted());
        charge.keep();
        assert_eq!(limiter.counts(1), (2, 2));
        assert_eq!(limiter.counts(2), (0, 0));
        assert_eq!(limiter.tracked_keys(), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn new_keys_cannot_push_out_a_key_at_its_limit() {
        let limiter = limiter(2, 3, 2);
        for key in [1, 1, 2] {
            limiter.charge(key).unwrap().keep();
        }

        // Key 2 has the newer last use, but key 1 is at its limit.
        limiter.charge(3).unwrap().keep();
        assert_eq!(limiter.charge(1).err(), Some(LimitReached::Minute));
        limiter.charge(3).unwrap().keep();
        assert_eq!(limiter.charge(4).err(), Some(LimitReached::Capacity));

        // The minute limits are lifted. Key 1 then reaches its hour limit.
        advance(Duration::from_secs(70)).await;
        limiter.charge(1).unwrap().keep();
        limiter.charge(4).unwrap().keep();
        assert_eq!(limiter.charge(1).err(), Some(LimitReached::Hour));
    }

    #[test]
    fn the_stored_hash_of_a_key_differs_between_limiters() {
        let stored = || {
            let limiter = limiter(1, 1, 1);
            limiter.charge("device token").unwrap().keep();
            *limiter.lock().0.peek_lru().unwrap().0
        };
        assert_ne!(stored(), stored());
    }
}
