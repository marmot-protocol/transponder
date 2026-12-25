//! Limits how often a key may be used per minute and per hour.
//!
//! A limit holds for any 60 seconds and any 60 minutes, wherever they start, so
//! a key must be remembered for an hour after its last use, unless a full limiter
//! needs the room. Little is remembered about it: a hash that means nothing
//! outside this process, and how many uses fell into each 10 seconds of its last
//! minute and each 10 minutes of its last hour. The types that hold this have no
//! `Debug`, so it cannot reach a log.

use std::collections::HashMap;
use std::hash::{BuildHasher, Hash, RandomState};
use std::mem::ManuallyDrop;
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
}

impl LimitReached {
    /// The `reason` label of the metrics.
    #[must_use]
    pub fn reason(self) -> &'static str {
        match self {
            Self::Minute => "minute",
            Self::Hour => "hour",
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

/// What is remembered about the uses of a key.
#[derive(Default)]
struct Uses {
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
    state: Mutex<State>,
}

/// Holds the hashes of the keys.
///
/// Two keys with the same hash would share their limits. Among a million keys,
/// the odds of one such pair are 1 in 37 million.
struct State {
    /// In the order of their last use.
    uses: LruCache<u64, Uses>,
    /// How many charges of a key are neither kept nor dropped yet. They count
    /// against its limits as well.
    pending: HashMap<u64, u32>,
}

impl State {
    /// The uses that count against the minute and the hour limit.
    fn counts(&self, key: u64, now: Duration) -> (u32, u32) {
        self.uses.peek(&key).map_or((0, 0), |uses| {
            (uses.minute.count(now), uses.hour.count(now))
        })
    }

    /// Returns whether another key was forgotten to make room for this one.
    fn add_use(&mut self, key: u64, now: Duration) -> bool {
        let is_full = self.uses.len() == self.uses.cap().get();
        let evicts = is_full && !self.uses.contains(&key);
        let uses = self.uses.get_or_insert_mut(key, Uses::default);
        uses.minute.add(now);
        uses.hour.add(now);
        evicts
    }

    fn end_charge(&mut self, key: u64) {
        if let Some(pending) = self.pending.get_mut(&key) {
            *pending -= 1;
            if *pending == 0 {
                self.pending.remove(&key);
            }
        }
    }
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
            state: Mutex::new(State {
                uses: LruCache::new(config.max_entries),
                pending: HashMap::new(),
            }),
        }
    }

    /// Reserves one use of `key`, unless that would exceed a limit.
    ///
    /// Call [`Charge::keep`] once the work is on its way. Dropping the charge
    /// instead leaves no trace of it.
    pub fn charge(&self, key: impl Hash) -> Result<Charge<'_>, LimitReached> {
        let key = self.hasher.hash_one(key);
        let (mut state, now) = self.lock();
        let (minute, hour) = state.counts(key, now);
        let pending = state.pending.get(&key).copied().unwrap_or(0);
        if minute + pending >= self.max_per_minute {
            return Err(LimitReached::Minute);
        }
        if hour + pending >= self.max_per_hour {
            return Err(LimitReached::Hour);
        }
        state.pending.insert(key, pending + 1);
        Ok(Charge { limiter: self, key })
    }

    /// Forgets every key without a use in the last hour, and returns how many
    /// there were.
    pub fn cleanup(&self) -> usize {
        let (mut state, now) = self.lock();
        let before = state.uses.len();
        while let Some((_, uses)) = state.uses.peek_lru()
            && uses.hour.count(now) == 0
        {
            state.uses.pop_lru();
        }
        before - state.uses.len()
    }

    /// How many keys are remembered.
    #[must_use]
    pub fn tracked_keys(&self) -> usize {
        self.lock().0.uses.len()
    }

    /// The uses of `key` that count against its minute and hour limits.
    #[cfg(test)]
    pub(crate) fn counts(&self, key: impl Hash) -> (u32, u32) {
        let (state, now) = self.lock();
        state.counts(self.hasher.hash_one(key), now)
    }

    /// Everything the limiter holds that comes from a key.
    #[cfg(test)]
    pub(crate) fn stored_keys(&self) -> Vec<u64> {
        let (state, _) = self.lock();
        let used = state.uses.iter().map(|(&key, _)| key);
        used.chain(state.pending.keys().copied()).collect()
    }

    /// The time is read under the lock, so that the order of the keys is the
    /// order of their times.
    fn lock(&self) -> (MutexGuard<'_, State>, Duration) {
        let state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        (state, self.started.elapsed())
    }
}

/// A reserved use of a key.
#[must_use = "dropping a charge gives the use back"]
pub struct Charge<'a> {
    limiter: &'a RateLimiter,
    key: u64,
}

impl Charge<'_> {
    /// Counts the use. Returns whether another key was forgotten to make room
    /// for this one.
    pub fn keep(self) -> bool {
        let charge = ManuallyDrop::new(self);
        let (mut state, now) = charge.limiter.lock();
        state.end_charge(charge.key);
        state.add_use(charge.key, now)
    }
}

impl Drop for Charge<'_> {
    fn drop(&mut self) {
        self.limiter.lock().0.end_charge(self.key);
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
            [(2, 9, LimitReached::Minute), (9, 2, LimitReached::Hour)]
        {
            let limiter = limiter(per_minute, per_hour, 1);

            let first = limiter.charge(1).unwrap();
            let second = limiter.charge(1).unwrap();
            assert_eq!(limiter.charge(1).err(), Some(limit));
            drop(first);
            let third = limiter.charge(1).unwrap();
            assert_eq!(limiter.charge(1).err(), Some(limit));
            drop((second, third));
            assert!(limiter.stored_keys().is_empty());

            limiter.charge(1).unwrap().keep();
            limiter.charge(1).unwrap().keep();
            assert_eq!(limiter.charge(1).err(), Some(limit));
            assert_eq!(limiter.stored_keys().len(), 1);
        }
    }

    #[test]
    fn a_full_limiter_never_forgets_a_pending_charge_and_never_refuses_a_new_key() {
        let limiter = limiter(1, 9, 1);
        let [first, second] = [1, 2].map(|key| limiter.charge(key).unwrap());
        limiter.charge(3).unwrap().keep();
        assert_eq!(limiter.charge(1).err(), Some(LimitReached::Minute));

        first.keep();
        second.keep();
        assert_eq!(limiter.counts(2), (1, 1));
        assert_eq!(limiter.tracked_keys(), 1);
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

    #[test]
    fn a_full_limiter_forgets_the_key_with_the_oldest_last_use() {
        let limiter = limiter(2, 9, 2);
        for key in [2, 1, 1, 2] {
            assert!(!limiter.charge(key).unwrap().keep());
        }

        // Only a use that counts needs room.
        drop(limiter.charge(3).unwrap());
        assert!(limiter.charge(1).is_err());

        // Being at a limit does not protect a key. Otherwise someone could fill
        // the limiter with such keys, and every new one would be refused.
        assert!(limiter.charge(3).unwrap().keep());
        assert_eq!([1, 2, 3].map(|key| limiter.counts(key).1), [0, 2, 1]);
    }

    #[test]
    fn the_stored_hash_of_a_key_differs_between_limiters() {
        let stored = || {
            let limiter = limiter(1, 1, 1);
            limiter.charge("device token").unwrap().keep();
            limiter.stored_keys()
        };
        assert_ne!(stored(), stored());
    }
}
