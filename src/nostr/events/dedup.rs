//! Short-lived Marmot Push trigger-content deduplication.

use std::hash::{BuildHasher, RandomState};
use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, MutexGuard};
use std::time::Duration;

use lru::LruCache;
use tokio::sync::watch;
use tokio::time::Instant;

use crate::crypto::PushVersion;

/// Most entries that [`SeenEventStore::remove_expired`] removes in one call.
pub(crate) const CLEANUP_BATCH_SIZE: usize = 1000;

/// Maximum number of `std::sync::Mutex` stripes in [`SeenEventStore`].
const MAX_SHARDS: usize = 16;

/// Replay-dedup key for one trigger: the pair `(v, SHA-256(decoded content))`.
///
/// The hash covers every decoded chunk, padding included, and never the outer
/// gift-wrap event ID, which a replayer can change by re-wrapping. Keying on
/// the version too keeps v1 and v2 replay state in separate namespaces.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct TriggerKey {
    version: PushVersion,
    content_hash: [u8; 32],
}

impl TriggerKey {
    /// Key a trigger by its version and the SHA-256 of its decoded content.
    pub(crate) const fn new(version: PushVersion, content_hash: [u8; 32]) -> Self {
        Self {
            version,
            content_hash,
        }
    }

    /// A `marmot-push-v1` key with the given content hash (test fixture).
    #[cfg(test)]
    pub(crate) const fn v1(content_hash: [u8; 32]) -> Self {
        Self::new(PushVersion::V1, content_hash)
    }
}

/// Result of trying to reserve a decoded trigger-content hash.
pub(crate) enum Reservation {
    /// This caller owns processing for the content hash.
    Acquired {
        /// Keeps the reservation alive for as long as the owner holds it.
        guard: ReservationGuard,
        /// The reservation was taken over from an owner that vanished without
        /// resolving it (see [`ReservationGuard`]). Surfaced so the caller can
        /// log the recovery; a healthy server never reclaims.
        reclaimed: bool,
    },
    /// The content hash already reached a terminal local outcome.
    Duplicate,
    /// Another task is processing the same content hash. Waiting for the
    /// owner's completion channel to close and then retrying the reservation
    /// avoids losing the trigger if that owner releases a transient
    /// reservation — or gives it up by unwinding.
    Wait(watch::Receiver<()>),
    /// Every cache slot is occupied by a live in-flight reservation.
    ///
    /// The validated relationship between event-processing concurrency and
    /// dedup capacity makes this unreachable in normal operation. Keeping an
    /// explicit fail-closed result prevents a future caller from evicting a
    /// live reservation and admitting a duplicate notification.
    AtCapacity,
}

/// Proof of ownership of an in-flight reservation.
///
/// The guard holds the only [`watch::Sender`] of the reservation's completion
/// channel; the store keeps receivers. Dropping the guard closes that channel,
/// which both wakes every concurrent duplicate waiting on the owner and marks
/// the store entry reclaimable. Ownership therefore ends on *every* exit path,
/// including a panic unwinding out of event processing or the task being
/// dropped at shutdown — the explicit
/// [`release`](SeenEventStore::release)/[`mark_terminal`](SeenEventStore::mark_terminal)
/// calls only decide whether the hash stays terminally seen, never whether the
/// reservation is given up (#370).
///
/// Nothing is ever sent on the channel: closing it is the signal, so the wake
/// cannot be skipped by an unwind that jumps over a `send`.
#[must_use = "dropping the guard immediately gives up the reservation"]
pub(crate) struct ReservationGuard {
    /// Held only for its `Drop`, which closes the completion channel.
    _completed: watch::Sender<()>,
}

enum EntryState {
    /// A reservation, with a receiver observing the owner's
    /// [`ReservationGuard`]. A closed channel means the owner is gone.
    InFlight(watch::Receiver<()>),
    Terminal,
}

impl EntryState {
    /// True when the entry is a reservation whose owner still exists.
    ///
    /// [`watch::Receiver::has_changed`] reports `Err` once every sender is
    /// dropped, and the guard holds the only sender for this channel.
    fn is_live_reservation(&self) -> bool {
        match self {
            EntryState::InFlight(completed) => completed.has_changed().is_ok(),
            EntryState::Terminal => false,
        }
    }

    /// True when the entry may be removed without stranding a live owner.
    ///
    /// Terminal entries are replay state, and an abandoned reservation is
    /// state nobody will ever resolve, so both are safe victims. Removing a
    /// live reservation is not: its concurrent duplicates would stop waiting
    /// on the owner and re-acquire, admitting a duplicate notification.
    fn is_reclaimable(&self) -> bool {
        !self.is_live_reservation()
    }
}

struct SeenTrigger {
    seen_at: Instant,
    state: EntryState,
}

/// What a `reserve` call found already resident for the content hash.
///
/// Resolved before mutating so the decision is not taken while the entry is
/// still borrowed from the cache.
enum Resident {
    Terminal,
    ExpiredTerminal,
    LiveReservation(watch::Receiver<()>),
    AbandonedReservation,
}

/// Choose the largest power-of-two shard count `<= MAX_SHARDS` whose per-shard
/// capacity is still at least `max_concurrent`.
///
/// Preserves the `ServerConfig::validate` invariant that
/// `max_dedup_cache_size >= max_concurrent_event_processing` makes
/// [`Reservation::AtCapacity`] unreachable even if every concurrent trigger
/// hashes into the same shard. Eviction runs per shard (for example, 6,250
/// entries per shard at the default 100,000 total capacity across 16 shards),
/// and shard assignment uses a per-process random hasher so a sender cannot
/// grind padding to target one shard for early eviction.
fn shard_count(cache_size: usize, max_concurrent: usize) -> usize {
    let min_per_shard = max_concurrent.max(1);
    let mut shards = 1;
    while shards < MAX_SHARDS && cache_size / (shards * 2) >= min_per_shard {
        shards *= 2;
    }
    shards
}

/// One lock-striped LRU partition of [`SeenEventStore`].
struct Shard {
    entries: LruCache<TriggerKey, SeenTrigger>,
}

impl Shard {
    fn new(cap: NonZeroUsize) -> Self {
        Self {
            entries: LruCache::new(cap),
        }
    }

    fn reserve(
        &mut self,
        content_hash: TriggerKey,
        now: Instant,
        retention: Duration,
    ) -> Reservation {
        let resident = self
            .entries
            .peek(&content_hash)
            .map(|entry| match &entry.state {
                EntryState::Terminal => {
                    if now.saturating_duration_since(entry.seen_at) >= retention {
                        Resident::ExpiredTerminal
                    } else {
                        Resident::Terminal
                    }
                }
                EntryState::InFlight(completed) if completed.has_changed().is_ok() => {
                    // Cloning preserves the observed version, so the waiter is not
                    // woken spuriously by the channel's initial value.
                    Resident::LiveReservation(completed.clone())
                }
                EntryState::InFlight(_) => Resident::AbandonedReservation,
            });

        match resident {
            Some(Resident::Terminal) => return Reservation::Duplicate,
            Some(Resident::ExpiredTerminal) => {
                return Reservation::Acquired {
                    guard: self.install_reservation(content_hash, now),
                    reclaimed: false,
                };
            }
            Some(Resident::LiveReservation(completed)) => return Reservation::Wait(completed),
            // The previous owner dropped its guard without resolving the
            // reservation — a panic between acquiring it and completing, or a
            // task dropped mid-processing. Take the reservation over instead of
            // waiting on a channel that will never be sent on: that wait could
            // never end, and the entry is exempt from eviction and expiry while
            // it looks in flight.
            //
            // Taking over can re-dispatch content the vanished owner had
            // already handed to the dispatcher, so recovery may cost one
            // duplicate content-free push. That is the deliberate trade against
            // the alternative: a permanently stuck hash whose every redelivery
            // blocks forever holding an event-processing permit.
            Some(Resident::AbandonedReservation) => {
                return Reservation::Acquired {
                    guard: self.install_reservation(content_hash, now),
                    reclaimed: true,
                };
            }
            None => {}
        }

        if !self.make_room_without_evicting_live_reservation() {
            return Reservation::AtCapacity;
        }

        Reservation::Acquired {
            guard: self.install_reservation(content_hash, now),
            reclaimed: false,
        }
    }

    /// Insert (or overwrite) an in-flight reservation and hand its guard out.
    ///
    /// Overwriting is reached for an expired terminal entry or an abandoned
    /// reservation (whose waiters were already woken when the previous owner's
    /// guard dropped and closed the channel).
    fn install_reservation(&mut self, content_hash: TriggerKey, now: Instant) -> ReservationGuard {
        let (completed, receiver) = watch::channel(());
        self.entries.put(
            content_hash,
            SeenTrigger {
                seen_at: now,
                state: EntryState::InFlight(receiver),
            },
        );
        ReservationGuard {
            _completed: completed,
        }
    }

    /// Ensure one slot is available, evicting only reclaimable state.
    ///
    /// `LruCache::put` evicts the LRU entry without considering its state. A
    /// still-active reservation must remain resident so concurrent duplicates
    /// keep waiting on the same owner instead of re-acquiring after its watch
    /// channel is dropped. A reservation whose owner is gone carries no such
    /// obligation, so it is a victim like terminal state rather than dead
    /// weight that can push the cache to [`Reservation::AtCapacity`].
    fn make_room_without_evicting_live_reservation(&mut self) -> bool {
        if self.entries.len() < self.entries.cap().get() {
            return true;
        }

        let victim = self.entries.iter().rev().find_map(|(content_hash, entry)| {
            entry.state.is_reclaimable().then_some(*content_hash)
        });

        if let Some(content_hash) = victim {
            self.entries.pop(&content_hash);
            true
        } else {
            false
        }
    }

    fn release(&mut self, content_hash: &TriggerKey) -> bool {
        self.entries.pop(content_hash).is_some()
    }

    fn mark_terminal(&mut self, content_hash: &TriggerKey, now: Instant) {
        // This also makes it the entry to be evicted last.
        let entry = self.entries.get_mut(content_hash);
        let entry = entry.expect("a live reservation is never removed");
        entry.state = EntryState::Terminal;
        entry.seen_at = now;
    }

    fn remove_expired(&mut self, now: Instant, retention: Duration, limit: usize) -> usize {
        // The oldest entries come last, because each time is read with the
        // shard already locked.
        let expired: Vec<TriggerKey> = self
            .entries
            .iter()
            .rev()
            .take_while(|(_, entry)| {
                now.checked_duration_since(entry.seen_at)
                    .is_some_and(|age| age >= retention)
            })
            .filter(|(_, entry)| entry.state.is_reclaimable())
            .take(limit)
            .map(|(content_hash, _)| *content_hash)
            .collect();
        for content_hash in &expired {
            self.entries.pop(content_hash);
        }
        expired.len()
    }
}

/// Bounded, volatile, lock-striped content-hash state.
///
/// Keys are [`TriggerKey`]s: a version plus the SHA-256 of decoded kind 446
/// content, never Nostr event IDs. Operations acquire only the single
/// `std::sync::Mutex` shard for the key's randomized shard index and never hold
/// a lock across an `.await`.
pub(crate) struct SeenEventStore {
    shards: Box<[Mutex<Shard>]>,
    /// Per-process random hasher so a sender cannot craft trigger padding that
    /// consistently lands in one shard to accelerate eviction there.
    shard_hasher: RandomState,
    len: AtomicUsize,
    cleanup_cursor: AtomicUsize,
}

impl SeenEventStore {
    pub(crate) fn bounded(cache_size: NonZeroUsize, max_concurrent: usize) -> Self {
        let total = cache_size.get();
        let count = shard_count(total, max_concurrent);
        let base = total / count;
        let remainder = total % count;
        let shards = (0..count)
            .map(|index| {
                let cap = base + usize::from(index < remainder);
                let cap = NonZeroUsize::new(cap).expect("each shard has capacity >= 1");
                Mutex::new(Shard::new(cap))
            })
            .collect::<Vec<_>>()
            .into_boxed_slice();
        Self {
            shards,
            shard_hasher: RandomState::new(),
            len: AtomicUsize::new(0),
            cleanup_cursor: AtomicUsize::new(0),
        }
    }

    pub(crate) fn len(&self) -> usize {
        self.len.load(Ordering::Relaxed)
    }

    fn shard_index(&self, key: &TriggerKey) -> usize {
        // `shards.len()` is a power of two <= 16.
        (self.shard_hasher.hash_one(key) as usize) & (self.shards.len() - 1)
    }

    fn lock_shard(&self, index: usize) -> MutexGuard<'_, Shard> {
        self.shards[index]
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Atomically reserve `content_hash`, reading the timestamp under the
    /// shard lock so LRU order matches timestamp order.
    ///
    /// Returns the reservation and whether the store's entry count changed.
    pub(crate) fn reserve(
        &self,
        content_hash: TriggerKey,
        retention: Duration,
    ) -> (Reservation, bool) {
        let mut shard = self.lock_shard(self.shard_index(&content_hash));
        let before = shard.entries.len();
        let reservation = shard.reserve(content_hash, Instant::now(), retention);
        let after = shard.entries.len();
        let len_changed = after > before;
        if len_changed {
            self.len.fetch_add(after - before, Ordering::Relaxed);
        }
        (reservation, len_changed)
    }

    /// Give up a reservation without recording a terminal outcome, returning
    /// whether an entry was removed.
    ///
    /// Only the reservation's own owner calls this, so the resident entry is
    /// its reservation. Waiters are woken by the owner dropping its
    /// [`ReservationGuard`], not here.
    pub(crate) fn release(&self, content_hash: &TriggerKey) -> bool {
        let mut shard = self.lock_shard(self.shard_index(content_hash));
        let removed = shard.release(content_hash);
        if removed {
            self.len.fetch_sub(1, Ordering::Relaxed);
        }
        removed
    }

    /// Complete a reservation, recording a terminal outcome for the hash.
    ///
    /// Concurrent duplicates are woken when the owner drops its
    /// [`ReservationGuard`]; they then re-reserve and see this terminal state.
    ///
    /// # Panics
    ///
    /// Panics without a reservation. It cannot get lost, because nothing removes
    /// a live one.
    pub(crate) fn mark_terminal(&self, content_hash: &TriggerKey) {
        let mut shard = self.lock_shard(self.shard_index(content_hash));
        shard.mark_terminal(content_hash, Instant::now());
    }

    /// Remove up to [`CLEANUP_BATCH_SIZE`] entries older than `retention`
    /// across all shards fairly, and return how many there were.
    ///
    /// Each shard is visited in round-robin order with a per-shard cap per
    /// pass so a heavy shard cannot starve the others or hold its mutex long.
    /// Abandoned reservations are included: an owner that vanished leaves state
    /// nothing will resolve, and it must not hold a slot past the retention
    /// window just because it still looks in flight.
    pub(crate) fn remove_expired(&self, now: Instant, retention: Duration) -> usize {
        let count = self.shards.len();
        let per_shard_budget = CLEANUP_BATCH_SIZE.div_ceil(count);
        let start = self.cleanup_cursor.fetch_add(1, Ordering::Relaxed) % count;
        let mut total_removed = 0;

        while total_removed < CLEANUP_BATCH_SIZE {
            let mut pass_removed = 0;
            for offset in 0..count {
                let remaining = CLEANUP_BATCH_SIZE - total_removed;
                if remaining == 0 {
                    break;
                }
                let limit = remaining.min(per_shard_budget);
                let shard_idx = (start + offset) % count;
                let removed = self
                    .lock_shard(shard_idx)
                    .remove_expired(now, retention, limit);
                if removed > 0 {
                    self.len.fetch_sub(removed, Ordering::Relaxed);
                    total_removed += removed;
                    pass_removed += removed;
                }
            }
            if pass_removed == 0 {
                break;
            }
        }

        total_removed
    }
}

#[cfg(test)]
impl Reservation {
    /// The guard of an acquired reservation, and whether it was reclaimed.
    pub(crate) fn acquired(self) -> (ReservationGuard, bool) {
        match self {
            Self::Acquired { guard, reclaimed } => (guard, reclaimed),
            _ => panic!("the reservation should be acquired"),
        }
    }

    /// What closes when the owner of the reservation is done.
    pub(crate) fn waiter(self) -> watch::Receiver<()> {
        match self {
            Self::Wait(completed) => completed,
            _ => panic!("another owner should hold the reservation"),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;

    const RETENTION: Duration = Duration::from_secs(300);

    fn hash(byte: u8) -> TriggerKey {
        TriggerKey::v1([byte; 32])
    }

    fn keys_in_shard(store: &SeenEventStore, shard: usize, count: usize) -> Vec<TriggerKey> {
        (0u64..)
            .map(|n| {
                let mut bytes = [0u8; 32];
                bytes[..8].copy_from_slice(&n.to_le_bytes());
                TriggerKey::v1(bytes)
            })
            .filter(|key| store.shard_index(key) == shard)
            .take(count)
            .collect()
    }

    fn store(cache_size: usize, max_concurrent: usize) -> SeenEventStore {
        SeenEventStore::bounded(NonZeroUsize::new(cache_size).unwrap(), max_concurrent)
    }

    /// Acquire a reservation, asserting it was a fresh (non-reclaimed) one.
    fn acquire(store: &SeenEventStore, content_hash: TriggerKey) -> ReservationGuard {
        let (guard, reclaimed) = store.reserve(content_hash, RETENTION).0.acquired();
        assert!(!reclaimed, "expected a fresh reservation");
        guard
    }

    /// Record a trigger as processed.
    fn remember(store: &SeenEventStore, content_hash: TriggerKey) {
        let _owner = acquire(store, content_hash);
        store.mark_terminal(&content_hash);
    }

    #[tokio::test]
    async fn released_owner_wakes_waiter_for_retry() {
        let store = store(2, 2);
        let key = hash(1);
        let owner = acquire(&store, key);
        let mut waiter = store.reserve(key, RETENTION).0.waiter();

        assert!(store.release(&key));
        assert_eq!(store.len(), 0);
        // The wake is the owner's guard dropping, not the release itself.
        assert!(
            waiter.has_changed().is_ok(),
            "the completion channel outlives the release"
        );
        drop(owner);
        assert!(waiter.changed().await.is_err(), "the channel closes");
        let _retry = acquire(&store, key);
        assert_eq!(store.len(), 1);
    }

    #[tokio::test]
    async fn terminal_owner_wakes_waiter_as_duplicate() {
        let store = store(2, 2);
        let key = hash(2);
        let owner = acquire(&store, key);
        let mut waiter = store.reserve(key, RETENTION).0.waiter();

        store.mark_terminal(&key);
        drop(owner);
        assert!(waiter.changed().await.is_err(), "the channel closes");
        assert!(matches!(
            store.reserve(key, RETENTION).0,
            Reservation::Duplicate
        ));
    }

    /// #370: an owner that vanishes mid-reservation (a panic between acquiring
    /// it and resolving it) must not strand the entry in flight forever.
    #[tokio::test]
    async fn abandoned_owner_wakes_waiter_and_the_reservation_is_reclaimed() {
        let store = store(2, 2);
        let key = hash(3);
        let owner = acquire(&store, key);
        let mut waiter = store.reserve(key, RETENTION).0.waiter();

        // No release, no mark_terminal: the owner simply ceases to exist.
        drop(owner);

        assert!(
            waiter.changed().await.is_err(),
            "the vanished owner must wake its waiters instead of hanging them"
        );
        assert!(
            matches!(
                store.reserve(key, RETENTION).0,
                Reservation::Acquired {
                    reclaimed: true,
                    ..
                }
            ),
            "the retry must reclaim the abandoned reservation"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn expired_terminal_entry_is_reacquired_on_reserve_without_cleanup() {
        let store = store(2, 2);
        let key = hash(4);
        remember(&store, key);

        // One millisecond before retention expires, the entry is still a duplicate.
        tokio::time::advance(RETENTION - Duration::from_millis(1)).await;
        assert!(matches!(
            store.reserve(key, RETENTION).0,
            Reservation::Duplicate
        ));

        // At the retention boundary, reserve overwrites the expired terminal
        // entry in place without waiting for `remove_expired`.
        tokio::time::advance(Duration::from_millis(1)).await;
        let (reservation, len_changed) = store.reserve(key, RETENTION);
        let (_guard, reclaimed) = reservation.acquired();
        assert!(
            !reclaimed,
            "an expired terminal entry is not an abandoned owner"
        );
        assert!(!len_changed, "overwriting in place keeps len unchanged");
        assert_eq!(store.len(), 1);
        assert!(matches!(
            store.reserve(key, RETENTION).0,
            Reservation::Wait(_)
        ));
    }

    #[test]
    fn abandoned_reservation_does_not_hold_a_slot_against_a_newcomer() {
        let store = store(2, 2);
        drop(acquire(&store, hash(1)));
        drop(acquire(&store, hash(2)));

        // Both slots look in flight, but neither has an owner left.
        let _newcomer = acquire(&store, hash(3));
        assert_eq!(store.len(), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn abandoned_reservation_expires_with_the_retention_window() {
        let store = store(2, 2);
        let abandoned = hash(1);
        let live = hash(2);

        // The live one is older, and must not keep the cleanup from the other.
        let _owner = acquire(&store, live);
        drop(acquire(&store, abandoned));

        tokio::time::advance(RETENTION).await;
        assert_eq!(store.remove_expired(Instant::now(), RETENTION), 1);
        assert_eq!(store.len(), 1);
        assert!(
            matches!(store.reserve(live, RETENTION).0, Reservation::Wait(_)),
            "cleanup reclaims abandoned reservations and never live ones"
        );
    }

    #[tokio::test]
    async fn capacity_pressure_evicts_terminal_state_not_in_flight_reservation() {
        let store = store(2, 2);
        let in_flight = hash(1);
        let terminal = hash(2);
        let newcomer = hash(3);

        let owner = acquire(&store, in_flight);
        let mut waiter = store.reserve(in_flight, RETENTION).0.waiter();
        remember(&store, terminal);

        let _newcomer_owner = acquire(&store, newcomer);
        assert!(
            waiter.has_changed().is_ok(),
            "the in-flight owner's completion channel must remain open"
        );

        store.mark_terminal(&in_flight);
        drop(owner);
        assert!(waiter.changed().await.is_err(), "the channel closes");
        assert!(matches!(
            store.reserve(in_flight, RETENTION).0,
            Reservation::Duplicate
        ));
    }

    #[test]
    fn all_in_flight_capacity_fails_closed_without_evicting_an_owner() {
        let store = store(2, 2);
        let first = hash(1);
        let second = hash(2);

        let _first_owner = acquire(&store, first);
        let _second_owner = acquire(&store, second);
        assert!(matches!(
            store.reserve(hash(3), RETENTION).0,
            Reservation::AtCapacity
        ));
        assert!(matches!(
            store.reserve(first, RETENTION).0,
            Reservation::Wait(_)
        ));
    }

    #[test]
    fn a_full_store_forgets_the_trigger_that_finished_first() {
        let store = store(2, 2);
        // The first one to start is the last one to finish.
        let _slow = acquire(&store, hash(1));
        remember(&store, hash(2));
        store.mark_terminal(&hash(1));

        let _newcomer = acquire(&store, hash(3));

        assert!(matches!(
            store.reserve(hash(1), RETENTION).0,
            Reservation::Duplicate
        ));
    }

    #[test]
    fn the_versions_have_separate_replay_state() {
        let store = store(2, 2);
        remember(&store, TriggerKey::new(PushVersion::V2, [9; 32]));

        let _v1 = acquire(&store, TriggerKey::new(PushVersion::V1, [9; 32]));
    }

    #[test]
    fn shard_count_preserves_at_capacity_invariant_and_exact_total_capacity() {
        // Equal cache_size and max_concurrent falls back to 1 shard so all 64
        // concurrent reservations succeed even if they share a shard.
        let tight = store(64, 64);
        assert_eq!(tight.shards.len(), 1);
        let tight_keys = keys_in_shard(&tight, 0, 65);
        let guards: Vec<_> = tight_keys[..64]
            .iter()
            .map(|&key| acquire(&tight, key))
            .collect();
        assert_eq!(tight.len(), 64);
        assert!(matches!(
            tight.reserve(tight_keys[64], RETENTION).0,
            Reservation::AtCapacity
        ));
        drop(guards);

        // Large enough cache shards across 16 stripes while keeping every
        // shard >= max_concurrent, so 64 concurrent reservations hashing into
        // the exact same stripe still never trigger AtCapacity.
        let sharded = store(16 * 64, 64);
        assert_eq!(sharded.shards.len(), 16);
        let shard0_keys = keys_in_shard(&sharded, 0, 65);
        let same_shard_guards: Vec<_> = shard0_keys[..64]
            .iter()
            .map(|&key| acquire(&sharded, key))
            .collect();
        assert_eq!(sharded.len(), 64);
        assert!(matches!(
            sharded.reserve(shard0_keys[64], RETENTION).0,
            Reservation::AtCapacity
        ));
        // Another shard remains completely independent and available.
        let shard1_key = keys_in_shard(&sharded, 1, 1)[0];
        let _other_shard = acquire(&sharded, shard1_key);
        assert_eq!(sharded.len(), 65);
        drop(same_shard_guards);

        // Remainder slots are distributed so total capacity equals cache_size
        // exactly even when cache_size is not divisible by shard_count.
        let uneven = store(100, 3);
        assert_eq!(uneven.shards.len(), 16);
        let total_cap: usize = uneven
            .shards
            .iter()
            .map(|shard| shard.lock().unwrap().entries.cap().get())
            .sum();
        assert_eq!(total_cap, 100);
    }

    #[tokio::test(start_paused = true)]
    async fn remove_expired_sweeps_all_shards_fairly_without_starvation() {
        let store = store(100_000, 64);
        assert_eq!(store.shards.len(), 16);

        // Flood shard 0 past CLEANUP_BATCH_SIZE while placing 10 entries in
        // every other shard.
        for key in keys_in_shard(&store, 0, CLEANUP_BATCH_SIZE + 100) {
            remember(&store, key);
        }
        for shard in 1..16 {
            for key in keys_in_shard(&store, shard, 10) {
                remember(&store, key);
            }
        }
        let initial_len = CLEANUP_BATCH_SIZE + 100 + 15 * 10;
        assert_eq!(store.len(), initial_len);

        tokio::time::advance(RETENTION).await;
        let now = Instant::now();

        // A single batch must remove CLEANUP_BATCH_SIZE entries AND sweep
        // shards 1..15 rather than letting shard 0 consume the whole budget.
        let first_batch = store.remove_expired(now, RETENTION);
        assert_eq!(first_batch, CLEANUP_BATCH_SIZE);
        for shard in 1..16 {
            assert_eq!(
                store.shards[shard].lock().unwrap().entries.len(),
                0,
                "shard {shard} must not be starved by shard 0"
            );
        }

        // Draining the remaining batches empties the whole store and keeps
        // `len()` exact.
        let mut total = first_batch;
        loop {
            let removed = store.remove_expired(now, RETENTION);
            if removed == 0 {
                break;
            }
            total += removed;
        }
        assert_eq!(total, initial_len);
        assert_eq!(store.len(), 0);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_operations_across_shards_keep_len_exact() {
        let store = Arc::new(store(100_000, 64));
        assert_eq!(store.shards.len(), 16);

        let mut handles = Vec::new();
        for worker in 0..8usize {
            let store = Arc::clone(&store);
            handles.push(tokio::spawn(async move {
                for i in 0..128usize {
                    let mut bytes = [0u8; 32];
                    bytes[..8].copy_from_slice(&((worker * 1000 + i) as u64).to_le_bytes());
                    let key = TriggerKey::v1(bytes);
                    let _guard = acquire(&store, key);
                    if i % 2 == 0 {
                        store.mark_terminal(&key);
                    } else {
                        store.release(&key);
                    }
                }
            }));
        }
        for handle in handles {
            handle.await.unwrap();
        }

        let actual_sum: usize = store
            .shards
            .iter()
            .map(|shard| shard.lock().unwrap().entries.len())
            .sum();
        assert_eq!(actual_sum, 8 * 64);
        assert_eq!(store.len(), actual_sum);
    }
}
