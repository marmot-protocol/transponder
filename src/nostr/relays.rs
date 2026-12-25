//! What the server knows about its relays: which are connected, and which of them
//! send it new gift wraps.
//!
//! The connections report every change themselves (see [`super::intake`]), so
//! nothing here is older than the last message of a relay.

use std::collections::BTreeMap;
use std::time::Duration;

use nostr_sdk::prelude::*;
use tokio::sync::watch;
use tokio::time::{Instant, timeout_at};
use tracing::{debug, warn};

/// Wait before asking a relay again that closed the subscription. After
/// `auth-required`, this lets the answer to the relay's NIP-42 challenge land
/// first. After `rate-limited` and the like, it spares the relay. The delay
/// doubles while the relay keeps closing, up to [`MAX_RESUBSCRIBE_DELAY`].
const RESUBSCRIBE_DELAY: Duration = Duration::from_secs(2);
const MAX_RESUBSCRIBE_DELAY: Duration = Duration::from_secs(60);

/// Wait before trying again if a request could not be sent.
const RESEND_DELAY: Duration = Duration::from_secs(5);

/// The state of each configured relay.
#[derive(Debug, Clone)]
pub(super) struct Relays {
    states: watch::Sender<BTreeMap<RelayUrl, RelayState>>,
    max_reconnect_attempts: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum RelayState {
    /// Not connected. So many attempts were started since the last connection.
    Disconnected { attempts: u32 },
    Connected {
        subscription: Subscription,
        /// How often in a row the relay closed the subscription.
        closes: u32,
    },
}

/// The subscription to new gift wraps on one connection.
///
/// Each request has an ID of its own, so that nothing the relay sends for an
/// earlier one is mistaken for an answer to it.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Subscription {
    /// To be requested at this time.
    Due(Instant),
    /// Requested. Until its EOSE, the relay may send stored events.
    Requested(SubscriptionId),
    /// All events the relay sends now are new.
    Live(SubscriptionId),
}

impl Subscription {
    /// The current request. There is none while the next one is due.
    fn id(&self) -> Option<&SubscriptionId> {
        match self {
            Self::Due(_) => None,
            Self::Requested(id) | Self::Live(id) => Some(id),
        }
    }
}

/// How many relays are in use.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) struct RelayCounts {
    pub(super) configured: usize,
    /// Connected ClearNet relays.
    pub(super) clearnet: usize,
    /// Connected Tor relays.
    pub(super) onion: usize,
    /// Connected relays that send new gift wraps.
    pub(super) live: usize,
}

impl RelayCounts {
    fn of(states: &BTreeMap<RelayUrl, RelayState>) -> Self {
        let mut counts = Self {
            configured: states.len(),
            ..Self::default()
        };
        for (relay_url, state) in states {
            let RelayState::Connected { subscription, .. } = state else {
                continue;
            };
            if relay_url.is_onion() {
                counts.onion += 1;
            } else {
                counts.clearnet += 1;
            }
            if matches!(subscription, Subscription::Live(_)) {
                counts.live += 1;
            }
        }
        counts
    }

    pub(super) fn connected(self) -> usize {
        self.clearnet + self.onion
    }
}

impl Relays {
    /// None of `relay_urls` is connected yet.
    pub(super) fn new(
        relay_urls: impl IntoIterator<Item = RelayUrl>,
        max_reconnect_attempts: u32,
    ) -> Self {
        let disconnected = |relay_url| (relay_url, RelayState::Disconnected { attempts: 0 });
        let states = relay_urls.into_iter().map(disconnected).collect();
        Self {
            states: watch::Sender::new(states),
            max_reconnect_attempts,
        }
    }

    pub(super) fn counts(&self) -> RelayCounts {
        RelayCounts::of(&self.states.borrow())
    }

    /// Wait until so many relays are in use.
    pub(super) async fn wait_for(&self, mut enough: impl FnMut(RelayCounts) -> bool) {
        let mut states = self.states.subscribe();
        let enough = states.wait_for(|states| enough(RelayCounts::of(states)));
        // It fails only once nobody can change the states any more.
        let _ = enough.await;
    }

    /// Note that another attempt to connect to a relay starts. They never end, but
    /// the log says once that the relay has been unavailable for long.
    pub(super) fn connecting(&self, relay_url: &RelayUrl) {
        let mut failed = 0;
        self.states.send_if_modified(|states| {
            if let Some(RelayState::Disconnected { attempts }) = states.get_mut(relay_url) {
                failed = *attempts;
                *attempts = attempts.saturating_add(1);
            }
            false
        });
        if failed == self.max_reconnect_attempts.saturating_add(1) {
            warn!(
                relay = %relay_url,
                attempts = failed,
                "Relay remains unavailable after the configured reconnect-attempt threshold; retrying indefinitely"
            );
        }
    }

    /// Note that a relay is connected, until the returned value is dropped.
    pub(super) fn connected(&self, relay_url: RelayUrl) -> Connection {
        let connected = RelayState::Connected {
            subscription: Subscription::Due(Instant::now()),
            closes: 0,
        };
        self.states.send_modify(|states| {
            states.insert(relay_url.clone(), connected);
        });
        Connection {
            relays: self.clone(),
            relay_url,
        }
    }

    /// Wait until a relay has to be asked for new gift wraps. From then on, it
    /// counts as asked, with the ID that is returned.
    pub(super) async fn next_request(&self) -> (RelayUrl, SubscriptionId) {
        let mut states = self.states.subscribe();
        loop {
            match self.take_due_request() {
                Ok(request) => return request,
                Err(Some(due)) => {
                    let _ = timeout_at(due, states.changed()).await;
                }
                Err(None) => {
                    let _ = states.changed().await;
                }
            }
        }
    }

    /// Mark the relay that is due first as asked. If it is not due yet, the error
    /// says when it will be.
    fn take_due_request(&self) -> Result<(RelayUrl, SubscriptionId), Option<Instant>> {
        let mut request = Err(None);
        self.states.send_if_modified(|states| {
            let due = states.iter_mut().filter_map(|(relay_url, state)| {
                let RelayState::Connected { subscription, .. } = state else {
                    return None;
                };
                let Subscription::Due(due) = *subscription else {
                    return None;
                };
                Some((due, relay_url, subscription))
            });
            if let Some((due, relay_url, subscription)) = due.min_by_key(|(due, ..)| *due) {
                request = Err(Some(due));
                if due <= Instant::now() {
                    let id = SubscriptionId::generate();
                    *subscription = Subscription::Requested(id.clone());
                    request = Ok((relay_url.clone(), id));
                }
            }
            // Nobody waits for this change.
            false
        });
        request
    }

    /// Try again later, because the request with this ID could not be sent.
    pub(super) fn request_failed(&self, relay_url: &RelayUrl, id: &SubscriptionId) {
        self.update(relay_url, id, |subscription, _| {
            *subscription = Subscription::Due(Instant::now() + RESEND_DELAY);
        });
    }

    /// Change the subscription of a relay, and how often in a row it was closed. If
    /// the request with this ID is not the current one any more, nothing changes.
    fn update(
        &self,
        relay_url: &RelayUrl,
        id: &SubscriptionId,
        change: impl FnOnce(&mut Subscription, &mut u32),
    ) {
        self.states
            .send_if_modified(|states| match states.get_mut(relay_url) {
                Some(RelayState::Connected {
                    subscription,
                    closes,
                }) if subscription.id() == Some(id) => {
                    change(subscription, closes);
                    true
                }
                _ => false,
            });
    }
}

/// A connection to a relay. It ends when this is dropped.
#[derive(Debug)]
pub(super) struct Connection {
    relays: Relays,
    relay_url: RelayUrl,
}

impl Connection {
    pub(super) fn relay_url(&self) -> &RelayUrl {
        &self.relay_url
    }

    /// Whether what the relay sends for this subscription is new.
    pub(super) fn is_live(&self, id: &SubscriptionId) -> bool {
        let states = self.relays.states.borrow();
        matches!(
            states.get(&self.relay_url),
            Some(RelayState::Connected { subscription: Subscription::Live(live), .. }) if live == id
        )
    }

    /// The relay has sent all stored events of this subscription.
    pub(super) fn eose(&self, id: &SubscriptionId) {
        self.relays
            .update(&self.relay_url, id, |subscription, closes| {
                *subscription = Subscription::Live(id.clone());
                *closes = 0;
            });
    }

    /// The relay closed this subscription, but not the connection. Without a new
    /// request, it would never send another trigger.
    pub(super) fn closed(&self, id: &SubscriptionId, message: &str) {
        let mut attempt = 0;
        self.relays
            .update(&self.relay_url, id, |subscription, closes| {
                *closes = closes.saturating_add(1);
                attempt = *closes;
                *subscription = Subscription::Due(Instant::now() + resubscribe_delay(attempt));
            });

        let (relay, reason) = (&self.relay_url, closed_reason_prefix(message));
        match attempt {
            // It was replaced before, or the relay says so twice.
            0 => {}
            1 => {
                warn!(%relay, reason, "Live gift-wrap subscription closed by relay; re-subscribing")
            }
            _ => {
                debug!(%relay, reason, attempt, "Live gift-wrap subscription closed by relay again; retrying")
            }
        }
    }
}

impl Drop for Connection {
    fn drop(&mut self) {
        let disconnected = RelayState::Disconnected { attempts: 0 };
        self.relays.states.send_modify(|states| {
            states.insert(self.relay_url.clone(), disconnected);
        });
    }
}

/// The delay after a relay has closed the subscription so many times in a row.
fn resubscribe_delay(closes: u32) -> Duration {
    RESUBSCRIBE_DELAY
        .saturating_mul(2u32.saturating_pow(closes.saturating_sub(1)))
        .min(MAX_RESUBSCRIBE_DELAY)
}

/// The machine-readable prefix of a relay's CLOSED message (NIP-01), such as
/// `rate-limited`. The rest is not logged, because a relay can write anything there.
fn closed_reason_prefix(message: &str) -> &str {
    let prefix = message.split(':').next().unwrap_or_default().trim();
    if !prefix.is_empty()
        && prefix.len() <= 32
        && prefix.bytes().all(|b| b.is_ascii_lowercase() || b == b'-')
    {
        prefix
    } else {
        "unknown"
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::LogCapture;
    use tokio::time::advance;
    use tokio_test::{assert_pending, assert_ready, task};

    const LONG: Duration = Duration::from_secs(24 * 60 * 60);

    fn url(name: &str) -> RelayUrl {
        RelayUrl::parse(&format!("wss://{name}.example.com")).unwrap()
    }

    /// How many relays are connected, and how many of these are live.
    fn in_use(relays: &Relays) -> (usize, usize) {
        let counts = relays.counts();
        (counts.connected(), counts.live)
    }

    /// The next request, and how long it takes until it is due.
    async fn next_request(relays: &Relays) -> (Duration, RelayUrl, SubscriptionId) {
        let begin = Instant::now();
        let (relay_url, id) = relays.next_request().await;
        (begin.elapsed(), relay_url, id)
    }

    #[test]
    fn relays_are_counted_by_kind() {
        let onion = RelayUrl::parse("ws://example.onion").unwrap();
        let relays = Relays::new([url("a"), url("b"), onion.clone()], 0);

        let _onion = relays.connected(onion);
        let counts = RelayCounts {
            configured: 3,
            clearnet: 0,
            onion: 1,
            live: 0,
        };
        assert_eq!(relays.counts(), counts);

        let _clearnet = relays.connected(url("a"));
        assert_eq!(
            relays.counts(),
            RelayCounts {
                clearnet: 1,
                ..counts
            }
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_relay_is_asked_once_for_each_connection() {
        let relays = Relays::new([url("relay")], 0);
        let mut request = task::spawn(relays.next_request());
        assert_pending!(request.poll(), "no relay is connected");

        let connection = relays.connected(url("relay"));
        assert!(request.is_woken());
        let (relay_url, first) = assert_ready!(request.poll());
        assert_eq!(relay_url, url("relay"));

        let mut request = task::spawn(relays.next_request());
        assert_pending!(request.poll());
        connection.eose(&first);
        assert_pending!(request.poll());
        advance(LONG).await;
        assert_pending!(request.poll(), "the relay was asked already");
        drop(request);

        drop(connection);
        let _connection = relays.connected(url("relay"));
        let (delay, _, second) = next_request(&relays).await;
        assert_eq!(delay, Duration::ZERO);
        assert_ne!(first, second);
    }

    #[tokio::test(start_paused = true)]
    async fn only_events_after_the_eose_of_the_current_request_are_new() {
        let relays = Relays::new([url("relay")], 0);
        assert_eq!(in_use(&relays), (0, 0));
        let connection = relays.connected(url("relay"));
        let (_, _, old) = next_request(&relays).await;
        assert!(!connection.is_live(&old));
        assert_eq!(in_use(&relays), (1, 0));
        connection.eose(&old);
        assert!(connection.is_live(&old));
        assert_eq!(in_use(&relays), (1, 1));

        connection.closed(&old, "error: restarting");
        assert!(!connection.is_live(&old));
        assert_eq!(in_use(&relays), (1, 0));

        let (_, _, new) = next_request(&relays).await;
        // The relay is slow to say these.
        connection.eose(&old);
        connection.closed(&old, "error: restarting");
        assert!(!connection.is_live(&old) && !connection.is_live(&new));
        connection.eose(&new);
        assert!(connection.is_live(&new) && !connection.is_live(&old));

        drop(connection);
        assert_eq!(in_use(&relays), (0, 0));
    }

    #[tokio::test(start_paused = true)]
    async fn a_relay_that_keeps_closing_is_asked_less_and_less_often() {
        let relays = Relays::new([url("relay")], 0);
        let connection = relays.connected(url("relay"));
        let (_, _, mut id) = next_request(&relays).await;
        let log = LogCapture::start(tracing::Level::WARN);

        let mut delays = vec![];
        for _ in 0..7 {
            // To say so twice is still only one refusal.
            connection.closed(&id, "auth-required: log in first");
            connection.closed(&id, "auth-required: log in first");
            let (delay, _, next) = next_request(&relays).await;
            delays.push(delay.as_secs());
            id = next;
        }
        assert_eq!(delays, [2, 4, 8, 16, 32, 60, 60]);
        let warnings = log.text();
        assert_eq!(warnings.matches("closed").count(), 1, "{warnings}");

        connection.eose(&id);
        connection.closed(&id, "auth-required: the session has expired");
        let (delay, ..) = next_request(&relays).await;
        assert_eq!(delay.as_secs(), 2, "the relay accepted a request before");
    }

    #[tokio::test(start_paused = true)]
    async fn other_relays_stay_subscribed_when_one_closes_or_disconnects() {
        let relays = Relays::new([url("a"), url("b"), url("c")], 0);
        let mut connections = vec![];
        for name in ["a", "b", "c"] {
            let connection = relays.connected(url(name));
            let (_, _, id) = next_request(&relays).await;
            connection.eose(&id);
            connections.push((connection, id));
        }
        assert_eq!(in_use(&relays), (3, 3));

        let (closing, id) = &connections[1];
        closing.closed(id, "rate-limited: slow down");
        assert_eq!(in_use(&relays), (3, 2));
        drop(connections.remove(0));
        assert_eq!(in_use(&relays), (2, 1));

        let (delay, relay_url, _) = next_request(&relays).await;
        assert_eq!((delay, relay_url), (RESUBSCRIBE_DELAY, url("b")));
        let (healthy, id) = &connections[1];
        assert!(healthy.is_live(id));
    }

    #[tokio::test(start_paused = true)]
    async fn the_relay_that_is_due_first_is_asked_first() {
        let relays = Relays::new([url("a"), url("b")], 0);
        let slow = relays.connected(url("a"));
        for _ in 0..2 {
            let (_, _, id) = next_request(&relays).await;
            slow.closed(&id, "error: no");
        }

        // It is due in four seconds. A relay that connects now does not wait for it.
        let mut request = task::spawn(relays.next_request());
        assert_pending!(request.poll());
        let fast = relays.connected(url("b"));
        assert!(request.is_woken());
        let (relay_url, id) = assert_ready!(request.poll());
        assert_eq!(relay_url, url("b"));
        fast.closed(&id, "error: no");

        // This one is due in two seconds.
        let (first_delay, first, _) = next_request(&relays).await;
        let (second_delay, second, _) = next_request(&relays).await;
        assert_eq!((first_delay.as_secs(), first), (2, url("b")));
        assert_eq!((second_delay.as_secs(), second), (2, url("a")));
    }

    #[tokio::test(start_paused = true)]
    async fn a_request_that_could_not_be_sent_is_tried_again() {
        let relays = Relays::new([url("relay")], 0);
        let connection = relays.connected(url("relay"));
        let (_, relay_url, old) = next_request(&relays).await;

        relays.request_failed(&relay_url, &old);
        let (delay, _, new) = next_request(&relays).await;
        assert_eq!(delay, RESEND_DELAY);

        // The failure is about a request that has been replaced.
        connection.eose(&new);
        relays.request_failed(&relay_url, &old);
        assert!(connection.is_live(&new));
        drop(connection);
        relays.request_failed(&relay_url, &new);
        assert_eq!(in_use(&relays), (0, 0));
    }

    #[tokio::test(start_paused = true)]
    async fn the_log_says_once_that_a_relay_stays_unavailable() {
        let relays = Relays::new([url("down"), url("other")], 2);
        let log = LogCapture::start(tracing::Level::WARN);

        // The first attempt and two more.
        for _ in 0..3 {
            relays.connecting(&url("down"));
        }
        relays.connecting(&url("other"));
        assert_eq!(log.text(), "");
        for _ in 0..10 {
            relays.connecting(&url("down"));
        }
        let warnings = log.text();
        assert_eq!(warnings.matches("unavailable").count(), 1, "{warnings}");
        assert!(warnings.contains("down.example.com"), "{warnings}");

        drop(relays.connected(url("down")));
        for _ in 0..10 {
            relays.connecting(&url("down"));
        }
        assert_eq!(log.text().matches("unavailable").count(), 2);
    }

    #[test]
    fn the_log_shows_only_the_machine_readable_reason_of_a_relay() {
        for (message, reason) in [
            ("rate-limited: slow down", "rate-limited"),
            ("Rate Limited: slow down", "unknown"),
            ("", "unknown"),
            (&"a".repeat(33), "unknown"),
        ] {
            assert_eq!(closed_reason_prefix(message), reason);
        }
    }
}
