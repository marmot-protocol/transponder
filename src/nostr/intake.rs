//! Takes gift wraps out of each relay's messages before nostr-sdk sees them.
//!
//! [`RelayIntake`] wraps the WebSocket transport, so it handles every message
//! in the relay connection's own read loop, in the order the relay sent it.
//! That order is what tells a stored event, which comes before EOSE, from a new
//! one.
//!
//! nostr-sdk's own event path cannot do this job. It remembers an event ID
//! before Transponder can say whether the subscription is live, so a relay that
//! has not sent EOSE could hide the copy a live relay delivers. It also reports
//! events through a channel that drops them when the reader falls behind.

use std::net::SocketAddr;
use std::num::NonZeroUsize;
use std::sync::{Arc, Mutex, MutexGuard};

use async_wsocket::Message;
use futures::{FutureExt, stream};
use lru::LruCache;
use nostr_sdk::error::Error;
use nostr_sdk::prelude::*;
use nostr_sdk::transport::websocket::{WebSocketSink, WebSocketStream, WebSocketTransport};
use tokio::sync::{Semaphore, mpsc};
use tracing::debug;

use super::client::{BoxedFuture, MAX_RELAY_MESSAGE_LEN};
use super::relays::{Connection, Relays};
use super::transport::redact_onion_relay;
use crate::defaults::{MAX_INTAKE_VERIFY_CONCURRENCY, NIP59_TIMESTAMP_TWEAK_WINDOW_SECS};
use crate::metrics::Metrics;

/// Gift wraps waiting for the event loop. When the queue is full, relays are
/// read more slowly instead of events being dropped. A relay left unread for
/// about a minute misses nostr-sdk's ping check and is reconnected.
///
/// With [`MAX_RELAY_MESSAGE_LEN`] and [`MAX_TAG_VALUES`] this bounds the queue
/// to about 40 MB.
const EVENT_QUEUE_SIZE: usize = 64;

/// Most values an event's tags may hold in total; a trigger's needs a few.
///
/// Parsed tags take up to 27 times the memory they take in the message, so
/// without this limit a full queue could hold about 700 MB. nostr-sdk rejects
/// more than 2,000 tags, so this must not be higher.
const MAX_TAG_VALUES: usize = 2_000;

/// Event IDs remembered so a gift wrap that several relays deliver is taken
/// once, before any unwrap work.
const SEEN_EVENT_IDS: NonZeroUsize = NonZeroUsize::new(35_000).unwrap();

/// Clock-skew and transit grace added to [`NIP59_TIMESTAMP_TWEAK_WINDOW_SECS`]
/// when enforcing the outer gift-wrap `created_at` lower bound locally.
///
/// Senders legitimately randomize outer gift-wrap timestamps up to 48 hours
/// back; this grace keeps boundary events from dropping across second ticks
/// or minor clock drift while still rejecting stale replays.
const GIFT_WRAP_TIMESTAMP_SKEW_SECS: u64 = 15 * 60;

/// Oldest outer gift-wrap age accepted at relay intake.
const MAX_GIFT_WRAP_AGE_SECS: u64 =
    NIP59_TIMESTAMP_TWEAK_WINDOW_SECS + GIFT_WRAP_TIMESTAMP_SKEW_SECS;

fn verify_concurrency() -> usize {
    std::thread::available_parallelism()
        .map(NonZeroUsize::get)
        .unwrap_or(4)
        .clamp(2, MAX_INTAKE_VERIFY_CONCURRENCY)
}

/// WebSocket transport that queues new gift wraps for the event loop and passes
/// on to nostr-sdk only the messages it needs.
#[derive(Debug, Clone)]
pub(super) struct RelayIntake {
    transport: Arc<dyn WebSocketTransport>,
    server_pubkey: PublicKey,
    server_pubkey_hex: Arc<str>,
    relays: Relays,
    seen: Arc<Mutex<LruCache<EventId, ()>>>,
    verify_permits: Arc<Semaphore>,
    events: mpsc::Sender<Event>,
    metrics: Metrics,
}

impl RelayIntake {
    /// Wrap `transport` and return the queue of new gift wraps.
    pub(super) fn new(
        transport: Arc<dyn WebSocketTransport>,
        server_pubkey: PublicKey,
        relays: Relays,
        metrics: Metrics,
    ) -> (Self, mpsc::Receiver<Event>) {
        let (events, queue) = mpsc::channel(EVENT_QUEUE_SIZE);
        let intake = Self {
            transport,
            server_pubkey,
            server_pubkey_hex: Arc::from(server_pubkey.to_hex()),
            relays,
            seen: Arc::new(Mutex::new(LruCache::new(SEEN_EVENT_IDS))),
            verify_permits: Arc::new(Semaphore::new(verify_concurrency())),
            events,
            metrics,
        };
        (intake, queue)
    }

    /// Handle each message of one relay connection as it is read, and pass on
    /// those nostr-sdk should see.
    ///
    /// The relay counts as connected while nostr-sdk reads from it. Before that,
    /// nostr-sdk could still refuse to send a request to the relay.
    fn intercept(&self, relay_url: RelayUrl, stream: WebSocketStream) -> WebSocketStream {
        let intake = self.clone();
        let messages = async move {
            let connection = intake.relays.connected(relay_url);
            stream::unfold(
                (intake, connection, stream),
                async |(intake, connection, mut stream)| loop {
                    let message = stream.next().await?;
                    if let Ok(Message::Text(text)) = &message
                        && !intake.receive(&connection, text).await
                    {
                        continue;
                    }
                    return Some((message, (intake, connection, stream)));
                },
            )
        };
        Box::pin(messages.flatten_stream())
    }

    fn seen(&self) -> MutexGuard<'_, LruCache<EventId, ()>> {
        self.seen
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Handle one relay message. Returns whether nostr-sdk should see it too.
    async fn receive(&self, connection: &Connection, text: &str) -> bool {
        let relay = redact_onion_relay(connection.relay_url());
        // Log sizes only: a relay controls the text.
        if text.len() > MAX_RELAY_MESSAGE_LEN {
            debug!(%relay, size = text.len(), "Dropped oversized relay message");
            return false;
        }
        let Ok(message) = RelayMessage::from_json(text) else {
            debug!(%relay, size = text.len(), "Dropped unreadable relay message");
            return false;
        };

        match message {
            RelayMessage::Event {
                subscription_id,
                event,
            } if event.kind == Kind::GiftWrap => {
                self.receive_gift_wrap(connection, &subscription_id, event.into_owned())
                    .await;
                return false;
            }
            // nostr-sdk needs only the server's own kind 10050 list, which has no
            // expiration. It logs a message it rejects in full, so it must not see
            // an event it could reject: a relay could write its own text into the
            // logs. An event with an expiration could still expire on the way.
            RelayMessage::Event { event, .. } => {
                if event.kind != Kind::InboxRelays
                    || event.pubkey != self.server_pubkey
                    || event.tags.expiration().is_some()
                    || self.verify_event(event.into_owned()).await.is_none()
                {
                    debug!(%relay, "Dropped unexpected relay event");
                    return false;
                }
            }
            RelayMessage::EndOfStoredEvents(subscription_id) => {
                connection.eose(&subscription_id);
            }
            RelayMessage::Closed {
                subscription_id,
                message,
            } => {
                connection.closed(&subscription_id, &message);
            }
            _ => {}
        }
        true
    }

    async fn receive_gift_wrap(
        &self,
        connection: &Connection,
        subscription_id: &SubscriptionId,
        event: Event,
    ) {
        // Before EOSE an event may be an old one whose pushes were already sent.
        if !connection.is_live(subscription_id) {
            self.metrics.record_relay_backlog_event_ignored();
            return;
        }
        // During shutdown the event loop stops before relays disconnect.
        if self.events.is_closed() {
            return;
        }
        // Enforce the subscription filter's `since` lower bound and `#p`
        // recipient locally so a misbehaving relay cannot spend blocking-pool
        // verification or NIP-44 unwrap CPU on stale or off-recipient wraps.
        let min_created_at = Timestamp::from_secs(
            Timestamp::now()
                .as_secs()
                .saturating_sub(MAX_GIFT_WRAP_AGE_SECS),
        );
        let relay = redact_onion_relay(connection.relay_url());
        if event.created_at < min_created_at {
            debug!(%relay, "Dropped stale gift wrap");
            return;
        }
        if !event
            .tags
            .iter()
            .any(|tag| tag.kind() == "p" && tag.content() == Some(self.server_pubkey_hex.as_ref()))
        {
            debug!(%relay, "Dropped off-recipient gift wrap");
            return;
        }
        if self.seen().contains(&event.id) {
            return;
        }
        let Some(event) = self.verify_event(event).await else {
            debug!(%relay, "Dropped invalid or expired gift wrap");
            return;
        };

        // Wait for a slot before remembering the ID. If this relay disconnects
        // while waiting, another relay's copy must still count as new.
        let Ok(slot) = self.events.reserve().await else {
            return; // The event loop has stopped: shutting down.
        };
        if self.seen().put(event.id, ()).is_none() {
            slot.send(event);
        }
    }

    /// Check cheap structural bounds synchronously, then offload event ID +
    /// Schnorr signature verification onto Tokio's blocking pool under the
    /// bounded verification semaphore. Returns `Some(event)` when valid so
    /// callers avoid cloning large gift wraps.
    async fn verify_event(&self, event: Event) -> Option<Event> {
        let tag_values: usize = event.tags.iter().map(Tag::len).sum();
        if tag_values > MAX_TAG_VALUES || event.is_expired() {
            return None;
        }
        let permit = Arc::clone(&self.verify_permits)
            .acquire_owned()
            .await
            .expect("verify semaphore is never closed");
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            event.verify().is_ok().then_some(event)
        })
        .await
        .ok()
        .flatten()
    }
}

impl WebSocketTransport for RelayIntake {
    fn support_ping(&self) -> bool {
        self.transport.support_ping()
    }

    fn connect<'a>(
        &'a self,
        url: &'a Url,
        proxy: Option<SocketAddr>,
    ) -> BoxedFuture<'a, Result<(WebSocketSink, WebSocketStream), Error>> {
        Box::pin(async move {
            let relay_url = RelayUrl::parse(url.as_str()).map_err(Error::transport)?;
            self.relays.connecting(&relay_url);
            let (sink, stream) = self.transport.connect(url, proxy).await?;
            Ok((sink, self.intercept(relay_url, stream)))
        })
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use nostr_sdk::transport::websocket::DefaultWebsocketTransport;
    use tokio_test::{assert_pending, assert_ready, task};

    use super::*;
    use crate::test_metrics::counter_value;
    use crate::test_support::LogCapture;

    fn test_intake() -> (RelayIntake, mpsc::Receiver<Event>) {
        test_intake_for(&Keys::generate())
    }

    fn test_intake_for(server: &Keys) -> (RelayIntake, mpsc::Receiver<Event>) {
        RelayIntake::new(
            Arc::new(DefaultWebsocketTransport),
            server.public_key(),
            Relays::new([], 0),
            Metrics::new(),
        )
    }

    fn relay(name: &str) -> RelayUrl {
        RelayUrl::parse(&format!("wss://{name}.example.com")).unwrap()
    }

    /// Connect a relay, and ask it for gift wraps. It has not sent its EOSE yet.
    async fn subscribe(intake: &RelayIntake, name: &str) -> (Connection, SubscriptionId) {
        let connection = intake.relays.connected(relay(name));
        let (_, id) = intake.relays.next_request().await;
        (connection, id)
    }

    async fn subscribe_live(intake: &RelayIntake, name: &str) -> (Connection, SubscriptionId) {
        let (connection, id) = subscribe(intake, name).await;
        assert!(intake.receive(&connection, &eose(&id)).await);
        (connection, id)
    }

    fn eose(id: &SubscriptionId) -> String {
        RelayMessage::eose(id.clone()).as_json()
    }

    fn event_message(id: &SubscriptionId, event: &Event) -> String {
        RelayMessage::event(id.clone(), event.clone()).as_json()
    }

    fn gift_wrap(recipient: PublicKey, content: &str) -> Event {
        EventBuilder::new(Kind::GiftWrap, content)
            .tag(Tag::public_key(recipient))
            .finalize(&Keys::generate())
            .unwrap()
    }

    fn queued(events: &mut mpsc::Receiver<Event>) -> Vec<EventId> {
        std::iter::from_fn(|| events.try_recv().ok())
            .map(|event| event.id)
            .collect()
    }

    #[tokio::test]
    async fn the_log_says_if_a_relay_cannot_be_reached() {
        let (mut intake, _events) = test_intake();
        let url: Url = "ws://127.0.0.1:0".parse().unwrap();
        intake.relays = Relays::new([RelayUrl::parse(url.as_str()).unwrap()], 1);
        let log = LogCapture::start(tracing::Level::WARN);

        // The first attempt, one more, and the one that is reported.
        for _ in 0..3 {
            assert_eq!(log.text(), "");
            assert!(intake.connect(&url, None).await.is_err());
        }

        assert!(log.text().contains("remains unavailable"), "{}", log.text());
    }

    #[tokio::test]
    async fn a_relay_that_is_not_live_yet_does_not_hide_the_live_copy() {
        // Clients publish a trigger to several relays. Before EOSE a copy may be
        // an old event, so it is ignored, but the copy a live relay delivers
        // afterwards must still count as new or the push is lost.
        let (intake, mut events) = test_intake();
        let (starting, starting_id) = subscribe(&intake, "starting").await;
        let (live, live_id) = subscribe_live(&intake, "live").await;
        let trigger = gift_wrap(intake.server_pubkey, "trigger");

        intake
            .receive(&starting, &event_message(&starting_id, &trigger))
            .await;
        assert_eq!(queued(&mut events), []);
        intake
            .receive(&live, &event_message(&live_id, &trigger))
            .await;
        assert_eq!(queued(&mut events), [trigger.id]);

        intake.receive(&starting, &eose(&starting_id)).await;
        intake
            .receive(&starting, &event_message(&starting_id, &trigger))
            .await;
        assert_eq!(queued(&mut events), [], "a gift wrap is queued only once");
    }

    #[tokio::test]
    async fn only_events_between_eose_and_closed_are_new() {
        let (intake, mut events) = test_intake();
        let (connection, id) = subscribe(&intake, "relay").await;
        let live = gift_wrap(intake.server_pubkey, "live");

        for message in [
            event_message(&id, &gift_wrap(intake.server_pubkey, "stored")),
            eose(&id),
            event_message(&id, &live),
            RelayMessage::closed(id.clone(), "error: restarting").as_json(),
            event_message(&id, &gift_wrap(intake.server_pubkey, "late")),
        ] {
            intake.receive(&connection, &message).await;
        }

        assert_eq!(queued(&mut events), [live.id]);
        let ignored = "transponder_relay_backlog_events_ignored_total";
        assert_eq!(counter_value(&intake.metrics, ignored, &[]), 2.0);
    }

    /// Waker backed by a `Notify` so manual-poll tests can wait deterministically
    /// for a `spawn_blocking` wakeup without sleeping or spinning.
    struct NotifyWaker(tokio::sync::Notify);

    impl std::task::Wake for NotifyWaker {
        fn wake(self: Arc<Self>) {
            self.0.notify_one();
        }
    }

    /// Poll `fut` once with a fresh `NotifyWaker` so wakeups from an earlier
    /// poll cannot satisfy a later `notified().await`.
    fn poll_once<F: Future + Unpin>(fut: &mut F) -> (std::task::Poll<F::Output>, Arc<NotifyWaker>) {
        let waker = Arc::new(NotifyWaker(tokio::sync::Notify::new()));
        let std_waker = std::task::Waker::from(Arc::clone(&waker));
        let mut cx = std::task::Context::from_waker(&std_waker);
        (std::pin::Pin::new(fut).poll(&mut cx), waker)
    }

    fn single_blocking_thread_runtime() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .max_blocking_threads(1)
            .build()
            .unwrap()
    }

    struct BlockingPoolBlocker {
        release_tx: tokio::sync::oneshot::Sender<()>,
        task: tokio::task::JoinHandle<()>,
    }

    impl BlockingPoolBlocker {
        async fn occupy() -> Self {
            let started = Arc::new(tokio::sync::Notify::new());
            let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();
            let started_clone = Arc::clone(&started);
            let task = tokio::task::spawn_blocking(move || {
                started_clone.notify_one();
                let _ = release_rx.blocking_recv();
            });
            started.notified().await;
            Self { release_tx, task }
        }

        async fn release(self) {
            self.release_tx.send(()).unwrap();
            self.task.await.unwrap();
        }
    }

    #[test]
    fn a_full_queue_slows_the_relay_down_and_loses_nothing() {
        let runtime = single_blocking_thread_runtime();
        runtime.block_on(async {
            let (intake, mut events) = test_intake();
            let (connection, id) = subscribe_live(&intake, "relay").await;
            let mut sent = Vec::new();
            for index in 0..EVENT_QUEUE_SIZE {
                let event = gift_wrap(intake.server_pubkey, &index.to_string());
                intake
                    .receive(&connection, &event_message(&id, &event))
                    .await;
                sent.push(event.id);
            }

            let event = gift_wrap(intake.server_pubkey, "one more");
            let message = event_message(&id, &event);
            sent.push(event.id);
            let mut receiving = Box::pin(intake.receive(&connection, &message));
            // Poll 1: occupy the blocking pool so `verify_event` cannot finish
            // before its `JoinHandle` registers `wake`.
            let blocker = BlockingPoolBlocker::occupy().await;
            let (poll, wake) = poll_once(&mut receiving);
            assert_pending!(poll);
            blocker.release().await;
            // Wait for signature verification to finish on the blocking pool.
            wake.0.notified().await;
            // Poll 2: verification completes and `receive` parks on the full queue.
            assert_pending!(
                poll_once(&mut receiving).0,
                "the relay must wait for a free slot"
            );

            let mut taken = vec![events.recv().await.unwrap().id];
            assert!(!assert_ready!(poll_once(&mut receiving).0));
            taken.extend(queued(&mut events));
            assert_eq!(taken, sent);
        });
    }

    #[test]
    fn a_relay_lost_while_waiting_for_a_slot_does_not_hide_the_event() {
        let runtime = single_blocking_thread_runtime();
        runtime.block_on(async {
            let (intake, mut events) = test_intake();
            let (lost, lost_id) = subscribe_live(&intake, "lost").await;
            let (healthy, healthy_id) = subscribe_live(&intake, "healthy").await;
            for index in 0..EVENT_QUEUE_SIZE {
                let event = gift_wrap(intake.server_pubkey, &index.to_string());
                intake
                    .receive(&healthy, &event_message(&healthy_id, &event))
                    .await;
            }

            // nostr-sdk drops the read loop when a relay disconnects.
            let trigger = gift_wrap(intake.server_pubkey, "trigger");
            let message = event_message(&lost_id, &trigger);
            let mut receiving = Box::pin(intake.receive(&lost, &message));
            // Advance past blocking signature verification deterministically so
            // the future is parked specifically on `self.events.reserve().await`.
            let blocker = BlockingPoolBlocker::occupy().await;
            let (poll, wake) = poll_once(&mut receiving);
            assert_pending!(poll);
            blocker.release().await;
            wake.0.notified().await;
            assert_pending!(poll_once(&mut receiving).0);
            drop(receiving);

            queued(&mut events);
            intake
                .receive(&healthy, &event_message(&healthy_id, &trigger))
                .await;
            assert_eq!(queued(&mut events), [trigger.id]);
        });
    }

    #[test]
    fn relays_are_still_read_after_the_event_loop_stops() {
        // Shutdown stops the event loop first and disconnects relays last; late
        // gift wraps must drop immediately without consuming blocking-pool work.
        let runtime = single_blocking_thread_runtime();
        runtime.block_on(async {
            let (intake, events) = test_intake();
            let (connection, id) = subscribe_live(&intake, "relay").await;
            drop(events);

            let blocker = BlockingPoolBlocker::occupy().await;
            let message = event_message(&id, &gift_wrap(intake.server_pubkey, "late"));
            let mut receiving = task::spawn(intake.receive(&connection, &message));
            assert!(!assert_ready!(receiving.poll()));
            blocker.release().await;
        });
    }

    #[tokio::test]
    async fn invalid_gift_wraps_are_dropped_and_do_not_hide_the_real_one() {
        let (intake, mut events) = test_intake();
        let (connection, id) = subscribe_live(&intake, "relay").await;
        let trigger = gift_wrap(intake.server_pubkey, "trigger");
        // Reuses the real event's ID, which must not mark that ID as seen.
        let mut forged = trigger.clone();
        forged.sig = gift_wrap(intake.server_pubkey, "other").sig;
        let expired = EventBuilder::new(Kind::GiftWrap, "expired")
            .tag(Tag::public_key(intake.server_pubkey))
            .tag(Tag::expiration(Timestamp::from_secs(1)))
            .finalize(&Keys::generate())
            .unwrap();
        // The SDK's own limit (5 MiB) would let this one through.
        let oversized = gift_wrap(intake.server_pubkey, &"a".repeat(MAX_RELAY_MESSAGE_LEN));
        let log = LogCapture::start(tracing::Level::INFO);

        for event in [&forged, &expired, &oversized, &trigger] {
            let passed_on = intake
                .receive(&connection, &event_message(&id, event))
                .await;
            assert!(!passed_on, "nostr-sdk must not see gift wraps");
        }
        let taken = events.try_recv().unwrap();
        assert_eq!((taken.id, taken.sig), (trigger.id, trigger.sig));
        assert_eq!(queued(&mut events), []);
        assert_eq!(log.text(), "", "senders must not be able to fill the log");
    }

    #[tokio::test]
    async fn gift_wraps_with_too_many_tag_values_are_dropped() {
        let (intake, mut events) = test_intake();
        let (connection, id) = subscribe_live(&intake, "relay").await;
        let server_p = Tag::public_key(intake.server_pubkey);
        let with_tags = |tags: usize, values: usize| {
            EventBuilder::new(Kind::GiftWrap, "")
                .tag(server_p.clone())
                .tags(vec![Tag::parse(vec!["a"; values]).unwrap(); tags])
                .finalize(&Keys::generate())
                .unwrap()
        };
        // `server_p` accounts for 2 tag values, so `largest` sits right at the limit.
        let largest = with_tags(2, (MAX_TAG_VALUES - 2) / 2);
        assert_eq!(
            largest.tags.iter().map(Tag::len).sum::<usize>(),
            MAX_TAG_VALUES
        );

        // One tag can hold them all, and many small tags add up.
        for event in [
            &with_tags(1, MAX_TAG_VALUES - 1),
            &with_tags(MAX_TAG_VALUES / 2, 2),
            &largest,
        ] {
            intake
                .receive(&connection, &event_message(&id, event))
                .await;
        }
        assert_eq!(queued(&mut events), [largest.id]);
    }

    #[test]
    fn gift_wraps_not_addressed_to_server_are_dropped_before_blocking_pool() {
        let runtime = single_blocking_thread_runtime();

        runtime.block_on(async {
            let server = Keys::generate();
            let other = Keys::generate();
            let (intake, mut events) = test_intake_for(&server);
            let (connection, id) = subscribe_live(&intake, "relay").await;
            let log = LogCapture::start(tracing::Level::DEBUG);

            let server_hex = server.public_key().to_hex();
            let real_trigger = gift_wrap(server.public_key(), "real");
            let missing_p = EventBuilder::new(Kind::GiftWrap, "missing")
                .finalize(&Keys::generate())
                .unwrap();
            let other_p = gift_wrap(other.public_key(), "other");
            let uppercase_p = EventBuilder::new(Kind::GiftWrap, "upper")
                .tag(Tag::parse(["P", &server_hex]).unwrap())
                .finalize(&Keys::generate())
                .unwrap();
            let uppercase_value = EventBuilder::new(Kind::GiftWrap, "upper-hex")
                .tag(Tag::parse(["p", &server_hex.to_uppercase()]).unwrap())
                .finalize(&Keys::generate())
                .unwrap();
            // `PublicKey::from_hex` (via faster-hex) accepts even-length strings
            // longer than 64 hex chars by decoding only the first 32 bytes;
            // intake must enforce exact canonical hex matching instead.
            let overlong_prefix = EventBuilder::new(Kind::GiftWrap, "overlong")
                .tag(Tag::parse(["p", &format!("{server_hex}deadbeef")]).unwrap())
                .finalize(&Keys::generate())
                .unwrap();
            let malformed_p = EventBuilder::new(Kind::GiftWrap, "malformed")
                .tag(Tag::parse(["p", "not-a-valid-pubkey"]).unwrap())
                .finalize(&Keys::generate())
                .unwrap();
            // Reuses the real event's ID without the server's `#p` tag: must not
            // enter `seen` and hide the genuine copy arriving later.
            let mut forged_same_id = real_trigger.clone();
            forged_same_id.tags = other_p.tags.clone();

            let blocker = BlockingPoolBlocker::occupy().await;
            let rejected = [
                &missing_p,
                &other_p,
                &uppercase_p,
                &uppercase_value,
                &overlong_prefix,
                &malformed_p,
                &forged_same_id,
            ];
            for event in rejected {
                let message = event_message(&id, event);
                let mut receiving = task::spawn(intake.receive(&connection, &message));
                assert!(
                    !assert_ready!(receiving.poll()),
                    "off-recipient gift wrap must drop synchronously before blocking pool"
                );
                assert!(
                    !intake.seen().contains(&event.id),
                    "off-recipient gift wrap must not consume a seen LRU slot"
                );
            }
            assert!(intake.seen().is_empty());
            assert_eq!(queued(&mut events), []);
            let logs = log.text();
            assert_eq!(
                logs.matches("Dropped off-recipient gift wrap").count(),
                rejected.len(),
                "{logs}"
            );
            assert!(
                logs.lines().all(|line| line.contains("DEBUG")),
                "dropped gift wraps must log at debug at most:\n{logs}"
            );
            for sensitive in [
                "missing",
                "other",
                "upper",
                "upper-hex",
                "overlong",
                "malformed",
                "not-a-valid-pubkey",
                &server_hex,
                &other.public_key().to_hex(),
            ] {
                assert!(!logs.contains(sensitive), "{sensitive} leaked in:\n{logs}");
            }
            for event in rejected {
                assert!(
                    !logs.contains(&event.id.to_hex()),
                    "event id leaked in:\n{logs}"
                );
                assert!(
                    !logs.contains(&event.pubkey.to_hex()),
                    "sender pubkey leaked in:\n{logs}"
                );
            }
            blocker.release().await;

            // Both the real event whose ID was forged earlier and a gift wrap with
            // multiple `p` tags (including a relay hint) must be accepted.
            let with_relay_hint = EventBuilder::new(Kind::GiftWrap, "multi-p")
                .tag(Tag::public_key(other.public_key()))
                .tag(
                    Tag::parse([
                        "p",
                        &server.public_key().to_hex(),
                        "wss://relay.example.com",
                    ])
                    .unwrap(),
                )
                .finalize(&Keys::generate())
                .unwrap();
            for accepted in [&real_trigger, &with_relay_hint] {
                assert!(
                    !intake
                        .receive(&connection, &event_message(&id, accepted))
                        .await
                );
            }
            assert_eq!(queued(&mut events), [real_trigger.id, with_relay_hint.id]);
        });
    }

    #[test]
    fn stale_gift_wraps_are_dropped_before_blocking_pool_and_window_boundary_is_accepted() {
        let runtime = single_blocking_thread_runtime();

        runtime.block_on(async {
            let server = Keys::generate();
            let (intake, mut events) = test_intake_for(&server);
            let (connection, id) = subscribe_live(&intake, "relay").await;
            let log = LogCapture::start(tracing::Level::DEBUG);
            let now = Timestamp::now().as_secs();
            let with_age = |age_secs: u64, content: &str| {
                EventBuilder::new(Kind::GiftWrap, content)
                    .tag(Tag::public_key(server.public_key()))
                    .custom_created_at(Timestamp::from_secs(now.saturating_sub(age_secs)))
                    .finalize(&Keys::generate())
                    .unwrap()
            };

            let at_nip59_window = with_age(NIP59_TIMESTAMP_TWEAK_WINDOW_SECS, "48h");
            let within_skew_grace = with_age(NIP59_TIMESTAMP_TWEAK_WINDOW_SECS + 14 * 60, "48h14m");
            let just_past_cutoff =
                with_age(NIP59_TIMESTAMP_TWEAK_WINDOW_SECS + 15 * 60 + 1, "48h15m1s");
            let ancient = EventBuilder::new(Kind::GiftWrap, "ancient")
                .tag(Tag::public_key(server.public_key()))
                .custom_created_at(Timestamp::from_secs(1))
                .finalize(&Keys::generate())
                .unwrap();
            // Reuses the 48h boundary event's ID with a stale timestamp: must not
            // enter `seen` and hide the genuine event arriving later.
            let mut forged_same_id = at_nip59_window.clone();
            forged_same_id.created_at = just_past_cutoff.created_at;

            let blocker = BlockingPoolBlocker::occupy().await;
            let rejected = [&just_past_cutoff, &ancient, &forged_same_id];
            for event in rejected {
                let message = event_message(&id, event);
                let mut receiving = task::spawn(intake.receive(&connection, &message));
                assert!(
                    !assert_ready!(receiving.poll()),
                    "stale gift wrap must drop synchronously before blocking pool"
                );
                assert!(
                    !intake.seen().contains(&event.id),
                    "stale gift wrap must not consume a seen LRU slot"
                );
            }
            assert!(intake.seen().is_empty());
            assert_eq!(queued(&mut events), []);
            let logs = log.text();
            assert_eq!(
                logs.matches("Dropped stale gift wrap").count(),
                rejected.len(),
                "{logs}"
            );
            assert!(
                logs.lines().all(|line| line.contains("DEBUG")),
                "dropped gift wraps must log at debug at most:\n{logs}"
            );
            for sensitive in ["48h15m1s", "ancient", &server.public_key().to_hex()] {
                assert!(!logs.contains(sensitive), "{sensitive} leaked in:\n{logs}");
            }
            for event in rejected {
                assert!(
                    !logs.contains(&event.id.to_hex()),
                    "event id leaked in:\n{logs}"
                );
                assert!(
                    !logs.contains(&event.pubkey.to_hex()),
                    "sender pubkey leaked in:\n{logs}"
                );
            }
            blocker.release().await;

            for accepted in [&at_nip59_window, &within_skew_grace] {
                assert!(
                    !intake
                        .receive(&connection, &event_message(&id, accepted))
                        .await
                );
            }
            assert_eq!(
                queued(&mut events),
                [at_nip59_window.id, within_skew_grace.id]
            );
        });
    }

    #[test]
    fn signature_verification_runs_on_the_blocking_pool_after_cheap_checks() {
        let runtime = single_blocking_thread_runtime();

        runtime.block_on(async {
            let server = Keys::generate();
            let (intake, mut events) = test_intake_for(&server);
            let (connection, id) = subscribe_live(&intake, "relay").await;
            let connection = Arc::new(connection);

            // Occupy the runtime's only blocking thread.
            let blocker = BlockingPoolBlocker::occupy().await;

            // Cheap structural checks (expiry and tag limit) must reject without
            // waiting on the blocking pool.
            let expired = EventBuilder::new(Kind::GiftWrap, "expired")
                .tag(Tag::public_key(server.public_key()))
                .tag(Tag::expiration(Timestamp::from_secs(1)))
                .finalize(&Keys::generate())
                .unwrap();
            let too_many_tags = EventBuilder::new(Kind::GiftWrap, "")
                .tag(Tag::public_key(server.public_key()))
                .tag(Tag::parse(vec!["a"; MAX_TAG_VALUES + 1]).unwrap())
                .finalize(&Keys::generate())
                .unwrap();
            for rejected in [&expired, &too_many_tags] {
                let passed_on = intake
                    .receive(&connection, &event_message(&id, rejected))
                    .await;
                assert!(!passed_on);
            }
            assert_eq!(queued(&mut events), []);

            // Valid gift wrap and kind 10050 verification must wait for the
            // blocking pool instead of running Schnorr verification on the worker.
            let valid_wrap = gift_wrap(server.public_key(), "live");
            let wrap_msg = event_message(&id, &valid_wrap);
            let inbox_list = EventBuilder::new(Kind::InboxRelays, "")
                .finalize(&server)
                .unwrap();
            let inbox_msg = event_message(&id, &inbox_list);

            let intake_wrap = intake.clone();
            let conn_wrap = connection.clone();
            let wrap_task =
                tokio::spawn(async move { intake_wrap.receive(&conn_wrap, &wrap_msg).await });

            let intake_inbox = intake.clone();
            let conn_inbox = connection.clone();
            let inbox_task =
                tokio::spawn(async move { intake_inbox.receive(&conn_inbox, &inbox_msg).await });

            let sibling_done = tokio::spawn(async { 99usize }).await.unwrap();
            assert_eq!(sibling_done, 99);
            assert!(
                !wrap_task.is_finished(),
                "gift-wrap verify() must run on the blocking pool"
            );
            assert!(
                !inbox_task.is_finished(),
                "kind 10050 verify() must run on the blocking pool"
            );

            blocker.release().await;

            assert!(!wrap_task.await.unwrap());
            assert!(inbox_task.await.unwrap());
            assert_eq!(queued(&mut events), [valid_wrap.id]);
        });
    }

    #[tokio::test]
    async fn nostr_sdk_sees_only_the_messages_it_needs() {
        let server = Keys::generate();
        let (intake, mut events) = test_intake_for(&server);
        let (relay_sends, stream) = futures::channel::mpsc::unbounded();
        let stream = intake.intercept(relay("relay"), Box::pin(stream.map(Ok)));
        let mut stream = task::spawn(stream);
        assert_eq!(intake.relays.counts().connected(), 0);
        assert_pending!(stream.poll_next());
        assert_eq!(intake.relays.counts().connected(), 1);
        let (_, id) = intake.relays.next_request().await;
        let list = EventBuilder::new(Kind::InboxRelays, "");
        let inbox_list = list.clone().finalize(&server).unwrap();
        // It fetches the server's kind 10050 list, answers NIP-42 challenges,
        // matches publish results and tracks pings from these.
        let passed_on = [
            Message::Text(RelayMessage::auth("challenge").as_json()),
            Message::Text(eose(&id)),
            Message::Pong(vec![1]),
            Message::Text(event_message(&id, &inbox_list)),
            Message::Text(RelayMessage::ok(inbox_list.id, true, "").as_json()),
            Message::Text(RelayMessage::closed(id.clone(), "error: restarting").as_json()),
        ];

        // It logs a message it rejects, and a relay picks the subscription ID
        // even when the server signed the event.
        let trigger = gift_wrap(server.public_key(), "trigger");
        let mut forged = inbox_list.clone();
        forged.content = "relay text".into();
        let expiring = |at| {
            let list = list.clone().tag(Tag::expiration(at));
            list.finalize(&server).unwrap()
        };
        let too_many_tags = list
            .clone()
            .tags(vec![Tag::parse(["relay"]).unwrap(); MAX_TAG_VALUES + 1])
            .finalize(&server)
            .unwrap();
        let other_author = list.clone().finalize(&Keys::generate()).unwrap();
        let other_kind = EventBuilder::new(Kind::TextNote, "")
            .finalize(&server)
            .unwrap();
        let mut withheld = [
            &trigger,
            &forged,
            &expiring(Timestamp::from_secs(1)),
            &expiring(Timestamp::now() + Duration::from_secs(3600)),
            &too_many_tags,
            &other_author,
            &other_kind,
        ]
        .map(|event| Message::Text(event_message(&id, event)))
        .to_vec();
        withheld.push(Message::Text("not a relay message".into()));

        // The gift wrap is new between EOSE and CLOSED.
        let (until_eose, after_eose) = passed_on.split_at(2);
        for message in until_eose.iter().chain(&withheld).chain(after_eose) {
            relay_sends.unbounded_send(message.clone()).unwrap();
        }
        drop(relay_sends);
        let seen: Vec<Message> = stream.into_inner().map(Result::unwrap).collect().await;

        assert_eq!(seen, passed_on);
        assert_eq!(queued(&mut events), [trigger.id]);
        assert_eq!(intake.relays.counts().connected(), 0);
    }

    #[tokio::test]
    async fn debug_logs_redact_onion_relays_and_preserve_clearnet_urls() {
        let server = Keys::generate();
        let (intake, _events) = test_intake_for(&server);
        let onion = RelayUrl::parse("ws://secretintake123456.onion:8080/relay").unwrap();
        let clearnet = relay("visible");

        let oversized = "x".repeat(MAX_RELAY_MESSAGE_LEN + 1);
        let unreadable = "not json";
        let unexpected = EventBuilder::new(Kind::TextNote, "note")
            .finalize(&Keys::generate())
            .unwrap();
        let stale = EventBuilder::new(Kind::GiftWrap, "stale")
            .tag(Tag::public_key(server.public_key()))
            .custom_created_at(Timestamp::from_secs(1))
            .finalize(&Keys::generate())
            .unwrap();
        let off_recipient = EventBuilder::new(Kind::GiftWrap, "off-recipient")
            .finalize(&Keys::generate())
            .unwrap();
        let expired = EventBuilder::new(Kind::GiftWrap, "expired")
            .tag(Tag::public_key(server.public_key()))
            .tag(Tag::expiration(Timestamp::from_secs(1)))
            .finalize(&Keys::generate())
            .unwrap();

        let log = LogCapture::start(tracing::Level::DEBUG);

        for target in [&onion, &clearnet] {
            let conn = intake.relays.connected(target.clone());
            let (_, id) = intake.relays.next_request().await;
            assert!(intake.receive(&conn, &eose(&id)).await);

            for msg in [
                oversized.clone(),
                unreadable.to_string(),
                event_message(&id, &unexpected),
                event_message(&id, &stale),
                event_message(&id, &off_recipient),
                event_message(&id, &expired),
            ] {
                assert!(!intake.receive(&conn, &msg).await);
            }
        }

        let logs = log.text();
        assert!(
            !logs.contains("secretintake123456"),
            "onion host leaked in logs:\n{logs}"
        );
        assert!(
            !logs.contains(".onion"),
            ".onion suffix leaked in logs:\n{logs}"
        );
        assert_eq!(
            logs.matches("ws://[REDACTED-ONION]").count(),
            6,
            "all 6 intake debug log sites must emit redacted onion placeholder:\n{logs}"
        );
        assert_eq!(
            logs.matches("wss://visible.example.com").count(),
            6,
            "all 6 intake debug log sites must preserve ClearNet relay URL:\n{logs}"
        );
    }
}
