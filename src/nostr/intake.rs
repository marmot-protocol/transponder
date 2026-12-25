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
use tokio::sync::mpsc;
use tracing::debug;

use super::client::{BoxedFuture, MAX_RELAY_MESSAGE_LEN};
use super::relays::{Connection, Relays};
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

/// WebSocket transport that queues new gift wraps for the event loop and passes
/// on to nostr-sdk only the messages it needs.
#[derive(Debug, Clone)]
pub(super) struct RelayIntake {
    transport: Arc<dyn WebSocketTransport>,
    server_pubkey: PublicKey,
    relays: Relays,
    seen: Arc<Mutex<LruCache<EventId, ()>>>,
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
            relays,
            seen: Arc::new(Mutex::new(LruCache::new(SEEN_EVENT_IDS))),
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
        let relay_url = connection.relay_url();
        // Log sizes only: a relay controls the text.
        if text.len() > MAX_RELAY_MESSAGE_LEN {
            debug!(relay = %relay_url, size = text.len(), "Dropped oversized relay message");
            return false;
        }
        let Ok(message) = RelayMessage::from_json(text) else {
            debug!(relay = %relay_url, size = text.len(), "Dropped unreadable relay message");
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
            RelayMessage::Event { event, .. }
                if event.kind != Kind::InboxRelays
                    || event.pubkey != self.server_pubkey
                    || event.tags.expiration().is_some()
                    || !is_valid(&event) =>
            {
                debug!(relay = %relay_url, "Dropped unexpected relay event");
                return false;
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
        if self.seen().contains(&event.id) {
            return;
        }
        if !is_valid(&event) {
            debug!(relay = %connection.relay_url(), "Dropped invalid or expired gift wrap");
            return;
        }

        // Wait for a slot before remembering the ID. If this relay disconnects
        // while waiting, another relay's copy must still count as new.
        let Ok(slot) = self.events.reserve().await else {
            return; // The event loop has stopped: shutting down.
        };
        if self.seen().put(event.id, ()).is_none() {
            slot.send(event);
        }
    }
}

/// Whether an event is within the tag limit, not expired and correctly signed.
fn is_valid(event: &Event) -> bool {
    let tag_values: usize = event.tags.iter().map(Tag::len).sum();
    tag_values <= MAX_TAG_VALUES && !event.is_expired() && event.verify().is_ok()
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

    fn gift_wrap(content: &str) -> Event {
        EventBuilder::new(Kind::GiftWrap, content)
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
        let trigger = gift_wrap("trigger");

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
        let live = gift_wrap("live");

        for message in [
            event_message(&id, &gift_wrap("stored")),
            eose(&id),
            event_message(&id, &live),
            RelayMessage::closed(id.clone(), "error: restarting").as_json(),
            event_message(&id, &gift_wrap("late")),
        ] {
            intake.receive(&connection, &message).await;
        }

        assert_eq!(queued(&mut events), [live.id]);
        let ignored = "transponder_relay_backlog_events_ignored_total";
        assert_eq!(counter_value(&intake.metrics, ignored, &[]), 2.0);
    }

    #[tokio::test]
    async fn a_full_queue_slows_the_relay_down_and_loses_nothing() {
        let (intake, mut events) = test_intake();
        let (connection, id) = subscribe_live(&intake, "relay").await;
        let mut sent = Vec::new();
        for index in 0..EVENT_QUEUE_SIZE {
            let event = gift_wrap(&index.to_string());
            intake
                .receive(&connection, &event_message(&id, &event))
                .await;
            sent.push(event.id);
        }

        let event = gift_wrap("one more");
        let message = event_message(&id, &event);
        sent.push(event.id);
        let mut receiving = task::spawn(intake.receive(&connection, &message));
        assert_pending!(receiving.poll(), "the relay must wait for a free slot");

        let mut taken = vec![events.recv().await.unwrap().id];
        assert!(!assert_ready!(receiving.poll()));
        taken.extend(queued(&mut events));
        assert_eq!(taken, sent);
    }

    #[tokio::test]
    async fn a_relay_lost_while_waiting_for_a_slot_does_not_hide_the_event() {
        let (intake, mut events) = test_intake();
        let (lost, lost_id) = subscribe_live(&intake, "lost").await;
        let (healthy, healthy_id) = subscribe_live(&intake, "healthy").await;
        for index in 0..EVENT_QUEUE_SIZE {
            let event = gift_wrap(&index.to_string());
            intake
                .receive(&healthy, &event_message(&healthy_id, &event))
                .await;
        }

        // nostr-sdk drops the read loop when a relay disconnects.
        let trigger = gift_wrap("trigger");
        let message = event_message(&lost_id, &trigger);
        let mut receiving = task::spawn(intake.receive(&lost, &message));
        assert_pending!(receiving.poll());
        drop(receiving);

        queued(&mut events);
        intake
            .receive(&healthy, &event_message(&healthy_id, &trigger))
            .await;
        assert_eq!(queued(&mut events), [trigger.id]);
    }

    #[tokio::test]
    async fn relays_are_still_read_after_the_event_loop_stops() {
        // Shutdown stops the event loop first and disconnects relays last.
        let (intake, events) = test_intake();
        let (connection, id) = subscribe_live(&intake, "relay").await;
        drop(events);

        let message = event_message(&id, &gift_wrap("late"));
        let mut receiving = task::spawn(intake.receive(&connection, &message));
        assert!(!assert_ready!(receiving.poll()));
    }

    #[tokio::test]
    async fn invalid_gift_wraps_are_dropped_and_do_not_hide_the_real_one() {
        let (intake, mut events) = test_intake();
        let (connection, id) = subscribe_live(&intake, "relay").await;
        let trigger = gift_wrap("trigger");
        // Reuses the real event's ID, which must not mark that ID as seen.
        let mut forged = trigger.clone();
        forged.sig = gift_wrap("other").sig;
        let expired = EventBuilder::new(Kind::GiftWrap, "expired")
            .tag(Tag::expiration(Timestamp::from_secs(1)))
            .finalize(&Keys::generate())
            .unwrap();
        // The SDK's own limit (5 MiB) would let this one through.
        let oversized = gift_wrap(&"a".repeat(MAX_RELAY_MESSAGE_LEN));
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
        let with_tags = |tags: usize, values: usize| {
            EventBuilder::new(Kind::GiftWrap, "")
                .tags(vec![Tag::parse(vec!["a"; values]).unwrap(); tags])
                .finalize(&Keys::generate())
                .unwrap()
        };
        let largest = with_tags(2, MAX_TAG_VALUES / 2);

        // One tag can hold them all, and many small tags add up.
        for event in [
            &with_tags(1, MAX_TAG_VALUES + 1),
            &with_tags(MAX_TAG_VALUES, 2),
            &largest,
        ] {
            intake
                .receive(&connection, &event_message(&id, event))
                .await;
        }
        assert_eq!(queued(&mut events), [largest.id]);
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
        let trigger = gift_wrap("trigger");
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
}
