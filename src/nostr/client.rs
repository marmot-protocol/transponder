//! Nostr relay client implementation.
//!
//! Connects to ClearNet relays and optional Tor relays, subscribes to new gift
//! wraps, and publishes the server's inbox relay list. nostr-sdk reconnects.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use nostr_sdk::prelude::*;
use nostr_sdk::transport::websocket::{DefaultWebsocketTransport, WebSocketTransport};
use tokio::sync::mpsc;
use tokio::time::timeout;
use tracing::{debug, info, warn};

use super::intake::RelayIntake;
use super::relays::Relays;
use crate::config::RelayConfig;
use crate::defaults::NIP59_TIMESTAMP_TWEAK_WINDOW_SECS;
use crate::error::{Error, Result};
use crate::metrics::Metrics;

pub(super) type BoxedFuture<'a, T> =
    std::pin::Pin<Box<dyn std::future::Future<Output = T> + Send + 'a>>;

#[cfg(feature = "tor")]
const TOR_FEATURE_ENABLED: bool = true;
#[cfg(not(feature = "tor"))]
const TOR_FEATURE_ENABLED: bool = false;

/// Largest relay message accepted: the largest gift wrap a valid trigger can
/// produce, with the relay's own JSON escaping allowed for, plus room for the
/// rest of the event (id, keys, signature, tags) and the
/// `["EVENT", <subscription id>, ...]` frame. About 399 KB.
///
/// The SDK default is 5 MiB. Every relay message is parsed before any trigger
/// check runs, so a relay passing large events could otherwise make the server
/// parse and queue far more than any trigger needs.
pub(crate) const MAX_RELAY_MESSAGE_LEN: usize =
    crate::crypto::nip59::json_escaped_len_bound(crate::crypto::nip59::MAX_GIFT_WRAP_CONTENT_LEN)
        + 16 * 1024;

/// How long to wait for the other relays after the first one has connected.
const SLOW_RELAY_GRACE: Duration = Duration::from_secs(10);

/// Asks only for gift wraps that are new to the relay. Their timestamps may lie
/// days back, because NIP-59 randomizes them.
fn new_gift_wraps(server_pubkey: PublicKey, now: u64) -> Filter {
    Filter::new()
        .kind(Kind::GiftWrap)
        .pubkey(server_pubkey)
        .since(Timestamp::from_secs(
            now.saturating_sub(NIP59_TIMESTAMP_TWEAK_WINDOW_SECS),
        ))
        // NIP-01 applies `limit` only to the stored query. The relay keeps the
        // subscription open after EOSE and ignores this limit for live events.
        .limit(0)
}

fn relay_options_for_config(config: &RelayConfig) -> RelayOptions {
    RelayOptions::default()
        .retry_interval(Duration::from_secs(config.reconnect_interval_secs))
        .connect_timeout(Duration::from_secs(config.connection_timeout_secs))
}

/// Nostr relay client with support for ClearNet and optional Tor relays.
pub struct RelayClient {
    client: Client,
    keys: Keys,
    #[cfg(feature = "tor")]
    tor_transport: Option<Arc<super::tor_transport::TorTransport>>,
    config: RelayConfig,
    relays: Relays,
    metrics: Metrics,
}

impl RelayClient {
    /// Create a client for the configured relays.
    ///
    /// Also returns the queue of new gift wraps. Each is verified and queued
    /// once, whichever relays deliver it. While the queue is full, relays are
    /// read more slowly, so its reader must keep up.
    pub async fn new(
        keys: Keys,
        config: RelayConfig,
        metrics: Metrics,
    ) -> Result<(Self, mpsc::Receiver<Event>)> {
        let relay_urls = parse_relay_urls(&config)?;

        #[cfg(feature = "tor")]
        let tor_transport = if config.onion.is_empty() {
            None
        } else {
            Some(Arc::new(
                super::tor_transport::TorTransport::new(&config)
                    .map_err(|_| Error::Nostr("Failed to configure embedded Tor".into()))?,
            ))
        };
        let transport: Arc<dyn WebSocketTransport> = Arc::new(DefaultWebsocketTransport);
        #[cfg(feature = "tor")]
        let transport = match &tor_transport {
            Some(tor_transport) => tor_transport.clone() as Arc<dyn WebSocketTransport>,
            None => transport,
        };
        let relays = Relays::new(relay_urls.clone(), config.max_reconnect_attempts);
        let (intake, events) = RelayIntake::new(
            transport,
            keys.public_key(),
            relays.clone(),
            metrics.clone(),
        );

        let client = Client::builder()
            .websocket_transport(intake)
            .authenticator(SignerAuthenticator::new(keys.clone()))
            .build();
        for relay_url in relay_urls {
            client
                .add_relay(relay_url)
                .opts(relay_options_for_config(&config))
                .await
                .map_err(|error| Error::Nostr(format!("Failed to add a relay: {error}")))?;
        }

        metrics.set_relay_counts(config.clearnet.len(), config.onion.len());
        metrics.set_relay_subscription_lookback(NIP59_TIMESTAMP_TWEAK_WINDOW_SECS);

        let relay_client = Self {
            client,
            keys,
            #[cfg(feature = "tor")]
            tor_transport,
            config,
            relays,
            metrics,
        };
        Ok((relay_client, events))
    }

    /// Start to connect to all relays, and wait until one is connected, at most for
    /// `connection_timeout_secs`.
    pub async fn connect(&self) -> Result<()> {
        let timeout_secs = self.config.connection_timeout_secs;
        info!(
            clearnet = self.config.clearnet.len(),
            tor = self.config.onion.len(),
            timeout_secs,
            "Connecting to relays"
        );
        self.client.connect().await;

        let connected = self.relays.wait_for(|counts| counts.connected() > 0);
        timeout(Duration::from_secs(timeout_secs), connected)
            .await
            .map_err(|_| {
                Error::Nostr(format!(
                    "Failed to connect to any relay within {timeout_secs} seconds"
                ))
            })
    }

    /// Wait until all relays are connected, but not for long. Then warn if a whole
    /// kind of relay is missing.
    ///
    /// Without Tor relays, privacy is weaker than the operator expects, and without
    /// ClearNet relays, fewer clients can reach the server.
    pub async fn wait_for_slow_relays(&self) {
        let all = self
            .relays
            .wait_for(|counts| counts.connected() == counts.configured);
        let _ = timeout(SLOW_RELAY_GRACE, all).await;

        let counts = self.relays.counts();
        if counts.clearnet == 0 && !self.config.clearnet.is_empty() {
            warn!(
                configured = self.config.clearnet.len(),
                "No ClearNet relays connected at startup; configured ClearNet relays are all down"
            );
        }
        if counts.onion == 0 && !self.config.onion.is_empty() {
            warn!(
                configured = self.config.onion.len(),
                "No Tor relays connected at startup; privacy is degraded because configured Tor relays are all down"
            );
        }
    }

    /// Subscribe to new gift wraps on each relay that connects, and again whenever
    /// a relay closes the subscription.
    pub async fn stay_subscribed(&self) -> ! {
        loop {
            let (relay_url, id) = self.relays.next_request().await;
            let filter = new_gift_wraps(self.keys.public_key(), Timestamp::now().as_secs());
            let request = ClientMessage::req(id.clone(), filter);
            let error = match self.client.send_msg(request).to([&relay_url]).await {
                Ok(mut output) => output.failed.remove(&relay_url),
                Err(error) => Some(error.to_string()),
            };
            if let Some(error) = error {
                warn!(relay = %relay_url, error, "Failed to subscribe; trying again");
                self.relays.request_failed(&relay_url, &id);
            }
        }
    }

    /// Publish how many relays are in use as metrics.
    pub(crate) fn publish_gauges(&self) {
        let counts = self.relays.counts();
        self.metrics
            .set_relays_connected("clearnet", counts.clearnet);
        self.metrics.set_relays_connected("onion", counts.onion);
        self.metrics.set_relay_live_subscriptions(counts.live);
    }

    /// Whether at least one relay is connected.
    pub fn is_connected(&self) -> bool {
        self.relays.counts().connected() > 0
    }

    /// Whether at least one relay sends new gift wraps.
    ///
    /// A connection alone does not mean that. A relay can close the subscription,
    /// or never confirm it, and stay connected.
    pub fn is_receiving(&self) -> bool {
        self.relays.counts().live > 0
    }

    /// Disconnect from all relays.
    pub async fn disconnect(&self) {
        #[cfg(feature = "tor")]
        if let Some(transport) = &self.tor_transport {
            transport.shutdown();
        }
        info!("Disconnecting from all relays");
        self.client.disconnect().await;
    }

    /// Publish a kind 10050 event to advertise inbox relays.
    ///
    /// Returns `Ok(())` when a relay accepted the list, the published list is
    /// already current, or no relays are configured. A failure to reach any
    /// relay (an outright send error or a send whose `success` set is empty)
    /// increments `transponder_inbox_relay_publish_failed_total` and returns
    /// `Err` without logging, so the caller decides how to log and retry.
    pub async fn publish_inbox_relays(&self) -> Result<()> {
        let relay_urls = self.configured_inbox_relays();

        if relay_urls.is_empty() {
            warn!("No relays configured for kind 10050 publication");
            return Ok(());
        }

        if !should_publish_inbox_relay_event(self.inbox_relay_event_is_current(&relay_urls).await) {
            info!("Skipping kind 10050 publish; inbox relay list unchanged");
            return Ok(());
        }

        let relay_tags: Vec<Tag> = relay_urls
            .iter()
            .map(|url| Tag::custom("relay", [url.as_str()]))
            .collect();
        let builder = EventBuilder::new(Kind::Custom(10050), "").tags(relay_tags);

        let event = builder
            .finalize(&self.keys)
            .map_err(|_| Error::Nostr("Failed to sign inbox relay list".into()))?;
        match self.client.send_event(&event).await {
            Ok(output) if !output.success.is_empty() => {
                debug!(event_id = %output.id(), "Published kind 10050 inbox relay list");
                info!("Published kind 10050 inbox relay list");
                Ok(())
            }
            Ok(output) => {
                self.record_inbox_relay_publish_failed();
                Err(Error::Nostr(format!(
                    "kind 10050 event reached no relay ({} failed)",
                    output.failed.len()
                )))
            }
            Err(e) => {
                self.record_inbox_relay_publish_failed();
                Err(Error::Nostr(format!(
                    "Failed to publish kind 10050 event: {e}"
                )))
            }
        }
    }

    fn record_inbox_relay_publish_failed(&self) {
        self.metrics.record_inbox_relay_publish_failed();
    }

    /// The configured relay URLs to advertise, as raw config strings.
    ///
    /// The `relay`-tag values published in the kind-10050 event preserve the
    /// operator's exact spelling; change-detection normalizes separately (see
    /// [`Self::inbox_relay_event_is_current`]).
    fn configured_inbox_relays(&self) -> BTreeSet<String> {
        self.config
            .clearnet
            .iter()
            .chain(self.config.onion.iter())
            .cloned()
            .collect()
    }

    async fn inbox_relay_event_is_current(&self, relay_urls: &BTreeSet<String>) -> Result<bool> {
        let public_key = self.keys.public_key();

        let filter = Filter::new()
            .kind(Kind::Custom(10050))
            .author(public_key)
            .limit(1);
        let events = self
            .client
            // Use the operator's relay timeout rather than a fixed two-second
            // window that routinely looks empty on Tor/high-latency relays and
            // causes a needless replaceable-event republish.
            .fetch_events(filter)
            .timeout(Duration::from_secs(self.config.connection_timeout_secs))
            .await
            .map_err(|e| Error::Nostr(format!("Failed to fetch existing kind 10050 event: {e}")))?;

        // kind 10050 is replaceable: compare against the newest fetched event by
        // `created_at`, not an arbitrary `events.first()` that can land on a
        // stale reply from a slow/secondary relay.
        let Some(newest) = events.iter().max_by_key(|event| event.created_at) else {
            return Ok(false);
        };

        // Normalize both sides through `RelayUrl` before comparing so cosmetic
        // differences (trailing slash, host case) between the config spelling
        // and the published tag do not trigger a spurious republish. Config
        // entries are already validated, so a parse failure there is a real
        // error; unparseable tag values on the network side are skipped.
        let configured = normalize_relay_urls(relay_urls.iter().map(String::as_str))?;
        let published = normalize_relay_tags(newest);

        Ok(configured == published)
    }
}

fn should_publish_inbox_relay_event(current: Result<bool>) -> bool {
    match current {
        Ok(is_current) => !is_current,
        Err(e) => {
            warn!(
                error = %e,
                "Publishing kind 10050 inbox relay list because existing relay list could not be verified"
            );
            true
        }
    }
}

/// Normalize an iterator of config relay strings into a canonical set.
///
/// Returns an error if any entry fails to parse; config URLs are validated at
/// startup, so a failure here is a real misconfiguration rather than
/// network-supplied noise.
fn normalize_relay_urls<'a, I>(urls: I) -> Result<BTreeSet<RelayUrl>>
where
    I: IntoIterator<Item = &'a str>,
{
    urls.into_iter()
        .map(|url| {
            RelayUrl::parse(url)
                .map_err(|e| Error::Nostr(format!("Invalid configured relay URL '{url}': {e}")))
        })
        .collect()
}

/// Collect the `relay`-tag relay URLs from an event, normalized through
/// [`RelayUrl`]. Unparseable tag values are skipped rather than failing the
/// comparison, since the event is network-supplied.
fn normalize_relay_tags(event: &Event) -> BTreeSet<RelayUrl> {
    nip17::extract_relay_list(event).collect()
}

/// The addresses of the configured relays.
///
/// An error says which entry is wrong, but not what it says. The address can
/// identify a private relay, and errors at startup also go to GlitchTip.
fn parse_relay_urls(config: &RelayConfig) -> Result<Vec<RelayUrl>> {
    if !TOR_FEATURE_ENABLED && !config.onion.is_empty() {
        return Err(Error::Nostr(
            "Onion relays are configured, but this build does not include Tor support. Rebuild with `--features tor`.".to_string(),
        ));
    }

    let clearnet = config.clearnet.iter().enumerate().map(|(index, url)| {
        parse_clearnet_relay_url(url, config.allow_unencrypted_clearnet_relays)
            .map_err(|problem| ("relays.clearnet", index, problem))
    });
    let onion = config.onion.iter().enumerate().map(|(index, url)| {
        parse_onion_relay_url(url).map_err(|problem| ("relays.onion", index, problem))
    });
    clearnet
        .chain(onion)
        .collect::<std::result::Result<_, _>>()
        .map_err(|(setting, index, problem)| {
            Error::Nostr(format!("Entry {} of {setting} {problem}", index + 1))
        })
}

/// Parse an entry of `relays.clearnet`. The error says what is wrong with it.
///
/// A relay with a `.onion` host would be looked up in the public DNS and be
/// connected to without Tor.
fn parse_clearnet_relay_url(
    url: &str,
    allow_unencrypted: bool,
) -> std::result::Result<RelayUrl, String> {
    let relay_url = parse_relay_url(url)?;
    if relay_url.is_onion() {
        return Err("must not have a .onion host; configure it under relays.onion".into());
    }
    if !relay_url.scheme().is_secure() {
        if !allow_unencrypted {
            return Err("must use wss://; set relays.allow_unencrypted_clearnet_relays=true only for local development".into());
        }
        warn!(
            relay = %relay_url,
            "Unencrypted ClearNet relay URL explicitly allowed; use only for local development"
        );
    }
    Ok(relay_url)
}

/// Parse an entry of `relays.onion`. The error says what is wrong with it.
///
/// A relay with another host would be connected to without Tor.
fn parse_onion_relay_url(url: &str) -> std::result::Result<RelayUrl, String> {
    let relay_url = parse_relay_url(url)?;
    if !relay_url.is_onion() {
        return Err("must have a .onion host".into());
    }
    Ok(relay_url)
}

fn parse_relay_url(url: &str) -> std::result::Result<RelayUrl, String> {
    RelayUrl::parse(url).map_err(|error| format!("is not a valid ws:// or wss:// URL: {error}"))
}

#[cfg(test)]
mod tests {
    use nostr_sdk::local_relay::{LocalRelay, LocalRelayBuilderNip42, MockRelay};
    use tokio::time::Instant;

    use super::*;
    use crate::test_metrics::{counter_value, gauge_value};
    use crate::test_support::{LogCapture, test_relay_config};

    /// A client with these settings, and the gift wraps it takes from its relays.
    async fn test_client(config: RelayConfig) -> (RelayClient, mpsc::Receiver<Event>) {
        let client = RelayClient::new(Keys::generate(), config, Metrics::new());
        client.await.unwrap()
    }

    /// The settings for one relay without TLS.
    async fn config_for(relay: &LocalRelay) -> RelayConfig {
        test_relay_config(vec![relay.url().await.to_string()])
    }

    /// Connect `client`, and keep it subscribed until `scenario` ends.
    async fn while_subscribed<T>(client: &RelayClient, scenario: impl Future<Output = T>) -> T {
        let subscribed = async {
            client.connect().await.unwrap();
            client.stay_subscribed().await
        };
        tokio::select! {
            never = subscribed => match never {},
            result = timeout(Duration::from_secs(20), scenario) => {
                result.expect("the relay should have done its part long ago")
            }
        }
    }

    /// A gift wrap that claims to be so old.
    fn gift_wrap(recipient: PublicKey, age: Duration) -> Event {
        EventBuilder::new(Kind::GiftWrap, "")
            .tag(Tag::public_key(recipient))
            .custom_created_at(Timestamp::now() - age)
            .finalize(&Keys::generate())
            .unwrap()
    }

    #[test]
    fn relays_are_asked_for_gift_wraps_for_the_server_from_the_last_two_days() {
        let server = Keys::generate().public_key();
        let now = 1_766_620_800;

        let filter = serde_json::to_value(new_gift_wraps(server, now)).unwrap();

        let expected = serde_json::json!({
            "kinds": [1059],
            "#p": [server.to_hex()],
            "since": now - 2 * 24 * 60 * 60,
            "limit": 0,
        });
        assert_eq!(filter, expected);
    }

    #[tokio::test]
    async fn relays_send_each_new_gift_wrap_once_and_no_stored_ones() {
        let relay = MockRelay::run().await.unwrap();
        let other_relay = MockRelay::run().await.unwrap();
        let mut config = config_for(&relay).await;
        config.clearnet.push(other_relay.url().await.to_string());
        let (client, mut events) = test_client(config).await;
        let server = client.keys.public_key();
        let stored = gift_wrap(server, Duration::ZERO);
        relay.add_event(stored).await.unwrap();

        while_subscribed(&client, async {
            client.relays.wait_for(|counts| counts.live == 2).await;
            // Senders may pick a time that lies up to two days back.
            for age in [Duration::from_secs(2 * 24 * 60 * 60), Duration::ZERO] {
                let event = gift_wrap(server, age);
                relay.notify_event(event.clone());
                assert_eq!(events.recv().await.unwrap().id, event.id);
            }
        })
        .await;

        // So the relay did not send the stored one, and new ones only for the current
        // request.
        let ignored = "transponder_relay_backlog_events_ignored_total";
        assert_eq!(counter_value(&client.metrics, ignored, &[]), 0.0);
    }

    #[tokio::test]
    async fn a_relay_that_was_restarted_is_asked_again() {
        let relay = LocalRelay::builder().build();
        relay.run().await.unwrap();
        let url = relay.url().await;
        let mut config = config_for(&relay).await;
        config.reconnect_interval_secs = 0;
        let (client, mut events) = test_client(config).await;

        while_subscribed(&client, async {
            client.relays.wait_for(|counts| counts.live == 1).await;
            relay.shutdown();
            client
                .relays
                .wait_for(|counts| counts.connected() == 0)
                .await;
            assert!(!client.is_connected() && !client.is_receiving());

            let port = Url::from(url.clone()).port().unwrap();
            let relay = LocalRelay::builder().port(port).build();
            relay.run().await.unwrap();
            client.relays.wait_for(|counts| counts.live == 1).await;
            relay.notify_event(gift_wrap(client.keys.public_key(), Duration::ZERO));
            events.recv().await.unwrap();
        })
        .await;
    }

    #[tokio::test]
    async fn a_relay_that_wants_a_login_first_is_asked_again() {
        // It answers the first request with `auth-required`.
        let relay = LocalRelay::builder().nip42(LocalRelayBuilderNip42::read());
        let relay = relay.build();
        relay.run().await.unwrap();
        let (client, _events) = test_client(config_for(&relay).await).await;

        let live = client.relays.wait_for(|counts| counts.live == 1);
        while_subscribed(&client, live).await;
    }

    #[tokio::test(start_paused = true)]
    async fn a_request_that_cannot_be_sent_is_tried_again() {
        let url = RelayUrl::parse("wss://relay.example.com").unwrap();
        let (client, _events) = test_client(test_relay_config(vec![url.to_string()])).await;
        // nostr-sdk refuses to send it, because it is not connected.
        let _connection = client.relays.connected(url);
        let log = LogCapture::start(tracing::Level::WARN);

        let _ = timeout(Duration::from_secs(12), client.stay_subscribed()).await;

        // After 0, 5 and 10 seconds.
        let log = log.text();
        assert_eq!(log.matches("Failed to subscribe").count(), 3, "{log}");
        assert!(log.contains("error"), "it should say why: {log}");
    }

    #[tokio::test]
    async fn the_metrics_show_the_state_of_the_relays() {
        let relay = MockRelay::run().await.unwrap();
        let (client, _events) = test_client(config_for(&relay).await).await;
        let gauge = |name, labels: &[_]| {
            client.publish_gauges();
            gauge_value(&client.metrics, name, labels)
        };
        let by_type = |name| ["clearnet", "onion"].map(|kind| gauge(name, &[("type", kind)]));
        let live = || gauge("transponder_relay_live_subscriptions", &[]);

        assert_eq!(by_type("transponder_relays_configured"), [1.0, 0.0]);
        let lookback = "transponder_relay_subscription_lookback_seconds";
        let two_days = 2.0 * 24.0 * 60.0 * 60.0;
        assert_eq!(gauge(lookback, &[]), two_days);
        assert_eq!(by_type("transponder_relays_connected"), [0.0, 0.0]);

        client.connect().await.unwrap();
        assert_eq!(by_type("transponder_relays_connected"), [1.0, 0.0]);
        assert_eq!(live(), 0.0);

        let confirmed = client.relays.wait_for(|counts| counts.live == 1);
        while_subscribed(&client, confirmed).await;
        assert_eq!(live(), 1.0);

        client.disconnect().await;
        client
            .relays
            .wait_for(|counts| counts.connected() == 0)
            .await;
        assert_eq!(by_type("transponder_relays_connected"), [0.0, 0.0]);
        assert_eq!(live(), 0.0);

        let onion = RelayUrl::parse("ws://example.onion").unwrap();
        let _onion = client.relays.connected(onion);
        assert_eq!(by_type("transponder_relays_connected"), [0.0, 1.0]);
    }

    #[tokio::test(start_paused = true)]
    async fn connecting_fails_after_the_configured_time() {
        let mut config = test_relay_config(vec![]);
        config.connection_timeout_secs = 30;
        let (client, _events) = test_client(config).await;

        let begin = Instant::now();
        let error = client.connect().await.unwrap_err();

        assert_eq!(begin.elapsed().as_secs(), 30);
        assert!(error.to_string().contains("any relay within 30 seconds"));
    }

    /// For how many seconds the server waits at startup if only these relays connect,
    /// and what it logs then.
    async fn wait_at_startup(config: &RelayConfig, connected: &[&str]) -> (u64, String) {
        let (client, _events) = test_client(config.clone()).await;
        let connect = |url: &&str| client.relays.connected(RelayUrl::parse(url).unwrap());
        let _connections = Vec::from_iter(connected.iter().map(connect));
        let log = LogCapture::start(tracing::Level::WARN);

        let begin = Instant::now();
        client.wait_for_slow_relays().await;
        (begin.elapsed().as_secs(), log.text())
    }

    #[tokio::test(start_paused = true)]
    async fn the_log_says_if_all_clearnet_relays_are_down_at_startup() {
        let (a, b) = ("wss://a.example.com", "wss://b.example.com");
        // The first one is configured twice.
        let clearnet = [a, b, "wss://a.example.com/"].map(String::from);
        let config = test_relay_config(clearnet.to_vec());

        assert_eq!(wait_at_startup(&config, &[a, b]).await, (0, "".into()));
        assert_eq!(wait_at_startup(&config, &[b]).await, (10, "".into()));
        let (waited, log) = wait_at_startup(&config, &[]).await;
        assert_eq!(waited, 10);
        assert!(log.contains("No ClearNet relays connected"), "{log}");
        assert!(!log.contains("Tor"), "{log}");
    }

    #[cfg(feature = "tor")]
    #[tokio::test(start_paused = true)]
    async fn the_log_says_if_all_tor_relays_are_down_at_startup() {
        let (clearnet, onion) = ("wss://relay.example.com", "ws://example.onion");
        let mut config = test_relay_config(vec![clearnet.into()]);
        config.onion.push(onion.into());

        let (waited, log) = wait_at_startup(&config, &[clearnet]).await;

        assert_eq!(waited, 10);
        assert!(log.contains("No Tor relays connected"), "{log}");
        assert!(!log.contains("ClearNet"), "{log}");

        // A server may use only Tor relays.
        config.clearnet.clear();
        assert_eq!(wait_at_startup(&config, &[onion]).await, (0, "".into()));
    }

    #[tokio::test]
    async fn relays_are_added_with_the_configured_times() {
        let url = "wss://relay.example.com";
        let mut config = test_relay_config(vec![url.into()]);
        config.reconnect_interval_secs = 23;
        config.connection_timeout_secs = 7;
        let (client, _events) = test_client(config).await;

        let relay = client.client.relay(url).await.unwrap().unwrap();
        let options = format!("{:?}", relay.opts());
        for time in ["retry_interval: 23s", "connect_timeout: 7s"] {
            assert!(options.contains(time), "{time} is not in {options}");
        }
    }

    #[cfg(feature = "tor")]
    #[tokio::test]
    async fn tor_is_only_used_if_a_tor_relay_is_configured() {
        let mut config = test_relay_config(vec![]);
        for (onion, uses_tor) in [(vec![], false), (vec!["ws://example.onion".into()], true)] {
            config.onion = onion;
            let (client, _events) = test_client(config.clone()).await;
            assert_eq!(client.tor_transport.is_some(), uses_tor);
            client.disconnect().await;
        }
    }

    #[cfg(not(feature = "tor"))]
    #[tokio::test]
    async fn tor_relays_need_a_build_with_tor() {
        let mut config = test_relay_config(vec!["wss://relay.example.com".into()]);
        config.onion.push("wss://example.onion".into());

        let client = RelayClient::new(Keys::generate(), config, Metrics::new()).await;

        let error = client.err().unwrap().to_string();
        assert!(error.contains("does not include Tor support"), "{error}");
    }

    #[test]
    fn a_wrong_relay_is_named_by_its_place_and_not_its_address() {
        for (url, problem) in [
            ("https://private.example.com", "is not a valid ws://"),
            ("private.example.com", "is not a valid ws://"),
            ("wss://", "is not a valid ws://"),
            ("ws://private.example.com", "must use wss://; set relays."),
            ("wss://private.onion", "must not have a .onion host"),
        ] {
            let mut config = test_relay_config(vec!["wss://relay.example.com".into(), url.into()]);
            config.allow_unencrypted_clearnet_relays = false;
            let error = parse_relay_urls(&config).unwrap_err().to_string();
            let expected = format!("Nostr error: Entry 2 of relays.clearnet {problem}");
            assert!(error.starts_with(&expected), "{error}");
            assert!(!error.contains("private"), "{error}");
        }
    }

    #[cfg(feature = "tor")]
    #[test]
    fn a_wrong_tor_relay_is_named_by_its_place_and_not_its_address() {
        for (url, problem) in [
            ("http://private.onion", "is not a valid ws://"),
            ("private.onion", "is not a valid ws://"),
            // It would be connected to without Tor (#122).
            ("wss://private.example.com", "must have a .onion host"),
        ] {
            let mut config = test_relay_config(vec!["wss://relay.example.com".into()]);
            config.onion = vec!["ws://example.onion:8080".into(), url.into()];
            let error = parse_relay_urls(&config).unwrap_err().to_string();
            let expected = format!("Nostr error: Entry 2 of relays.onion {problem}");
            assert!(error.starts_with(&expected), "{error}");
            assert!(!error.contains("private"), "{error}");
        }
    }

    #[test]
    fn a_maximal_gift_wrap_fits_the_relay_limit_after_relay_escaping() {
        use base64::prelude::*;

        // Random base64 at the gift-wrap ceiling, as a relay that escapes
        // every `+` and `/` would frame it.
        let content = BASE64_STANDARD.encode(
            (0..crate::crypto::nip59::MAX_GIFT_WRAP_CONTENT_LEN / 4 * 3)
                .map(|_| rand::random::<u8>())
                .collect::<Vec<_>>(),
        );
        assert_eq!(
            content.len(),
            crate::crypto::nip59::MAX_GIFT_WRAP_CONTENT_LEN
        );
        let event = EventBuilder::new(Kind::GiftWrap, content)
            .tag(Tag::public_key(Keys::generate().public_key()))
            .finalize(&Keys::generate())
            .unwrap();
        let message = format!(r#"["EVENT","{}",{}]"#, "a".repeat(64), event.as_json())
            .replace('+', "\\u002B")
            .replace('/', "\\u002F");

        assert!(
            message.len() <= MAX_RELAY_MESSAGE_LEN,
            "{} > {MAX_RELAY_MESSAGE_LEN}",
            message.len()
        );
    }

    #[tokio::test]
    async fn test_publish_inbox_relays_with_no_relays() {
        let keys = Keys::generate();
        let config = RelayConfig {
            clearnet: vec![],
            allow_unencrypted_clearnet_relays: false,
            onion: vec![],
            tor_data_dir: String::new(),
            reconnect_interval_secs: 5,
            max_reconnect_attempts: 10,
            connection_timeout_secs: 5,
        };

        let client = RelayClient::new(keys, config, Metrics::new()).await;
        let (client, _events) = client.unwrap();

        // Should return Ok even with no relays (just logs warning)
        let result = client.publish_inbox_relays().await;
        assert!(result.is_ok());
    }

    #[test]
    fn test_inbox_relay_publish_required_when_freshness_fetch_errors() {
        assert!(should_publish_inbox_relay_event(Err(Error::Nostr(
            "fetch failed".to_string()
        ))));
        assert!(should_publish_inbox_relay_event(Ok(false)));
        assert!(!should_publish_inbox_relay_event(Ok(true)));
    }

    #[tokio::test]
    async fn test_publish_inbox_relays_with_configured_relays() {
        // Start a mock relay
        let mock = MockRelay::run().await.unwrap();
        let relay_url = mock.url().await;

        let keys = Keys::generate();
        let config = RelayConfig {
            clearnet: vec![relay_url.to_string()],
            allow_unencrypted_clearnet_relays: true,
            onion: vec![],
            tor_data_dir: String::new(),
            reconnect_interval_secs: 5,
            max_reconnect_attempts: 10,
            connection_timeout_secs: 5,
        };

        let client = RelayClient::new(keys.clone(), config, Metrics::new()).await;
        let (client, _events) = client.unwrap();
        client.connect().await.unwrap();

        // Publish inbox relays
        let result = client.publish_inbox_relays().await;
        assert!(result.is_ok());

        // Give it time to publish
        tokio::time::sleep(Duration::from_millis(100)).await;

        client.disconnect().await;
    }

    #[tokio::test]
    async fn test_publish_inbox_relays_skips_when_existing_relay_list_matches() {
        let mock = MockRelay::run().await.unwrap();
        let relay_url = mock.url().await;
        let relay_url_string = relay_url.to_string();

        let keys = Keys::generate();
        let original_event = EventBuilder::new(Kind::Custom(10050), "")
            .tag(Tag::custom("relay", [relay_url_string.as_str()]))
            .custom_created_at(Timestamp::from_secs(1_700_000_000))
            .finalize(&keys)
            .unwrap();

        let publisher = Client::builder()
            .authenticator(SignerAuthenticator::new(keys.clone()))
            .build();
        publisher.add_relay(&relay_url).await.unwrap();
        publisher.connect().await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        publisher.send_event(&original_event).await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;

        let config = RelayConfig {
            clearnet: vec![relay_url_string],
            allow_unencrypted_clearnet_relays: true,
            onion: vec![],
            tor_data_dir: String::new(),
            reconnect_interval_secs: 5,
            max_reconnect_attempts: 10,
            connection_timeout_secs: 5,
        };

        let client = RelayClient::new(keys.clone(), config, Metrics::new()).await;
        let (client, _events) = client.unwrap();
        client.connect().await.unwrap();

        let result = client.publish_inbox_relays().await;
        assert!(result.is_ok());
        tokio::time::sleep(Duration::from_millis(100)).await;

        let observer = Client::builder()
            .authenticator(SignerAuthenticator::new(Keys::generate()))
            .build();
        observer.add_relay(&relay_url).await.unwrap();
        observer.connect().await;
        tokio::time::sleep(Duration::from_millis(100)).await;

        let events = observer
            .fetch_events(
                Filter::new()
                    .kind(Kind::Custom(10050))
                    .author(keys.public_key())
                    .limit(1),
            )
            .timeout(Duration::from_secs(2))
            .await
            .unwrap();
        let latest = events.first().expect("kind 10050 event should exist");

        assert_eq!(
            latest.id, original_event.id,
            "matching relay list must not be republished with a fresh timestamp"
        );
        assert_eq!(latest.created_at, original_event.created_at);

        client.disconnect().await;
        publisher.disconnect().await;
        observer.disconnect().await;
    }

    #[cfg(feature = "tor")]
    #[tokio::test]
    async fn test_publish_inbox_relays_with_onion_relays() {
        let keys = Keys::generate();
        let config = RelayConfig {
            clearnet: vec![],
            allow_unencrypted_clearnet_relays: false,
            onion: vec!["ws://example.onion".to_string()],
            tor_data_dir: String::new(),
            reconnect_interval_secs: 5,
            max_reconnect_attempts: 10,
            connection_timeout_secs: 5,
        };

        let client = RelayClient::new(keys, config, Metrics::new()).await;
        let (client, _events) = client.unwrap();

        // The onion relay is unreachable, so the advertisement reaches no relay
        // and is reported as a failure the caller retries.
        let result = client.publish_inbox_relays().await;
        assert!(result.is_err());
    }

    fn kind_10050_event(keys: &Keys, created_at: Timestamp, relay_urls: &[&str]) -> Event {
        let tags: Vec<Tag> = relay_urls
            .iter()
            .map(|url| Tag::custom("relay", [*url]))
            .collect();
        EventBuilder::new(Kind::Custom(10050), "")
            .tags(tags)
            .custom_created_at(created_at)
            .finalize(keys)
            .unwrap()
    }

    #[test]
    fn test_normalize_relay_tags_ignores_trailing_slash_and_case() {
        let keys = Keys::generate();
        // The published event uses a trailing slash and mixed host case.
        let event = kind_10050_event(&keys, Timestamp::now(), &["wss://Relay.Example.com/"]);
        let published = normalize_relay_tags(&event);
        // The config side uses the bare, lowercase form.
        let configured = normalize_relay_urls(["wss://relay.example.com"]).unwrap();
        assert_eq!(
            published, configured,
            "cosmetic URL differences must normalize to the same set (no spurious republish)"
        );
    }

    #[test]
    fn test_normalize_relay_tags_skips_unparseable_tag_values() {
        let keys = Keys::generate();
        let event = kind_10050_event(
            &keys,
            Timestamp::now(),
            &["wss://relay.example.com", "not a url"],
        );
        let published = normalize_relay_tags(&event);
        // Only the parseable URL survives.
        assert_eq!(published.len(), 1);
        assert!(published.contains(&RelayUrl::parse("wss://relay.example.com").unwrap()));
    }

    #[test]
    fn test_normalize_relay_urls_errors_on_bad_config_entry() {
        let error = normalize_relay_urls(["totally invalid"]).unwrap_err();
        assert!(
            error.to_string().contains("Invalid configured relay URL"),
            "{error}"
        );
    }

    #[test]
    fn test_newest_kind_10050_event_selected_by_created_at() {
        // Verifies the max_by_key(created_at) selection logic: given two events,
        // the newest one's normalized tag set is what change-detection compares
        // against, regardless of fetch order.
        let keys = Keys::generate();
        let older = kind_10050_event(
            &keys,
            Timestamp::from(1_000),
            &["wss://old-relay.example.com"],
        );
        let newer = kind_10050_event(
            &keys,
            Timestamp::from(2_000),
            &["wss://new-relay.example.com"],
        );

        let events = [older.clone(), newer.clone()];
        let selected = events.iter().max_by_key(|e| e.created_at).unwrap();
        assert_eq!(selected.id, newer.id, "the newest event must be selected");

        let published = normalize_relay_tags(selected);
        let configured = normalize_relay_urls(["wss://new-relay.example.com"]).unwrap();
        assert_eq!(published, configured);
    }
}
