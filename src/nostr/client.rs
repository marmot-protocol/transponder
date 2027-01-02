//! Nostr relay client implementation.
//!
//! Connects to ClearNet relays and optional Tor relays, subscribes to new gift
//! wraps, and publishes the server's inbox relay list. nostr-sdk reconnects.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use nostr_sdk::prelude::*;
use nostr_sdk::transport::websocket::WebSocketTransport;
use tokio::sync::mpsc;
use tokio::time::timeout;
use tracing::{debug, info, warn};

use super::intake::RelayIntake;
use super::relays::{Relays, SubscriptionAction, relay_reason_prefix};
use super::transport::{ClearnetTransport, OnionHost, classify_onion_host, redact_onion_relay};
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
    relay_urls: BTreeSet<RelayUrl>,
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
        let (tor_transport, transport): (
            Option<Arc<super::tor_transport::TorTransport>>,
            Arc<dyn WebSocketTransport>,
        ) = if config.onion.is_empty() {
            (None, Arc::new(ClearnetTransport::new()))
        } else {
            let tor = Arc::new(
                super::tor_transport::TorTransport::new(&config, ClearnetTransport::new())
                    .map_err(|_| Error::Nostr("Failed to configure embedded Tor".into()))?,
            );
            (Some(tor.clone()), tor)
        };
        #[cfg(not(feature = "tor"))]
        let transport: Arc<dyn WebSocketTransport> = Arc::new(ClearnetTransport::new());
        let relays = Relays::new(relay_urls.iter().cloned(), config.max_reconnect_attempts);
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
        for relay_url in &relay_urls {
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
            relay_urls,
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

    /// Send one client message to a single relay and return any error string.
    async fn send_relay_msg(&self, relay_url: &RelayUrl, msg: ClientMessage<'_>) -> Option<String> {
        match self.client.send_msg(msg).to([relay_url]).await {
            Ok(mut output) => output.failed.remove(relay_url),
            // Pool errors such as `RelayNotFound` embed the raw relay URL in
            // their display string, so keep only the bounded error kind.
            Err(error) => Some(error.kind().to_string()),
        }
    }

    /// Subscribe to new gift wraps on each relay that connects, and again whenever
    /// a relay closes the subscription or times out before `EOSE`.
    pub async fn stay_subscribed(&self) -> ! {
        loop {
            match self.relays.next_action().await {
                SubscriptionAction::Subscribe { relay_url, id } => {
                    let filter = new_gift_wraps(self.keys.public_key(), Timestamp::now().as_secs());
                    let request = ClientMessage::req(id.clone(), filter);
                    if let Some(error) = self.send_relay_msg(&relay_url, request).await {
                        warn!(
                            relay = %redact_onion_relay(&relay_url),
                            error,
                            "Failed to subscribe; trying again"
                        );
                        self.relays.request_failed(&relay_url, &id);
                    }
                }
                SubscriptionAction::Close { relay_url, id } => {
                    let close = ClientMessage::close(id);
                    if let Some(error) = self.send_relay_msg(&relay_url, close).await {
                        debug!(
                            relay = %redact_onion_relay(&relay_url),
                            error,
                            "Failed to close timed-out subscription"
                        );
                    }
                }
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

    /// The configured relay URLs for this client.
    pub(crate) fn configured_relays(&self) -> BTreeSet<RelayUrl> {
        self.relay_urls.clone()
    }

    /// Wait until `relay_url` is connected.
    pub(crate) async fn wait_for_relay_connected(&self, relay_url: &RelayUrl) {
        self.relays.wait_for_connected(relay_url).await;
    }

    /// Mark `relay_url` as connected until the returned guard is dropped.
    #[cfg(test)]
    pub(crate) fn connect_test_relay(&self, relay_url: RelayUrl) -> impl Drop + use<> {
        self.relays.connected(relay_url)
    }

    /// Publish the relays of this server as its inbox relays (kind 10050) to
    /// every configured relay. Clients send their triggers there.
    ///
    /// Each configured relay is checked individually and skipped if its newest
    /// kind 10050 event already names `self.relay_urls`. Any relay that fails
    /// increments the publish-failure metric and causes this method to return
    /// an error once every configured relay has been attempted.
    pub async fn publish_inbox_relays(&self) -> Result<()> {
        let results = futures::future::join_all(
            self.relay_urls
                .iter()
                .map(|relay_url| self.publish_inbox_relays_to(relay_url)),
        )
        .await;
        let failed = results.iter().filter(|result| result.is_err()).count();
        if failed > 0 {
            let total = self.relay_urls.len();
            return Err(Error::Nostr(format!(
                "kind 10050 event failed on {failed} of {total} configured relays"
            )));
        }
        Ok(())
    }

    /// Ensure `relay_url` holds this server's current kind 10050 inbox relay
    /// list, skipping publication if its newest kind 10050 event already
    /// matches `self.relay_urls`.
    ///
    /// A failure is counted in metrics but not logged so the caller decides how
    /// to log and retry. The returned error never includes relay URLs or
    /// unbounded relay-controlled text.
    pub(crate) async fn publish_inbox_relays_to(&self, relay_url: &RelayUrl) -> Result<()> {
        if let Err(error) = self.try_publish_inbox_relays_to(relay_url).await {
            self.metrics.record_inbox_relay_publish_failed();
            return Err(error);
        }
        Ok(())
    }

    async fn try_publish_inbox_relays_to(&self, relay_url: &RelayUrl) -> Result<()> {
        let not_connected =
            || Error::Nostr("kind 10050 publish failed: relay not connected".into());
        if !self.relays.is_connected(relay_url) {
            return Err(not_connected());
        }

        let relay = self
            .client
            .relay(relay_url)
            .await
            .ok()
            .flatten()
            .ok_or_else(|| {
                Error::Nostr("kind 10050 publish failed: relay not configured".into())
            })?;

        let existing = self
            .published_inbox_relays_on(&relay)
            .await
            .map_err(|error| format_inbox_relay_error("fetch", &error))?;
        if existing == self.relay_urls {
            info!(
                relay = %redact_onion_relay(relay_url),
                "Skipping kind 10050 publish; inbox relay list unchanged"
            );
            return Ok(());
        }

        if !self.relays.is_connected(relay_url) {
            return Err(not_connected());
        }

        let list = InboxRelayList::new(self.relay_urls.iter().cloned());
        let event = list
            .finalize(&self.keys)
            .map_err(|_| Error::Nostr("Failed to sign inbox relay list".into()))?;
        // Tor relays can take long to answer, so leave the limit to the operator.
        let timeout = Duration::from_secs(self.config.connection_timeout_secs);
        relay
            .send_event(&event)
            .ok_timeout(timeout)
            .authentication_timeout(timeout)
            .await
            .map_err(|error| format_inbox_relay_error("publish", &error))?;

        info!(
            relay = %redact_onion_relay(relay_url),
            "Published kind 10050 inbox relay list"
        );
        Ok(())
    }

    /// The relays on the newest inbox relay list stored on `relay`.
    /// Empty if `relay` has no kind 10050 event for this server.
    async fn published_inbox_relays_on(
        &self,
        relay: &Relay,
    ) -> std::result::Result<BTreeSet<RelayUrl>, nostr_sdk::error::Error> {
        let filter = Filter::new()
            .kind(Kind::InboxRelays)
            .author(self.keys.public_key())
            .limit(1);
        // Tor relays can take long to answer, so leave the limit to the operator.
        let timeout = Duration::from_secs(self.config.connection_timeout_secs);
        let lists = relay.fetch_events(filter).timeout(timeout).await?;

        let newest = lists.iter().max_by_key(|list| list.created_at);
        Ok(newest
            .into_iter()
            .flat_map(nip17::extract_relay_list)
            .collect())
    }
}

/// Format a `nostr_sdk::error::Error` from a kind 10050 operation without
/// including relay URLs or unbounded relay-controlled text (safe for `error!`
/// / GlitchTip).
fn format_inbox_relay_error(operation: &str, error: &nostr_sdk::error::Error) -> Error {
    if error.kind() == nostr_sdk::error::ErrorKind::Rejected {
        let message = error.to_string();
        let reason = relay_reason_prefix(&message);
        Error::Nostr(format!(
            "kind 10050 {operation} rejected by relay ({reason})"
        ))
    } else {
        Error::Nostr(format!("kind 10050 {operation} failed ({})", error.kind()))
    }
}

/// The addresses of the configured relays.
///
/// An error says which entry is wrong, but not what it says. The address can
/// identify a private relay, and errors at startup also go to GlitchTip.
fn parse_relay_urls(config: &RelayConfig) -> Result<BTreeSet<RelayUrl>> {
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
    if classify_onion_host((&relay_url).into()) != OnionHost::NotOnion {
        return Err("must not have a .onion host; configure it under relays.onion".into());
    }
    if !relay_url.scheme().is_secure() {
        if !allow_unencrypted {
            return Err("must use wss://; set relays.allow_unencrypted_clearnet_relays=true only for local development".into());
        }
        warn!(
            relay = %redact_onion_relay(&relay_url),
            "Unencrypted ClearNet relay URL explicitly allowed; use only for local development"
        );
    }
    Ok(relay_url)
}

/// Parse an entry of `relays.onion`. The error says what is wrong with it.
///
/// A relay with another host would be connected to without Tor. A `.onion` host
/// with a trailing DNS root dot (`.onion.`) is also rejected so it cannot be
/// misclassified or passed to Arti in non-canonical form.
fn parse_onion_relay_url(url: &str) -> std::result::Result<RelayUrl, String> {
    let relay_url = parse_relay_url(url)?;
    match classify_onion_host((&relay_url).into()) {
        OnionHost::Canonical => Ok(relay_url),
        OnionHost::NonCanonical => {
            Err("must have a canonical .onion host without a trailing dot".into())
        }
        OnionHost::NotOnion => Err("must have a .onion host".into()),
    }
}

/// Parse any relay address. The server publishes it for everyone to see, and the
/// Marmot transport binding allows only what is needed to connect.
fn parse_relay_url(url: &str) -> std::result::Result<RelayUrl, String> {
    let relay_url = RelayUrl::parse(url)
        .map_err(|error| format!("is not a valid ws:// or wss:// URL: {error}"))?;
    let url = <&Url>::from(&relay_url);
    if !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(
            "must not have a user name, password, query string, or fragment, because it is public"
                .into(),
        );
    }
    Ok(relay_url)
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

    #[tokio::test(start_paused = true)]
    async fn stay_subscribed_redacts_onion_relays_and_preserves_clearnet_urls() {
        let clearnet = RelayUrl::parse("wss://visible.example.com").unwrap();
        let onion = RelayUrl::parse("ws://secretclient123456.onion:8080/relay").unwrap();
        let (client, _events) = test_client(test_relay_config(vec![clearnet.to_string()])).await;

        let _clearnet_conn = client.relays.connected(clearnet.clone());
        let _onion_conn = client.relays.connected(onion.clone());
        // Consume both initial Subscribe actions so both relays sit in
        // `Requested` and hit EOSE timeout (`Close` -> `debug!`), then retry
        // (`Subscribe` -> `warn!`) inside `stay_subscribed`.
        assert!(matches!(
            client.relays.next_action().await,
            SubscriptionAction::Subscribe { .. }
        ));
        assert!(matches!(
            client.relays.next_action().await,
            SubscriptionAction::Subscribe { .. }
        ));

        let log = LogCapture::start(tracing::Level::DEBUG);
        let _ = timeout(Duration::from_secs(33), client.stay_subscribed()).await;

        let logs = log.text();
        let close_lines: Vec<&str> = logs
            .lines()
            .filter(|line| line.contains("Failed to close timed-out subscription"))
            .collect();
        let subscribe_lines: Vec<&str> = logs
            .lines()
            .filter(|line| line.contains("Failed to subscribe; trying again"))
            .collect();
        assert_eq!(close_lines.len(), 2, "{logs}");
        assert_eq!(subscribe_lines.len(), 2, "{logs}");
        assert!(
            !logs.contains("secretclient123456"),
            "onion host leaked in logs:\n{logs}"
        );
        assert!(
            !logs.contains(".onion"),
            ".onion suffix leaked in logs:\n{logs}"
        );
        for lines in [&close_lines, &subscribe_lines] {
            assert!(
                lines
                    .iter()
                    .any(|line| line.contains("ws://[REDACTED-ONION]")),
                "expected redacted onion relay:\n{logs}"
            );
            assert!(
                lines
                    .iter()
                    .any(|line| line.contains("wss://visible.example.com")),
                "expected ClearNet relay URL:\n{logs}"
            );
        }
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

    #[cfg(feature = "tor")]
    #[tokio::test]
    async fn sdk_logs_for_configured_onion_relay_are_redacted_by_console_layer() {
        use tracing_subscriber::layer::SubscriberExt;

        // Point Arti's data dir at a regular file so initialization fails
        // locally and deterministically without opening any network sockets,
        // exercising nostr-sdk's Connecting / Connection failed / Disconnected
        // console logs end-to-end in both JSON and pretty formats.
        let data = tempfile::tempdir().unwrap();
        let blocked_dir = data.path().join("arti");
        std::fs::write(&blocked_dir, b"not a directory").unwrap();

        for format in [
            crate::config::LogFormat::Json,
            crate::config::LogFormat::Pretty,
        ] {
            let mut config = test_relay_config(vec![]);
            config.onion = vec!["ws://secretrealclient123456.onion:8080/relay".into()];
            config.tor_data_dir = blocked_dir.to_string_lossy().into_owned();
            config.connection_timeout_secs = 0;

            let file = tempfile::NamedTempFile::new().unwrap();
            let writer = Arc::new(file.reopen().unwrap());
            let filter = tracing_subscriber::EnvFilter::try_new("debug").unwrap();
            let subscriber = tracing_subscriber::registry().with(crate::telemetry::console_layer(
                format,
                filter,
                writer,
                &config.onion,
            ));
            let _guard = tracing::subscriber::set_default(subscriber);

            let (client, _events) = test_client(config).await;
            let _ = client.connect().await;
            timeout(Duration::from_secs(5), async {
                loop {
                    let text = std::fs::read_to_string(file.path()).unwrap();
                    if text.contains("Connection failed.") {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .expect("nostr-sdk must log the failed onion connection");
            client.disconnect().await;
            timeout(Duration::from_secs(5), async {
                loop {
                    let text = std::fs::read_to_string(file.path()).unwrap();
                    if text.contains("Auto connect loop terminated.") {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .expect("nostr-sdk must finish relay shutdown");

            drop(_guard);
            let output = std::fs::read_to_string(file.path()).unwrap();
            assert!(
                output.contains("nostr_sdk::relay::inner"),
                "{format:?}: expected nostr-sdk to emit relay lifecycle logs:\n{output}"
            );
            assert!(
                output.contains("Connection failed."),
                "{format:?}: expected SDK ERROR log:\n{output}"
            );
            assert!(
                output.contains("Completely disconnected from"),
                "{format:?}: expected SDK INFO disconnect log:\n{output}"
            );
            assert!(
                !output.contains("secretrealclient123456"),
                "{format:?}: onion host leaked via SDK logs:\n{output}"
            );
            assert!(
                !output.contains(".onion"),
                "{format:?}: .onion suffix leaked via SDK logs:\n{output}"
            );
            assert!(
                output.contains("ws://[REDACTED-ONION]"),
                "{format:?}: expected redacted onion placeholder in SDK logs:\n{output}"
            );
            if format == crate::config::LogFormat::Json {
                for line in output.lines() {
                    serde_json::from_str::<serde_json::Value>(line)
                        .unwrap_or_else(|e| panic!("invalid JSON log line ({e}): {line}"));
                }
            }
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
            ("wss://private.onion.", "must not have a .onion host"),
            ("wss://PRIVATE.ONION.", "must not have a .onion host"),
            ("wss://Private.Onion..", "must not have a .onion host"),
            ("wss://onion", "must not have a .onion host"),
            ("wss://onion.", "must not have a .onion host"),
            // The inbox relay list would show it to everyone.
            ("wss://private@relay.example.com", "must not have a user"),
            ("wss://:private@relay.example.com", "must not have a user"),
            ("wss://relay.example.com/#private", "must not have a user"),
            ("wss://relay.example.com/?token=private", "query"),
            ("wss://relay.example.com?", "query"),
            ("wss://relay.example.com/?", "query"),
        ] {
            let mut config = test_relay_config(vec!["wss://relay.example.com".into(), url.into()]);
            config.allow_unencrypted_clearnet_relays = false;
            let error = parse_relay_urls(&config).unwrap_err().to_string();
            let prefix = "Nostr error: Entry 2 of relays.clearnet ";
            assert!(error.starts_with(prefix), "{url}: {error}");
            assert!(error.contains(problem), "{url}: {error}");
            assert!(!error.to_ascii_lowercase().contains("private"), "{error}");
        }
    }

    #[tokio::test]
    async fn query_strings_in_relay_urls_are_rejected_without_echoing_secrets() {
        for raw in [
            "wss://relay.example.com/?token=secret",
            "wss://relay.example.com?",
            "wss://relay.example.com/?",
            "ws://secret123456.onion/?k=v",
            "ws://secret123456.onion?",
        ] {
            let err = parse_relay_url(raw).unwrap_err();
            assert!(err.contains("query"), "{raw}: {err}");
            for forbidden in [
                "secret",
                "token",
                "k=v",
                "example.com",
                "example.onion",
                ".onion",
            ] {
                assert!(
                    !err.to_ascii_lowercase().contains(forbidden),
                    "{raw} leaked {forbidden} in {err}"
                );
            }
        }

        // Also verify rejection through `RelayClient::new` for ClearNet URLs
        // and through `parse_onion_relay_url` for `.onion` URLs.
        for raw in [
            "wss://relay.example.com/?token=secret",
            "wss://relay.example.com?",
        ] {
            let config = test_relay_config(vec![raw.into()]);
            let err = RelayClient::new(Keys::generate(), config, Metrics::new())
                .await
                .err()
                .expect("query string relay URL must fail RelayClient::new")
                .to_string();
            assert!(err.contains("query"), "{raw}: {err}");
            assert!(!err.contains("secret"), "{raw}: {err}");
            assert!(!err.contains("relay.example.com"), "{raw}: {err}");
        }

        for raw in ["ws://secret123456.onion/?k=v", "ws://secret123456.onion?"] {
            let err = parse_onion_relay_url(raw).unwrap_err();
            assert!(err.contains("query"), "{raw}: {err}");
            assert!(!err.contains("secret123456"), "{raw}: {err}");
            assert!(!err.contains("k=v"), "{raw}: {err}");

            #[cfg(feature = "tor")]
            {
                let mut config = test_relay_config(vec![]);
                config.onion = vec![raw.into()];
                let err = RelayClient::new(Keys::generate(), config, Metrics::new())
                    .await
                    .err()
                    .expect("query string onion relay URL must fail RelayClient::new")
                    .to_string();
                assert!(err.contains("query"), "{raw}: {err}");
                assert!(!err.contains("secret123456"), "{raw}: {err}");
                assert!(!err.contains("k=v"), "{raw}: {err}");
            }
        }
    }

    #[test]
    fn rooted_and_non_canonical_onion_urls_are_rejected_everywhere() {
        for url in [
            "wss://private.onion.",
            "wss://PRIVATE.ONION.",
            "ws://Private.Onion..",
            "wss://onion",
            "wss://onion.",
            "wss://.onion",
        ] {
            let clearnet_err = parse_clearnet_relay_url(url, true).unwrap_err();
            assert!(
                clearnet_err.contains("must not have a .onion host"),
                "{url}: {clearnet_err}"
            );
            assert!(!clearnet_err.to_ascii_lowercase().contains("private"));

            let onion_err = parse_onion_relay_url(url).unwrap_err();
            assert!(onion_err.contains(".onion"), "{url}: {onion_err}");
            assert!(!onion_err.to_ascii_lowercase().contains("private"));
        }
    }

    /// Accept one ClearNet WebSocket client, answer its initial REQ with EOSE,
    /// send a `payload_len`-byte text message, and then send `follow_up` on the
    /// same connection while keeping the server half open.
    async fn serve_oversized_then_follow_up(
        listener: tokio::net::TcpListener,
        payload_len: usize,
        follow_up: Event,
        oversized_sent: Arc<tokio::sync::Notify>,
    ) {
        use futures::{SinkExt, StreamExt};

        let (io, _) = listener.accept().await.unwrap();
        let mut socket = async_wsocket::native::accept_async(io).await.unwrap();
        // Wait for the client's REQ (skipping nostr-sdk's initial Ping).
        let req = loop {
            match socket.next().await.unwrap().unwrap() {
                async_wsocket::native::Message::Text(text) => break text,
                async_wsocket::native::Message::Ping(payload) => {
                    socket
                        .send(async_wsocket::native::Message::Pong(payload))
                        .await
                        .unwrap();
                }
                other => panic!("unexpected frame before REQ: {other:?}"),
            }
        };
        let parsed: Vec<serde_json::Value> = serde_json::from_str(&req).unwrap();
        let sub_id = parsed[1].as_str().unwrap().to_owned();
        socket
            .send(async_wsocket::native::Message::Text(
                format!(r#"["EOSE","{sub_id}"]"#).into(),
            ))
            .await
            .unwrap();

        let oversized = "x".repeat(payload_len);
        let _ = socket
            .send(async_wsocket::native::Message::Text(oversized.into()))
            .await;
        oversized_sent.notify_one();

        let msg = RelayMessage::event(SubscriptionId::new(sub_id), follow_up).as_json();
        let _ = socket
            .send(async_wsocket::native::Message::Text(msg.into()))
            .await;
        // Keep the server half open until the client closes or times out.
        let _ = timeout(Duration::from_secs(5), socket.next()).await;
    }

    #[tokio::test]
    async fn clearnet_drops_policy_oversized_messages_without_disconnecting() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("ws://{}", listener.local_addr().unwrap());
        let mut config = test_relay_config(vec![url]);
        config.reconnect_interval_secs = 60;
        let (client, mut events) = test_client(config).await;
        let follow_up = gift_wrap(client.keys.public_key(), Duration::ZERO);
        let expected_id = follow_up.id;
        let oversized_sent = Arc::new(tokio::sync::Notify::new());

        // Exceeds RelayIntake's ~399 KiB policy limit, but stays within the
        // 2 MiB WebSocket transport cap so the relay connection survives.
        let server = tokio::spawn(serve_oversized_then_follow_up(
            listener,
            MAX_RELAY_MESSAGE_LEN + 1,
            follow_up,
            oversized_sent,
        ));

        let log = LogCapture::start(tracing::Level::DEBUG);
        let received = while_subscribed(&client, events.recv())
            .await
            .expect("follow-up gift wrap should arrive on the surviving connection");

        assert_eq!(received.id, expected_id);
        assert!(client.is_receiving());
        let logs = log.text();
        assert!(
            logs.contains("Dropped oversized relay message"),
            "RelayIntake should drop policy-oversized messages at debug level:\n{logs}"
        );
        client.disconnect().await;
        server.await.unwrap();
    }

    #[tokio::test]
    async fn clearnet_rejects_oversized_relay_messages_at_the_transport_layer() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("ws://{}", listener.local_addr().unwrap());
        let mut config = test_relay_config(vec![url]);
        config.reconnect_interval_secs = 60;
        let (client, mut events) = test_client(config).await;
        let follow_up = gift_wrap(client.keys.public_key(), Duration::ZERO);
        let oversized_sent = Arc::new(tokio::sync::Notify::new());
        let wait_oversized = oversized_sent.clone();

        // Exceeds the 2 MiB WebSocket transport cap; ClearnetTransport must
        // reject it during read before RelayIntake ever sees the text.
        let server = tokio::spawn(serve_oversized_then_follow_up(
            listener,
            super::super::transport::MAX_TRANSPORT_MESSAGE_LEN + 1,
            follow_up,
            oversized_sent,
        ));

        let log = LogCapture::start(tracing::Level::DEBUG);
        while_subscribed(&client, async {
            wait_oversized.notified().await;
            tokio::select! {
                _ = client.relays.wait_for(|counts| counts.connected() == 0) => {}
                event = events.recv() => {
                    panic!(
                        "oversized frame did not close the ClearNet transport; \
                         follow-up event arrived on the same connection: {event:?}"
                    );
                }
            }
        })
        .await;

        assert!(
            events.try_recv().is_err(),
            "connection should have closed on the oversized frame before any follow-up event"
        );
        let logs = log.text();
        assert!(
            !logs.contains("Dropped oversized relay message"),
            "oversized message reached RelayIntake instead of failing at the WebSocket transport:\n{logs}"
        );
        client.disconnect().await;
        server.await.unwrap();
    }

    #[cfg(feature = "tor")]
    #[test]
    fn a_wrong_tor_relay_is_named_by_its_place_and_not_its_address() {
        for (url, problem) in [
            ("http://private.onion", "is not a valid ws://"),
            ("private.onion", "is not a valid ws://"),
            // It would be connected to without Tor (#122).
            ("wss://private.example.com", "must have a .onion host"),
            (
                "wss://private.onion.",
                "must have a canonical .onion host without a trailing dot",
            ),
            (
                "wss://PRIVATE.ONION.",
                "must have a canonical .onion host without a trailing dot",
            ),
            ("ws://user:private@example.onion", "must not have a user"),
            ("ws://example.onion/?token=private", "query"),
            ("ws://example.onion?", "query"),
        ] {
            let mut config = test_relay_config(vec!["wss://relay.example.com".into()]);
            config.onion = vec!["ws://example.onion:8080".into(), url.into()];
            let error = parse_relay_urls(&config).unwrap_err().to_string();
            let prefix = "Nostr error: Entry 2 of relays.onion ";
            assert!(error.starts_with(prefix), "{url}: {error}");
            assert!(error.contains(problem), "{url}: {error}");
            assert!(!error.to_ascii_lowercase().contains("private"), "{error}");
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

    /// The newest inbox relay list stored on a single configured relay.
    async fn newest_inbox_relay_list_on(client: &RelayClient, relay_url: &RelayUrl) -> Event {
        let relay = client.client.relay(relay_url).await.unwrap().unwrap();
        let lists = Filter::new()
            .kind(Kind::Custom(10050))
            .author(client.keys.public_key());
        let lists = relay
            .fetch_events(lists)
            .timeout(Duration::from_secs(20))
            .await
            .unwrap();
        let newest = lists.into_iter().max_by_key(|list| list.created_at);
        newest.expect("relay should have a kind 10050 list")
    }

    #[tokio::test]
    async fn the_inbox_relay_list_is_an_event_as_in_nip_17() {
        let relay = MockRelay::run().await.unwrap();
        let relay_url = relay.url().await;
        let url = relay_url.to_string();
        // One relay in two spellings.
        let config = test_relay_config(vec![url.to_uppercase(), url.clone()]);
        let (client, _events) = test_client(config).await;
        client.connect().await.unwrap();

        let log = LogCapture::start(tracing::Level::INFO);
        client.publish_inbox_relays().await.unwrap();
        client.publish_inbox_relays().await.unwrap();
        let logs = log.text();
        assert!(
            logs.lines().any(
                |line| line.contains("Published kind 10050 inbox relay list")
                    && line.contains(&url)
            ),
            "ClearNet publish INFO log should retain relay URL:\n{logs}"
        );
        assert!(
            logs.lines()
                .any(|line| line.contains("Skipping kind 10050 publish") && line.contains(&url)),
            "ClearNet skip INFO log should retain relay URL:\n{logs}"
        );

        let list = newest_inbox_relay_list_on(&client, &relay_url).await;
        // Not `r` as in NIP-65.
        assert_eq!(list.tags.as_slice(), [Tag::custom("relay", [url])]);
        assert_eq!(list.content, "");
    }

    #[tokio::test]
    async fn the_inbox_relay_list_is_only_published_to_relays_whose_list_differs() {
        let relay_a = LocalRelay::builder().build();
        let relay_b = LocalRelay::builder().build();
        relay_a.run().await.unwrap();
        relay_b.run().await.unwrap();
        let url_a = relay_a.url().await;
        let url_b = relay_b.url().await;
        let urls = vec![url_a.to_string(), url_b.to_string()];
        let config = test_relay_config(urls.clone());
        let same = [
            urls[1].to_uppercase() + "/",
            urls[0].clone(),
            "not a relay".into(),
        ];
        let shorter = [urls[0].clone()];
        let longer = [&urls[..], &["wss://old.example.com".into()]].concat();

        for (on_a, on_b, publish_a, publish_b) in [
            (None, None, true, true),
            (Some(&same[..]), None, false, true),
            (Some(&shorter[..]), Some(&same[..]), true, false),
            (Some(&same[..]), Some(&same[..]), false, false),
            (Some(&longer[..]), Some(&shorter[..]), true, true),
        ] {
            let (client, _events) = test_client(config.clone()).await;
            let mut seeded_ids = [None, None];
            for (slot, (relay, stored, time)) in [(&relay_a, on_a, 1), (&relay_b, on_b, 2)]
                .into_iter()
                .enumerate()
            {
                let list = stored.map(|urls| {
                    let tags = urls.iter().map(|url| Tag::custom("relay", [url]));
                    let list = EventBuilder::new(Kind::Custom(10050), "").tags(tags);
                    list.custom_created_at(Timestamp::from_secs(time))
                        .finalize(&client.keys)
                        .unwrap()
                });
                let note = EventBuilder::new(Kind::TextNote, "")
                    .finalize(&client.keys)
                    .unwrap();
                if let Some(ref event) = list {
                    seeded_ids[slot] = Some(event.id);
                }
                for event in list.into_iter().chain([note]) {
                    relay.add_event(event).await.unwrap();
                }
            }
            client.connect().await.unwrap();
            client.wait_for_slow_relays().await;

            client.publish_inbox_relays().await.unwrap();

            let case = format!("a={on_a:?}, b={on_b:?}");
            for (relay_url, should_publish, seeded_id) in [
                (&url_a, publish_a, seeded_ids[0]),
                (&url_b, publish_b, seeded_ids[1]),
            ] {
                let newest = newest_inbox_relay_list_on(&client, relay_url).await;
                assert_eq!(
                    newest.created_at.as_secs() > 2,
                    should_publish,
                    "{case} ({relay_url})"
                );
                if !should_publish {
                    assert_eq!(
                        Some(newest.id),
                        seeded_id,
                        "unchanged relay must keep its existing kind 10050 event: {case}"
                    );
                }
                let named = BTreeSet::from_iter(nip17::extract_relay_list(&newest));
                assert_eq!(named, client.relay_urls, "{case} ({relay_url})");
            }
        }
    }

    #[tokio::test]
    async fn publish_inbox_relays_reports_partial_relay_failure_and_sanitizes_errors() {
        let healthy = LocalRelay::builder().build();
        let refusing = LocalRelay::builder().max_event_size(0).build();
        healthy.run().await.unwrap();
        refusing.run().await.unwrap();
        let healthy_url = healthy.url().await;
        let refusing_url = refusing.url().await;

        let config = test_relay_config(vec![healthy_url.to_string(), refusing_url.to_string()]);
        let (client, _events) = test_client(config).await;
        client.connect().await.unwrap();
        client.wait_for_slow_relays().await;

        let err = client
            .publish_inbox_relays()
            .await
            .expect_err("a refusing relay must fail publish_inbox_relays");
        assert!(
            err.to_string()
                .contains("failed on 1 of 2 configured relays"),
            "{err}"
        );
        assert_eq!(
            counter_value(
                &client.metrics,
                "transponder_inbox_relay_publish_failed_total",
                &[]
            ),
            1.0
        );
        // Healthy relay still received kind 10050 despite sibling failure.
        let on_healthy = newest_inbox_relay_list_on(&client, &healthy_url).await;
        assert_eq!(
            BTreeSet::from_iter(nip17::extract_relay_list(&on_healthy)),
            client.relay_urls
        );

        // Per-relay rejection errors expose only the exact bounded NIP-01 prefix.
        let per_relay_err = client
            .publish_inbox_relays_to(&refusing_url)
            .await
            .unwrap_err()
            .to_string();
        assert_eq!(
            per_relay_err,
            "Nostr error: kind 10050 publish rejected by relay (blocked)"
        );

        let hostile = nostr_sdk::error::Error::new(
            nostr_sdk::error::ErrorKind::Rejected,
            "blocked: secret-relay-host wss://private.example.com/key",
        );
        assert_eq!(
            format_inbox_relay_error("publish", &hostile).to_string(),
            "Nostr error: kind 10050 publish rejected by relay (blocked)"
        );
        let timed_out = nostr_sdk::error::Error::simple(nostr_sdk::error::ErrorKind::Timeout);
        assert_eq!(
            format_inbox_relay_error("fetch", &timed_out).to_string(),
            "Nostr error: kind 10050 fetch failed (timeout)"
        );

        // A disconnected relay fails fast without hanging for `connection_timeout_secs`.
        let disconnected_url = RelayUrl::parse("wss://disconnected.example.com").unwrap();
        let (disconnected_client, _events) =
            test_client(test_relay_config(vec![disconnected_url.to_string()])).await;
        let disconnected_err = disconnected_client
            .publish_inbox_relays_to(&disconnected_url)
            .await
            .unwrap_err()
            .to_string();
        assert!(
            disconnected_err.contains("relay not connected"),
            "{disconnected_err}"
        );

        // An unconfigured relay URL fails cleanly even if marked connected.
        let unconfigured_url = RelayUrl::parse("wss://unconfigured.example.com").unwrap();
        let _conn = disconnected_client
            .relays
            .connected(unconfigured_url.clone());
        let unconfigured_err = disconnected_client
            .publish_inbox_relays_to(&unconfigured_url)
            .await
            .unwrap_err()
            .to_string();
        assert!(
            unconfigured_err.contains("relay not configured"),
            "{unconfigured_err}"
        );
    }

    #[tokio::test]
    async fn publish_inbox_relays_to_handles_fetch_rejection_and_mid_fetch_disconnect() {
        use futures::{SinkExt, StreamExt};

        // Case 1: relay rejects the kind-10050 lookup REQ with CLOSED.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = RelayUrl::parse(&format!("ws://{}", listener.local_addr().unwrap())).unwrap();
        let (client, _events) = test_client(test_relay_config(vec![url.to_string()])).await;
        let server = tokio::spawn(async move {
            let (io, _) = listener.accept().await.unwrap();
            let mut socket = async_wsocket::native::accept_async(io).await.unwrap();
            while let Some(Ok(msg)) = socket.next().await {
                if let async_wsocket::native::Message::Text(text) = msg {
                    let parsed: Vec<serde_json::Value> = serde_json::from_str(&text).unwrap();
                    let sub_id = parsed[1].as_str().unwrap();
                    let closed = format!(
                        r#"["CLOSED","{sub_id}","restricted: secret wss://private.example.com"]"#
                    );
                    socket
                        .send(async_wsocket::native::Message::Text(closed.into()))
                        .await
                        .unwrap();
                    break;
                }
            }
            let _ = timeout(Duration::from_secs(2), socket.next()).await;
        });

        client.connect().await.unwrap();
        let err = client
            .publish_inbox_relays_to(&url)
            .await
            .unwrap_err()
            .to_string();
        assert_eq!(
            err,
            "Nostr error: kind 10050 fetch rejected by relay (restricted)"
        );
        assert_eq!(
            counter_value(
                &client.metrics,
                "transponder_inbox_relay_publish_failed_total",
                &[]
            ),
            1.0
        );
        client.disconnect().await;
        server.await.unwrap();

        // Case 2: relay drops the connection mid-fetch before sending EOSE.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = RelayUrl::parse(&format!("ws://{}", listener.local_addr().unwrap())).unwrap();
        let mut config = test_relay_config(vec![url.to_string()]);
        config.reconnect_interval_secs = 60;
        let (client, _events) = test_client(config).await;
        let server = tokio::spawn(async move {
            let (io, _) = listener.accept().await.unwrap();
            let mut socket = async_wsocket::native::accept_async(io).await.unwrap();
            while let Some(Ok(msg)) = socket.next().await {
                if matches!(msg, async_wsocket::native::Message::Text(_)) {
                    let _ = socket.close(None).await;
                    break;
                }
            }
        });

        client.connect().await.unwrap();
        let err = timeout(Duration::from_secs(5), client.publish_inbox_relays_to(&url))
            .await
            .expect("mid-fetch disconnect must fail fast without waiting for ok_timeout")
            .unwrap_err()
            .to_string();
        assert!(err.contains("relay not connected"), "{err}");
        client.disconnect().await;
        server.await.unwrap();
    }

    #[tokio::test]
    async fn stay_subscribed_closes_timed_out_subscription_and_resubscribes() {
        use futures::{SinkExt, StreamExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("ws://{}", listener.local_addr().unwrap());
        let mut config = test_relay_config(vec![url]);
        config.reconnect_interval_secs = 60;
        let (client, _events) = test_client(config).await;
        let client = Arc::new(client);

        let req1_seen = Arc::new(tokio::sync::Notify::new());
        let req1_wait = req1_seen.clone();
        let close1_seen = Arc::new(tokio::sync::Notify::new());
        let close1_wait = close1_seen.clone();

        let server = tokio::spawn(async move {
            let (io, _) = listener.accept().await.unwrap();
            let mut socket = async_wsocket::native::accept_async(io).await.unwrap();

            let next_text = async |socket: &mut async_wsocket::native::WebSocketStream<
                tokio::net::TcpStream,
            >| loop {
                if let async_wsocket::native::Message::Text(text) =
                    socket.next().await.unwrap().unwrap()
                {
                    return text;
                }
            };

            // Receive REQ #1 and intentionally withhold EOSE.
            let req1: Vec<serde_json::Value> =
                serde_json::from_str(&next_text(&mut socket).await).unwrap();
            assert_eq!(req1[0], "REQ");
            let id1 = req1[1].as_str().unwrap().to_owned();
            req1_seen.notify_one();

            // Client must send CLOSE for the timed-out subscription ID.
            let close: Vec<serde_json::Value> =
                serde_json::from_str(&next_text(&mut socket).await).unwrap();
            assert_eq!(close[0], "CLOSE");
            assert_eq!(close[1].as_str().unwrap(), id1);
            close1_seen.notify_one();

            // Client must then send a replacement REQ with a new subscription ID.
            let req2: Vec<serde_json::Value> =
                serde_json::from_str(&next_text(&mut socket).await).unwrap();
            assert_eq!(req2[0], "REQ");
            let id2 = req2[1].as_str().unwrap().to_owned();
            assert_ne!(id2, id1);

            // Answering the replacement REQ with EOSE makes the relay live.
            socket
                .send(async_wsocket::native::Message::Text(
                    format!(r#"["EOSE","{id2}"]"#).into(),
                ))
                .await
                .unwrap();

            let _ = timeout(Duration::from_secs(5), socket.next()).await;
        });

        client.connect().await.unwrap();
        let sub_client = client.clone();
        let sub_task = tokio::spawn(async move { sub_client.stay_subscribed().await });

        timeout(Duration::from_secs(5), req1_wait.notified())
            .await
            .expect("client must send initial REQ");
        assert!(!client.is_receiving());

        // Advance past EOSE_TIMEOUT on a paused clock, then resume for TCP I/O.
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(30)).await;
        tokio::time::resume();
        timeout(Duration::from_secs(5), close1_wait.notified())
            .await
            .expect("client must close timed-out subscription");

        // Advance past RESUBSCRIBE_DELAY so the replacement REQ is sent.
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(2)).await;
        tokio::time::resume();
        timeout(
            Duration::from_secs(5),
            client.relays.wait_for(|counts| counts.live == 1),
        )
        .await
        .expect("replacement REQ must become live after EOSE");
        assert!(client.is_receiving());

        sub_task.abort();
        client.disconnect().await;
        server.await.unwrap();
    }
}
