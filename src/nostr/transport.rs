//! Bounded WebSocket client transport for ClearNet relays, plus framing, TLS,
//! and `.onion` hostname helpers shared with the embedded Tor transport.
//!
//! `nostr-sdk`'s default transport leaves `tokio-tungstenite` at its 64 MiB
//! message / 16 MiB frame defaults. [`ClearnetTransport`] enforces
//! [`MAX_TRANSPORT_MESSAGE_LEN`] while reading frames, connects ClearNet hosts
//! with Happy Eyeballs dual-stack fallback, caches a single `ring` +
//! `webpki-roots` [`rustls::ClientConfig`] across `wss://` dials, skips TLS
//! setup for `ws://`, and fails closed on `.onion` (including trailing-dot
//! `.onion.`) hosts.

use std::fmt;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll};

use async_wsocket::Message;
use futures::future::BoxFuture;
use futures::{Sink, StreamExt};
use nostr_sdk::error::Error;
use nostr_sdk::prelude::{RelayUrl, Url};
use nostr_sdk::transport::websocket::{WebSocketSink, WebSocketStream, WebSocketTransport};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::{self, client::IntoClientRequest, http::HeaderValue};
use tokio_tungstenite::{Connector, client_async_tls_with_config};

use crate::nostr::client::MAX_RELAY_MESSAGE_LEN;

/// What `nostr-sdk`'s own transport sends, so relays see the same client
/// header as the SDK's default transport.
pub(super) const USER_AGENT: &str = "nostr-sdk/0.45.7";

/// Hard upper bound on a single WebSocket frame or reassembled message from a
/// relay (2 MiB).
///
/// This sits well below tungstenite's 64 MiB message / 16 MiB frame defaults to
/// prevent memory amplification from a hostile relay, while staying above
/// common honest Nostr relay event caps (typically 512 KiB–1 MiB) so a sender
/// publishing a gift wrap just above [`MAX_RELAY_MESSAGE_LEN`] cannot force a
/// relay disconnect and trigger loss. Messages between [`MAX_RELAY_MESSAGE_LEN`]
/// and this transport cap are dropped without disconnecting by
/// [`super::intake::RelayIntake`].
pub(super) const MAX_TRANSPORT_MESSAGE_LEN: usize = 2 * 1024 * 1024;

/// Classification of a URL's host with respect to the RFC 7686 `.onion`
/// special-use namespace.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OnionHost {
    /// Not in the `.onion` namespace (ClearNet domain or IP address).
    NotOnion,
    /// A canonical `<label>.onion` host with no trailing DNS root dot.
    Canonical,
    /// A `.onion` host with trailing DNS root dot(s), bare `onion`, or an empty
    /// label (e.g. `example.onion.`, `.onion`). Must never be dialed over
    /// ClearNet DNS or accepted as a configured onion relay.
    NonCanonical,
}

/// Classify a domain name with respect to the RFC 7686 `.onion` special-use
/// namespace after canonicalizing trailing DNS root dots.
pub(crate) fn classify_onion_domain(domain: &str) -> OnionHost {
    let trimmed = domain.trim_end_matches('.');
    let is_onion = trimmed
        .rsplit('.')
        .next()
        .is_some_and(|label| label.eq_ignore_ascii_case("onion"));
    if !is_onion {
        return OnionHost::NotOnion;
    }
    let has_valid_labels = trimmed.len() > ".onion".len() && !trimmed.split('.').any(str::is_empty);
    if domain == trimmed && has_valid_labels {
        OnionHost::Canonical
    } else {
        OnionHost::NonCanonical
    }
}

/// Classify `url`'s host after canonicalizing trailing DNS root dots.
///
/// `RelayUrl::is_onion()` checks a literal `.onion` suffix and therefore treats
/// rooted `example.onion.` as non-onion. Trimming trailing dots ensures rooted
/// `.onion.` hosts fail closed everywhere instead of leaking to ClearNet DNS.
pub(super) fn classify_onion_host(url: &Url) -> OnionHost {
    let Some(domain) = url.domain() else {
        return OnionHost::NotOnion;
    };
    classify_onion_domain(domain)
}

/// Display wrapper for console logs that keeps ClearNet relay URLs readable
/// while hiding `.onion` hidden-service hostnames, ports, and paths.
pub(crate) struct RedactedRelayUrl<'a>(&'a RelayUrl);

impl fmt::Display for RedactedRelayUrl<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let url = <&Url>::from(self.0);
        match classify_onion_host(url) {
            OnionHost::NotOnion => fmt::Display::fmt(self.0, f),
            OnionHost::Canonical | OnionHost::NonCanonical => {
                write!(f, "{}://[REDACTED-ONION]", url.scheme())
            }
        }
    }
}

/// Format `relay_url` for console logs, redacting `.onion` hosts while
/// keeping ClearNet relay URLs visible.
#[must_use]
pub(crate) fn redact_onion_relay(relay_url: &RelayUrl) -> RedactedRelayUrl<'_> {
    RedactedRelayUrl(relay_url)
}

/// Never retain arbitrary upstream errors: they can embed destination
/// identities or private relay URLs.
pub(super) fn transport_error(reason: &'static str) -> Error {
    Error::transport(io::Error::other(reason))
}

/// WebSocket limits sized to [`MAX_TRANSPORT_MESSAGE_LEN`] so a hostile relay's
/// oversized frame or fragmented message is refused while being read rather
/// than buffered up to tungstenite's 64 MiB default first.
pub(super) fn websocket_config() -> tungstenite::protocol::WebSocketConfig {
    const { assert!(MAX_TRANSPORT_MESSAGE_LEN > MAX_RELAY_MESSAGE_LEN) };
    tungstenite::protocol::WebSocketConfig::default()
        .max_message_size(Some(MAX_TRANSPORT_MESSAGE_LEN))
        .max_frame_size(Some(MAX_TRANSPORT_MESSAGE_LEN))
}

/// Build the shared `rustls` client configuration using the `ring` crypto
/// provider and bundled Mozilla webpki roots.
fn build_tls_config() -> Arc<rustls::ClientConfig> {
    // rustls deprecates `ring` (no post-quantum key exchange); it is still the
    // chosen provider so the build stays off aws-lc-rs. Behaviour is unchanged.
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let roots = rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    Arc::new(
        rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("ring provider supports the default TLS protocol versions")
            .with_root_certificates(roots)
            .with_no_client_auth(),
    )
}

/// Bounded WebSocket transport for ClearNet relays with a lazily initialized,
/// cached `rustls::ClientConfig` shared across all `wss://` dials.
pub(super) struct ClearnetTransport {
    tls_config: OnceLock<Arc<rustls::ClientConfig>>,
}

impl fmt::Debug for ClearnetTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClearnetTransport")
            .field("tls_initialized", &self.tls_config.get().is_some())
            .finish()
    }
}

impl ClearnetTransport {
    /// Create a ClearNet transport without initializing TLS roots until a
    /// `wss://` dial needs them.
    pub(super) fn new() -> Self {
        Self {
            tls_config: OnceLock::new(),
        }
    }

    /// Choose the TLS connector for `url`: `Connector::Plain` for `ws://` (no
    /// TLS setup) or the shared cached `rustls::ClientConfig` for `wss://`.
    pub(super) fn connector_for(&self, url: &Url) -> Result<Connector, Error> {
        match url.scheme() {
            "wss" => Ok(Connector::Rustls(Arc::clone(
                self.tls_config.get_or_init(build_tls_config),
            ))),
            "ws" => Ok(Connector::Plain),
            _ => Err(transport_error("Unsupported WebSocket URL scheme")),
        }
    }

    /// Perform the WebSocket handshake (with TLS for `wss://` and plain for
    /// `ws://`) over an already-connected stream with bounded frame and message
    /// limits.
    pub(super) async fn handshake<S>(
        &self,
        url: &Url,
        stream: S,
    ) -> Result<(WebSocketSink, WebSocketStream), Error>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let connector = self.connector_for(url)?;
        let mut request = url
            .as_str()
            .into_client_request()
            .map_err(|_| transport_error("Invalid WebSocket request"))?;
        request
            .headers_mut()
            .insert("user-agent", HeaderValue::from_static(USER_AGENT));
        let (socket, _) = client_async_tls_with_config(
            request,
            stream,
            Some(websocket_config()),
            Some(connector),
        )
        .await
        .map_err(|_| transport_error("WebSocket handshake failed"))?;
        let (tx, rx) = socket.split();
        let tx: WebSocketSink = Box::pin(MessageSink(tx));
        let rx: WebSocketStream = Box::pin(rx.map(|message| {
            message
                .map_err(|_| transport_error("WebSocket receive failed"))
                .and_then(from_native_message)
        }));
        Ok((tx, rx))
    }
}

async fn connect_tcp(url: &Url) -> Result<TcpStream, Error> {
    let (Some(host), Some(port)) = (url.host_str(), url.port_or_known_default()) else {
        return Err(transport_error("Invalid WebSocket relay URL"));
    };
    connect_addrs(format!("{host}:{port}")).await
}

async fn connect_addrs(addrs: impl tokio::net::ToSocketAddrs) -> Result<TcpStream, Error> {
    tokio_happy_eyeballs::connect(addrs)
        .await
        .map_err(|_| transport_error("WebSocket TCP connection failed"))
}

impl WebSocketTransport for ClearnetTransport {
    fn support_ping(&self) -> bool {
        true
    }

    fn connect<'a>(
        &'a self,
        url: &'a Url,
        proxy: Option<SocketAddr>,
    ) -> BoxFuture<'a, Result<(WebSocketSink, WebSocketStream), Error>> {
        Box::pin(async move {
            if proxy.is_some() {
                return Err(transport_error("Proxy connections are not supported"));
            }
            let relay = RelayUrl::parse(url.as_str())
                .map_err(|_| transport_error("Invalid WebSocket relay URL"))?;
            if classify_onion_host((&relay).into()) != OnionHost::NotOnion {
                return Err(transport_error(
                    "Onion relays cannot use ClearNet transport",
                ));
            }
            let stream = connect_tcp(url).await?;
            self.handshake(url, stream).await
        })
    }
}

fn from_native_message(message: tungstenite::Message) -> Result<Message, Error> {
    Ok(match message {
        tungstenite::Message::Text(text) => Message::Text(text.to_string()),
        tungstenite::Message::Binary(bytes) => Message::Binary(bytes.to_vec()),
        tungstenite::Message::Ping(bytes) => Message::Ping(bytes.to_vec()),
        tungstenite::Message::Pong(bytes) => Message::Pong(bytes.to_vec()),
        tungstenite::Message::Close(frame) => Message::Close(frame.map(Into::into)),
        tungstenite::Message::Frame(_) => {
            return Err(transport_error("Unexpected raw WebSocket frame"));
        }
    })
}

// Avoid SinkExt::sink_map_err: SDK upstream documents a panic in that adapter.
struct MessageSink<S>(S);
impl<S: Sink<tungstenite::Message> + Unpin + Send> Sink<Message> for MessageSink<S> {
    type Error = Error;
    fn poll_ready(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Error>> {
        Pin::new(&mut self.0)
            .poll_ready(cx)
            .map_err(|_| transport_error("WebSocket send failed"))
    }
    fn start_send(mut self: Pin<&mut Self>, item: Message) -> Result<(), Error> {
        Pin::new(&mut self.0)
            .start_send(item.into())
            .map_err(|_| transport_error("WebSocket send failed"))
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Error>> {
        Pin::new(&mut self.0)
            .poll_flush(cx)
            .map_err(|_| transport_error("WebSocket flush failed"))
    }
    fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Error>> {
        Pin::new(&mut self.0)
            .poll_close(cx)
            .map_err(|_| transport_error("WebSocket close failed"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures::SinkExt;
    use tokio::io::AsyncReadExt;

    #[test]
    fn websocket_limits_match_the_transport_message_limit() {
        let config = websocket_config();
        assert_eq!(config.max_message_size, Some(MAX_TRANSPORT_MESSAGE_LEN));
        assert_eq!(config.max_frame_size, Some(MAX_TRANSPORT_MESSAGE_LEN));
    }

    #[test]
    fn user_agent_names_the_locked_sdk_version() {
        let version = USER_AGENT.strip_prefix("nostr-sdk/").unwrap();
        let locked = format!("name = \"nostr-sdk\"\nversion = \"{version}\"\n");
        assert!(include_str!("../../Cargo.lock").contains(&locked));
    }

    #[test]
    fn classify_onion_host_handles_canonical_rooted_and_clearnet_urls() {
        for (raw, expected) in [
            ("ws://example.onion", OnionHost::Canonical),
            ("wss://EXAMPLE.ONION:8080", OnionHost::Canonical),
            ("wss://sub.example.onion", OnionHost::Canonical),
            ("wss://example.onion.", OnionHost::NonCanonical),
            ("wss://EXAMPLE.ONION.", OnionHost::NonCanonical),
            ("ws://Example.Onion..", OnionHost::NonCanonical),
            ("wss://onion", OnionHost::NonCanonical),
            ("wss://onion.", OnionHost::NonCanonical),
            ("wss://.onion", OnionHost::NonCanonical),
            ("wss://foo..onion", OnionHost::NonCanonical),
            ("wss://relay.example.com", OnionHost::NotOnion),
            ("wss://relay.example.com.", OnionHost::NotOnion),
            ("wss://relay.example/path.onion", OnionHost::NotOnion),
            ("ws://127.0.0.1:8080", OnionHost::NotOnion),
            ("ws://[::1]:8080", OnionHost::NotOnion),
        ] {
            let url = Url::parse(raw).unwrap();
            assert_eq!(classify_onion_host(&url), expected, "{raw}");
        }
    }

    #[test]
    fn redact_onion_relay_hides_onion_hosts_and_preserves_clearnet_urls() {
        for clearnet in [
            "wss://relay.example.com",
            "ws://127.0.0.1:8080/path",
            "wss://relay.example/path.onion",
        ] {
            let relay = RelayUrl::parse(clearnet).unwrap();
            assert_eq!(
                redact_onion_relay(&relay).to_string(),
                relay.to_string(),
                "{clearnet}"
            );
        }

        for (raw, expected) in [
            ("ws://example.onion", "ws://[REDACTED-ONION]"),
            (
                "wss://secret1234567890.onion:8080/relay",
                "wss://[REDACTED-ONION]",
            ),
            ("WSS://EXAMPLE.ONION:8080", "wss://[REDACTED-ONION]"),
            ("wss://example.onion.", "wss://[REDACTED-ONION]"),
            ("ws://EXAMPLE.ONION..", "ws://[REDACTED-ONION]"),
            ("wss://onion", "wss://[REDACTED-ONION]"),
            ("wss://onion.", "wss://[REDACTED-ONION]"),
            ("wss://.onion", "wss://[REDACTED-ONION]"),
        ] {
            let relay = RelayUrl::parse(raw).unwrap();
            let formatted = redact_onion_relay(&relay).to_string();
            assert_eq!(formatted, expected, "{raw}");
            assert!(!formatted.contains(".onion"), "{raw}: {formatted}");
        }
    }

    #[test]
    fn tls_config_is_cached_across_wss_dials_and_skipped_for_ws() {
        let transport = ClearnetTransport::new();
        assert!(format!("{transport:?}").contains("tls_initialized: false"));
        assert!(transport.tls_config.get().is_none());

        // Plain ws:// (ClearNet or onion) uses Connector::Plain and never builds a ClientConfig.
        for raw in ["ws://127.0.0.1:8080", "ws://example.onion"] {
            let url = Url::parse(raw).unwrap();
            assert!(
                matches!(transport.connector_for(&url).unwrap(), Connector::Plain),
                "{raw} must skip TLS setup"
            );
        }
        assert!(transport.tls_config.get().is_none());

        // Invalid schemes fail cleanly before initializing TLS.
        let https = Url::parse("https://relay.example.com").unwrap();
        assert_eq!(
            transport.connector_for(&https).err().unwrap().to_string(),
            "Unsupported WebSocket URL scheme"
        );
        assert!(transport.tls_config.get().is_none());

        // First wss:// initializes the cached ClientConfig; subsequent ClearNet
        // and onion wss:// dials share the exact same Arc<rustls::ClientConfig>.
        let clearnet_wss = Url::parse("wss://relay.example.com").unwrap();
        let onion_wss = Url::parse("wss://example.onion").unwrap();
        let Connector::Rustls(first) = transport.connector_for(&clearnet_wss).unwrap() else {
            panic!("wss:// ClearNet must use rustls");
        };
        let Connector::Rustls(second) = transport.connector_for(&onion_wss).unwrap() else {
            panic!("wss:// onion must use rustls");
        };
        assert!(Arc::ptr_eq(&first, &second));
        assert!(Arc::ptr_eq(&first, transport.tls_config.get().unwrap()));
        assert!(format!("{transport:?}").contains("tls_initialized: true"));
    }

    #[tokio::test]
    // Tungstenite fixes the callback error type to a full HTTP response.
    #[allow(clippy::result_large_err)]
    async fn clearnet_transport_enforces_message_and_frame_limits() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = Url::parse(&format!("ws://{}", listener.local_addr().unwrap())).unwrap();
        let transport = ClearnetTransport::new();
        assert!(transport.support_ping());

        let server = tokio::spawn(async move {
            // Connection 1: exact boundary message passes, then client closes.
            let (io, _) = listener.accept().await.unwrap();
            let mut socket = tokio_tungstenite::accept_hdr_async(
                io,
                |request: &tungstenite::handshake::server::Request, response| {
                    assert_eq!(request.headers()["user-agent"], USER_AGENT);
                    Ok(response)
                },
            )
            .await
            .unwrap();
            socket
                .send(tungstenite::Message::Text(
                    "a".repeat(MAX_TRANSPORT_MESSAGE_LEN).into(),
                ))
                .await
                .unwrap();
            let _ = socket.next().await;

            // Connection 2: single frame one byte over MAX_TRANSPORT_MESSAGE_LEN.
            // Keep the server half open until the client rejects and drops it.
            let (io, _) = listener.accept().await.unwrap();
            let mut socket = tokio_tungstenite::accept_async(io).await.unwrap();
            let _ = socket
                .send(tungstenite::Message::Text(
                    "b".repeat(MAX_TRANSPORT_MESSAGE_LEN + 1).into(),
                ))
                .await;
            let _ = socket.next().await;

            // Connection 3: fragmented message whose individual frames fit
            // but whose combined payload exceeds MAX_TRANSPORT_MESSAGE_LEN.
            let (io, _) = listener.accept().await.unwrap();
            let mut socket = tokio_tungstenite::accept_async(io).await.unwrap();
            let half = MAX_TRANSPORT_MESSAGE_LEN / 2 + 1;
            let first = tungstenite::protocol::frame::Frame::message(
                vec![b'c'; half],
                tungstenite::protocol::frame::coding::OpCode::Data(
                    tungstenite::protocol::frame::coding::Data::Text,
                ),
                false,
            );
            let second = tungstenite::protocol::frame::Frame::message(
                vec![b'd'; half],
                tungstenite::protocol::frame::coding::OpCode::Data(
                    tungstenite::protocol::frame::coding::Data::Continue,
                ),
                true,
            );
            socket
                .send(tungstenite::Message::Frame(first))
                .await
                .unwrap();
            let _ = socket.send(tungstenite::Message::Frame(second)).await;
            let _ = socket.next().await;
        });

        // 1. Exact MAX_TRANSPORT_MESSAGE_LEN succeeds.
        let (mut tx, mut rx) = transport.connect(&url, None).await.unwrap();
        let exact = rx.next().await.unwrap().unwrap();
        assert_eq!(exact, Message::Text("a".repeat(MAX_TRANSPORT_MESSAGE_LEN)));
        tx.close().await.unwrap();
        drop((tx, rx));
        // Plain ws:// never initialized TLS.
        assert!(transport.tls_config.get().is_none());

        // 2. Oversized single frame fails at the transport layer.
        let (tx, mut rx) = transport.connect(&url, None).await.unwrap();
        let err = rx.next().await.unwrap().unwrap_err();
        assert_eq!(err.to_string(), "WebSocket receive failed");
        drop((tx, rx));

        // 3. Oversized fragmented message fails at the transport layer.
        let (tx, mut rx) = transport.connect(&url, None).await.unwrap();
        let err = rx.next().await.unwrap().unwrap_err();
        assert_eq!(err.to_string(), "WebSocket receive failed");
        drop((tx, rx));

        server.await.unwrap();
    }

    #[tokio::test]
    async fn clearnet_wss_performs_tls_handshake_and_reuses_cached_config() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = Url::parse(&format!("wss://{}", listener.local_addr().unwrap())).unwrap();
        let transport = ClearnetTransport::new();

        let server = tokio::spawn(async move {
            for _ in 0..2 {
                let (mut io, _) = listener.accept().await.unwrap();
                let mut header = [0u8; 3];
                io.read_exact(&mut header).await.unwrap();
                // TLS record header (0x16 Handshake, 0x03 TLS major version).
                assert_eq!(header[0], 0x16);
                assert_eq!(header[1], 0x03);
            }
        });

        let err = transport.connect(&url, None).await.err().unwrap();
        assert_eq!(err.to_string(), "WebSocket handshake failed");
        let first = Arc::clone(transport.tls_config.get().unwrap());

        let err = transport.connect(&url, None).await.err().unwrap();
        assert_eq!(err.to_string(), "WebSocket handshake failed");
        let second = transport.tls_config.get().unwrap();
        assert!(Arc::ptr_eq(&first, second));

        server.await.unwrap();
    }

    #[tokio::test]
    async fn clearnet_transport_rejects_proxy_invalid_urls_and_onion_hosts() {
        let transport = ClearnetTransport::new();
        let local = Url::parse("ws://127.0.0.1:8080").unwrap();
        let err = transport
            .connect(&local, Some("127.0.0.1:9050".parse().unwrap()))
            .await
            .err()
            .unwrap();
        assert_eq!(err.to_string(), "Proxy connections are not supported");

        let https = Url::parse("https://private.example.com").unwrap();
        let err = transport.connect(&https, None).await.err().unwrap();
        assert_eq!(err.to_string(), "Invalid WebSocket relay URL");
        assert!(!err.to_string().contains("private"));

        for raw in [
            "ws://private.onion",
            "wss://private.onion.",
            "wss://PRIVATE.ONION.",
            "wss://onion.",
        ] {
            let url = Url::parse(raw).unwrap();
            let err = transport.connect(&url, None).await.err().unwrap();
            assert_eq!(
                err.to_string(),
                "Onion relays cannot use ClearNet transport",
                "{raw}"
            );
            assert!(!err.to_string().to_ascii_lowercase().contains("private"));
        }

        // Closed local port returns a redacted static error.
        let closed_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closed_addr = closed_listener.local_addr().unwrap();
        drop(closed_listener);
        let unreachable = Url::parse(&format!("ws://{closed_addr}")).unwrap();
        let err = transport.connect(&unreachable, None).await.err().unwrap();
        assert_eq!(err.to_string(), "WebSocket TCP connection failed");
    }

    #[tokio::test]
    async fn connect_addrs_falls_back_past_an_unreachable_address() {
        let dead_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead_addr = dead_listener.local_addr().unwrap();
        drop(dead_listener);

        let live_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let live_addr = live_listener.local_addr().unwrap();
        let accept = tokio::spawn(async move { live_listener.accept().await.unwrap() });

        let stream = connect_addrs(&[dead_addr, live_addr][..]).await.unwrap();
        assert_eq!(stream.peer_addr().unwrap(), live_addr);
        accept.await.unwrap();

        let err = connect_addrs(&[dead_addr][..]).await.unwrap_err();
        assert_eq!(err.to_string(), "WebSocket TCP connection failed");
    }

    #[test]
    fn inbound_websocket_messages_preserve_text_pong_and_close_reason() {
        assert_eq!(
            from_native_message(tungstenite::Message::Text("event".into())).unwrap(),
            Message::Text("event".into())
        );
        assert_eq!(
            from_native_message(tungstenite::Message::Binary(vec![1, 2].into())).unwrap(),
            Message::Binary(vec![1, 2])
        );
        assert_eq!(
            from_native_message(tungstenite::Message::Ping(vec![3].into())).unwrap(),
            Message::Ping(vec![3])
        );
        assert_eq!(
            from_native_message(tungstenite::Message::Pong(vec![1].into())).unwrap(),
            Message::Pong(vec![1])
        );
        let close = tungstenite::protocol::CloseFrame {
            code: tungstenite::protocol::frame::coding::CloseCode::Normal,
            reason: "done".into(),
        };
        assert_eq!(
            from_native_message(tungstenite::Message::Close(Some(close))).unwrap(),
            Message::Close(Some(async_wsocket::message::CloseFrame {
                code: 1000,
                reason: "done".into()
            }))
        );
    }

    #[test]
    fn raw_frames_are_rejected_without_panicking() {
        let frame = tungstenite::protocol::frame::Frame::message(
            Vec::<u8>::new(),
            tungstenite::protocol::frame::coding::OpCode::Data(
                tungstenite::protocol::frame::coding::Data::Binary,
            ),
            true,
        );
        assert_eq!(
            from_native_message(tungstenite::Message::Frame(frame))
                .unwrap_err()
                .to_string(),
            "Unexpected raw WebSocket frame"
        );
    }

    struct FailingSink;
    impl Sink<tungstenite::Message> for FailingSink {
        type Error = io::Error;
        fn poll_ready(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Result<(), io::Error>> {
            Poll::Ready(Err(io::Error::other("sensitive destination.onion")))
        }
        fn start_send(self: Pin<&mut Self>, _: tungstenite::Message) -> Result<(), io::Error> {
            Err(io::Error::other("sensitive destination.onion"))
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Result<(), io::Error>> {
            Poll::Ready(Err(io::Error::other("sensitive destination.onion")))
        }
        fn poll_close(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Result<(), io::Error>> {
            Poll::Ready(Err(io::Error::other("sensitive destination.onion")))
        }
    }

    #[tokio::test]
    async fn sink_errors_never_expose_upstream_destinations() {
        let mut sink = MessageSink(FailingSink);
        let messages = [
            futures::future::poll_fn(|cx| Pin::new(&mut sink).poll_ready(cx))
                .await
                .unwrap_err()
                .to_string(),
            Pin::new(&mut sink)
                .start_send(Message::Text("event".into()))
                .unwrap_err()
                .to_string(),
            futures::future::poll_fn(|cx| Pin::new(&mut sink).poll_flush(cx))
                .await
                .unwrap_err()
                .to_string(),
            futures::future::poll_fn(|cx| Pin::new(&mut sink).poll_close(cx))
                .await
                .unwrap_err()
                .to_string(),
        ];
        assert!(
            messages
                .iter()
                .all(|message| !message.contains("destination.onion"))
        );
    }
}
