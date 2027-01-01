//! Health check HTTP server.
//!
//! Provides `/health` (liveness) and `/ready` (readiness) endpoints, plus the
//! Prometheus `/metrics` endpoint.
//!
//! `/metrics` availability is governed by `metrics.enabled`, independent of
//! `health.enabled`: disabling the health endpoints does not silence the
//! metrics endpoint (both share the `health.bind_address` listener). The
//! listener bounds total accepted TCP connections across all routes, enforces
//! per-connection request-header/slow-drip, keep-alive idle, and response-write
//! deadlines, caps request bodies and handler execution time, enforces separate
//! concurrency caps for health probes (`/health` + `/ready`) and `/metrics`
//! scrapes, sheds excess concurrent `/metrics` scrapes immediately with
//! `503 Service Unavailable` and `Connection: close`, closes `/metrics`
//! connections after each response so scrapers do not hold shared connection
//! permits while idle, and coalesces simultaneous `/metrics` scrapes into a
//! single blocking render. Non-loopback deployments should still sit behind an
//! access-controlled proxy because all routes are unauthenticated and raw
//! pre-header TCP floods still share the listener's connection pool.

use std::convert::Infallible;
use std::future::Future;
use std::io::{self, IoSlice};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use anyhow::Context as _;
use axum::serve::Listener;
use axum::{Json, Router, extract::State, http::StatusCode, response::IntoResponse, routing::get};
use bytes::Bytes;
use prometheus::{Encoder, TextEncoder};
use serde::Serialize;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};
use tokio::time::{Instant, Sleep};
use tower::limit::GlobalConcurrencyLimitLayer;
use tower_http::limit::RequestBodyLimitLayer;
use tower_http::timeout::TimeoutLayer;
use tracing::{error, info, warn};

use crate::config::HealthConfig;
use crate::crypto::Platform;
use crate::metrics::Metrics;
use crate::nostr::client::RelayClient;
use crate::push::PushDispatcher;

/// Per-request timeout for the health/metrics listener.
///
/// Bounds slow-request holds on the unauthenticated port; a few seconds is
/// generous for handlers that do only cached reads and a registry gather/encode.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);

/// Maximum accepted request-body size.
///
/// None of the health/metrics endpoints take a request body, so anything
/// beyond a trivial allowance is rejected with `413 Payload Too Large`.
const MAX_REQUEST_BODY_BYTES: usize = 1024;

/// Maximum concurrently accepted TCP connections on the health/metrics listener.
///
/// Excess connections wait in the kernel listen backlog until an active socket
/// closes or times out, preventing unbounded file-descriptor and task growth.
const MAX_CONNECTIONS: usize = 128;

/// Maximum concurrently processed `/health` and `/ready` requests.
///
/// Kept separate from [`MAX_CONCURRENT_METRICS_REQUESTS`] so `/metrics` scrape
/// bursts cannot consume health-probe request permits.
const MAX_CONCURRENT_HEALTH_REQUESTS: usize = 32;

/// Maximum concurrently processed `/metrics` requests.
///
/// Scrapes beyond this cap fail fast with `503 Service Unavailable` and
/// `Connection: close` instead of queuing on shared TCP connection permits,
/// keeping listener connection headroom open for `/health` and `/ready`.
const MAX_CONCURRENT_METRICS_REQUESTS: usize = 32;

const _: () = assert!(
    MAX_CONCURRENT_HEALTH_REQUESTS + MAX_CONCURRENT_METRICS_REQUESTS < MAX_CONNECTIONS,
    "health and metrics concurrency caps must leave TCP connection headroom"
);

/// Maximum time an accepted connection has to finish sending request headers
/// (and any body) before a response is flushed.
///
/// Starts at accept (or on the first byte of a subsequent request on a reused
/// keep-alive connection) and does not reset on partial or slow-drip reads.
/// Set to `2 * REQUEST_TIMEOUT` so requests whose headers arrive within the
/// first 5 seconds still receive a clean `408 Request Timeout` if queued past
/// [`REQUEST_TIMEOUT`] while hyper polls for EOF.
const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(10);

/// Maximum time a keep-alive connection may sit idle between requests after a
/// response is flushed before being closed to release its connection permit.
const IDLE_CONNECTION_TIMEOUT: Duration = Duration::from_secs(15);

/// Maximum time allowed to write and flush a response before closing a stalled
/// or slow-reading connection.
const WRITE_TIMEOUT: Duration = Duration::from_secs(5);

/// Connection-level read and write deadlines applied to each accepted socket.
#[derive(Debug, Clone, Copy)]
struct ConnectionTimeouts {
    header_read: Duration,
    idle: Duration,
    write: Duration,
}

/// Limits enforced by [`HealthServer::serve_with_limits`].
struct ServerLimits {
    max_connections: usize,
    health_permits: Arc<Semaphore>,
    metrics_permits: Arc<Semaphore>,
    request_timeout: Duration,
    connection_timeouts: ConnectionTimeouts,
}

impl Default for ServerLimits {
    fn default() -> Self {
        Self {
            max_connections: MAX_CONNECTIONS,
            health_permits: Arc::new(Semaphore::new(MAX_CONCURRENT_HEALTH_REQUESTS)),
            metrics_permits: Arc::new(Semaphore::new(MAX_CONCURRENT_METRICS_REQUESTS)),
            request_timeout: REQUEST_TIMEOUT,
            connection_timeouts: ConnectionTimeouts {
                header_read: HEADER_READ_TIMEOUT,
                idle: IDLE_CONNECTION_TIMEOUT,
                write: WRITE_TIMEOUT,
            },
        }
    }
}

/// Listener wrapper that caps concurrently accepted TCP connections and applies
/// read/idle/write deadlines to every accepted stream.
struct BoundedListener {
    inner: TcpListener,
    permits: Arc<Semaphore>,
    timeouts: ConnectionTimeouts,
}

impl BoundedListener {
    fn new(inner: TcpListener, permits: Arc<Semaphore>, timeouts: ConnectionTimeouts) -> Self {
        Self {
            inner,
            permits,
            timeouts,
        }
    }
}

impl Listener for BoundedListener {
    type Io = BoundedStream;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        // Acquire before accepting so connections past MAX_CONNECTIONS stay in
        // the kernel backlog instead of consuming FDs or hyper tasks here.
        let permit = Arc::clone(&self.permits)
            .acquire_owned()
            .await
            .expect("health connection semaphore is never closed");
        let (stream, addr) = <TcpListener as Listener>::accept(&mut self.inner).await;
        (BoundedStream::new(stream, permit, self.timeouts), addr)
    }

    fn local_addr(&self) -> io::Result<Self::Addr> {
        self.inner.local_addr()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReadPhase {
    /// Waiting for request headers/body to finish before a response flushes.
    Reading,
    /// Waiting between HTTP/1.1 keep-alive requests after flushing a response.
    Idle,
}

/// Accepted TCP stream that holds its connection semaphore permit until drop
/// and bounds slow/idle reads and stalled writes.
struct BoundedStream {
    inner: TcpStream,
    _permit: OwnedSemaphorePermit,
    timeouts: ConnectionTimeouts,
    read_phase: ReadPhase,
    read_sleep: Pin<Box<Sleep>>,
    write_active: bool,
    write_sleep: Pin<Box<Sleep>>,
}

impl BoundedStream {
    fn new(inner: TcpStream, permit: OwnedSemaphorePermit, timeouts: ConnectionTimeouts) -> Self {
        let now = Instant::now();
        Self {
            inner,
            _permit: permit,
            timeouts,
            read_phase: ReadPhase::Reading,
            read_sleep: Box::pin(tokio::time::sleep_until(now + timeouts.header_read)),
            write_active: false,
            write_sleep: Box::pin(tokio::time::sleep_until(now + timeouts.write)),
        }
    }

    fn poll_write_with_timeout<T>(
        &mut self,
        cx: &mut Context<'_>,
        write_op: impl FnOnce(Pin<&mut TcpStream>, &mut Context<'_>) -> Poll<io::Result<T>>,
    ) -> Poll<io::Result<T>> {
        if !self.write_active {
            self.write_active = true;
            self.write_sleep
                .as_mut()
                .reset(Instant::now() + self.timeouts.write);
        }
        if self.write_sleep.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "health connection write timed out",
            )));
        }
        write_op(Pin::new(&mut self.inner), cx)
    }
}

impl AsyncRead for BoundedStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.read_sleep.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "health connection read timed out",
            )));
        }
        let before = buf.filled().len();
        let result = Pin::new(&mut this.inner).poll_read(cx, buf);
        if matches!(result, Poll::Ready(Ok(())))
            && buf.filled().len() > before
            && this.read_phase == ReadPhase::Idle
        {
            this.read_phase = ReadPhase::Reading;
            this.read_sleep
                .as_mut()
                .reset(Instant::now() + this.timeouts.header_read);
        }
        result
    }
}

impl AsyncWrite for BoundedStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.get_mut()
            .poll_write_with_timeout(cx, |inner, cx| inner.poll_write(cx, buf))
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        self.get_mut()
            .poll_write_with_timeout(cx, |inner, cx| inner.poll_write_vectored(cx, bufs))
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let result = Pin::new(&mut this.inner).poll_flush(cx);
        if matches!(result, Poll::Ready(Ok(()))) && this.write_active {
            this.write_active = false;
            this.read_phase = ReadPhase::Idle;
            this.read_sleep
                .as_mut()
                .reset(Instant::now() + this.timeouts.idle);
        }
        result
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

/// Result of a rendered `/metrics` snapshot (`None` when encoding failed).
type ScrapeOutcome = Option<Bytes>;

/// Shared single-flight slot storing the active scrape's watch receiver.
type ScrapeSlot = Mutex<Option<watch::Receiver<Option<ScrapeOutcome>>>>;

/// Coalesces simultaneous `/metrics` scrapes into a single blocking render.
///
/// The active slot is cleared *before* broadcasting the result (and on panic
/// via [`ClearInFlight`]), so sequential scrapes always start a fresh gather
/// and observe up-to-date gauges.
#[derive(Default)]
struct MetricsScrape {
    in_flight: Arc<ScrapeSlot>,
}

struct ClearInFlight(Arc<ScrapeSlot>);

impl Drop for ClearInFlight {
    fn drop(&mut self) {
        *self.0.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }
}

impl MetricsScrape {
    async fn coalesce(
        &self,
        render: impl FnOnce() -> ScrapeOutcome + Send + 'static,
    ) -> ScrapeOutcome {
        let (mut rx, leader_tx) = {
            let mut guard = self.in_flight.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(rx) = guard.as_ref() {
                (rx.clone(), None)
            } else {
                let (tx, rx) = watch::channel(None);
                *guard = Some(rx.clone());
                (rx, Some(tx))
            }
        };

        if let Some(tx) = leader_tx {
            let clear = ClearInFlight(Arc::clone(&self.in_flight));
            // Detached spawn_blocking task so cancelling the leader request
            // cannot abort or fail coalesced followers.
            drop(tokio::task::spawn_blocking(move || {
                let tx = tx;
                let rendered = {
                    let _clear = clear;
                    render()
                };
                let _ = tx.send(Some(rendered));
            }));
        }

        rx.wait_for(Option::is_some)
            .await
            .ok()
            .and_then(|guard| guard.as_ref().cloned().flatten())
    }
}

/// Health check response.
#[derive(Debug, Serialize)]
struct HealthResponse {
    status: String,
}

/// Readiness check response.
#[derive(Debug, Serialize)]
struct ReadyResponse {
    status: String,
    relays_connected: bool,
    relays_subscribed: bool,
    apns_configured: bool,
    fcm_configured: bool,
    apns_delivering: bool,
    fcm_delivering: bool,
}

/// Health check HTTP server.
pub struct HealthServer {
    config: HealthConfig,
    relay_client: Arc<RelayClient>,
    push_dispatcher: Arc<PushDispatcher>,
    metrics: Option<Metrics>,
    metrics_scrape: MetricsScrape,
}

impl HealthServer {
    /// Create a new health server. It serves `/metrics` if it gets `metrics`.
    pub fn new(
        config: HealthConfig,
        relay_client: Arc<RelayClient>,
        push_dispatcher: Arc<PushDispatcher>,
        metrics: Option<Metrics>,
    ) -> Self {
        Self {
            config,
            relay_client,
            push_dispatcher,
            metrics,
            metrics_scrape: MetricsScrape::default(),
        }
    }

    /// Bind the health server listener, or return `None` when nothing is
    /// served.
    ///
    /// Binding is split from [`Self::serve`] so startup can fail fast on a
    /// bind failure — almost always a permanent misconfiguration (port in
    /// use, bad `health.bind_address`) — instead of running indefinitely
    /// with dead `/health`, `/ready`, and `/metrics` endpoints.
    ///
    /// A listener is bound when the health endpoints are enabled OR there are
    /// metrics to serve, so disabling the health endpoints does not take
    /// `/metrics` away. Only when both are disabled is nothing bound.
    pub async fn bind(&self) -> std::io::Result<Option<TcpListener>> {
        let serve_health = self.config.enabled;
        let serve_metrics = self.metrics.is_some();

        if !serve_health && !serve_metrics {
            info!("Health server and metrics disabled; not binding a listener");
            return Ok(None);
        }

        if !serve_health {
            warn!(
                address = %self.config.bind_address,
                "Health endpoints disabled but metrics are enabled; serving only /metrics"
            );
        }

        let listener = TcpListener::bind(&self.config.bind_address)
            .await
            .map_err(|e| {
                std::io::Error::new(
                    e.kind(),
                    format!(
                        "Failed to bind health server to '{}': {}",
                        self.config.bind_address, e
                    ),
                )
            })?;
        info!(address = %self.config.bind_address, "Health server listening");

        Ok(Some(listener))
    }

    /// Serve on a listener from [`Self::bind`]. Drop the future to stop: no new
    /// connection is accepted, and requests in progress get their answer only while
    /// the process still runs.
    ///
    /// Routes are mounted by flag: `/health` + `/ready` when `health.enabled`,
    /// `/metrics` when `metrics.enabled` (see [`Self::bind`]).
    pub async fn serve(self, listener: TcpListener) -> anyhow::Result<Infallible> {
        self.serve_with_limits(listener, ServerLimits::default())
            .await
    }

    async fn serve_with_limits(
        self,
        listener: TcpListener,
        limits: ServerLimits,
    ) -> anyhow::Result<Infallible> {
        let mut router = Router::new();
        if self.config.enabled {
            let health_limit = GlobalConcurrencyLimitLayer::with_semaphore(limits.health_permits);
            router = router
                .route("/health", get(health_handler).layer(health_limit.clone()))
                .route("/ready", get(ready_handler).layer(health_limit));
        }
        if let Some(metrics) = self.metrics.clone() {
            let metrics_permits = limits.metrics_permits;
            router = router.route(
                "/metrics",
                get(move |server| metrics_handler(server, metrics, Arc::clone(&metrics_permits))),
            );
        }

        // Hardening layers: bound how long any request may run, reject
        // request bodies (these endpoints take none), and cap concurrent
        // in-flight requests per route group on this unauthenticated listener.
        // axum applies the last-added layer outermost, so requests flow
        // timeout -> body limit -> route concurrency cap -> handler.
        let app = router
            .layer(RequestBodyLimitLayer::new(MAX_REQUEST_BODY_BYTES))
            .layer(TimeoutLayer::with_status_code(
                StatusCode::REQUEST_TIMEOUT,
                limits.request_timeout,
            ))
            .with_state(Arc::new(self));

        let listener = BoundedListener::new(
            listener,
            Arc::new(Semaphore::new(limits.max_connections)),
            limits.connection_timeouts,
        );
        axum::serve(listener, app).await?;
        anyhow::bail!("Health server ended")
    }
}

/// Liveness check handler.
async fn health_handler() -> impl IntoResponse {
    Json(HealthResponse {
        status: "ok".to_string(),
    })
}

/// Readiness check handler.
///
/// `/ready` reports whether this process can currently deliver notifications.
/// It returns `200` only when ALL of the following hold:
///
/// 1. **Relays connected** — at least one relay is connected.
/// 2. **Relays subscribed** — at least one relay has a live gift-wrap
///    subscription (its EOSE arrived). A connected relay that CLOSEd the REQ
///    or never sent EOSE delivers nothing, so a socket alone is not enough.
/// 3. **Push configured** — at least one push provider (APNs/FCM) is
///    configured.
/// 4. **Providers delivering** — at least one configured provider has a healthy
///    delivery score. A single-provider outage does not depool a dual-provider
///    instance that can still deliver the other platform. This signal is
///    passive: it is derived from real send outcomes and never probes the
///    providers, so a revoked APNs key or expired FCM service account flips
///    readiness once the failure streak is observed on live traffic.
///
/// Not reflected: per-relay coverage (a single connected relay of many is
/// still "connected"), push-queue saturation, and delivery latency. With no
/// push traffic, the delivery-health signal retains its last observed state.
async fn ready_handler(State(server): State<Arc<HealthServer>>) -> impl IntoResponse {
    let relays_connected = server.relay_client.is_connected();
    let relays_subscribed = server.relay_client.is_receiving();
    let apns_configured = server.push_dispatcher.is_configured(Platform::Apns);
    let fcm_configured = server.push_dispatcher.is_configured(Platform::Fcm);
    let apns_delivering = server.push_dispatcher.is_delivering(Platform::Apns);
    let fcm_delivering = server.push_dispatcher.is_delivering(Platform::Fcm);

    let push_configured = apns_configured || fcm_configured;
    let providers_delivering = apns_delivering || fcm_delivering;

    let is_ready = relays_connected && relays_subscribed && push_configured && providers_delivering;

    let response = ReadyResponse {
        status: if is_ready { "ready" } else { "not_ready" }.to_string(),
        relays_connected,
        relays_subscribed,
        apns_configured,
        fcm_configured,
        apns_delivering,
        fcm_delivering,
    };

    if is_ready {
        (StatusCode::OK, Json(response))
    } else {
        (StatusCode::SERVICE_UNAVAILABLE, Json(response))
    }
}

/// Render all gauges and Prometheus families into the wire text format.
fn render_metrics(server: &HealthServer, metrics: &Metrics) -> ScrapeOutcome {
    server.relay_client.publish_gauges();
    server.push_dispatcher.publish_gauges();
    let metric_families = metrics.gather();
    let encoder = TextEncoder::new();
    let mut buffer = Vec::new();

    if let Err(e) = encoder.encode(&metric_families, &mut buffer) {
        error!(error = %e, "Failed to encode metrics");
        return None;
    }

    Some(Bytes::from(buffer))
}

/// Prometheus metrics handler.
///
/// Fails fast with `503 Service Unavailable` when all metrics concurrency
/// permits are busy, and sends `Connection: close` on every response so
/// completed or shed scrapes release shared TCP connection permits immediately
/// instead of occupying them through the keep-alive idle window.
async fn metrics_handler(
    State(server): State<Arc<HealthServer>>,
    metrics: Metrics,
    permits: Arc<Semaphore>,
) -> impl IntoResponse {
    let Ok(_permit) = permits.try_acquire_owned() else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            [("content-type", "text/plain"), ("connection", "close")],
            Bytes::from_static(b"Too many concurrent metrics scrapes"),
        );
    };

    let render_server = Arc::clone(&server);
    let rendered = server
        .metrics_scrape
        .coalesce(move || render_metrics(&render_server, &metrics))
        .await;

    match rendered {
        Some(body) => (
            StatusCode::OK,
            [
                ("content-type", "text/plain; version=0.0.4"),
                ("connection", "close"),
            ],
            body,
        ),
        None => (
            StatusCode::INTERNAL_SERVER_ERROR,
            [("content-type", "text/plain"), ("connection", "close")],
            Bytes::from_static(b"Failed to encode metrics"),
        ),
    }
}

/// Probe a Transponder health endpoint and return a non-zero exit on failure.
pub async fn run_healthcheck(url: &str) -> anyhow::Result<()> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .context("Failed to create healthcheck client")?;

    let response = client
        .get(url)
        .send()
        .await
        .with_context(|| format!("Failed to reach health endpoint at {url}"))?;

    if response.status().is_success() {
        return Ok(());
    }

    anyhow::bail!("Healthcheck failed with status {}", response.status())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{mock_apns, mock_fcm, test_relay_config};
    use nostr_sdk::local_relay::MockRelay;
    use nostr_sdk::prelude::*;
    use serde_json::{Value, json};

    /// A server for any free port, without relays, providers or metrics.
    async fn test_server() -> HealthServer {
        HealthServer::new(
            HealthConfig {
                enabled: true,
                bind_address: "127.0.0.1:0".to_string(),
            },
            relay_client_for(vec![]).await,
            Arc::new(PushDispatcher::new(None, None)),
            None,
        )
    }

    /// Start the server with custom limits, and return its URL and task handle.
    async fn start_with_limits(
        server: HealthServer,
        limits: ServerLimits,
    ) -> (String, tokio::task::JoinHandle<anyhow::Result<Infallible>>) {
        let listener = server.bind().await.unwrap().unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let handle = tokio::spawn(server.serve_with_limits(listener, limits));
        (url, handle)
    }

    /// Start the server, and return its URL.
    async fn start(server: HealthServer) -> String {
        let listener = server.bind().await.unwrap().unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(server.serve(listener));
        url
    }

    async fn relay_client_for(relays: Vec<String>) -> Arc<RelayClient> {
        let config = test_relay_config(relays);
        let relay_client = RelayClient::new(Keys::generate(), config, Metrics::new());
        let (relay_client, _events) = relay_client.await.unwrap();
        Arc::new(relay_client)
    }

    /// A client that is connected to `relay`, but not subscribed.
    async fn connect_to(relay: &MockRelay) -> Arc<RelayClient> {
        let relay_client = relay_client_for(vec![relay.url().await.to_string()]).await;
        relay_client.connect().await.unwrap();
        relay_client
    }

    /// Subscribe, and wait until the relay confirms it.
    async fn mark_relay_live(relay_client: &RelayClient) {
        let confirmed = async {
            while !relay_client.is_receiving() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        };
        tokio::select! {
            never = relay_client.stay_subscribed() => match never {},
            confirmed = tokio::time::timeout(Duration::from_secs(5), confirmed) => {
                confirmed.expect("the relay must confirm the subscription");
            }
        }
    }

    async fn get(url: &str) -> (StatusCode, Value) {
        let response = reqwest::get(url).await.unwrap();
        (response.status(), response.json().await.unwrap())
    }

    #[tokio::test]
    async fn a_server_without_relays_and_providers_is_healthy_but_not_ready() {
        let url = start(test_server().await).await;

        let (status, body) = get(&format!("{url}/health")).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, json!({ "status": "ok" }));

        let (status, body) = get(&format!("{url}/ready")).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        let not_ready = json!({
            "status": "not_ready",
            "relays_connected": false,
            "relays_subscribed": false,
            "apns_configured": false,
            "fcm_configured": false,
            "apns_delivering": false,
            "fcm_delivering": false,
        });
        assert_eq!(body, not_ready);
    }

    #[tokio::test]
    async fn ready_needs_a_live_gift_wrap_subscription() {
        // A connected socket is not enough: a relay that CLOSEd our REQ, or
        // never sent its EOSE, delivers no triggers while staying connected.
        let relay = MockRelay::run().await.unwrap();
        let relay_client = connect_to(&relay).await;
        let mut server = test_server().await;
        server.relay_client = relay_client.clone();
        server.push_dispatcher = Arc::new(PushDispatcher::new(Some(mock_apns()), None));
        let url = start(server).await + "/ready";

        let (status, body) = get(&url).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(body["relays_connected"], true);
        assert_eq!(body["relays_subscribed"], false);

        mark_relay_live(&relay_client).await;
        let (status, body) = get(&url).await;
        assert_eq!(status, StatusCode::OK);
        let ready = json!({
            "status": "ready",
            "relays_connected": true,
            "relays_subscribed": true,
            "apns_configured": true,
            "fcm_configured": false,
            "apns_delivering": true,
            "fcm_delivering": false,
        });
        assert_eq!(body, ready);
    }

    #[tokio::test]
    async fn ready_needs_a_provider_that_delivers() {
        let relay = MockRelay::run().await.unwrap();
        let relay_client = connect_to(&relay).await;
        mark_relay_live(&relay_client).await;
        let mut server = test_server().await;
        server.relay_client = relay_client.clone();
        let url = start(server).await + "/ready";
        let (status, _) = get(&url).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);

        let providers = PushDispatcher::new(Some(mock_apns()), Some(mock_fcm()));
        let providers = Arc::new(providers);
        let mut server = test_server().await;
        server.relay_client = relay_client;
        server.push_dispatcher = providers.clone();
        let url = start(server).await + "/ready";

        // For example, Apple rejects every push because the key was revoked.
        // Android devices still get theirs.
        providers.fail_provider_for_test(Platform::Apns);
        let (status, body) = get(&url).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["apns_delivering"], false);
        assert_eq!(body["fcm_delivering"], true);

        providers.fail_provider_for_test(Platform::Fcm);
        let (status, _) = get(&url).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    }

    #[tokio::test]
    async fn metrics_do_not_need_the_health_endpoints() {
        let mut server = test_server().await;
        server.config.enabled = false;
        server.metrics = Some(Metrics::new());
        let url = start(server).await;

        let response = reqwest::get(format!("{url}/metrics")).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = response.text().await.unwrap();
        assert!(body.contains("transponder_server_info"), "{body}");

        for path in ["health", "ready"] {
            let response = reqwest::get(format!("{url}/{path}")).await.unwrap();
            assert_eq!(response.status(), StatusCode::NOT_FOUND);
        }
    }

    #[tokio::test]
    async fn metrics_show_the_queues_as_they_are_at_the_request() {
        let metrics = Metrics::new();
        let dispatcher = Arc::new(PushDispatcher::with_metrics(
            Some(mock_apns()),
            Some(mock_fcm()),
            metrics.clone(),
        ));
        let _full = dispatcher.fill_queue_for_test(Platform::Fcm);
        let mut server = test_server().await;
        server.metrics = Some(metrics);
        server.push_dispatcher = dispatcher.clone();
        let url = start(server).await + "/metrics";

        let response = reqwest::get(url).await.unwrap();
        let body = response.text().await.unwrap();
        // Nothing but the request itself updates these.
        for size in [
            "transponder_push_queue_size{platform=\"apns\"} 0",
            "transponder_push_queue_size{platform=\"fcm\"} 10000",
        ] {
            assert!(body.contains(size), "{size} is not in:\n{body}");
        }
    }

    #[tokio::test]
    async fn disabled_metrics_are_not_served() {
        let url = start(test_server().await).await + "/metrics";

        let response = reqwest::get(url).await.unwrap();

        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn bind_returns_none_without_attempting_when_nothing_is_served() {
        // An unbindable address proves no bind is attempted when both the
        // health endpoints and metrics are disabled: bind() would fail if it
        // tried to create a listener.
        let mut server = test_server().await;
        server.config.enabled = false;
        server.config.bind_address = "999.999.999.999:9999".to_string();

        let listener = server.bind().await.unwrap();

        assert!(listener.is_none());
    }

    #[tokio::test]
    async fn a_request_with_a_large_body_is_rejected() {
        let url = start(test_server().await).await + "/health";
        let body = vec![0u8; MAX_REQUEST_BODY_BYTES + 1];

        let request = reqwest::Client::new().get(url).body(body);
        let response = request.send().await.unwrap();

        assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
    }

    #[tokio::test]
    async fn healthcheck_command_fails_unless_the_answer_is_a_success() {
        let url = start(test_server().await).await;

        run_healthcheck(&format!("{url}/health")).await.unwrap();
        let error = run_healthcheck(&format!("{url}/ready")).await.unwrap_err();

        assert!(error.to_string().contains("503"), "{error}");
    }

    #[tokio::test]
    async fn healthcheck_command_reports_unreachable_endpoint() {
        let result = run_healthcheck("http://127.0.0.1:1/health").await;

        let error = result.expect_err("healthcheck should fail for unreachable endpoints");
        assert!(
            error
                .to_string()
                .contains("Failed to reach health endpoint at http://127.0.0.1:1/health")
        );
    }

    #[tokio::test]
    async fn healthcheck_command_rejects_redirects_instead_of_following_them() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let target_hits = Arc::new(AtomicUsize::new(0));
        let hits = Arc::clone(&target_hits);
        let app = Router::new()
            .route(
                "/ok",
                axum::routing::get(move || {
                    let hits = Arc::clone(&hits);
                    async move {
                        hits.fetch_add(1, Ordering::SeqCst);
                        StatusCode::OK
                    }
                }),
            )
            .route(
                "/redirect-302",
                axum::routing::get(|| async { (StatusCode::FOUND, [("location", "/ok")]) }),
            )
            .route(
                "/redirect-307",
                axum::routing::get(|| async {
                    (StatusCode::TEMPORARY_REDIRECT, [("location", "/ok")])
                }),
            );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        for (path, expected_code) in [("/redirect-302", "302"), ("/redirect-307", "307")] {
            let error = run_healthcheck(&format!("http://{addr}{path}"))
                .await
                .expect_err("healthcheck must not follow redirects");
            assert!(
                error.to_string().contains(expected_code),
                "expected {expected_code} in error, got: {error}"
            );
        }

        assert_eq!(
            target_hits.load(Ordering::SeqCst),
            0,
            "redirect target must never be requested"
        );
        // Confirm the target itself returns 200 OK so redirects would have
        // succeeded if reqwest had followed them.
        run_healthcheck(&format!("http://{addr}/ok")).await.unwrap();
        assert_eq!(target_hits.load(Ordering::SeqCst), 1);
        server.abort();
    }

    /// Read a complete HTTP/1.1 response (headers + declared `Content-Length` body)
    /// from a raw TCP socket so fragmented responses cannot poison keep-alive tests.
    async fn read_http_response(stream: &mut TcpStream) -> String {
        use tokio::io::AsyncReadExt;

        let mut buf = Vec::new();
        let mut tmp = [0u8; 512];
        let header_end = loop {
            let n = stream.read(&mut tmp).await.unwrap();
            assert!(n > 0, "unexpected EOF while reading HTTP response headers");
            buf.extend_from_slice(&tmp[..n]);
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos + 4;
            }
        };

        let headers = std::str::from_utf8(&buf[..header_end]).unwrap();
        let content_length = headers
            .lines()
            .find_map(|line| {
                let (name, value) = line.split_once(':')?;
                name.eq_ignore_ascii_case("content-length")
                    .then(|| value.trim().parse::<usize>().unwrap())
            })
            .unwrap_or(0);

        while buf.len() < header_end + content_length {
            let n = stream.read(&mut tmp).await.unwrap();
            assert!(n > 0, "unexpected EOF while reading HTTP response body");
            buf.extend_from_slice(&tmp[..n]);
        }

        String::from_utf8(buf).unwrap()
    }

    #[tokio::test]
    async fn health_and_ready_concurrency_cap_is_isolated_from_metrics() {
        let mut server = test_server().await;
        server.metrics = Some(Metrics::new());
        let health_permits = Arc::new(Semaphore::new(2));
        let metrics_permits = Arc::new(Semaphore::new(2));
        let limits = ServerLimits {
            health_permits: Arc::clone(&health_permits),
            metrics_permits: Arc::clone(&metrics_permits),
            request_timeout: Duration::from_millis(120),
            ..ServerLimits::default()
        };
        let (url, handle) = start_with_limits(server, limits).await;
        let client = reqwest::Client::new();

        // Exhausting /metrics permits must not starve /health or /ready, while
        // excess /metrics scrapes shed immediately with 503 + Connection: close.
        let held_metrics = metrics_permits.acquire_many(2).await.unwrap();
        let health = client.get(format!("{url}/health")).send().await.unwrap();
        assert_eq!(health.status(), StatusCode::OK);
        let ready = client.get(format!("{url}/ready")).send().await.unwrap();
        assert_eq!(ready.status(), StatusCode::SERVICE_UNAVAILABLE);
        let metrics_shed = client.get(format!("{url}/metrics")).send().await.unwrap();
        assert_eq!(metrics_shed.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            metrics_shed
                .headers()
                .get("connection")
                .and_then(|v| v.to_str().ok()),
            Some("close")
        );
        drop(held_metrics);

        // Exhausting /health+/ready permits must not starve /metrics, while
        // both /health and /ready time out with 408.
        let held_health = health_permits.acquire_many(2).await.unwrap();
        let metrics = client.get(format!("{url}/metrics")).send().await.unwrap();
        assert_eq!(metrics.status(), StatusCode::OK);
        let health_timeout = client.get(format!("{url}/health")).send().await.unwrap();
        assert_eq!(health_timeout.status(), StatusCode::REQUEST_TIMEOUT);
        let ready_timeout = client.get(format!("{url}/ready")).send().await.unwrap();
        assert_eq!(ready_timeout.status(), StatusCode::REQUEST_TIMEOUT);
        drop(held_health);

        // Releasing health permits restores both /health and /ready immediately.
        let health = client.get(format!("{url}/health")).send().await.unwrap();
        assert_eq!(health.status(), StatusCode::OK);
        handle.abort();
    }

    #[tokio::test]
    async fn metrics_burst_and_coalescing_preserve_connection_headroom_for_probes() {
        let mut server = test_server().await;
        server.metrics = Some(Metrics::new());
        let scrape_slot = Arc::clone(&server.metrics_scrape.in_flight);
        let metrics_permits = Arc::new(Semaphore::new(2));
        let limits = ServerLimits {
            max_connections: 6,
            metrics_permits: Arc::clone(&metrics_permits),
            connection_timeouts: ConnectionTimeouts {
                header_read: Duration::from_secs(5),
                idle: Duration::from_secs(5),
                write: Duration::from_secs(5),
            },
            ..ServerLimits::default()
        };
        let (url, handle) = start_with_limits(server, limits).await;

        // 1. More metrics clients than max_connections scrape and keep their
        // clients alive; Connection: close must release every TCP permit
        // immediately so a fresh /health probe succeeds well before the 5 s
        // keep-alive idle window.
        let mut clients = Vec::new();
        for _ in 0..12 {
            let client = reqwest::Client::new();
            let resp = client.get(format!("{url}/metrics")).send().await.unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
            assert_eq!(
                resp.headers()
                    .get("connection")
                    .and_then(|v| v.to_str().ok()),
                Some("close")
            );
            let _ = resp.text().await.unwrap();
            clients.push(client);
        }
        let probe = tokio::time::timeout(
            Duration::from_millis(500),
            reqwest::Client::new().get(format!("{url}/health")).send(),
        )
        .await
        .expect("health probe must not be blocked by completed metrics clients")
        .unwrap();
        assert_eq!(probe.status(), StatusCode::OK);
        drop(clients);

        // 2. While metrics_permits are full on a parked in-flight scrape,
        // excess /metrics scrapes shed immediately with 503 + Connection: close,
        // /health and /ready succeed immediately on fresh connections, and both
        // waiting /metrics requests receive the coalesced snapshot.
        let (tx, rx) = watch::channel(None);
        *scrape_slot.lock().unwrap() = Some(rx);

        let mut parked = Vec::new();
        for _ in 0..2 {
            let url = url.clone();
            parked.push(tokio::spawn(async move {
                let resp = reqwest::Client::new()
                    .get(format!("{url}/metrics"))
                    .send()
                    .await
                    .unwrap();
                let status = resp.status();
                let connection = resp
                    .headers()
                    .get("connection")
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_owned);
                let body = resp.text().await.unwrap();
                (status, connection, body)
            }));
        }
        tokio::time::timeout(Duration::from_secs(2), async {
            while metrics_permits.available_permits() != 0 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("both parked metrics scrapes should acquire permits");

        let mut excess = Vec::new();
        for _ in 0..8 {
            let url = url.clone();
            excess.push(tokio::spawn(async move {
                let resp = reqwest::Client::new()
                    .get(format!("{url}/metrics"))
                    .send()
                    .await
                    .unwrap();
                (
                    resp.status(),
                    resp.headers()
                        .get("connection")
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_owned),
                )
            }));
        }
        for task in excess {
            let (status, connection) = tokio::time::timeout(Duration::from_secs(2), task)
                .await
                .expect("excess metrics scrapes must shed immediately")
                .unwrap();
            assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
            assert_eq!(connection.as_deref(), Some("close"));
        }

        // Fresh health and readiness probes must still succeed immediately.
        let probe = tokio::time::timeout(
            Duration::from_millis(500),
            reqwest::Client::new().get(format!("{url}/health")).send(),
        )
        .await
        .expect("health probe must succeed during a metrics burst")
        .unwrap();
        assert_eq!(probe.status(), StatusCode::OK);

        // Publish a sentinel snapshot to prove /metrics HTTP requests coalesce
        // onto server.metrics_scrape.
        *scrape_slot.lock().unwrap() = None;
        tx.send(Some(Some(Bytes::from_static(b"# coalesced-sentinel\n"))))
            .unwrap();
        for task in parked {
            let (status, connection, body) = task.await.unwrap();
            assert_eq!(status, StatusCode::OK);
            assert_eq!(connection.as_deref(), Some("close"));
            assert_eq!(body, "# coalesced-sentinel\n");
        }

        // 3. A failed render surfaces as 500 with Connection: close.
        let (tx, rx) = watch::channel(None);
        *scrape_slot.lock().unwrap() = Some(rx);
        let failed_scrape = tokio::spawn({
            let url = url.clone();
            async move {
                reqwest::Client::new()
                    .get(format!("{url}/metrics"))
                    .send()
                    .await
                    .unwrap()
            }
        });
        tokio::time::timeout(Duration::from_secs(2), async {
            while metrics_permits.available_permits() != 1 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
        *scrape_slot.lock().unwrap() = None;
        tx.send(Some(None)).unwrap();
        let failed = failed_scrape.await.unwrap();
        assert_eq!(failed.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(
            failed
                .headers()
                .get("connection")
                .and_then(|v| v.to_str().ok()),
            Some("close")
        );

        handle.abort();
    }

    #[tokio::test]
    async fn connection_cap_backpressures_excess_connections_until_a_slot_frees() {
        use tokio::io::AsyncWriteExt;

        let server = test_server().await;
        let limits = ServerLimits {
            max_connections: 2,
            ..ServerLimits::default()
        };
        let listener = server.bind().await.unwrap().unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(server.serve_with_limits(listener, limits));

        // Establish two keep-alive connections and verify both were accepted
        // (receiving 200 OK proves both hold connection permits).
        let req = b"GET /health HTTP/1.1\r\nHost: localhost\r\n\r\n";
        let mut active = Vec::new();
        for _ in 0..2 {
            let mut stream = TcpStream::connect(addr).await.unwrap();
            stream.write_all(req).await.unwrap();
            let text = read_http_response(&mut stream).await;
            assert!(text.starts_with("HTTP/1.1 200 OK"), "{text}");
            active.push(stream);
        }

        // A third connection must backpressure while both permits are occupied.
        let mut third = tokio::spawn(async move {
            reqwest::Client::new()
                .get(format!("http://{addr}/health"))
                .send()
                .await
                .unwrap()
                .status()
        });
        assert!(
            tokio::time::timeout(Duration::from_millis(80), &mut third)
                .await
                .is_err(),
            "third connection must wait while max_connections=2 are open"
        );

        // Closing one active connection releases its permit so the third runs.
        drop(active.pop());
        let status = tokio::time::timeout(Duration::from_secs(2), third)
            .await
            .expect("queued connection must succeed once a permit is released")
            .unwrap();
        assert_eq!(status, StatusCode::OK);

        drop(active);
        handle.abort();
    }

    #[tokio::test]
    async fn idle_and_partial_header_connections_time_out_and_release_permits() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let server = test_server().await;
        let limits = ServerLimits {
            max_connections: 1,
            connection_timeouts: ConnectionTimeouts {
                header_read: Duration::from_millis(120),
                idle: Duration::from_millis(120),
                write: Duration::from_millis(200),
            },
            ..ServerLimits::default()
        };
        let listener = server.bind().await.unwrap().unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(server.serve_with_limits(listener, limits));

        // 1. A completely silent socket times out and releases the single permit.
        let mut silent = TcpStream::connect(addr).await.unwrap();
        let mut buf = [0u8; 32];
        let n = tokio::time::timeout(Duration::from_secs(2), silent.read(&mut buf))
            .await
            .expect("silent connection must time out")
            .unwrap();
        assert_eq!(n, 0, "silent connection must close cleanly");
        drop(silent);

        // 2. A partial-header socket also times out and releases the permit.
        let mut partial = TcpStream::connect(addr).await.unwrap();
        partial
            .write_all(b"GET /health HTTP/1.1\r\nHost: localhost\r\n")
            .await
            .unwrap();
        let n = tokio::time::timeout(Duration::from_secs(2), partial.read(&mut buf))
            .await
            .expect("partial-header connection must time out")
            .unwrap();
        assert_eq!(n, 0, "partial-header connection must close cleanly");
        drop(partial);

        // Because max_connections=1, a fresh HTTP probe succeeds only if both
        // timed-out sockets released their connection permit.
        let resp = tokio::time::timeout(
            Duration::from_secs(2),
            reqwest::get(format!("http://{addr}/health")),
        )
        .await
        .expect("permit must be available after idle/partial timeouts")
        .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        handle.abort();
    }

    #[tokio::test]
    async fn slow_drip_headers_cannot_extend_header_read_deadline() {
        use tokio::io::AsyncWriteExt;

        let server = test_server().await;
        let limits = ServerLimits {
            max_connections: 1,
            connection_timeouts: ConnectionTimeouts {
                header_read: Duration::from_millis(120),
                idle: Duration::from_millis(120),
                write: Duration::from_millis(200),
            },
            ..ServerLimits::default()
        };
        let listener = server.bind().await.unwrap().unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(server.serve_with_limits(listener, limits));

        let mut stream = TcpStream::connect(addr).await.unwrap();
        // Drip one byte at a time slower than the overall header deadline until
        // the server closes the connection.
        let header = b"GET /health HTTP/1.1\r\nHost: localhost\r\nX-Pad: ";
        let mut closed = false;
        for &byte in header {
            if stream.write_all(&[byte]).await.is_err() {
                closed = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(closed, "slow-drip connection must be closed");
        drop(stream);

        // max_connections=1 proves the timed-out slow-drip socket released its permit.
        let resp = tokio::time::timeout(
            Duration::from_secs(2),
            reqwest::get(format!("http://{addr}/health")),
        )
        .await
        .expect("permit must be released after slow-drip timeout")
        .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        handle.abort();
    }

    #[tokio::test]
    async fn idle_keep_alive_connection_reuses_socket_then_closes_after_idle_timeout() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let server = test_server().await;
        // Shorter header_read (100 ms) than idle (400 ms) distinguishes both
        // phase transitions:
        // - Reading -> Idle lets a reused socket stay open past header_read.
        // - Idle -> Reading closes a partial follow-up request at header_read
        //   instead of waiting for the longer idle window.
        let limits = ServerLimits {
            max_connections: 1,
            connection_timeouts: ConnectionTimeouts {
                header_read: Duration::from_millis(100),
                idle: Duration::from_millis(400),
                write: Duration::from_millis(200),
            },
            ..ServerLimits::default()
        };
        let listener = server.bind().await.unwrap().unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(server.serve_with_limits(listener, limits));

        let mut stream = TcpStream::connect(addr).await.unwrap();
        let req = b"GET /health HTTP/1.1\r\nHost: localhost\r\n\r\n";

        stream.write_all(req).await.unwrap();
        let text = read_http_response(&mut stream).await;
        assert!(text.starts_with("HTTP/1.1 200 OK"), "{text}");

        // Wait past header_read (100 ms) while still inside idle (400 ms), then
        // send a second request on the same socket. This fails if poll_flush
        // did not transition from Reading to Idle.
        tokio::time::sleep(Duration::from_millis(160)).await;
        stream.write_all(req).await.unwrap();
        let text = read_http_response(&mut stream).await;
        assert!(text.starts_with("HTTP/1.1 200 OK"), "{text}");

        // Starting a partial third request on the reused socket must switch
        // back to Reading and time out at header_read (100 ms), well before
        // idle (400 ms).
        stream
            .write_all(b"GET /health HTTP/1.1\r\nHost: localhost\r\n")
            .await
            .unwrap();
        let mut eof_buf = [0u8; 16];
        let n = tokio::time::timeout(Duration::from_millis(280), stream.read(&mut eof_buf))
            .await
            .expect("partial follow-up request must close at header_read, not idle")
            .unwrap();
        assert_eq!(n, 0, "expected EOF on timed-out partial follow-up request");
        drop(stream);

        // A second keep-alive connection that stays completely idle after a
        // response closes at the idle timeout and releases its permit.
        let mut idle_stream = TcpStream::connect(addr).await.unwrap();
        idle_stream.write_all(req).await.unwrap();
        let text = read_http_response(&mut idle_stream).await;
        assert!(text.starts_with("HTTP/1.1 200 OK"), "{text}");

        let n = tokio::time::timeout(Duration::from_secs(2), idle_stream.read(&mut eof_buf))
            .await
            .expect("idle keep-alive connection must time out")
            .unwrap();
        assert_eq!(n, 0, "expected EOF on idle keep-alive socket");
        drop(idle_stream);

        // max_connections=1 proves the idle keep-alive socket released its permit.
        let resp = tokio::time::timeout(
            Duration::from_secs(2),
            reqwest::get(format!("http://{addr}/health")),
        )
        .await
        .expect("permit must be released after keep-alive idle timeout")
        .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        handle.abort();
    }

    #[tokio::test]
    async fn stalled_writer_times_out_and_releases_connection_permit() {
        use tokio::io::AsyncWriteExt;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let permits = Arc::new(Semaphore::new(1));
        let timeouts = ConnectionTimeouts {
            header_read: Duration::from_secs(5),
            idle: Duration::from_secs(5),
            write: Duration::from_millis(80),
        };
        let mut bounded_listener = BoundedListener::new(listener, Arc::clone(&permits), timeouts);
        assert_eq!(bounded_listener.local_addr().unwrap(), addr);

        // Peer connects and intentionally never reads so the socket send buffer fills.
        let _peer = TcpStream::connect(addr).await.unwrap();
        let (mut stream, _) = bounded_listener.accept().await;
        assert_eq!(permits.available_permits(), 0);
        let _ = stream.is_write_vectored();

        let chunk = vec![b'x'; 64 * 1024];
        let write_result = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                stream.write_all(&chunk).await?;
            }
            #[allow(unreachable_code)]
            io::Result::Ok(())
        })
        .await
        .expect("write timeout should trigger before outer deadline");

        let err = write_result.expect_err("stalled writes must fail with TimedOut");
        assert_eq!(err.kind(), io::ErrorKind::TimedOut, "{err}");

        drop(stream);
        assert_eq!(permits.available_permits(), 1);
    }

    #[tokio::test]
    async fn metrics_reflect_updated_gauges_across_sequential_scrapes() {
        let metrics = Metrics::new();
        let dispatcher = Arc::new(PushDispatcher::with_metrics(
            Some(mock_apns()),
            Some(mock_fcm()),
            metrics.clone(),
        ));
        let mut server = test_server().await;
        server.metrics = Some(metrics);
        server.push_dispatcher = dispatcher.clone();
        let url = start(server).await + "/metrics";
        let client = reqwest::Client::new();

        let body1 = client.get(&url).send().await.unwrap().text().await.unwrap();
        assert!(
            body1.contains("transponder_push_queue_size{platform=\"fcm\"} 0"),
            "{body1}"
        );

        let full = dispatcher.fill_queue_for_test(Platform::Fcm);
        let body2 = client.get(&url).send().await.unwrap().text().await.unwrap();
        assert!(
            body2.contains("transponder_push_queue_size{platform=\"fcm\"} 10000"),
            "{body2}"
        );

        drop(full);
        let body3 = client.get(&url).send().await.unwrap().text().await.unwrap();
        assert!(
            body3.contains("transponder_push_queue_size{platform=\"fcm\"} 0"),
            "{body3}"
        );
    }

    #[tokio::test]
    async fn concurrent_metrics_scrapes_coalesce_and_stay_safe_on_cancel_and_panic() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::sync::oneshot;
        use tokio_test::assert_pending;

        let scrape = Arc::new(MetricsScrape::default());
        let renders = Arc::new(AtomicUsize::new(0));

        // 1. Concurrent scrapes coalesce into a single render execution.
        let (entered_tx, entered_rx) = oneshot::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let scrape_leader = Arc::clone(&scrape);
        let renders_leader = Arc::clone(&renders);
        let leader = tokio::spawn(async move {
            scrape_leader
                .coalesce(move || {
                    renders_leader.fetch_add(1, Ordering::SeqCst);
                    let _ = entered_tx.send(());
                    let _ = release_rx.recv();
                    Some(Bytes::from_static(b"snapshot-1"))
                })
                .await
        });
        entered_rx.await.unwrap();

        let mut followers = Vec::new();
        for _ in 0..7 {
            let scrape_f = Arc::clone(&scrape);
            let mut follower = tokio_test::task::spawn(async move {
                scrape_f
                    .coalesce(|| unreachable!("coalesced follower must not render"))
                    .await
            });
            // Drive each follower through the in-flight lookup and into wait_for.
            assert_pending!(follower.poll());
            followers.push(follower);
        }
        release_tx.send(()).unwrap();

        assert_eq!(
            leader.await.unwrap(),
            Some(Bytes::from_static(b"snapshot-1"))
        );
        for follower in followers {
            assert_eq!(follower.await, Some(Bytes::from_static(b"snapshot-1")));
        }
        assert_eq!(renders.load(Ordering::SeqCst), 1);

        // 2. A sequential scrape after completion runs fresh.
        let fresh = scrape
            .coalesce({
                let renders = Arc::clone(&renders);
                move || {
                    renders.fetch_add(1, Ordering::SeqCst);
                    Some(Bytes::from_static(b"snapshot-2"))
                }
            })
            .await;
        assert_eq!(fresh, Some(Bytes::from_static(b"snapshot-2")));
        assert_eq!(renders.load(Ordering::SeqCst), 2);

        // 3. Dropping the leader future does not abort coalesced followers.
        let (entered_tx, entered_rx) = oneshot::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let leader_handle = tokio::spawn({
            let scrape = Arc::clone(&scrape);
            async move {
                scrape
                    .coalesce(move || {
                        let _ = entered_tx.send(());
                        let _ = release_rx.recv();
                        Some(Bytes::from_static(b"survived-leader-cancel"))
                    })
                    .await
            }
        });
        entered_rx.await.unwrap();
        let mut follower = tokio_test::task::spawn({
            let scrape = Arc::clone(&scrape);
            async move {
                scrape
                    .coalesce(|| unreachable!("coalesced follower must not render"))
                    .await
            }
        });
        assert_pending!(follower.poll());
        leader_handle.abort();
        let _ = leader_handle.await;
        release_tx.send(()).unwrap();
        assert_eq!(
            follower.await,
            Some(Bytes::from_static(b"survived-leader-cancel"))
        );

        // 4. A panic in the render closure clears the slot and returns None.
        let failed = scrape
            .coalesce(|| -> ScrapeOutcome { panic!("simulated scrape panic") })
            .await;
        assert_eq!(failed, None);
        let recovered = scrape
            .coalesce(|| Some(Bytes::from_static(b"recovered")))
            .await;
        assert_eq!(recovered, Some(Bytes::from_static(b"recovered")));
    }

    #[tokio::test]
    async fn concurrent_http_metrics_scrapes_all_succeed() {
        let mut server = test_server().await;
        server.metrics = Some(Metrics::new());
        let url = start(server).await + "/metrics";
        let client = reqwest::Client::new();

        let mut tasks = Vec::new();
        for _ in 0..8 {
            let client = client.clone();
            let url = url.clone();
            tasks.push(tokio::spawn(async move {
                let response = client.get(&url).send().await.unwrap();
                assert_eq!(response.status(), StatusCode::OK);
                let body = response.text().await.unwrap();
                assert!(body.contains("transponder_server_info"), "{body}");
            }));
        }
        for task in tasks {
            task.await.unwrap();
        }
    }

    #[tokio::test]
    async fn dropping_serve_future_stops_accepting_connections() {
        let server = test_server().await;
        let listener = server.bind().await.unwrap().unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(server.serve(listener));

        let resp = reqwest::get(format!("http://{addr}/health")).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        handle.abort();
        let _ = handle.await;

        let err = reqwest::Client::new()
            .get(format!("http://{addr}/health"))
            .send()
            .await
            .expect_err("dropped serve future must stop accepting connections");
        assert!(err.is_connect(), "expected connect error, got {err}");
    }
}
