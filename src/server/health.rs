//! Health check HTTP server.
//!
//! Provides `/health` (liveness) and `/ready` (readiness) endpoints, plus the
//! Prometheus `/metrics` endpoint.
//!
//! `/metrics` availability is governed by `metrics.enabled`, independent of
//! `health.enabled`: disabling the health endpoints does not silence the
//! metrics endpoint (both share the `health.bind_address` listener). The
//! listener is hardened with a per-request timeout, a request-body cap, and a
//! metrics-route concurrency limit. It must stay loopback-bound or behind an
//! access-controlled proxy that enforces connection and header-read timeouts:
//! all routes are unauthenticated, and tower request layers do not cover idle
//! connections that have not completed their headers.

use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use axum::{Json, Router, extract::State, http::StatusCode, response::IntoResponse, routing::get};
use prometheus::{Encoder, TextEncoder};
use serde::Serialize;
use tokio::net::TcpListener;
use tokio::sync::watch;
use tower::limit::GlobalConcurrencyLimitLayer;
use tower_http::limit::RequestBodyLimitLayer;
use tower_http::timeout::TimeoutLayer;
use tracing::{error, info, warn};

use crate::config::HealthConfig;
use crate::crypto::Platform;
use crate::error::Result;
use crate::metrics::Metrics;
use crate::nostr::client::RelayClient;
use crate::push::PushDispatcher;

/// Per-request timeout for the health/metrics listener.
///
/// Bounds slow-request (slowloris-style) holds on the unauthenticated port; a
/// few seconds is generous for handlers that do only cached reads and a
/// registry gather/encode.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);

/// Maximum accepted request-body size.
///
/// None of the health/metrics endpoints take a request body, so anything
/// beyond a trivial allowance is rejected with `413 Payload Too Large`.
const MAX_REQUEST_BODY_BYTES: usize = 1024;

/// Maximum concurrently processed metrics requests.
///
/// Scrapes are isolated from health probes so registry-rendering load cannot
/// starve liveness/readiness and cause self-inflicted restarts.
const MAX_CONCURRENT_REQUESTS: usize = 32;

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

/// Shared state for health check handlers.
struct HealthState {
    relay_client: Arc<RelayClient>,
    push_dispatcher: Arc<PushDispatcher>,
    metrics: Metrics,
}

/// Health check HTTP server.
pub struct HealthServer {
    config: HealthConfig,
    relay_client: Arc<RelayClient>,
    push_dispatcher: Arc<PushDispatcher>,
    metrics: Metrics,
}

impl HealthServer {
    /// Create a new health server.
    pub fn new(
        config: HealthConfig,
        relay_client: Arc<RelayClient>,
        push_dispatcher: Arc<PushDispatcher>,
        metrics: Metrics,
    ) -> Self {
        Self {
            config,
            relay_client,
            push_dispatcher,
            metrics,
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
    /// A listener is bound when the health endpoints are enabled OR a metrics
    /// collector exists: `/metrics` availability follows `metrics.enabled`,
    /// independent of `health.enabled`, so disabling the health endpoints
    /// cannot silently strand a running collector without a scrape endpoint.
    /// Only when both are disabled is nothing bound.
    pub async fn bind(&self) -> std::io::Result<Option<TcpListener>> {
        let serve_health = self.config.enabled;
        let serve_metrics = self.metrics.is_enabled();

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

    /// Serve on a previously bound listener until shutdown is signaled.
    ///
    /// A `None` listener means both the health endpoints and metrics are
    /// disabled; the task then just waits for the shutdown signal so its exit
    /// is always an expected, supervised event.
    ///
    /// Routes are mounted by flag: `/health` + `/ready` when `health.enabled`,
    /// `/metrics` whenever a metrics collector exists (see [`Self::bind`]).
    pub async fn serve(
        &self,
        listener: Option<TcpListener>,
        mut shutdown: watch::Receiver<bool>,
    ) -> Result<()> {
        let Some(listener) = listener else {
            // Nothing to serve: wait for shutdown.
            let _ = shutdown.changed().await;
            return Ok(());
        };

        let state = Arc::new(HealthState {
            relay_client: self.relay_client.clone(),
            push_dispatcher: self.push_dispatcher.clone(),
            metrics: self.metrics.clone(),
        });

        let mut router = Router::new();
        if self.config.enabled {
            router = router
                .route("/health", get(health_handler))
                .route("/ready", get(ready_handler));
        }
        if self.metrics.is_enabled() {
            router = router.route(
                "/metrics",
                get(metrics_handler)
                    .layer(GlobalConcurrencyLimitLayer::new(MAX_CONCURRENT_REQUESTS)),
            );
        }

        // Hardening layers: bound how long any request may run, reject
        // request bodies (these endpoints take none), and cap concurrent
        // in-flight requests on this unauthenticated listener. axum applies
        // the last-added layer outermost, so requests flow
        // timeout -> body limit -> concurrency cap -> route.
        let app = router
            .layer(RequestBodyLimitLayer::new(MAX_REQUEST_BODY_BYTES))
            .layer(TimeoutLayer::with_status_code(
                StatusCode::REQUEST_TIMEOUT,
                REQUEST_TIMEOUT,
            ))
            .with_state(state);

        axum::serve(listener, app)
            .with_graceful_shutdown(async move {
                let _ = shutdown.changed().await;
                info!("Health server shutting down");
            })
            .await?;

        Ok(())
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
/// 1. **Relays connected** — at least one relay connection, read from the
///    cached status snapshot maintained by the background status refresher
///    (and by startup polling). The probe itself is side-effect-free: it
///    performs no relay-pool enumeration, takes no write locks, and rewrites
///    no gauges.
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
async fn ready_handler(State(state): State<Arc<HealthState>>) -> impl IntoResponse {
    let relays_connected = state.relay_client.is_connected().await;
    let relays_subscribed = state.relay_client.is_receiving().await;
    let apns_configured = state.push_dispatcher.is_configured(Platform::Apns);
    let fcm_configured = state.push_dispatcher.is_configured(Platform::Fcm);
    let apns_delivering = state.push_dispatcher.is_delivering(Platform::Apns);
    let fcm_delivering = state.push_dispatcher.is_delivering(Platform::Fcm);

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

/// Prometheus metrics handler.
async fn metrics_handler(State(state): State<Arc<HealthState>>) -> impl IntoResponse {
    if !state.metrics.is_enabled() {
        return (
            StatusCode::NOT_FOUND,
            [("content-type", "text/plain")],
            vec![],
        );
    }

    state.push_dispatcher.publish_gauges();
    let metric_families = state.metrics.gather();
    let encoder = TextEncoder::new();
    let mut buffer = vec![];

    if let Err(e) = encoder.encode(&metric_families, &mut buffer) {
        error!(error = %e, "Failed to encode metrics");
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            [("content-type", "text/plain")],
            b"Failed to encode metrics".to_vec(),
        );
    }

    (
        StatusCode::OK,
        [("content-type", "text/plain; version=0.0.4")],
        buffer,
    )
}

/// Probe a Transponder health endpoint and return a non-zero exit on failure.
pub async fn run_healthcheck(url: &str) -> anyhow::Result<()> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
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
        let relay_client = RelayClient::new(Keys::generate(), test_relay_config(vec![]));
        HealthServer {
            config: HealthConfig {
                enabled: true,
                bind_address: "127.0.0.1:0".to_string(),
            },
            relay_client: Arc::new(relay_client.await.unwrap()),
            push_dispatcher: Arc::new(PushDispatcher::new(None, None)),
            metrics: Metrics::disabled(),
        }
    }

    /// Start the server, and return its URL.
    async fn start(server: HealthServer) -> String {
        let listener = server.bind().await.unwrap().unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let (shutdown, receiver) = watch::channel(false);
        tokio::spawn(async move {
            // The server stops when this is dropped.
            let _shutdown = shutdown;
            server.serve(Some(listener), receiver).await
        });
        url
    }

    /// A client that is connected to `relay`, but not subscribed.
    async fn connect_to(relay: &MockRelay) -> Arc<RelayClient> {
        let config = test_relay_config(vec![relay.url().await.to_string()]);
        let relay_client = RelayClient::new(Keys::generate(), config).await.unwrap();
        relay_client.connect().await.unwrap();
        Arc::new(relay_client)
    }

    /// Subscribe, and wait until the relay's EOSE makes the subscription live
    /// in the cached status `/ready` reads.
    async fn mark_relay_live(relay_client: &RelayClient) {
        relay_client
            .subscribe(Keys::generate().public_key())
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(5), async {
            while !relay_client.is_receiving().await {
                tokio::time::sleep(Duration::from_millis(10)).await;
                relay_client.refresh_status().await;
            }
        })
        .await
        .expect("the relay must answer the live subscription with EOSE");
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
        server.metrics = Metrics::new();
        server.metrics.init_server_info("0.0.0");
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
        let mut server = test_server().await;
        server.metrics = Metrics::new();
        let dispatcher = Arc::new(PushDispatcher::with_metrics(
            Some(mock_apns()),
            Some(mock_fcm()),
            server.metrics.clone(),
        ));
        let _full = dispatcher.fill_queue_for_test(Platform::Fcm);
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
    async fn test_metrics_handler_returns_not_found_without_metrics() {
        let server = test_server().await;
        let state = Arc::new(HealthState {
            relay_client: server.relay_client,
            push_dispatcher: server.push_dispatcher,
            metrics: server.metrics,
        });

        // Defensive guard: the route is only mounted when a collector exists,
        // but the handler still answers 404 rather than panicking if invoked
        // without one.
        let response = metrics_handler(State(state)).await.into_response();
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
    async fn serve_without_listener_waits_for_shutdown() {
        let server = test_server().await;
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let serve = server.serve(None, shutdown_rx);
        tokio::pin!(serve);

        // Still parked while no shutdown has been signaled.
        let pending = tokio::time::timeout(Duration::from_millis(10), &mut serve).await;
        assert!(pending.is_err());

        shutdown_tx.send(true).unwrap();

        let result = tokio::time::timeout(Duration::from_secs(1), &mut serve)
            .await
            .expect("disabled health task must exit on shutdown");
        assert!(result.is_ok());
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
}
