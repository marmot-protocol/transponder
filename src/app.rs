//! Server startup, event loop, and operational wiring.

use std::convert::Infallible;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, anyhow};
use nostr_sdk::prelude::*;
use tokio::sync::{Semaphore, mpsc};
use tokio::task::JoinSet;
use tokio::time::{Instant, sleep, timeout};
use tokio_util::task::{AbortOnDropHandle, TaskTracker};
use tracing::{debug, error, info, warn};

use crate::config::AppConfig;
use crate::keys::{load_push_v2_keyring, load_server_keys};
use crate::metrics::Metrics;
use crate::nostr::client::RelayClient;
use crate::nostr::events::EventProcessor;
use crate::nostr::redact_onion_relay;
use crate::push::PushDispatcher;
use crate::server::HealthServer;
use crate::shutdown::{force_quit_on_next_signal, stop_signal};

/// How often [`clean_up`] does its work.
const CLEANUP_INTERVAL: Duration = Duration::from_secs(60);

/// First retry delay after a kind 10050 publish fails on a relay.
const INBOX_RELAY_PUBLISH_RETRY_DELAY: Duration = Duration::from_secs(30);
/// Upper bound on the kind 10050 publication retry delay.
const INBOX_RELAY_PUBLISH_RETRY_MAX_DELAY: Duration = Duration::from_secs(30 * 60);

/// Target time reserved at the end of graceful shutdown for disconnecting
/// relays and shutting down embedded Tor.
const RELAY_DISCONNECT_RESERVE: Duration = Duration::from_secs(2);

/// Poll interval while waiting for `nostr-sdk` relay tasks to finish
/// disconnecting after [`RelayClient::disconnect`].
const RELAY_DISCONNECT_POLL_INTERVAL: Duration = Duration::from_millis(10);

/// Maximum time the pre-disconnect drain phase may spend out of `total`.
///
/// Reserves up to [`RELAY_DISCONNECT_RESERVE`] (capped at half of `total` for
/// short timeouts) for [`RelayClient::disconnect`]. Unused drain time remains
/// available to disconnect within the shared `total` deadline.
fn shutdown_drain_budget(total: Duration) -> Duration {
    let disconnect_reserve = RELAY_DISCONNECT_RESERVE.min(total / 2);
    total.saturating_sub(disconnect_reserve)
}

/// Request relay/Tor disconnect and wait until every relay connection leaves
/// the connected state.
///
/// `nostr-sdk`'s `Client::disconnect` only signals background relay tasks to
/// terminate and returns immediately before they exit their read loop and run
/// `close_ws`. Waiting until [`RelayClient::is_connected`] clears keeps the
/// Tokio runtime alive long enough for relay tasks to process termination.
async fn disconnect_relays(relay_client: &RelayClient) {
    relay_client.disconnect().await;
    while relay_client.is_connected() {
        sleep(RELAY_DISCONNECT_POLL_INTERVAL).await;
    }
}

/// Process the events in the queue, at most `max_concurrent` at a time.
///
/// While that many are in progress, no event leaves the queue. The queue fills,
/// and relays are read more slowly.
///
/// Each event has a task in `event_tasks`, so a panic ends the processing of only
/// that event, and [`tear_down`] can wait for those in progress. Their
/// notifications are still sent (#84, #173).
async fn handle_events(
    mut events: mpsc::Receiver<Event>,
    processor: Arc<EventProcessor>,
    event_tasks: TaskTracker,
    max_concurrent: usize,
) -> Result<Infallible> {
    let permits = Arc::new(Semaphore::new(max_concurrent));
    loop {
        let permit = Arc::clone(&permits).acquire_owned().await?;
        let event = events.recv().await.context("Relay event queue closed")?;

        let processor = processor.clone();
        event_tasks.spawn(async move {
            let _permit = permit;
            processor.process(&event).await;
        });
    }
}

/// Drop what is no longer needed to recognize duplicates and to limit rates.
async fn clean_up(event_processor: Arc<EventProcessor>) -> Result<Infallible> {
    loop {
        sleep(CLEANUP_INTERVAL).await;
        event_processor.cleanup().await;
    }
}

/// Connect to the relays, and stay subscribed to the triggers for this server.
async fn run_relays(relay_client: Arc<RelayClient>) -> Result<Infallible> {
    relay_client
        .connect()
        .await
        .context("Failed to connect to relays")?;
    info!("Transponder running");

    // Warn once after the startup grace window if all ClearNet or all Tor
    // relays are still down, without delaying kind 10050 publication to relays
    // that are already connected.
    let slow_relays = {
        let relay_client = relay_client.clone();
        async move { relay_client.wait_for_slow_relays().await }
    };
    let _slow_relays = AbortOnDropHandle::new(tokio::spawn(slow_relays));

    // This reads what relays answer. If it panics, that must not stop the server,
    // so it has a task of its own.
    let publication =
        publish_inbox_relays_with_retry(relay_client.clone(), INBOX_RELAY_PUBLISH_RETRY_DELAY);
    let _publication = AbortOnDropHandle::new(tokio::spawn(publication));

    relay_client.stay_subscribed().await
}

/// Advertise the kind 10050 inbox relay list to every configured relay,
/// waiting for late-connecting relays and retrying per-relay failures with
/// capped exponential backoff until all configured relays have confirmed the
/// current list.
///
/// Clients without a relay hint route triggers by this list, so slow or
/// initially offline relays (such as Tor `.onion` relays) must still receive
/// it once they connect. Only each relay's first failure is reported at
/// `ERROR` (and so to GlitchTip).
async fn publish_inbox_relays_with_retry(relay_client: Arc<RelayClient>, initial_delay: Duration) {
    let tasks = relay_client
        .configured_relays()
        .into_iter()
        .map(|relay_url| {
            publish_inbox_relays_to_relay(relay_client.clone(), relay_url, initial_delay)
        });
    futures::future::join_all(tasks).await;
}

/// Ensure one configured relay holds the current kind 10050 inbox relay list,
/// waiting on relay connection state without polling and backing off on errors.
async fn publish_inbox_relays_to_relay(
    relay_client: Arc<RelayClient>,
    relay_url: RelayUrl,
    initial_delay: Duration,
) {
    let mut delay = initial_delay;
    let mut attempts = 0u32;
    loop {
        relay_client.wait_for_relay_connected(&relay_url).await;
        match relay_client.publish_inbox_relays_to(&relay_url).await {
            Ok(()) => return,
            Err(error) => {
                attempts = attempts.saturating_add(1);
                if attempts == 1 {
                    // Omit the relay URL from ERROR logs (forwarded to GlitchTip).
                    error!(error = %error, "Failed to publish inbox relay list; retrying");
                } else {
                    let (relay, attempt) = (redact_onion_relay(&relay_url), attempts);
                    warn!(%relay, %error, attempt, "Failed to publish inbox relay list; retrying");
                }
            }
        }
        sleep(delay).await;
        delay = delay
            .saturating_mul(2)
            .min(INBOX_RELAY_PUBLISH_RETRY_MAX_DELAY);
    }
}

/// Wait until the server has to stop. That is an error unless a signal asks for it.
///
/// `tasks` are those the server cannot do without. If one of them ends, the server
/// would look alive and do nothing (#151). With an error, the orchestrator starts
/// it again.
async fn wait_for_stop(
    tasks: &mut JoinSet<Result<Infallible>>,
    stop_signal: impl Future<Output = &'static str>,
) -> Result<()> {
    tokio::select! {
        // A failure counts even if a signal comes at the same moment.
        biased;

        Some(ended) = tasks.join_next() => Err(match ended {
            Ok(Err(error)) => error,
            // The panic itself was reported when it happened.
            Err(_) => anyhow!("A critical task panicked"),
        }),
        signal = stop_signal => {
            info!(signal, "Received shutdown signal");
            Ok(())
        }
    }
}

/// Tear down the pipeline in dependency order, producers before consumers.
///
/// The stage order is load-bearing (#173, #84):
///
/// 1. Stop `tasks`. After that, no new event starts to be processed.
/// 2. Wait for the events in progress. Their `dispatch()` calls are still
///    accepted, because the push queues are still open.
/// 3. Drain the push dispatcher. `wait_for_completion` closes the queues, after
///    which they reject pushes, so it must run only after every producer above
///    is quiesced.
/// 4. Disconnect relays. Nothing has read their events since step 1.
///
/// Stages 1–3 share [`shutdown_drain_budget`], reserving a final slice of
/// `shutdown_timeout` so stage 4 still shuts down embedded Tor, notifies relay
/// tasks to close their WebSockets, and waits for them to disconnect before the
/// runtime exits even when push draining stalls. Total wall time remains
/// bounded by `shutdown_timeout`, and unused drain time rolls over to stage 4.
async fn tear_down(
    mut tasks: JoinSet<Result<Infallible>>,
    event_tasks: TaskTracker,
    push_dispatcher: Arc<PushDispatcher>,
    relay_client: Arc<RelayClient>,
    shutdown_timeout: Duration,
) {
    let started = Instant::now();
    let drain_budget = shutdown_drain_budget(shutdown_timeout);

    let drain = async {
        tasks.shutdown().await;

        event_tasks.close();
        event_tasks.wait().await;

        push_dispatcher.wait_for_completion().await;
    };

    if timeout(drain_budget, drain).await.is_err() {
        warn!(
            timeout_secs = shutdown_timeout.as_secs(),
            "Graceful shutdown timed out while draining in-flight work; disconnecting relays"
        );
    }

    let disconnect_budget = shutdown_timeout.saturating_sub(started.elapsed());
    if timeout(disconnect_budget, disconnect_relays(&relay_client))
        .await
        .is_err()
    {
        warn!(
            timeout_secs = shutdown_timeout.as_secs(),
            "Graceful shutdown timed out while disconnecting relays"
        );
    }
}

/// Bring the server up and run until shutdown.
///
/// Split from `main` so a failure during startup or the run loop is logged at
/// `ERROR` — and therefore reported to GlitchTip — instead of only surfacing on
/// process exit. The GlitchTip guard stays in `main` so it outlives this call
/// and flushes the captured event. Failures *before* this point (config load,
/// `crate::telemetry::init`, `init_logging`) occur before the subscriber and client
/// exist, so they surface only on stderr, not in GlitchTip.
pub async fn run(mut config: AppConfig) -> Result<()> {
    // First of all, so that a signal during startup also stops the server in order.
    let stop_signal = stop_signal().context("Failed to listen for signals")?;
    let metrics = Metrics::new();
    let keys = load_server_keys(&mut config.server)?;
    if config.relays.clearnet.is_empty() && config.relays.onion.is_empty() {
        anyhow::bail!("At least one relay must be configured");
    }

    debug!(
        pubkey = %keys.public_key().to_hex(),
        "Server public key"
    );

    let push_v2_keyring = load_push_v2_keyring(&mut config.server, &keys)?;
    match &push_v2_keyring {
        Some(keyring) => info!(
            server_key_id = %hex::encode(keyring.active().key_id()),
            retained_keys = keyring.retained().len(),
            "marmot-push-v2 enabled"
        ),
        None => warn!(
            "marmot-push-v2 disabled: no server KEM key configured (server.push_v2_kem_keys_file); \
             post-quantum groups get no push notifications from this server"
        ),
    }

    let push_dispatcher =
        Arc::new(PushDispatcher::from_config(&config.apns, &config.fcm, metrics.clone()).await?);

    if !push_dispatcher.is_ready() {
        warn!("No push services configured - notifications will not be sent");
    }

    let event_processor = Arc::new(EventProcessor::new(
        &config.server,
        &keys,
        push_v2_keyring,
        push_dispatcher.clone(),
        metrics.clone(),
    ));

    // Initialize relay client
    let (relay_client, events) = RelayClient::new(keys, config.relays, metrics.clone())
        .await
        .context("Failed to create relay client")?;
    let relay_client = Arc::new(relay_client);

    // Bind the health server before any relay work so a bind failure — almost
    // always a permanent misconfiguration — fails startup fast instead of
    // leaving a process running with dead /health, /ready, and /metrics
    // endpoints.
    let health_server = HealthServer::new(
        config.health.clone(),
        relay_client.clone(),
        push_dispatcher.clone(),
        config.metrics.enabled.then_some(metrics),
    );
    let health_listener = health_server
        .bind()
        .await
        .context("Failed to start health server")?;

    let mut tasks = JoinSet::new();
    let event_tasks = TaskTracker::new();
    if let Some(listener) = health_listener {
        tasks.spawn(health_server.serve(listener));
    }
    tasks.spawn(handle_events(
        events,
        event_processor.clone(),
        event_tasks.clone(),
        config.server.max_concurrent_event_processing,
    ));
    tasks.spawn(clean_up(event_processor));
    tasks.spawn(run_relays(relay_client.clone()));

    let result = wait_for_stop(&mut tasks, stop_signal).await;

    force_quit_on_next_signal();
    info!("Initiating graceful shutdown");

    let shutdown_timeout = Duration::from_secs(config.server.shutdown_timeout_secs);
    tear_down(
        tasks,
        event_tasks,
        push_dispatcher,
        relay_client,
        shutdown_timeout,
    )
    .await;

    info!("Transponder stopped");
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{Platform, TokenPayload};
    use crate::defaults::DEFAULT_DEDUP_RETENTION_SECS;
    use crate::test_metrics::counter_value;
    use crate::test_support::{
        LogCapture, default_server_config, dispatcher_sending_to, mock_apns, provider_server,
        test_relay_config,
    };
    use crate::test_vectors::apns_trigger;
    use nostr_sdk::local_relay::{LocalRelay, MockRelay};
    use std::collections::BTreeSet;
    use std::io::Write;
    use tempfile::NamedTempFile;
    use tokio::net::TcpListener;
    use tokio::task::yield_now;
    use tokio_test::assert_pending;

    fn startup_test_config(private_key: &str, health_bind_address: &str) -> AppConfig {
        let mut file = NamedTempFile::new().unwrap();
        writeln!(
            file,
            r#"
            [server]
            private_key = "{private_key}"

            [relays]
            clearnet = ["ws://127.0.0.1:9"]
            allow_unencrypted_clearnet_relays = true
            connection_timeout_secs = 1

            [health]
            enabled = true
            bind_address = "{health_bind_address}"

            [metrics]
            enabled = false
            "#
        )
        .unwrap();

        // Without the developer's own settings.
        AppConfig::load_with_env_iter(file.path(), []).unwrap()
    }

    #[tokio::test]
    async fn run_rejects_invalid_secret_after_early_signal_installation() {
        let config = startup_test_config("not-a-secret-key", "127.0.0.1:9");

        let error = run(config)
            .await
            .expect_err("invalid secret must fail startup");

        assert!(error.to_string().contains("Invalid server private key"));
    }

    #[tokio::test]
    async fn run_needs_a_relay_of_either_kind() {
        let mut config = startup_test_config(&"11".repeat(32), "127.0.0.1:9");
        config.relays.clearnet.clear();

        let error = run(config.clone()).await.unwrap_err();
        assert_eq!(error.to_string(), "At least one relay must be configured");

        // An onion relay is enough, but this one stops the next step.
        config.relays.onion.push("not a URL".to_string());
        let error = run(config).await.unwrap_err();
        assert_eq!(error.to_string(), "Failed to create relay client");
    }

    #[tokio::test]
    async fn run_reaches_health_bind_with_valid_disabled_providers() {
        let occupied = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = occupied.local_addr().unwrap().to_string();
        let config = startup_test_config(&"11".repeat(32), &address);

        let error = run(config)
            .await
            .expect_err("occupied health bind address must fail startup");

        assert!(error.to_string().contains("Failed to start health server"));
        // The log shows the error with its causes, and should not repeat itself.
        let logged = format!("{error:#}");
        assert_eq!(logged.matches(&address).count(), 1, "{logged}");
        let reason = TcpListener::bind(&address).await.unwrap_err().to_string();
        assert!(logged.contains(&reason), "{logged}");
    }

    #[tokio::test]
    async fn run_fails_fast_when_enabled_apns_cannot_initialize() {
        let mut config = startup_test_config(&"11".repeat(32), "127.0.0.1:9");
        config.apns.enabled = true;

        let error = run(config)
            .await
            .expect_err("incomplete enabled APNs config must fail startup");

        assert!(error.to_string().contains("APNs"), "{error:#}");
    }

    #[tokio::test]
    async fn run_fails_fast_when_enabled_fcm_cannot_initialize() {
        let mut config = startup_test_config(&"11".repeat(32), "127.0.0.1:9");
        config.fcm.enabled = true;

        let error = run(config)
            .await
            .expect_err("incomplete enabled FCM config must fail startup");

        assert!(error.to_string().contains("FCM"), "{error:#}");
    }

    #[tokio::test]
    async fn run_gives_up_if_no_relay_answers() {
        let mut config = startup_test_config(&"11".repeat(32), "127.0.0.1:9");
        config.health.enabled = false;
        config.relays.connection_timeout_secs = 0;

        // Nothing is in progress, so the shutdown must not take its full 10 seconds.
        let result = timeout(Duration::from_secs(5), run(config)).await;

        let error = result.expect("the server should stop").unwrap_err();
        let logged = format!("{error:#}");
        for reason in ["Failed to connect to relays", "within 0 seconds"] {
            assert!(logged.contains(reason), "{logged}");
        }
    }

    /// Why the server stops if this task ends while another one is still running.
    async fn reason_to_stop(
        task: impl Future<Output = Result<Infallible>> + Send + 'static,
    ) -> String {
        let mut tasks = JoinSet::new();
        tasks.spawn(std::future::pending());
        tasks.spawn(task);
        let result = wait_for_stop(&mut tasks, std::future::pending()).await;
        result.unwrap_err().to_string()
    }

    #[tokio::test]
    async fn the_server_stops_with_the_error_of_a_critical_task() {
        let reason = reason_to_stop(async { Err(anyhow!("queue closed")) }).await;
        assert_eq!(reason, "queue closed");
    }

    #[tokio::test]
    async fn the_server_stops_with_an_error_if_a_critical_task_panics() {
        let reason = reason_to_stop(async { panic!("simulated panic") }).await;
        assert_eq!(reason, "A critical task panicked");
    }

    #[tokio::test]
    async fn a_signal_stops_the_server_without_an_error_unless_a_task_failed_too() {
        let mut tasks = JoinSet::new();
        tasks.spawn(std::future::pending());
        let signal = || std::future::ready("SIGTERM");
        wait_for_stop(&mut tasks, signal()).await.unwrap();

        tasks.spawn(async { Err(anyhow!("queue closed")) });
        yield_now().await;
        let error = wait_for_stop(&mut tasks, signal()).await.unwrap_err();
        assert_eq!(error.to_string(), "queue closed");
    }

    fn test_event_processor_with_keys() -> (Arc<EventProcessor>, Keys) {
        let keys = Keys::generate();
        let processor = EventProcessor::new(
            &default_server_config(),
            &keys,
            None,
            Arc::new(PushDispatcher::new(None, None)),
            Metrics::new(),
        );
        (Arc::new(processor), keys)
    }

    #[tokio::test]
    async fn events_are_processed_a_limited_number_at_a_time() {
        let (processor, server_keys) = test_event_processor_with_keys();
        let (queue, events) = mpsc::channel(3);
        for _ in 0..3 {
            queue
                .send(apns_trigger(&server_keys, "aabbccdd").await)
                .await
                .unwrap();
        }
        let event_tasks = TaskTracker::new();
        let mut handling = tokio_test::task::spawn(handle_events(
            events,
            processor.clone(),
            event_tasks.clone(),
            2,
        ));

        // While this test has the remembered triggers, no event can be finished.
        let seen_events = processor.seen_events().await;
        assert_pending!(handling.poll());
        yield_now().await;
        assert_pending!(handling.poll());
        assert_eq!(event_tasks.len(), 2);

        // Then the third gets its turn.
        drop(seen_events);
        drop(queue);
        let error = timeout(Duration::from_secs(5), handling).await.unwrap();
        assert_eq!(error.unwrap_err().to_string(), "Relay event queue closed");
        event_tasks.close();
        event_tasks.wait().await;
        assert_eq!(processor.seen_events().await.len(), 3);
    }

    #[tokio::test(start_paused = true)]
    async fn processed_events_are_forgotten_after_a_while() {
        let (processor, server_keys) = test_event_processor_with_keys();
        let event = apns_trigger(&server_keys, "aabbccdd").await;
        processor.process(&event).await;
        assert_eq!(processor.seen_events().await.len(), 1);

        // The cleanup itself never ends.
        let retention = Duration::from_secs(DEFAULT_DEDUP_RETENTION_SECS);
        let _ = timeout(
            retention + 2 * CLEANUP_INTERVAL,
            clean_up(processor.clone()),
        )
        .await;
        assert_eq!(processor.seen_events().await.len(), 0);
    }

    #[tokio::test]
    async fn inbox_relay_publication_is_retried() {
        // A kind 10050 list that a relay refuses must be retried, or clients
        // that route by it keep using a stale inbox until restart. Only the
        // first failure logs ERROR (GlitchTip), without leaking the relay URL;
        // subsequent retries log WARN.
        let relay = LocalRelay::builder().max_event_size(0).build();
        relay.run().await.unwrap();
        let url = relay.url().await.to_string();
        let config = test_relay_config(vec![url.clone()]);
        let metrics = Metrics::new();
        let relay_client = RelayClient::new(Keys::generate(), config, metrics.clone());
        let (relay_client, _events) = relay_client.await.unwrap();
        let relay_client = Arc::new(relay_client);
        relay_client.connect().await.unwrap();

        let log = LogCapture::start(tracing::Level::WARN);
        let failures = "transponder_inbox_relay_publish_failed_total";
        let three_failures = async {
            while counter_value(&metrics, failures, &[]) < 3.0 {
                sleep(Duration::from_millis(20)).await;
            }
        };
        tokio::select! {
            () = publish_inbox_relays_with_retry(relay_client, Duration::from_millis(10)) => {
                panic!("no relay can have accepted the list")
            }
            result = timeout(Duration::from_secs(5), three_failures) => {
                result.expect("a failed publication must be retried");
            }
        }

        let captured = log.text();
        let error_lines: Vec<&str> = captured
            .lines()
            .filter(|line| line.contains("ERROR"))
            .collect();
        let warn_lines: Vec<&str> = captured
            .lines()
            .filter(|line| line.contains("WARN"))
            .collect();
        assert_eq!(
            error_lines.len(),
            1,
            "only the first failure may log ERROR:\n{captured}"
        );
        assert!(
            !error_lines[0].contains(&url),
            "ERROR log must not include the relay URL:\n{}",
            error_lines[0]
        );
        assert!(
            warn_lines.len() >= 2,
            "retries after the first failure must log WARN:\n{captured}"
        );
        assert!(
            warn_lines.iter().all(|line| line.contains(&url)),
            "ClearNet retry WARN logs must retain the relay URL:\n{captured}"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn inbox_relay_retry_warn_logs_redact_onion_relays() {
        let onion = RelayUrl::parse("ws://secretapp123456.onion:8080/relay").unwrap();
        let metrics = Metrics::new();
        let (relay_client, _events) =
            RelayClient::new(Keys::generate(), test_relay_config(vec![]), metrics.clone())
                .await
                .unwrap();
        let relay_client = Arc::new(relay_client);
        let _conn = relay_client.connect_test_relay(onion.clone());

        let log = LogCapture::start(tracing::Level::WARN);
        let _ = timeout(
            Duration::from_millis(35),
            publish_inbox_relays_to_relay(relay_client, onion, Duration::from_millis(10)),
        )
        .await;

        let captured = log.text();
        let error_lines: Vec<&str> = captured
            .lines()
            .filter(|line| line.contains("ERROR"))
            .collect();
        let warn_lines: Vec<&str> = captured
            .lines()
            .filter(|line| line.contains("WARN"))
            .collect();
        assert_eq!(error_lines.len(), 1, "{captured}");
        assert!(warn_lines.len() >= 2, "{captured}");
        assert!(
            !captured.contains("secretapp123456"),
            "onion host leaked in logs:\n{captured}"
        );
        assert!(
            !captured.contains(".onion"),
            ".onion suffix leaked in logs:\n{captured}"
        );
        assert!(
            !error_lines[0].contains("[REDACTED-ONION]"),
            "ERROR log must omit relay URL altogether:\n{}",
            error_lines[0]
        );
        assert!(
            warn_lines
                .iter()
                .all(|line| line.contains("ws://[REDACTED-ONION]")),
            "retry WARN logs must redact onion relay URL:\n{captured}"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn disconnected_relays_wait_for_connection_without_failing_publish() {
        let config = test_relay_config(vec!["wss://relay.example.com".to_string()]);
        let metrics = Metrics::new();
        let relay_client = RelayClient::new(Keys::generate(), config, metrics.clone());
        let (relay_client, _events) = relay_client.await.unwrap();
        let tries = || {
            let failures = "transponder_inbox_relay_publish_failed_total";
            counter_value(&metrics, failures, &[])
        };
        let publication = publish_inbox_relays_with_retry(
            Arc::new(relay_client),
            INBOX_RELAY_PUBLISH_RETRY_DELAY,
        );
        let mut publication = tokio_test::task::spawn(publication);

        // Waiting for a relay that has not connected yet must not poll or record
        // spurious publish failures.
        let _ = timeout(Duration::from_secs(120), &mut publication).await;
        assert_eq!(tries(), 0.0);
    }

    #[tokio::test]
    async fn a_relay_that_does_not_answer_holds_up_no_other() {
        let relay = MockRelay::run().await.unwrap();
        let silent = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let silent_url = format!("ws://{}", silent.local_addr().unwrap());
        let mut config = test_relay_config(vec![silent_url, relay.url().await.to_string()]);
        config.connection_timeout_secs = 3600;
        let relay_client = RelayClient::new(Keys::generate(), config, Metrics::new());
        let (relay_client, _events) = relay_client.await.unwrap();
        let relay_client = Arc::new(relay_client);

        let receiving = async {
            while !relay_client.is_receiving() {
                sleep(Duration::from_millis(10)).await;
            }
        };
        // Neither the slow-relay warning nor per-relay kind 10050 publication
        // blocks subscribing to the healthy relay.
        tokio::select! {
            Err(error) = run_relays(relay_client.clone()) => panic!("{error}"),
            in_time = timeout(Duration::from_secs(8), receiving) => {
                in_time.expect("the server should have subscribed to this relay at once");
            }
        }
    }

    #[tokio::test]
    async fn the_inbox_relay_list_is_published_at_startup() {
        let relay = MockRelay::run().await.unwrap();
        let url = relay.url().await;
        let keys = Keys::generate();
        let config = test_relay_config(vec![url.to_string()]);
        let relay_client = RelayClient::new(keys.clone(), config, Metrics::new());
        let (relay_client, _events) = relay_client.await.unwrap();
        let relay_client = Arc::new(relay_client);
        let relays = run_relays(relay_client.clone());
        let _relays = AbortOnDropHandle::new(tokio::spawn(relays));

        let observer = Client::default();
        observer.add_relay(&url).await.unwrap();
        observer.connect().await;
        let list = Filter::new()
            .kind(Kind::Custom(10050))
            .author(keys.public_key());
        let published = async {
            while observer
                .fetch_events(list.clone())
                .await
                .unwrap()
                .is_empty()
            {
                sleep(Duration::from_millis(20)).await;
            }
        };
        let published = timeout(Duration::from_secs(5), published).await;
        published.expect("the list must be published");

        // Now it is current, so another try is the last one.
        let again = publish_inbox_relays_with_retry(relay_client, Duration::from_secs(3600));
        let again = timeout(Duration::from_secs(5), again).await;
        again.expect("a list that a relay has must not be retried");
    }

    #[tokio::test]
    async fn late_connecting_relay_still_receives_inbox_relay_list() {
        let relay_a = MockRelay::run().await.unwrap();
        let url_a = relay_a.url().await;
        // Reserve a port for Relay B, then release it so Relay B starts down.
        let reserved = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port_b = reserved.local_addr().unwrap().port();
        let url_b = RelayUrl::parse(&format!("ws://127.0.0.1:{port_b}")).unwrap();
        drop(reserved);

        let keys = Keys::generate();
        let mut config = test_relay_config(vec![url_a.to_string(), url_b.to_string()]);
        config.reconnect_interval_secs = 0;
        let metrics = Metrics::new();
        let (relay_client, _events) = RelayClient::new(keys.clone(), config, metrics.clone())
            .await
            .unwrap();
        let relay_client = Arc::new(relay_client);
        relay_client.connect().await.unwrap();

        let mut publication = tokio::spawn(publish_inbox_relays_with_retry(
            relay_client.clone(),
            Duration::from_millis(50),
        ));

        let observer_a = Client::default();
        observer_a.add_relay(&url_a).await.unwrap();
        observer_a.connect().await;
        let filter = Filter::new()
            .kind(Kind::Custom(10050))
            .author(keys.public_key());

        timeout(Duration::from_secs(15), async {
            while observer_a
                .fetch_events(filter.clone())
                .await
                .unwrap()
                .is_empty()
            {
                sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("Relay A must receive kind 10050 while Relay B is still offline");

        // Publication must NOT exit early just because Relay A succeeded, and
        // waiting for offline Relay B must not record spurious publish failures.
        sleep(Duration::from_millis(100)).await;
        assert!(
            !publication.is_finished(),
            "publication task exited while Relay B had not yet received kind 10050"
        );
        assert_eq!(
            counter_value(
                &metrics,
                "transponder_inbox_relay_publish_failed_total",
                &[]
            ),
            0.0,
            "waiting for an offline relay must not count as a publish failure"
        );

        // Now bring Relay B online; it must receive kind 10050 even though Relay A
        // already holds the current list, and then the publication task must exit.
        let relay_b = LocalRelay::builder().port(port_b).build();
        relay_b.run().await.unwrap();

        timeout(Duration::from_secs(10), &mut publication)
            .await
            .expect("publication task must exit once all configured relays confirm kind 10050")
            .unwrap();

        let observer_b = Client::default();
        observer_b.add_relay(&url_b).await.unwrap();
        observer_b.connect().await;
        let events_b = observer_b
            .fetch_events(filter)
            .timeout(Duration::from_secs(5))
            .await
            .unwrap();
        let newest_b = events_b
            .iter()
            .max_by_key(|e| e.created_at)
            .expect("late-connecting Relay B must receive kind 10050");
        assert_eq!(
            BTreeSet::from_iter(nip17::extract_relay_list(newest_b)),
            BTreeSet::from([url_a, url_b])
        );
    }

    #[tokio::test]
    async fn recovering_relay_receives_inbox_relay_list_after_initial_rejection() {
        let relay_a = MockRelay::run().await.unwrap();
        let url_a = relay_a.url().await;
        // Relay B starts connected but refuses all writes.
        let refusing_b = LocalRelay::builder().max_event_size(0).build();
        refusing_b.run().await.unwrap();
        let url_b = refusing_b.url().await;
        let port_b = Url::from(url_b.clone()).port().unwrap();

        let keys = Keys::generate();
        let mut config = test_relay_config(vec![url_a.to_string(), url_b.to_string()]);
        config.reconnect_interval_secs = 0;
        let metrics = Metrics::new();
        let (relay_client, _events) = RelayClient::new(keys.clone(), config, metrics.clone())
            .await
            .unwrap();
        let relay_client = Arc::new(relay_client);
        relay_client.connect().await.unwrap();
        relay_client.wait_for_slow_relays().await;

        let mut publication = tokio::spawn(publish_inbox_relays_with_retry(
            relay_client.clone(),
            Duration::from_millis(20),
        ));

        let failures = "transponder_inbox_relay_publish_failed_total";
        timeout(Duration::from_secs(5), async {
            while counter_value(&metrics, failures, &[]) < 1.0 {
                sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("refusing Relay B must record at least one publish failure");
        assert!(!publication.is_finished());

        // Replace Relay B on the same port with a healthy relay that accepts events.
        refusing_b.shutdown();
        drop(refusing_b);
        timeout(Duration::from_secs(5), async {
            while TcpListener::bind(("127.0.0.1", port_b)).await.is_err() {
                sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("refusing Relay B should release its port after shutdown");
        let healthy_b = LocalRelay::builder().port(port_b).build();
        healthy_b.run().await.unwrap();

        timeout(Duration::from_secs(10), &mut publication)
            .await
            .expect("publication must finish once Relay B recovers and accepts kind 10050")
            .unwrap();

        let filter = Filter::new()
            .kind(Kind::Custom(10050))
            .author(keys.public_key());
        let observer_b = Client::default();
        observer_b.add_relay(&url_b).await.unwrap();
        observer_b.connect().await;
        let events_b = observer_b
            .fetch_events(filter)
            .timeout(Duration::from_secs(5))
            .await
            .unwrap();
        let newest_b = events_b
            .iter()
            .max_by_key(|e| e.created_at)
            .expect("recovered Relay B must receive kind 10050");
        assert_eq!(
            BTreeSet::from_iter(nip17::extract_relay_list(newest_b)),
            BTreeSet::from([url_a, url_b])
        );
    }

    #[tokio::test]
    async fn pushes_of_events_in_progress_are_still_accepted_at_shutdown() {
        let mut tasks = JoinSet::new();
        let event_loop = tasks.spawn(std::future::pending());
        let push_dispatcher = Arc::new(PushDispatcher::new(Some(mock_apns()), None));
        let token = TokenPayload {
            platform: Platform::Apns,
            device_token: vec![1].into(),
        };
        let push = push_dispatcher.prepare(&token).unwrap();
        let late_push = push_dispatcher.prepare(&token).unwrap();
        let dispatcher = push_dispatcher.clone();
        let event_tasks = TaskTracker::new();
        let event_in_progress = event_tasks.spawn(async move {
            sleep(Duration::from_millis(50)).await;
            event_loop.is_finished() && dispatcher.dispatch(vec![push]).admitted == 1
        });
        let config = test_relay_config(vec![]);
        let relay_client = RelayClient::new(Keys::generate(), config, Metrics::new());
        let (relay_client, _events) = relay_client.await.unwrap();
        let relay_client = Arc::new(relay_client);

        tear_down(
            tasks,
            event_tasks,
            push_dispatcher.clone(),
            relay_client,
            Duration::from_secs(5),
        )
        .await;

        assert!(event_in_progress.await.unwrap());
        // The queues are closed by now.
        assert_eq!(push_dispatcher.dispatch(vec![late_push]).admitted, 0);
    }

    #[test]
    fn shutdown_drain_budget_reserves_disconnect_slice() {
        for (total_secs, expected_drain_ms, expected_reserve_ms) in [
            (0, 0, 0),
            (1, 500, 500),
            (2, 1_000, 1_000),
            (3, 1_500, 1_500),
            (4, 2_000, 2_000),
            (10, 8_000, 2_000),
            (20, 18_000, 2_000),
        ] {
            let total = Duration::from_secs(total_secs);
            let drain = shutdown_drain_budget(total);
            let reserve = total
                .checked_sub(drain)
                .expect("drain budget must never exceed total shutdown timeout");
            assert_eq!(
                drain,
                Duration::from_millis(expected_drain_ms),
                "{total_secs}s"
            );
            assert_eq!(
                reserve,
                Duration::from_millis(expected_reserve_ms),
                "{total_secs}s"
            );
        }
    }

    /// Forward one TCP connection to `relay_addr` and report whether the client
    /// sent an RFC 6455 WebSocket Close frame (`opcode 0x8`) after the upgrade.
    async fn proxy_observing_ws_close(
        relay_addr: String,
    ) -> (String, tokio::task::JoinHandle<bool>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpStream;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_url = format!("ws://{}", listener.local_addr().unwrap());

        let observed_close = tokio::spawn(async move {
            let (client, _) = listener.accept().await.unwrap();
            let relay = TcpStream::connect(relay_addr).await.unwrap();
            let (mut client_read, mut client_write) = client.into_split();
            let (mut relay_read, mut relay_write) = relay.into_split();
            let back = tokio::spawn(async move {
                let _ = tokio::io::copy(&mut relay_read, &mut client_write).await;
            });

            let mut bytes = Vec::new();
            let mut chunk = [0u8; 512];
            while let Ok(n) = client_read.read(&mut chunk).await {
                if n == 0 || relay_write.write_all(&chunk[..n]).await.is_err() {
                    break;
                }
                bytes.extend_from_slice(&chunk[..n]);
            }
            back.abort();

            let header_end = bytes.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
            let mut frames = &bytes[header_end..];
            let mut saw_close = false;
            while frames.len() >= 2 {
                let opcode = frames[0] & 0x0f;
                let masked = (frames[1] & 0x80) != 0;
                let len = usize::from(frames[1] & 0x7f);
                assert!(len < 126, "unexpected extended WebSocket frame in test");
                let frame_len = 2 + usize::from(masked) * 4 + len;
                if opcode == 0x8 && frames.len() >= frame_len {
                    saw_close = true;
                }
                frames = frames.get(frame_len..).unwrap_or(&[]);
            }
            saw_close
        });

        (proxy_url, observed_close)
    }

    #[tokio::test]
    async fn relays_still_disconnect_when_push_drain_times_out() {
        let relay = MockRelay::run().await.unwrap();
        let relay_url = Url::from(relay.url().await);
        let relay_addr = format!(
            "{}:{}",
            relay_url.host_str().unwrap(),
            relay_url.port().unwrap()
        );
        let (proxy_url, observed_close) = proxy_observing_ws_close(relay_addr).await;
        let slow_provider = provider_server(Duration::from_secs(60)).await;

        // Run the client and tear_down on a dedicated runtime that shuts down
        // immediately after tear_down returns, mirroring process exit in main().
        tokio::task::spawn_blocking(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            let log = LogCapture::start(tracing::Level::WARN);
            rt.block_on(async {
                let config = test_relay_config(vec![proxy_url]);
                let (relay_client, _events) =
                    RelayClient::new(Keys::generate(), config, Metrics::new())
                        .await
                        .unwrap();
                let relay_client = Arc::new(relay_client);
                relay_client.connect().await.unwrap();
                assert!(relay_client.is_connected());

                let push_dispatcher = Arc::new(
                    dispatcher_sending_to(&slow_provider, &slow_provider, Metrics::new()).await,
                );
                let token = TokenPayload {
                    platform: Platform::Apns,
                    device_token: vec![1].into(),
                };
                let push = push_dispatcher.prepare(&token).unwrap();
                let late_push = push_dispatcher.prepare(&token).unwrap();
                assert_eq!(push_dispatcher.dispatch(vec![push]).admitted, 1);

                let mut tasks = JoinSet::new();
                tasks.spawn(std::future::pending());
                let event_tasks = TaskTracker::new();

                let started = Instant::now();
                tear_down(
                    tasks,
                    event_tasks,
                    push_dispatcher.clone(),
                    relay_client.clone(),
                    Duration::from_millis(200),
                )
                .await;
                assert!(
                    started.elapsed() < Duration::from_secs(5),
                    "shutdown must remain bounded when push draining stalls"
                );
                // Push draining started and closed the queues before timing out.
                assert_eq!(push_dispatcher.dispatch(vec![late_push]).admitted, 0);
                // Relay disconnect already completed before tear_down returned.
                assert!(
                    !relay_client.is_connected(),
                    "relay_client must be disconnected before tear_down returns"
                );
            });
            assert!(
                log.text().contains("Graceful shutdown timed out"),
                "{}",
                log.text()
            );
            rt.shutdown_background();
        })
        .await
        .unwrap();

        let saw_close = timeout(Duration::from_secs(2), observed_close)
            .await
            .expect("proxy must finish once the client shuts down")
            .unwrap();
        assert!(
            saw_close,
            "relay must observe a WebSocket Close frame before tear_down returns"
        );
    }
}
