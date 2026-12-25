//! Server startup, event loop, and operational wiring.

use std::convert::Infallible;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, anyhow};
use nostr_sdk::prelude::*;
use tokio::sync::{Semaphore, mpsc};
use tokio::task::JoinSet;
use tokio::time::sleep;
use tokio_util::task::{AbortOnDropHandle, TaskTracker};
use tracing::{debug, error, info, warn};
use zeroize::Zeroizing;

use crate::config::AppConfig;
use crate::crypto::{Nip59Handler, TokenDecryptor};
use crate::keys::{load_push_v2_keyring, load_server_keys};
use crate::metrics::Metrics;
use crate::nostr::client::RelayClient;
use crate::nostr::events::EventProcessor;
use crate::push::PushDispatcher;
use crate::server::HealthServer;
use crate::shutdown::{
    ShutdownHandler, ShutdownReason, force_quit_on_next_signal, graceful_shutdown,
};

/// Cadence of the background relay-status refresh.
///
/// The refresher recomputes the cached relay connection status (and the
/// `relays_connected` gauges) on this fixed interval, so readiness probes can
/// be pure reads of the snapshot and gauge updates track connection state
/// rather than probe traffic. Five seconds keeps `/ready` at most one refresh
/// interval behind real connection changes for typical orchestrator probe
/// periods (10s+) while enumerating the relay pool rarely.
const RELAY_STATUS_REFRESH_INTERVAL: Duration = Duration::from_secs(5);

/// How often [`clean_up`] does its work.
const CLEANUP_INTERVAL: Duration = Duration::from_secs(60);

/// First retry delay after a kind 10050 inbox relay list reached no relay.
const INBOX_RELAY_PUBLISH_RETRY_DELAY: Duration = Duration::from_secs(30);
/// Upper bound on the kind 10050 publication retry delay.
const INBOX_RELAY_PUBLISH_RETRY_MAX_DELAY: Duration = Duration::from_secs(30 * 60);

/// Process the events in the queue, at most `max_concurrent` at a time.
///
/// While that many are in progress, no event leaves the queue. The queue fills,
/// and relays are read more slowly.
///
/// Each event has a task in `event_tasks`, so that [`tear_down`] can wait for
/// those in progress. Their notifications are still sent (#84, #173).
async fn handle_events(
    mut events: mpsc::Receiver<Event>,
    processor: Arc<EventProcessor>,
    event_tasks: TaskTracker,
    max_concurrent: usize,
    metrics: Metrics,
) -> Result<Infallible> {
    let permits = Arc::new(Semaphore::new(max_concurrent));
    loop {
        let permit = Arc::clone(&permits).acquire_owned().await?;
        let event = events.recv().await.context("Relay event queue closed")?;

        let processor = processor.clone();
        let task_metrics = metrics.clone();
        event_tasks.spawn(async move {
            // Observe panics through the JoinError while keeping one malformed
            // event isolated from the receive loop.
            let result = tokio::spawn(async move {
                // Hold the permit for the lifetime of processing.
                let _permit = permit;
                processor.process(&event).await
            })
            .await;
            match result {
                Ok(Ok(_)) => {}
                Ok(Err(e)) => debug!(error = %e, "Event processing error"),
                Err(error) if error.is_panic() => {
                    task_metrics.record_event_processing_panic();
                    error!("Event processing task panicked");
                }
                Err(error) => {
                    debug!(error = %error, "Event processing task cancelled");
                }
            }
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

/// Connect to the relays and subscribe to the triggers for `public_key`. Then
/// keep the cached relay status current.
async fn run_relays(relay_client: Arc<RelayClient>, public_key: PublicKey) -> Result<Infallible> {
    relay_client
        .connect()
        .await
        .context("Failed to connect to relays")?;
    relay_client
        .subscribe(public_key)
        .await
        .context("Failed to subscribe to events")?;
    info!("Transponder running");

    // This reads what relays answer. If it panics, that must not stop the server,
    // so it has a task of its own.
    let publication =
        publish_inbox_relays_with_retry(relay_client.clone(), INBOX_RELAY_PUBLISH_RETRY_DELAY);
    let _publication = AbortOnDropHandle::new(tokio::spawn(publication));

    loop {
        relay_client.refresh_status().await;
        sleep(RELAY_STATUS_REFRESH_INTERVAL).await;
    }
}

/// Advertise the kind 10050 inbox relay list, retrying with capped backoff
/// until a relay accepts it.
///
/// Clients without a relay hint route triggers by this list, so a list that
/// no relay accepted at startup must not wait for the next restart. Only the
/// first failure is reported at `ERROR` (and so to GlitchTip).
async fn publish_inbox_relays_with_retry(relay_client: Arc<RelayClient>, initial_delay: Duration) {
    let mut delay = initial_delay;
    for attempt in 1u32.. {
        match relay_client.publish_inbox_relays().await {
            Ok(()) => return,
            Err(error) if attempt == 1 => {
                error!(error = %error, "Failed to publish inbox relay list; retrying");
            }
            Err(error) => {
                warn!(error = %error, attempt, "Failed to publish inbox relay list; retrying");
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
    shutdown: &ShutdownHandler,
) -> Result<()> {
    tokio::select! {
        // A failure counts even if a signal comes at the same moment.
        biased;

        Some(ended) = tasks.join_next() => {
            force_quit_on_next_signal();
            Err(match ended {
                Ok(Err(error)) => error,
                // The panic itself was reported when it happened.
                Err(_) => anyhow!("A critical task panicked"),
            })
        }
        reason = shutdown.wait_for_signal_or_trigger() => match reason {
            ShutdownReason::Signal => Ok(()),
            ShutdownReason::InternalTrigger => {
                Err(anyhow!("shutting down after a critical task failure"))
            }
        },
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
/// The caller bounds the whole sequence with the configured shutdown timeout
/// via [`graceful_shutdown`].
async fn tear_down(
    mut tasks: JoinSet<Result<Infallible>>,
    event_tasks: TaskTracker,
    push_dispatcher: Arc<PushDispatcher>,
    relay_client: Arc<RelayClient>,
) {
    tasks.shutdown().await;

    event_tasks.close();
    event_tasks.wait().await;

    push_dispatcher.wait_for_completion().await;

    if let Err(e) = relay_client.disconnect().await {
        warn!(error = %e, "Error disconnecting from relays");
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
    // Poll signal streams before any fallible or networked initialization so
    // SIGTERM/SIGINT cannot take the default, ungraceful action during startup.
    let shutdown = ShutdownHandler::new();
    let _signal_handler = shutdown.install_signal_handlers();

    // Note: the `metrics.enabled && !health.enabled` case is no longer a
    // silent-loss footgun. The health server now binds its listener and serves
    // `/metrics` whenever a metrics collector exists — independent of
    // `health.enabled` — and emits its own targeted warning at bind time (see
    // `server::health::HealthServer::bind`). The #196 rider's structural fix
    // landed there, so no separate load-time warning is needed here.

    // Initialize metrics (always present; recording gated by `enabled`).
    let metrics = Metrics::new().with_enabled(config.metrics.enabled);
    if metrics.is_enabled() {
        metrics.init_server_info(env!("CARGO_PKG_VERSION"));
        info!("Metrics initialized");
    } else {
        info!("Metrics disabled");
    }

    let keys = load_server_keys(&mut config.server)?;
    if config.relays.clearnet.is_empty() && config.relays.onion.is_empty() {
        anyhow::bail!("At least one relay must be configured");
    }

    debug!(
        pubkey = %keys.public_key().to_hex(),
        "Server public key"
    );

    // Initialize crypto handlers
    let nip59_handler = Nip59Handler::new(keys.clone());
    // Convert nostr_sdk SecretKey to secp256k1 SecretKey for TokenDecryptor
    let secret_bytes = Zeroizing::new(keys.secret_key().to_secret_bytes());
    let mut secp_secret_key = secp256k1::SecretKey::from_slice(secret_bytes.as_ref())
        .context("Failed to create secp256k1 secret key")?;
    let token_decryptor = TokenDecryptor::new(&mut secp_secret_key);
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

    // Create the event processor with configured replay protection and rate
    // limiting.
    let rate_limit_config =
        crate::nostr::events::TokenRateLimitConfig::from_server_config(&config.server);
    let replay_config =
        crate::nostr::events::ReplayProtectionConfig::from_server_config(&config.server);
    let event_processor = Arc::new(
        EventProcessor::with_replay_config(
            nip59_handler,
            token_decryptor,
            push_dispatcher.clone(),
            rate_limit_config,
            replay_config,
            metrics.clone(),
        )
        .context("Failed to initialize event replay protection")?
        .with_push_v2_keyring(push_v2_keyring),
    );

    // Initialize relay client
    let (relay_client, events) = RelayClient::with_metrics_and_shutdown_trigger(
        keys.clone(),
        config.relays.clone(),
        metrics.clone(),
        shutdown.trigger_handle(),
    )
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
        metrics.clone(),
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
        metrics,
    ));
    tasks.spawn(clean_up(event_processor));
    tasks.spawn(run_relays(relay_client.clone(), keys.public_key()));

    let result = wait_for_stop(&mut tasks, &shutdown).await;

    info!("Initiating graceful shutdown");

    // Wait for the full shutdown sequence under one deadline. If an early step
    // consumes the budget, `graceful_shutdown` drops the future and later cleanup
    // steps are skipped rather than extending the configured shutdown bound.
    graceful_shutdown(
        || tear_down(tasks, event_tasks, push_dispatcher, relay_client),
        config.server.shutdown_timeout_secs,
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
    use crate::nostr::events::EventProcessorBuilder;
    use crate::test_support::{mock_apns, test_relay_config};
    use nostr_sdk::local_relay::{LocalRelay, MockRelay};
    use std::io::Write;
    use tempfile::NamedTempFile;
    use tokio::net::TcpListener;
    use tokio::time::timeout;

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

        AppConfig::load(file.path()).unwrap()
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
        let result = wait_for_stop(&mut tasks, &ShutdownHandler::new()).await;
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
    async fn the_server_stops_with_an_error_if_the_relay_client_asks_for_it() {
        let shutdown = ShutdownHandler::new();
        shutdown.trigger_handle().trigger();

        let result = wait_for_stop(&mut JoinSet::new(), &shutdown).await;

        assert!(result.is_err());
    }

    fn test_event_processor_with_keys() -> (Arc<EventProcessor>, Keys) {
        let keys = Keys::generate();
        let nip59_handler = Nip59Handler::new(keys.clone());
        let mut secp_secret_key =
            secp256k1::SecretKey::from_slice(&keys.secret_key().to_secret_bytes())
                .expect("valid secret key");
        let token_decryptor = TokenDecryptor::new(&mut secp_secret_key);
        let push_dispatcher = Arc::new(PushDispatcher::new(None, None));
        (
            Arc::new(
                EventProcessorBuilder::new(nip59_handler, token_decryptor, push_dispatcher).build(),
            ),
            keys,
        )
    }

    async fn test_event(server_keys: &Keys) -> Event {
        crate::test_vectors::scenarios::single_apns_notification(
            server_keys,
            &Keys::generate(),
            "deadbeef12345678deadbeef12345678deadbeef12345678deadbeef12345678",
        )
        .await
    }

    #[tokio::test]
    async fn events_are_processed_a_limited_number_at_a_time() {
        let (processor, server_keys) = test_event_processor_with_keys();
        let (queue, events) = mpsc::channel(3);
        for _ in 0..3 {
            queue.send(test_event(&server_keys).await).await.unwrap();
        }
        let event_tasks = TaskTracker::new();
        let mut handling = tokio_test::task::spawn(handle_events(
            events,
            processor.clone(),
            event_tasks.clone(),
            2,
            Metrics::disabled(),
        ));

        // The tasks it starts cannot run before this test waits for something.
        tokio_test::assert_pending!(handling.poll());
        assert_eq!(event_tasks.len(), 2);

        // Then the third event gets its turn.
        drop(queue);
        let error = timeout(Duration::from_secs(5), handling).await.unwrap();
        assert_eq!(error.unwrap_err().to_string(), "Relay event queue closed");
        event_tasks.close();
        event_tasks.wait().await;
        assert_eq!(processor.cache_len(), 3);
    }

    #[tokio::test(start_paused = true)]
    async fn processed_events_are_forgotten_after_a_while() {
        let (processor, server_keys) = test_event_processor_with_keys();
        let event = test_event(&server_keys).await;
        processor.process(&event).await.unwrap();
        assert_eq!(processor.cache_len(), 1);

        // The cleanup itself never ends.
        let retention = Duration::from_secs(DEFAULT_DEDUP_RETENTION_SECS);
        let _ = timeout(
            retention + 2 * CLEANUP_INTERVAL,
            clean_up(processor.clone()),
        )
        .await;
        assert_eq!(processor.cache_len(), 0);
    }

    #[tokio::test]
    async fn inbox_relay_publication_is_retried() {
        // A kind 10050 list that no relay accepted at startup must be retried,
        // or clients that route by it keep using a stale inbox until restart.
        use crate::test_metrics::counter_value;

        // It refuses every event.
        let relay = LocalRelay::builder().max_event_size(0).build();
        relay.run().await.unwrap();
        let config = test_relay_config(vec![relay.url().await.to_string()]);
        let metrics = Metrics::new();
        let relay_client = RelayClient::with_metrics(Keys::generate(), config, metrics.clone());
        let relay_client = Arc::new(relay_client.await.unwrap());
        relay_client.connect().await.unwrap();

        let failures = "transponder_inbox_relay_publish_failed_total";
        let two_failures = async {
            while counter_value(&metrics, failures, &[]) < 2.0 {
                sleep(Duration::from_millis(20)).await;
            }
        };
        tokio::select! {
            () = publish_inbox_relays_with_retry(relay_client, Duration::from_millis(10)) => {
                panic!("no relay can have accepted the list")
            }
            result = timeout(Duration::from_secs(5), two_failures) => {
                result.expect("a failed publication must be retried");
            }
        }
    }

    #[tokio::test]
    async fn the_inbox_relay_list_is_published_at_startup() {
        let relay = MockRelay::run().await.unwrap();
        let url = relay.url().await;
        let keys = Keys::generate();
        let config = test_relay_config(vec![url.to_string()]);
        let relay_client = RelayClient::new(keys.clone(), config).await.unwrap();
        let relay_client = Arc::new(relay_client);
        let relays = run_relays(relay_client.clone(), keys.public_key());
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
            event_loop.is_finished() && dispatcher.dispatch(vec![push]).is_ok()
        });
        let relay_client = RelayClient::new(Keys::generate(), test_relay_config(vec![]));
        let relay_client = Arc::new(relay_client.await.unwrap());

        tear_down(tasks, event_tasks, push_dispatcher.clone(), relay_client).await;

        assert!(event_in_progress.await.unwrap());
        // The queues are closed by now.
        assert!(push_dispatcher.dispatch(vec![late_push]).is_err());
    }
}
