//! The server as operators run it.

use std::env;
use std::net::TcpListener;
use std::process::{Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

use nostr_sdk::local_relay::MockRelay;
use nostr_sdk::prelude::*;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::Child;
use tokio::time::{sleep, timeout};
use wiremock::matchers::any;
use wiremock::{Mock, MockServer, ResponseTemplate};

/// The program with the default configuration.
fn transponder() -> Command {
    // Leave out the developer's own settings, such as a real GlitchTip DSN.
    let env =
        env::vars_os().filter(|(name, _)| !name.to_string_lossy().starts_with("TRANSPONDER_"));
    let mut command = Command::new(env!("CARGO_BIN_EXE_transponder"));
    command
        .args(["--config", "config/default.toml"])
        .env_clear()
        .envs(env)
        .env_remove("RUST_LOG");
    command
}

#[test]
fn a_variable_without_an_effect_is_reported_in_the_log() {
    let output = transponder()
        .env("TRANSPONDER_LOG_LEVEL", "debug")
        .env("TRANSPONDER_SERVER_DEDUP_STATE_PATH", "/state/dedup")
        .output()
        .expect("transponder should run");

    let log = String::from_utf8(output.stdout).expect("stdout should be utf-8");
    // The first names no section, the second a setting that no longer exists.
    for name in ["TRANSPONDER_LOG_LEVEL", "server.dedup_state_path"] {
        assert!(log.contains(name), "{name} is not in:\n{log}");
    }
    // The default config has no private key, so the server stops right after.
    assert!(!output.status.success(), "{log}");
}

#[test]
fn the_log_says_why_the_server_stops_but_does_not_show_its_key() {
    let key = "7f".repeat(32);
    let output = transponder()
        // By mistake the key itself, and not the path of its file.
        .env("TRANSPONDER_SERVER_PRIVATE_KEY_FILE", &key)
        .output()
        .expect("transponder should run");

    let log = String::from_utf8(output.stdout).expect("stdout should be utf-8");
    for reason in ["server.private_key_file", "No such file or directory"] {
        assert!(log.contains(reason), "{reason} is not in:\n{log}");
    }
    let stderr = String::from_utf8(output.stderr).expect("stderr should be utf-8");
    for text in [log, stderr] {
        assert!(!text.contains(&key), "{text}");
    }
}

/// A free port that the system does not give to another test in the meantime.
/// It only hands out higher ones.
fn free_port() -> u16 {
    let is_free = |port| TcpListener::bind(("127.0.0.1", port)).is_ok();
    let mut ports = std::iter::repeat_with(|| rand::random_range(10_000..30_000));
    ports.find(|port| is_free(*port)).unwrap()
}

/// A relay on this machine.
///
/// `MockRelay` binds a port to see whether it is free, and then again to use it.
/// The second time fails if another test is starting a process: until that runs its
/// program, it has a copy of the first socket.
async fn run_relay() -> MockRelay {
    for _ in 0..10 {
        if let Ok(relay) = MockRelay::run().await {
            return relay;
        }
    }
    panic!("the relay should find a port");
}

async fn wait_until(what: &str, is_so: impl AsyncFn() -> bool) {
    let wait = async {
        while !is_so().await {
            sleep(Duration::from_millis(20)).await;
        }
    };
    let result = timeout(Duration::from_secs(30), wait).await;
    result.unwrap_or_else(|_| panic!("not so after 30 seconds: {what}"));
}

/// Start the server. What it logs is only shown if the test fails.
fn start(mut server: Command) -> Child {
    server.stdout(Stdio::piped());
    let mut server = tokio::process::Command::from(server);
    let mut server = server.kill_on_drop(true).spawn().unwrap();
    let mut log = BufReader::new(server.stdout.take().unwrap()).lines();
    tokio::spawn(async move {
        while let Ok(Some(line)) = log.next_line().await {
            println!("{line}");
        }
    });
    server
}

/// Stop the server as Docker and systemd do.
async fn stop(mut server: Child) -> ExitStatus {
    let pid = server.id().unwrap().to_string();
    assert!(Command::new("kill").arg(pid).status().unwrap().success());
    // It gives up after 10 seconds if something does not end.
    let stopped = timeout(Duration::from_secs(8), server.wait()).await;
    stopped.expect("the server should stop").unwrap()
}

/// The same trigger in a new gift wrap. The server only asks relays for those of
/// the last two days.
fn wrap_again(gift_wrap: &Event, server: &Keys) -> Event {
    let gift = UnwrappedGift::from_gift_wrap(server, gift_wrap).unwrap();
    let sender = Keys::generate();
    let trigger = EventBuilder::new(gift.rumor.kind, gift.rumor.content)
        .tags(gift.rumor.tags)
        .finalize_unsigned(sender.public_key());
    let gift_wrap = GiftWrapBuilder::new(server.public_key(), trigger);
    gift_wrap.finalize(&sender).unwrap()
}

/// From a trigger on a relay to the answer of a provider, for which the server
/// waits even if it has to stop.
#[cfg(unix)]
#[tokio::test]
async fn the_server_passes_on_triggers_until_it_is_stopped() {
    let mdk = include_str!("../src/crypto/fixtures/mdk_push_v2_interop.json");
    let mdk: serde_json::Value = serde_json::from_str(mdk).unwrap();
    let server_key = mdk["server_nostr_secret_hex"].as_str().unwrap();
    let relay = run_relay().await;
    // This Google does not let the server sign in, so the push never goes out to
    // the real FCM. It takes its time to say so.
    let google = MockServer::builder().start().await;
    let google_takes = Duration::from_secs(1);
    let reject = ResponseTemplate::new(400).set_delay(google_takes);
    Mock::given(any()).respond_with(reject).mount(&google).await;
    let account = tempfile::NamedTempFile::new().unwrap();
    let account_json = serde_json::json!({
        "project_id": "test-project",
        "private_key": include_str!("../src/push/fixtures/service_account_key.txt"),
        "client_email": "test@example.com",
        "token_uri": google.uri(),
    });
    std::fs::write(account.path(), account_json.to_string()).unwrap();
    let health_address = format!("127.0.0.1:{}", free_port());

    let mut server = transponder();
    server.envs([
        ("TRANSPONDER_SERVER_PRIVATE_KEY", server_key),
        (
            "TRANSPONDER_SERVER_PUSH_V2_KEM_KEYS",
            mdk["kem_sk"].as_str().unwrap(),
        ),
        ("TRANSPONDER_RELAYS_CLEARNET", relay.url().await.as_str()),
        (
            "TRANSPONDER_RELAYS_ALLOW_UNENCRYPTED_CLEARNET_RELAYS",
            "true",
        ),
        ("TRANSPONDER_FCM_ENABLED", "true"),
        (
            "TRANSPONDER_FCM_SERVICE_ACCOUNT_PATH",
            account.path().to_str().unwrap(),
        ),
        ("TRANSPONDER_HEALTH_BIND_ADDRESS", &health_address),
    ]);
    let server = start(server);

    let ready = format!("http://{health_address}/ready");
    wait_until("the server is ready", async || {
        let answer = reqwest::get(&ready).await;
        answer.is_ok_and(|answer| answer.status().is_success())
    })
    .await;
    let gift_wrap = Event::from_json(mdk["gift_wrap"].to_string()).unwrap();
    let gift_wrap = wrap_again(&gift_wrap, &Keys::parse(server_key).unwrap());
    let begin = Instant::now();
    assert!(relay.notify_event(gift_wrap));
    wait_until("the server signs in to send a push", async || {
        !google.received_requests().await.unwrap().is_empty()
    })
    .await;
    let metrics = format!("http://{health_address}/metrics");
    wait_until("the metrics show what each part does", async || {
        let answer = reqwest::get(&metrics).await.unwrap();
        let metrics = answer.text().await.unwrap();
        let parts = [
            "transponder_relays_connected{type=\"clearnet\"} 1",
            "transponder_events_processed_total 1",
            "transponder_push_dispatched_total{platform=\"fcm\"} 1",
        ];
        parts.iter().all(|part| metrics.contains(part))
    })
    .await;

    let status = stop(server).await;
    assert!(status.success(), "{status}");
    let stopped_after = begin.elapsed();
    assert!(
        stopped_after >= google_takes,
        "the push was still in progress after {stopped_after:?}"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn a_signal_stops_the_server_while_it_connects() {
    // This relay never answers. The server would wait for 30 seconds and fail.
    let relay = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let relay_url = format!("ws://{}", relay.local_addr().unwrap());
    let mut server = transponder();
    server.envs([
        ("TRANSPONDER_SERVER_PRIVATE_KEY", "7f".repeat(32).as_str()),
        ("TRANSPONDER_RELAYS_CLEARNET", &relay_url),
        (
            "TRANSPONDER_RELAYS_ALLOW_UNENCRYPTED_CLEARNET_RELAYS",
            "true",
        ),
        ("TRANSPONDER_HEALTH_ENABLED", "false"),
        ("TRANSPONDER_METRICS_ENABLED", "false"),
    ]);
    let server = start(server);
    let connection = timeout(Duration::from_secs(30), relay.accept()).await;
    let _connection = connection.expect("the server should connect").unwrap();

    let status = stop(server).await;

    assert!(status.success(), "{status}");
}
