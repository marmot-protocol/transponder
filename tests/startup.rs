//! The server as operators run it.

use std::net::TcpListener;
use std::process::{Command, Stdio};
use std::{env, time::Duration};

use nostr_sdk::local_relay::MockRelay;
use nostr_sdk::prelude::*;
use tokio::io::{AsyncBufReadExt, BufReader};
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

async fn wait_until(what: &str, is_so: impl AsyncFn() -> bool) {
    let wait = async {
        while !is_so().await {
            sleep(Duration::from_millis(20)).await;
        }
    };
    let result = timeout(Duration::from_secs(30), wait).await;
    result.unwrap_or_else(|_| panic!("not so after 30 seconds: {what}"));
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

/// From a trigger on a relay to the request to a provider.
#[cfg(unix)]
#[tokio::test]
async fn the_server_passes_on_triggers_until_it_is_stopped() {
    let mdk = include_str!("../src/crypto/fixtures/mdk_push_v2_interop.json");
    let mdk: serde_json::Value = serde_json::from_str(mdk).unwrap();
    let server_key = mdk["server_nostr_secret_hex"].as_str().unwrap();
    let relay = MockRelay::run().await.unwrap();
    // This Google does not let the server sign in, so the push never goes out to
    // the real FCM.
    let google = MockServer::start().await;
    let reject = Mock::given(any()).respond_with(ResponseTemplate::new(400));
    reject.mount(&google).await;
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
    server.stdout(Stdio::piped()).envs([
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
    let mut server = tokio::process::Command::from(server);
    let mut server = server.kill_on_drop(true).spawn().unwrap();
    // What a test prints is only shown if it fails.
    let mut log = BufReader::new(server.stdout.take().unwrap()).lines();
    tokio::spawn(async move {
        while let Ok(Some(line)) = log.next_line().await {
            println!("{line}");
        }
    });

    let ready = format!("http://{health_address}/ready");
    wait_until("the server is ready", async || {
        let answer = reqwest::get(&ready).await;
        answer.is_ok_and(|answer| answer.status().is_success())
    })
    .await;
    let gift_wrap = Event::from_json(mdk["gift_wrap"].to_string()).unwrap();
    let gift_wrap = wrap_again(&gift_wrap, &Keys::parse(server_key).unwrap());
    assert!(relay.notify_event(gift_wrap));
    wait_until("the server signs in to send a push", async || {
        !google.received_requests().await.unwrap().is_empty()
    })
    .await;

    // Docker and systemd stop it like this as well.
    let pid = server.id().unwrap().to_string();
    assert!(Command::new("kill").arg(pid).status().unwrap().success());
    // It gives up after 10 seconds if something does not end.
    let stopped = timeout(Duration::from_secs(8), server.wait()).await;
    let status = stopped.expect("the server should stop").unwrap();
    assert!(status.success(), "{status}");
}
