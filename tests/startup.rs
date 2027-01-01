//! The server as operators run it.

use std::net::TcpListener;
use std::process::{Command, ExitStatus, Stdio};
use std::time::Duration;

use common::transponder;
use nostr_sdk::local_relay::MockRelay;
use nostr_sdk::prelude::*;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader, Lines};
use tokio::net::TcpStream;
use tokio::process::{Child, ChildStdout};
use tokio::time::{sleep, timeout};

mod common;

/// The server with the default configuration.
fn default_server() -> Command {
    let mut command = transponder();
    command.args(["--config", "config/default.toml"]);
    command
}

#[test]
fn a_variable_without_an_effect_is_reported_in_the_log() {
    let output = default_server()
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
    let output = default_server()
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

/// The program while it runs. It ends with the test.
struct Server {
    process: Child,
    log: Lines<BufReader<ChildStdout>>,
}

impl Server {
    fn start(mut command: Command) -> Self {
        command.stdout(Stdio::piped());
        let mut command = tokio::process::Command::from(command);
        let mut process = command.kill_on_drop(true).spawn().unwrap();
        let log = BufReader::new(process.stdout.take().unwrap()).lines();
        Self { process, log }
    }

    /// The next line of the log. It is only shown if the test fails.
    async fn log_line(&mut self) -> Option<String> {
        let line = self.log.next_line().await.unwrap()?;
        println!("{line}");
        Some(line)
    }

    async fn wait_until_logged(&mut self, text: &str) {
        let logged = async { while !self.log_line().await.expect(text).contains(text) {} };
        let logged = timeout(Duration::from_secs(30), logged).await;
        logged.unwrap_or_else(|_| panic!("not in the log after 30 seconds: {text}"));
    }

    fn signal(&self, signal: &str) {
        let pid = self.process.id().unwrap().to_string();
        let kill = Command::new("kill").args([signal, &pid]).status();
        assert!(kill.unwrap().success());
    }

    async fn wait_until_stopped(mut self) -> ExitStatus {
        let stopped = async {
            while self.log_line().await.is_some() {}
            self.process.wait().await.unwrap()
        };
        // Unless configured otherwise, it gives up waiting after 10 seconds.
        let stopped = timeout(Duration::from_secs(8), stopped).await;
        stopped.expect("the server should stop")
    }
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

/// A server that has got a trigger from a relay and is sending the push.
struct SendingServer {
    server: Server,
    health_url: String,
    /// Google was asked to let the server sign in, and has not answered yet.
    google: TcpStream,
    _relay: MockRelay,
}

async fn start_sending_a_push(mut command: Command) -> SendingServer {
    let mdk = include_str!("../src/crypto/fixtures/mdk_push_v2_interop.json");
    let mdk: serde_json::Value = serde_json::from_str(mdk).unwrap();
    let server_key = mdk["server_nostr_secret_hex"].as_str().unwrap();
    let relay = run_relay().await;
    let google = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let account = tempfile::NamedTempFile::new().unwrap();
    let account_json = serde_json::json!({
        "project_id": "test-project",
        "private_key": include_str!("../src/push/fixtures/service_account_key.txt"),
        "client_email": "test@example.com",
        "token_uri": "",
    });
    std::fs::write(account.path(), account_json.to_string()).unwrap();
    let health_address = format!("127.0.0.1:{}", free_port());
    let proxy_url = format!("http://{}", google.local_addr().unwrap());
    for var in [
        "HTTPS_PROXY",
        "https_proxy",
        "ALL_PROXY",
        "all_proxy",
        "NO_PROXY",
        "no_proxy",
    ] {
        command.env_remove(var);
    }
    command.envs([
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
        ("HTTPS_PROXY", &proxy_url),
    ]);
    let server = Server::start(command);

    let health_url = format!("http://{health_address}");
    wait_until("the server is ready", async || {
        let answer = reqwest::get(format!("{health_url}/ready")).await;
        answer.is_ok_and(|answer| answer.status().is_success())
    })
    .await;
    let gift_wrap = Event::from_json(mdk["gift_wrap"].to_string()).unwrap();
    let gift_wrap = wrap_again(&gift_wrap, &Keys::parse(server_key).unwrap());
    assert!(relay.notify_event(gift_wrap));
    let sign_in = timeout(Duration::from_secs(30), google.accept()).await;
    let (mut google, _) = sign_in.expect("the server should sign in").unwrap();
    let mut connect_request = Vec::new();
    let mut buf = [0u8; 256];
    while !connect_request.windows(4).any(|w| w == b"\r\n\r\n") {
        let n = timeout(Duration::from_secs(5), google.read(&mut buf))
            .await
            .expect("the server should send CONNECT")
            .unwrap();
        assert!(n > 0, "unexpected EOF before CONNECT headers");
        connect_request.extend_from_slice(&buf[..n]);
    }
    let connect_request = String::from_utf8_lossy(&connect_request);
    assert!(
        connect_request.starts_with("CONNECT oauth2.googleapis.com:443 "),
        "{connect_request}"
    );
    SendingServer {
        server,
        health_url,
        google,
        _relay: relay,
    }
}

#[cfg(unix)]
#[tokio::test]
async fn the_server_sends_the_push_for_a_trigger_even_if_it_has_to_stop() {
    let mut sending = start_sending_a_push(default_server()).await;
    let metrics = format!("{}/metrics", sending.health_url);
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

    let mut server = sending.server;
    server.signal("-TERM");
    server
        .wait_until_logged("Initiating graceful shutdown")
        .await;
    // Reject the proxy tunnel so the sign-in finishes without reaching Google.
    let answer = b"HTTP/1.1 400 Bad Request\r\ncontent-length: 0\r\n\r\n";
    sending.google.write_all(answer).await.unwrap();
    server.wait_until_logged("OAuth token request failed").await;

    let status = server.wait_until_stopped().await;
    assert!(status.success(), "{status}");
}

#[cfg(unix)]
#[tokio::test]
async fn the_server_does_not_wait_forever_for_a_push() {
    let mut command = default_server();
    command.env("TRANSPONDER_SERVER_SHUTDOWN_TIMEOUT_SECS", "1");
    let mut sending = start_sending_a_push(command).await;

    sending.server.signal("-TERM");

    let timed_out = sending
        .server
        .wait_until_logged("Graceful shutdown timed out");
    // Unless configured otherwise, it would wait for 10 seconds.
    let timed_out = timeout(Duration::from_secs(8), timed_out).await;
    timed_out.expect("the server should give up after a second");
    let status = sending.server.wait_until_stopped().await;
    assert!(status.success(), "{status}");
}

#[cfg(unix)]
#[tokio::test]
async fn a_second_signal_stops_the_server_at_once() {
    let mut sending = start_sending_a_push(default_server()).await;

    sending.server.signal("-INT");
    let shutdown = "Initiating graceful shutdown";
    sending.server.wait_until_logged(shutdown).await;
    sending.server.signal("-INT");

    let status = sending.server.wait_until_stopped().await;
    assert_eq!(status.code(), Some(1));
}

#[cfg(unix)]
#[tokio::test]
async fn a_signal_stops_the_server_while_it_connects() {
    // This relay never answers. The server would wait for 30 seconds and fail.
    let relay = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let relay_url = format!("ws://{}", relay.local_addr().unwrap());
    for signal in ["-INT", "-TERM"] {
        let health_address = format!("127.0.0.1:{}", free_port());
        let mut command = default_server();
        command.envs([
            ("TRANSPONDER_SERVER_PRIVATE_KEY", "7f".repeat(32).as_str()),
            ("TRANSPONDER_RELAYS_CLEARNET", &relay_url),
            (
                "TRANSPONDER_RELAYS_ALLOW_UNENCRYPTED_CLEARNET_RELAYS",
                "true",
            ),
            ("TRANSPONDER_HEALTH_BIND_ADDRESS", &health_address),
            ("TRANSPONDER_METRICS_ENABLED", "false"),
        ]);
        let server = Server::start(command);
        let connection = timeout(Duration::from_secs(30), relay.accept()).await;
        let _connection = connection.expect("the server should connect").unwrap();
        // The health server runs already, but was told not to serve metrics.
        for (path, status) in [("health", 200), ("metrics", 404)] {
            let answer = reqwest::get(format!("http://{health_address}/{path}")).await;
            assert_eq!(answer.unwrap().status(), status, "{path}");
        }

        server.signal(signal);

        let status = server.wait_until_stopped().await;
        assert!(status.success(), "{signal}: {status}");
    }
}
