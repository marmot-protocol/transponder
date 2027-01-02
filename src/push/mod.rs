//! Push notification clients and dispatching.

pub mod apns;
pub mod auth;
pub mod dispatcher;
pub mod fcm;
pub mod retry;

pub use apns::ApnsClient;
pub use dispatcher::PushDispatcher;
pub use fcm::FcmClient;

use std::fs::File;
use std::future::Future;
use std::io::Read;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::de::DeserializeOwned;
use tokio::time::Instant;
use tracing::warn;
use zeroize::Zeroizing;

use crate::crypto::Platform;
use retry::SendAttemptResult;

/// Longest wait for a provider connection to open: DNS, TCP and TLS.
///
/// The time is divided between the provider's addresses, so a dead one does not
/// use it all up. Nothing has been sent yet when it runs out, so the push gets
/// another try.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Longest wait for a provider request, including the connection.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// Idle time before TCP keep-alive probes check whether a provider socket is
/// still alive.
const TCP_KEEPALIVE: Duration = Duration::from_secs(15);

/// Interval between HTTP/2 PING frames on idle provider connections.
///
/// Kept well below common NAT/firewall idle timeouts (60–300s) so silent
/// middlebox drops are detected before the next push burst stalls on a
/// half-open pooled connection.
const HTTP2_KEEP_ALIVE_INTERVAL: Duration = Duration::from_secs(30);

/// Wait for an HTTP/2 PING acknowledgement before dropping a dead pooled
/// connection.
///
/// The PING timer runs from last connection activity, so an idle half-open
/// socket is dropped in the background and a stalled request fails on whichever
/// of this timeout or [`REQUEST_TIMEOUT`] expires first.
const HTTP2_KEEP_ALIVE_TIMEOUT: Duration = Duration::from_secs(10);

/// Maximum number of bytes accepted from an APNs or FCM credential file.
///
/// Legitimate `.p8` ECDSA keys (~250 bytes) and GCP service-account JSON files
/// (~2–4 KiB) are tiny; capping reads at 256 KiB prevents accidental huge files
/// or infinite streams from triggering unbounded allocation while bounding the
/// single preallocated [`Zeroizing`] buffer.
pub(crate) const MAX_CREDENTIAL_FILE_BYTES: usize = 256 * 1024;

/// Maximum number of bytes read from a provider error response before JSON
/// parsing.
///
/// Legitimate APNs/FCM error payloads are tiny (a `reason`/`status` plus a
/// short message). The response body is provider/network-controlled and the
/// HTTP client imposes no size cap, so a hostile or buggy endpoint could stream
/// an arbitrarily large body on an error status. Reading only a bounded prefix
/// keeps a single failing request from buffering an unbounded body into memory.
const MAX_ERROR_BODY_BYTES: usize = 8 * 1024;

/// Clock-skew allowance (seconds) subtracted from `iat` when minting provider
/// auth JWTs.
///
/// A host clock running slightly ahead of the provider's clock makes an `iat`
/// stamped at the exact local second look like it is in the future, which APNs
/// rejects as `403 InvalidProviderToken` (and caches the bad token) and Google
/// OAuth rejects as an assertion issued in the future. Backdating `iat` by this
/// small standard leeway absorbs that skew without meaningfully shortening the
/// usable token lifetime.
const AUTH_JWT_CLOCK_SKEW_LEEWAY_SECS: u64 = 30;

/// A service that delivers pushes to the devices of one platform.
///
/// This is all the dispatcher knows about a service. Queues, limits, further
/// tries, metrics and shutdown are the same for each of them (see
/// [`dispatcher`]).
pub(crate) trait Provider: Send + Sync + 'static {
    /// The platform whose devices the service reaches.
    const PLATFORM: Platform;

    /// Write a device token as the service expects it.
    ///
    /// Returns `None` if the service cannot have issued the token.
    fn encode_token(device_token: &[u8]) -> Option<Zeroizing<String>>;

    /// Try once to send a push to a device.
    ///
    /// `device_token` comes from [`Self::encode_token`]. A service that cannot
    /// reach the device may keep trying until `expires_at`.
    fn send(
        &self,
        device_token: &str,
        expires_at: Instant,
    ) -> impl Future<Output = SendAttemptResult> + Send;
}

/// Read a credential file from `path` using fd-based metadata checks and a
/// single preallocated [`Zeroizing`] buffer.
///
/// Runs blocking filesystem operations on Tokio's blocking pool so the async
/// runtime is never stalled while avoiding `tokio::fs::File`'s internal
/// unzeroized read buffer. On Unix, world-accessible files (`mode & 0o007 != 0`)
/// are refused, group-accessible files (`mode & 0o070 != 0`) emit a warning
/// while allowing startup, and owner-only files succeed silently.
///
/// Errors and warnings name `setting` and never interpolate `path`, because an
/// operator may have mistakenly pasted credential material into the setting.
pub(crate) async fn read_credential_file(
    path: &str,
    setting: &'static str,
) -> std::result::Result<Zeroizing<Vec<u8>>, String> {
    let owned_path = Zeroizing::new(path.to_owned());
    let (bytes, group_mode) =
        tokio::task::spawn_blocking(move || read_credential_file_sync(&owned_path, setting))
            .await
            .map_err(|err| format!("Failed to read the file in {setting}: {err}"))??;

    if let Some(mode) = group_mode {
        warn!(
            setting,
            mode = format_args!("{mode:03o}"),
            "Credential file permissions allow group access; restrict with `chmod 600` if group access is not needed"
        );
    }

    Ok(bytes)
}

/// Blocking fd-based implementation of [`read_credential_file`].
fn read_credential_file_sync(
    path: &str,
    setting: &str,
) -> std::result::Result<(Zeroizing<Vec<u8>>, Option<u32>), String> {
    let failed = |err| format!("Failed to read the file in {setting}: {err}");
    let mut file = File::open(path).map_err(failed)?;
    let metadata = file.metadata().map_err(failed)?;

    #[cfg(unix)]
    let group_mode = {
        use std::os::unix::fs::PermissionsExt;
        let mode = metadata.permissions().mode() & 0o777;
        if mode & 0o007 != 0 {
            return Err(format!(
                "Refusing to load the file in {setting}: permissions {mode:03o} allow world access; restrict with `chmod 600` (or `chmod 640` for a shared service group)"
            ));
        }
        (mode & 0o070 != 0).then_some(mode)
    };
    #[cfg(not(unix))]
    let group_mode: Option<u32> = None;

    let file_len = metadata.len();
    if file_len > MAX_CREDENTIAL_FILE_BYTES as u64 {
        return Err(format!(
            "Refusing to load the file in {setting}: size exceeds {MAX_CREDENTIAL_FILE_BYTES} bytes"
        ));
    }

    // Preallocate one fixed buffer sized for the file plus an EOF probe byte
    // (or the full cap when metadata reports 0 bytes, such as a pipe or
    // non-regular file). Reading directly into this slice avoids growing `Vec`
    // reallocations that would leave earlier credential copies unzeroized in
    // freed heap memory.
    let buf_len = if file_len == 0 {
        MAX_CREDENTIAL_FILE_BYTES
    } else {
        file_len as usize
    } + 1;
    let mut buf = Zeroizing::new(vec![0u8; buf_len]);
    let mut total = 0;
    while total < buf.len() {
        match file.read(&mut buf[total..]) {
            Ok(0) => break,
            Ok(n) => total += n,
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(failed(err)),
        }
    }
    if total == buf.len() {
        return Err(format!(
            "Refusing to load the file in {setting}: size exceeds {MAX_CREDENTIAL_FILE_BYTES} bytes or grew while reading"
        ));
    }
    buf.truncate(total);
    if buf.is_empty() {
        return Err(format!("The file in {setting} is empty"));
    }

    Ok((buf, group_mode))
}

#[derive(Debug)]
pub(crate) enum BoundedJsonBodyError {
    TooLarge,
    Read(reqwest::Error),
    Parse,
}

/// Start building a provider's HTTP client with the shared timeouts,
/// keep-alive probes, and transport hardening.
///
/// Redirects and automatic `Referer` headers are disabled so bearer
/// credentials, POST payloads, and APNs device-token paths cannot leak across
/// redirects. Production builds enforce HTTPS-only requests; unit tests allow
/// loopback HTTP mock servers.
fn http_client_builder() -> reqwest::ClientBuilder {
    http_client_builder_with_https_only(cfg!(not(test)))
}

/// Shared provider HTTP client configuration with an explicit `https_only`
/// toggle so unit tests can exercise the production HTTPS-only setting directly.
fn http_client_builder_with_https_only(https_only: bool) -> reqwest::ClientBuilder {
    reqwest::Client::builder()
        .connect_timeout(CONNECT_TIMEOUT)
        .timeout(REQUEST_TIMEOUT)
        .tcp_keepalive(Some(TCP_KEEPALIVE))
        .http2_keep_alive_interval(Some(HTTP2_KEEP_ALIVE_INTERVAL))
        .http2_keep_alive_timeout(HTTP2_KEEP_ALIVE_TIMEOUT)
        .http2_keep_alive_while_idle(true)
        .redirect(reqwest::redirect::Policy::none())
        .referer(false)
        .https_only(https_only)
}

/// Read at most `max_bytes` of a response body and deserialize the bounded
/// prefix as JSON.
///
/// If the server declares a body larger than the cap, the helper returns before
/// reading it. Otherwise the body is streamed chunk by chunk and reading stops
/// as soon as the cap is reached, so the full body is never buffered. Returns
/// Returns an explicit error for body-read IO, over-cap, and parse failures so
/// callers can distinguish transient transport failure from permanent malformed
/// provider payloads.
///
/// The intermediate buffer is zeroized on drop because some callers parse
/// credential-bearing bodies through it (the FCM OAuth token success body).
async fn parse_bounded_json_body<T: DeserializeOwned>(
    mut response: reqwest::Response,
    max_bytes: usize,
) -> Result<T, BoundedJsonBodyError> {
    if response
        .content_length()
        .is_some_and(|len| len > max_bytes as u64)
    {
        return Err(BoundedJsonBodyError::TooLarge);
    }

    let mut body = zeroize::Zeroizing::new(Vec::new());

    loop {
        match response.chunk().await {
            Ok(Some(chunk)) => {
                if body.len() + chunk.len() > max_bytes {
                    // The body is larger than any legitimate payload for this
                    // call site; stop reading and fall back to the default.
                    return Err(BoundedJsonBodyError::TooLarge);
                }
                body.extend_from_slice(&chunk);
            }
            Ok(None) => break,
            Err(error) => return Err(BoundedJsonBodyError::Read(error)),
        }
    }

    serde_json::from_slice(&body).map_err(|_| BoundedJsonBodyError::Parse)
}

/// Read at most [`MAX_ERROR_BODY_BYTES`] of a provider error response and
/// deserialize the bounded prefix as JSON. See [`parse_bounded_json_body`].
async fn parse_bounded_error_body<T: DeserializeOwned>(response: reqwest::Response) -> Option<T> {
    parse_bounded_json_body(response, MAX_ERROR_BODY_BYTES)
        .await
        .ok()
}

/// Unix time in whole seconds. A clock from before 1970 counts as 1970; no TLS
/// connection opens with it anyway.
#[must_use]
fn unix_seconds(time: SystemTime) -> u64 {
    let since_1970 = time.duration_since(UNIX_EPOCH);
    since_1970.unwrap_or_default().as_secs()
}

/// Compute the `iat`/`exp` claims for a provider auth JWT from the current Unix
/// time `now_secs`.
///
/// `iat` is backdated by [`AUTH_JWT_CLOCK_SKEW_LEEWAY_SECS`] to tolerate a fast
/// host clock, and `exp` is derived from the backdated `iat` plus
/// `max_lifetime_secs` so the token stays within the provider's maximum lifetime
/// (APNs and Google both cap it at 3600 seconds). `iat` saturates at 0 to stay
/// robust for clocks reporting a time within the leeway of the Unix epoch.
#[must_use]
fn auth_jwt_iat_exp(now_secs: u64, max_lifetime_secs: u64) -> (u64, u64) {
    let iat = now_secs.saturating_sub(AUTH_JWT_CLOCK_SKEW_LEEWAY_SECS);
    (iat, iat + max_lifetime_secs)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{mock_apns, mock_fcm};
    use serde::Deserialize;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio::time::timeout;
    use wiremock::matchers::{any, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    #[derive(Debug, Deserialize, PartialEq, Eq)]
    struct TestError {
        reason: String,
    }

    async fn parse_body(body: String) -> Option<TestError> {
        let mock_server = MockServer::builder().start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(400).set_body_string(body))
            .expect(1)
            .mount(&mock_server)
            .await;

        let response = reqwest::Client::new()
            .get(mock_server.uri())
            .send()
            .await
            .unwrap();

        parse_bounded_error_body::<TestError>(response).await
    }

    #[tokio::test]
    async fn test_parses_small_error_body() {
        let parsed = parse_body(r#"{"reason":"BadDeviceToken"}"#.to_string()).await;
        assert_eq!(
            parsed,
            Some(TestError {
                reason: "BadDeviceToken".to_string()
            })
        );
    }

    #[tokio::test]
    async fn test_returns_none_for_non_json_body() {
        let parsed = parse_body("not json at all".to_string()).await;
        assert_eq!(parsed, None);
    }

    #[tokio::test]
    async fn test_returns_none_for_empty_body() {
        let parsed = parse_body(String::new()).await;
        assert_eq!(parsed, None);
    }

    #[tokio::test]
    async fn test_oversized_body_falls_back_without_parsing_whole_body() {
        // A hostile/buggy endpoint returns a valid-JSON error whose `reason`
        // value alone is far larger than any legitimate payload. The helper
        // must refuse to buffer/parse the whole body and fall back to `None`
        // rather than materializing the multi-megabyte string.
        let padding = "A".repeat(4 * 1024 * 1024);
        let huge_body = format!(r#"{{"reason":"{padding}"}}"#);
        assert!(huge_body.len() > MAX_ERROR_BODY_BYTES);

        let parsed = parse_body(huge_body).await;
        assert_eq!(parsed, None);
    }

    #[tokio::test]
    async fn test_body_at_limit_is_still_parsed() {
        // A body up to the cap is read and parsed normally.
        let reason_len = MAX_ERROR_BODY_BYTES - r#"{"reason":""}"#.len();
        let reason = "A".repeat(reason_len);
        let body = format!(r#"{{"reason":"{reason}"}}"#);
        assert_eq!(body.len(), MAX_ERROR_BODY_BYTES);

        let parsed = parse_body(body).await;
        assert_eq!(parsed, Some(TestError { reason }));
    }

    #[tokio::test]
    async fn the_provider_learns_when_a_push_expires() {
        let server = MockServer::builder().start().await;
        let accept = Mock::given(any()).respond_with(ResponseTemplate::new(200));
        accept.mount(&server).await;
        let expiry = SystemTime::now() + Duration::from_secs(3600);
        let mut apns = mock_apns();
        apns.base_url = server.uri();
        apns.token_cache.seed("token", expiry).await;
        let mut fcm = mock_fcm();
        fcm.send_url = server.uri();
        fcm.token_cache.seed("token", expiry).await;

        let expires_at = Instant::now() + Duration::from_secs(600);
        apns.send("aabbcc", expires_at).await;
        fcm.send("aabbcc", expires_at).await;

        // APNs wants a point in time, and FCM the time that is left.
        let requests = server.received_requests().await.unwrap();
        let apns = requests[0].headers["apns-expiration"].to_str().unwrap();
        let apns = apns.parse::<u64>().unwrap() - unix_seconds(SystemTime::now());
        let fcm: serde_json::Value = requests[1].body_json().unwrap();
        let fcm = fcm["message"]["android"]["ttl"].as_str().unwrap();
        let fcm = fcm.strip_suffix('s').unwrap().parse().unwrap();
        for seconds_left in [apns, fcm] {
            assert!((540..=600).contains(&seconds_left), "{seconds_left}");
        }
    }

    #[tokio::test]
    async fn a_provider_that_does_not_answer_is_given_up() {
        let provider = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = provider.local_addr().unwrap();
        let expiry = SystemTime::now() + Duration::from_secs(3600);
        let mut apns = mock_apns();
        apns.token_cache.seed("token", expiry).await;
        let mut fcm = mock_fcm();
        fcm.token_cache.seed("token", expiry).await;

        // The request gets no answer, and then the TLS connection never opens.
        for (scheme, was_sent) in [("http", true), ("https", false)] {
            apns.base_url = format!("{scheme}://{address}");
            fcm.send_url = format!("{scheme}://{address}");
            let pushes = async {
                let expires_at = Instant::now();
                tokio::join!(
                    apns.send("aabbcc", expires_at),
                    fcm.send("aabbcc", expires_at)
                )
            };
            // With a paused clock, the timeouts pass at once. It must not stop
            // before both have sent something, or connecting could time out.
            let pause = async {
                let (first, _) = provider.accept().await.unwrap();
                let (second, _) = provider.accept().await.unwrap();
                first.readable().await.unwrap();
                second.readable().await.unwrap();
                tokio::time::pause();
                (first, second)
            };
            let both = async { tokio::join!(pushes, pause) };
            let ((apns, fcm), _connections) = timeout(Duration::from_secs(60), both)
                .await
                .expect("both give up");
            tokio::time::resume();

            for result in [apns, fcm] {
                // Only what was not sent can be sent again without a doubt.
                let error = match result {
                    SendAttemptResult::Permanent(error) if was_sent => error.to_string(),
                    SendAttemptResult::Retriable(failure) if !was_sent => failure.error,
                    result => panic!("{scheme}: {result:?}"),
                };
                assert!(error.contains("timed out"), "{error}");
                // The URL of an APNs request contains the device token (#172).
                assert!(!error.contains("aabbcc"), "{error}");
            }
        }
    }

    #[test]
    fn auth_jwt_iat_is_backdated_by_the_clock_skew_leeway() {
        let now = 1_700_000_000;
        let (iat, _exp) = auth_jwt_iat_exp(now, 3600);
        assert_eq!(iat, now - AUTH_JWT_CLOCK_SKEW_LEEWAY_SECS);
    }

    #[test]
    fn auth_jwt_exp_is_max_lifetime_after_the_backdated_iat() {
        let now = 1_700_000_000;
        let (iat, exp) = auth_jwt_iat_exp(now, 3600);
        // exp must stay within the provider max lifetime measured from iat,
        // not from now, so the whole window fits under the 3600s cap.
        assert_eq!(exp - iat, 3600);
        assert_eq!(exp, now - AUTH_JWT_CLOCK_SKEW_LEEWAY_SECS + 3600);
    }

    #[test]
    fn auth_jwt_iat_saturates_at_epoch() {
        // A clock reporting a time within the leeway of the Unix epoch must not
        // underflow; iat saturates at 0.
        let (iat, exp) = auth_jwt_iat_exp(5, 3600);
        assert_eq!(iat, 0);
        assert_eq!(exp, 3600);
    }

    #[tokio::test]
    async fn http_client_does_not_follow_redirects() {
        let server = MockServer::builder().start().await;
        Mock::given(method("POST"))
            .and(path("/redirected"))
            .respond_with(ResponseTemplate::new(200))
            .expect(0)
            .mount(&server)
            .await;
        let client = http_client_builder().build().unwrap();

        for (endpoint, status) in [("/307", 307u16), ("/308", 308u16)] {
            Mock::given(method("POST"))
                .and(path(endpoint))
                .respond_with(
                    ResponseTemplate::new(status)
                        .insert_header("location", format!("{}/redirected", server.uri())),
                )
                .expect(1)
                .mount(&server)
                .await;

            let response = client
                .post(format!("{}{endpoint}", server.uri()))
                .header("authorization", "bearer secret")
                .body("payload")
                .send()
                .await
                .unwrap();

            assert_eq!(response.status().as_u16(), status);
        }
    }

    #[tokio::test]
    async fn https_only_client_rejects_plain_http_requests() {
        let server = MockServer::builder().start().await;
        Mock::given(any())
            .respond_with(ResponseTemplate::new(200))
            .expect(0)
            .mount(&server)
            .await;
        let client = http_client_builder_with_https_only(true).build().unwrap();

        let error = client
            .post(format!("{}/push", server.uri()))
            .send()
            .await
            .unwrap_err();
        assert!(error.is_builder(), "expected scheme rejection: {error}");
    }

    /// Minimal HTTP/2 frame reader/responder used to prove idle keep-alive PINGs
    /// evict dead pooled connections before the next push burst stalls.
    async fn read_h2_frame(stream: &mut tokio::net::TcpStream) -> std::io::Result<(u8, u8, u32)> {
        let mut header = [0u8; 9];
        stream.read_exact(&mut header).await?;
        let len = ((header[0] as usize) << 16) | ((header[1] as usize) << 8) | (header[2] as usize);
        let frame_type = header[3];
        let flags = header[4];
        let stream_id =
            u32::from_be_bytes([header[5], header[6], header[7], header[8]]) & 0x7fff_ffff;
        let mut payload = vec![0u8; len];
        stream.read_exact(&mut payload).await?;
        Ok((frame_type, flags, stream_id))
    }

    async fn serve_one_h2_ok(stream: &mut tokio::net::TcpStream) {
        // Server SETTINGS frame (empty).
        stream
            .write_all(&[0, 0, 0, 4, 0, 0, 0, 0, 0])
            .await
            .unwrap();
        let mut preface = [0u8; 24];
        stream.read_exact(&mut preface).await.unwrap();
        assert_eq!(&preface, b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");

        loop {
            let (frame_type, flags, stream_id) = read_h2_frame(stream).await.unwrap();
            if frame_type == 4 && (flags & 1) == 0 {
                // SETTINGS ACK.
                stream
                    .write_all(&[0, 0, 0, 4, 1, 0, 0, 0, 0])
                    .await
                    .unwrap();
            } else if frame_type == 1 {
                // HEADERS :status=200 (HPACK static index 8 => 0x88), END_STREAM | END_HEADERS.
                let mut resp = [0, 0, 1, 1, 5, 0, 0, 0, 0, 0x88];
                resp[5..9].copy_from_slice(&stream_id.to_be_bytes());
                stream.write_all(&resp).await.unwrap();
                break;
            }
        }
    }

    #[tokio::test]
    async fn idle_http2_keep_alive_evicts_half_open_connection() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/push", listener.local_addr().unwrap());
        let client = http_client_builder()
            .http2_prior_knowledge()
            .build()
            .unwrap();

        let (first_resp, mut conn1) = tokio::join!(client.post(&url).send(), async {
            let (mut stream, _) = listener.accept().await.unwrap();
            serve_one_h2_ok(&mut stream).await;
            stream
        });
        assert_eq!(first_resp.unwrap().status(), reqwest::StatusCode::OK);

        // Simulate a silent NAT/firewall drop on the idle connection: advance
        // virtual time past the keep-alive interval while paused, then resume
        // real time before reading the loopback socket so paused-clock
        // auto-advance cannot race OS socket readiness against the timeout.
        tokio::time::pause();
        tokio::time::sleep(HTTP2_KEEP_ALIVE_INTERVAL + Duration::from_secs(1)).await;
        tokio::time::resume();

        let ping_seen = timeout(Duration::from_secs(5), async {
            loop {
                let (frame_type, flags, stream_id) = read_h2_frame(&mut conn1).await.unwrap();
                if frame_type == 6 && flags == 0 && stream_id == 0 {
                    break;
                }
            }
        })
        .await;
        assert!(ping_seen.is_ok(), "idle HTTP/2 connection must send a PING");

        // Never send a PING ACK. Advance virtual time past the keep-alive
        // timeout so hyper closes conn1, then resume real time before awaiting
        // the loopback FIN.
        tokio::time::pause();
        tokio::time::sleep(HTTP2_KEEP_ALIVE_TIMEOUT + Duration::from_secs(1)).await;
        tokio::time::resume();

        let closed = timeout(Duration::from_secs(5), async {
            let mut buf = [0u8; 64];
            while conn1.read(&mut buf).await.unwrap_or(0) > 0 {}
        })
        .await;
        assert!(
            closed.is_ok(),
            "unanswered HTTP/2 keep-alive PING must close the dead connection"
        );

        // Next request must open a fresh TCP connection rather than stalling on conn1.
        let (second_resp, _conn2) = timeout(Duration::from_secs(5), async {
            tokio::join!(client.post(&url).send(), async {
                let (mut stream, _) = listener.accept().await.unwrap();
                serve_one_h2_ok(&mut stream).await;
                stream
            })
        })
        .await
        .expect("second request must open a fresh connection instead of stalling");
        assert_eq!(second_resp.unwrap().status(), reqwest::StatusCode::OK);
    }

    #[tokio::test]
    async fn read_credential_file_preallocates_exact_buffer_and_enforces_size_cap() {
        let dir = tempfile::tempdir().unwrap();
        let exact_path = dir.path().join("exact-cap-marker.key");
        let exact_bytes = vec![b'k'; MAX_CREDENTIAL_FILE_BYTES];
        std::fs::write(&exact_path, &exact_bytes).unwrap();
        let over_path = dir.path().join("over-cap-marker.key");
        std::fs::write(&over_path, vec![b'k'; MAX_CREDENTIAL_FILE_BYTES + 1]).unwrap();
        #[cfg(unix)]
        {
            use std::fs::{Permissions, set_permissions};
            use std::os::unix::fs::PermissionsExt;
            set_permissions(&exact_path, Permissions::from_mode(0o600)).unwrap();
            set_permissions(&over_path, Permissions::from_mode(0o600)).unwrap();
        }

        let loaded = read_credential_file(exact_path.to_str().unwrap(), "test.credential_path")
            .await
            .unwrap();
        assert_eq!(loaded.as_slice(), exact_bytes.as_slice());
        assert_eq!(loaded.capacity(), MAX_CREDENTIAL_FILE_BYTES + 1);

        let err = read_credential_file(over_path.to_str().unwrap(), "test.credential_path")
            .await
            .unwrap_err();
        assert!(err.contains("test.credential_path"), "{err}");
        assert!(err.contains("size exceeds"), "{err}");
        assert!(!err.contains("over-cap-marker"), "{err}");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn read_credential_file_checks_symlink_targets_and_non_regular_pipes() {
        use std::fs::{Permissions, set_permissions};
        use std::io::Write;
        use std::os::unix::fs::{PermissionsExt, symlink};
        use std::process::Command;

        let dir = tempfile::tempdir().unwrap();

        // Symlink checks inspect the opened target fd via fstat, not the symlink's 0777 mode.
        let target = dir.path().join("symlink-target-marker.key");
        let link = dir.path().join("symlink-link-marker.key");
        std::fs::write(&target, b"target-secret").unwrap();
        symlink(&target, &link).unwrap();

        set_permissions(&target, Permissions::from_mode(0o600)).unwrap();
        let loaded = read_credential_file(link.to_str().unwrap(), "test.credential_path")
            .await
            .unwrap();
        assert_eq!(loaded.as_slice(), b"target-secret");
        assert_eq!(loaded.capacity(), b"target-secret".len() + 1);

        set_permissions(&target, Permissions::from_mode(0o644)).unwrap();
        let err = read_credential_file(link.to_str().unwrap(), "test.credential_path")
            .await
            .unwrap_err();
        assert!(err.contains("test.credential_path"), "{err}");
        assert!(err.contains("644"), "{err}");
        assert!(!err.contains("symlink-"), "{err}");

        // Opening an owner-only directory passes fstat and fails during read without leaking path.
        let subdir = dir.path().join("dir-marker");
        std::fs::create_dir(&subdir).unwrap();
        set_permissions(&subdir, Permissions::from_mode(0o700)).unwrap();
        let err = read_credential_file(subdir.to_str().unwrap(), "test.credential_path")
            .await
            .unwrap_err();
        assert!(
            err.contains("Failed to read the file in test.credential_path"),
            "{err}"
        );
        assert!(!err.contains("dir-marker"), "{err}");

        // Non-regular file (FIFO, metadata.len() == 0): reads within cap and rejects overflow.
        let fifo = dir.path().join("pipe-marker.fifo");
        let status = Command::new("mkfifo")
            .args(["-m", "600"])
            .arg(&fifo)
            .status()
            .unwrap();
        assert!(status.success(), "mkfifo failed: {status}");
        set_permissions(&fifo, Permissions::from_mode(0o600)).unwrap();

        let fifo_writer = fifo.clone();
        let writer = std::thread::spawn(move || {
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .open(&fifo_writer)
                .unwrap();
            file.write_all(b"pipe-secret").unwrap();
        });
        let loaded = timeout(
            Duration::from_secs(5),
            read_credential_file(fifo.to_str().unwrap(), "test.credential_path"),
        )
        .await
        .expect("FIFO read should finish")
        .unwrap();
        writer.join().unwrap();
        assert_eq!(loaded.as_slice(), b"pipe-secret");

        let fifo_writer = fifo.clone();
        let writer = std::thread::spawn(move || {
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .open(&fifo_writer)
                .unwrap();
            let _ = file.write_all(&vec![b'x'; MAX_CREDENTIAL_FILE_BYTES + 1]);
        });
        let err = timeout(
            Duration::from_secs(5),
            read_credential_file(fifo.to_str().unwrap(), "test.credential_path"),
        )
        .await
        .expect("oversized FIFO read should finish")
        .unwrap_err();
        writer.join().unwrap();
        assert!(err.contains("test.credential_path"), "{err}");
        assert!(err.contains("grew while reading"), "{err}");
        assert!(!err.contains("pipe-marker"), "{err}");
    }
}
