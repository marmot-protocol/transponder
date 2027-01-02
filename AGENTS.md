# AGENTS.md

## Project Overview

Transponder is a privacy-preserving push notification server targeting the adopted [Marmot push-notifications feature](https://github.com/marmot-protocol/marmot/blob/master/features/push-notifications.md) and [Nostr transport binding](https://github.com/marmot-protocol/marmot/blob/master/transports/nostr.md). It listens for gift-wrapped Nostr events (kind 1059) on configured relays, decrypts notification triggers, and dispatches content-free push notifications to APNs and FCM. APNs delivery is silent by default and may use the opt-in, product-neutral `generic_alert` or `mutable_alert` modes.

The Marmot repository's adopted surface documents are normative. The MIP-era documents are deprecated; use [mip-coverage.md](https://github.com/marmot-protocol/marmot/blob/master/mip-coverage.md) only as a historical map. The current source implements the adopted `marmot-push-v1` server surface and the draft `marmot-push-v2` server surface side by side, and must retain exact wire compatibility with both. v2 is enabled only when a server KEM key is configured; see [docs/marmot-push-v2-conformance.md](docs/marmot-push-v2-conformance.md).

MIP-05 support was retired on October 13, 2026. The [`release/mip05-v1`](https://github.com/marmot-protocol/transponder/tree/release/mip05-v1) branch and immutable [`transponder-mip05-v1.0.0`](https://github.com/marmot-protocol/transponder/releases/tag/transponder-mip05-v1.0.0) release are preserved for historical reference only. The line is no longer maintained and receives no security, provider-compatibility, or operational fixes. Treat MIP-05-only issues as retired legacy work; do not target new fixes to that branch. `master` is the maintained Marmot Push v1 line and must not regain MIP-05 wire compatibility.

Key properties:
- **No persisted secrets or message/user content**: Device tokens, trigger plaintext, content hashes, message content, group identifiers, and recipient linkage are never persisted.
- **Privacy-preserving**: Cannot learn message content, sender/recipient identities, or group membership
- **Nostr-native**: Subscribes to relays for incoming events (not an HTTP server for notifications)
- **Multi-network**: Supports both ClearNet and Tor (.onion) relays

## Git Worktrees

When working on tasks that require separate git worktrees (e.g., any time you're working on a distinct task like an issue or bug fix), always create them in the `trees/` directory at the project root. This keeps worktrees organized and separated from the main working directory.

## Build Commands

```bash
# Install dependencies and build
cargo build

# Build release binary
cargo build --release

# Run the server (requires config)
cargo run -- --config config/default.toml

# Run with environment variable overrides
TRANSPONDER_SERVER_PRIVATE_KEY=<hex_key> cargo run -- --config config/default.toml
```

## Test Commands

```bash
# Run all tests
cargo test

# Run tests with output
cargo test -- --nocapture

# Run specific test module
cargo test crypto::
cargo test push::
cargo test config::

# Check code without building
cargo check

# Run clippy lints
cargo clippy -- -D warnings

# Format code
cargo fmt

# Run test coverage (requires cargo-llvm-cov)
cargo install cargo-llvm-cov
rustup component add llvm-tools-preview
cargo llvm-cov --html
```

## Code Style

- Use `rustfmt` for formatting (run `cargo fmt` before committing when working outside the `just ci` flow)
- Follow Rust API guidelines: https://rust-lang.github.io/api-guidelines/
- Use `thiserror` for error types in library code
- Use `anyhow` for error propagation in main/tests
- Prefer `tracing` macros over `println!` for any output
- All public items must have documentation comments
- Use `#[must_use]` on functions that return values that shouldn't be ignored
- Run `cargo clippy -- -D warnings` and fix all warnings before committing

## Architecture

```
src/
├── main.rs           # Entry point, CLI args
├── app.rs            # Server startup, event loop and shutdown
├── config.rs         # Configuration loading (TOML + env vars)
├── keys.rs           # The server's own keys: loading, creating and showing them
├── error.rs          # Error types using thiserror
├── shutdown.rs       # The signals that stop the server (SIGTERM/SIGINT)
├── telemetry.rs      # Logging and error reports to GlitchTip
├── crypto/
│   ├── mod.rs        # Module exports
│   ├── token.rs      # marmot-push-v1 token decryption (ECDH + HKDF + ChaCha20-Poly1305)
│   ├── token_v2.rs   # marmot-push-v2 KEM keyring and HPKE X-Wing token decryption
│   └── nip59.rs      # NIP-59 gift wrap/seal handling
├── nostr/
│   ├── mod.rs        # Module exports
│   ├── client.rs     # Relay connections (ClearNet + Tor via nostr-sdk)
│   ├── transport.rs  # Bounded ClearNet WebSocket transport, cached TLS config, and .onion host checks
│   ├── tor_transport.rs # Optional embedded-Arti WebSocket transport (--features tor)
│   ├── intake.rs     # Takes new gift wraps from relay messages, before nostr-sdk
│   ├── relays.rs     # Which relays are connected, and which send new gift wraps
│   └── events/       # Notification-trigger processing, replay protection, and admission
├── push/
│   ├── mod.rs        # Module exports and the `Provider` trait
│   ├── apns.rs       # APNs HTTP/2 client with JWT token auth
│   ├── fcm.rs        # FCM v1 API client with OAuth2
│   ├── retry.rs      # Which failed pushes get another try, and when
│   └── dispatcher/   # Push routing with per-provider lanes (100 concurrent requests each)
├── server/
│   ├── mod.rs        # Module exports
│   └── health.rs     # Health check HTTP endpoints (/health, /ready, /metrics)
└── metrics.rs        # Prometheus metrics collection
```

## Key Implementation Details

### Marmot Push Token Decryption (crypto/token.rs)
- Uses ECDH with secp256k1 for key agreement and rejects an all-zero `shared_x`
- HKDF-SHA256 uses salt `marmot-push-token-v1` and info `marmot-push-token-encryption`
- ChaCha20-Poly1305 for authenticated encryption
- Length-prefixed plaintext: platform byte, u16 big-endian token length, device token, ignored random padding
- Platform byte: 0x01 = APNs, 0x02 = FCM

### Marmot Push v2 Token Decryption (crypto/token_v2.rs)
- HPKE Base mode: `MLKEM768-X25519` (X-Wing, `kem_id 0x647a`, hpke-rs `XWingDraft06`), HKDF-SHA384, ChaCha20Poly1305, empty AAD
- `EncryptedTokenV2` is 2,170 bytes: `kem_id[2] || server_key_id[8] || enc[1120] || ciphertext[1040]`
- `server_key_id = SHA-256("marmot-push-server-key-v2" || 0x647a || server_kem_pk)[..8]`; `info = "marmot-push-token-v2" || 0x647a || server_nostr_pubkey[32] || server_key_id[8]`
- `PushV2Keyring` holds the active keypair first, then grace-retained keypairs, caches `Hpke`, per-key `hpke_infos`, and `HpkePrivateKey`, and runs `select` to reject a foreign `kem_id` or unknown `server_key_id` before rate limiting or HPKE work
- Private keys are 32-byte X-Wing seeds; the public key is regenerated from the seed at startup

### Relay Intake (nostr/intake.rs)
- Wraps the WebSocket transport (`ClearnetTransport` in `nostr/transport.rs`, or `TorTransport` when onion relays are configured; both share 2 MiB frame/message caps and a cached `rustls` `ring` + `webpki-roots` TLS config, and `ClearnetTransport` fails closed on `.onion` / rooted `.onion.` hosts) and handles every message in its relay's own read loop, in the order sent, so EOSE separates stored events from new ones
- Startup rejects relay URLs with credentials, `?query` strings (including bare `?`), `#fragments`, or non-canonical/rooted `.onion.` hosts
- Takes gift wraps before nostr-sdk sees them: live-subscription check, synchronous outer `created_at` age bound (`<= 48h15m`) and exact lowercase `"p"` tag check (canonical server pubkey hex), dedup by event ID across relays, tag-value/expiry checks and blocking-pool signature verification (`available_parallelism().clamp(2, 16)`), then a bounded queue that slows relays down instead of dropping events
- Passes other readable messages on to nostr-sdk, but of events only the server's own kind 10050 list, checked like a gift wrap: nostr-sdk logs a message it rejects in full

### Relay State (nostr/relays.rs)
- Connections report every change themselves: the intake when a relay is connected, sends EOSE or CLOSED, and is lost. There is no second source, such as the status nostr-sdk keeps, and nothing is polled
- A single loop (`RelayClient::stay_subscribed`) sends the subscription requests that are due: at once for a new connection, later after a CLOSED, an EOSE timeout (30 s, emitting best-effort `CLOSE` before retrying with capped exponential backoff `2s..=60s`), or a send failure. A subscription must stay live for 60 s before a later `CLOSED` resets backoff
- Kind 10050 inbox-relay-list publishing is tracked and retried independently per configured relay; `transponder_inbox_relay_publish_failed_total` counts each failed per-relay publish attempt
- `/ready` and the relay gauges read this state when they are asked

### Event Processing (nostr/events/)
- Runtime is explicitly bounded (`worker_threads <= 32`, `max_blocking_threads = 64`), and NIP-59 unwrap/parse and batch token decryption run on Tokio's blocking pool under a bounded semaphore (`available_parallelism().clamp(2, 32)`)
- NIP-59 unwrap enforces empty seal tags, verifies optional `rumor.id`, wraps `seal_json`, `rumor_json`, and `content` in `Zeroizing`, and requires kind 446 `rumor.created_at` within `[now - 1h, now + 10m]`
- Replay protection retains `(v, SHA-256(decoded kind 446 content))` keys in a sharded in-memory LRU (`SeenEventStore`, up to 16 `std::sync::Mutex` stripes with per-process `RandomState` hasher and immediate lookup-time expiry) for up to `dedup_retention_secs` (`1..=3600`); it never keys on outer gift-wrap IDs or persists trigger state. Deduplication is trigger-level: if at least one push in a multi-token trigger is admitted, the trigger is marked processed even if sibling tokens were rate-limited, preventing duplicate pushes on redelivery
- The parser requires `["v", "marmot-push-v1"]` or `["v", "marmot-push-v2"]` as the rumor's only tag (v2 only when a KEM key is configured) and standard padded base64 content of 1,084-byte (v1) or 2,170-byte (v2) chunks
- Silently ignores invalid, stale, or replayed notification triggers as local push hygiene under the adopted feature
- Has no limit on events in total: anyone could use it up and keep every push out. `max_concurrent_event_processing` bounds in-flight tasks (while the crypto semaphore bounds blocking CPU work), and relays are read more slowly when it is reached
- Logs what any sender can cause at debug level at most. Otherwise senders would decide how much is logged. Where an error about a device token can also mean a wrong setting, the push clients warn once
- Concurrent push dispatch (doesn't wait for completion)

### Rate Limiting (rate_limiter.rs)
- Limits hold in any 60 seconds and any 60 minutes; a use counts for up to a sixth longer (70 seconds, 70 minutes), never shorter
- Remembers per key a hash that means nothing outside the process, and use counts for slots of 10 seconds and 10 minutes: never the key itself or the exact time of a use. Forgets a key at most 71 minutes after its last use
- `charge` returns a `Charge` that leaves no trace when dropped; call `keep` once the work it pays for is on its way
- A full limiter forgets the key with the oldest last use, even one at a limit. If it refused new keys instead, a sender could fill it and block every new device

### Push Dispatcher (push/dispatcher/)
- Each configured provider has its own lane with two limits: 100 requests in progress, and 10,000 pushes in total. So a throttled or failing provider cannot stall the other
- Each lane keeps a 5-minute LRU negative cache (`invalid_tokens.rs`: up to 100,000 keyed 128-bit `HMAC-SHA256` digests with a random `Zeroizing<[u8; 32]>` key, lookup-time expiry + 60 s sweep) that drops repeated provider-rejected tokens as `invalid_token` before queueing or contacting the provider
- Push HTTP clients use 15 s TCP keep-alive, 30 s/10 s idle HTTP/2 PING keep-alive, no redirects or automatic `Referer`, and HTTPS-only in production. FCM validates `token_uri` is empty or `https://oauth2.googleapis.com/token`; OAuth honors `Retry-After` across callers (`100ms..=5m`) and applies a 30 s cooldown on permanent mint failures. APNs validates `apns.bundle_id` as an HTTP header value, pre-serializes static payload/headers, sanitizes error `reason` strings before logging, and treats `403 TooManyProviderTokenUpdates` as throttled (honoring `Retry-After`, preserving the cached JWT, leaving `/ready` unaffected). Both clients cache pre-formatted `Arc<Zeroizing<String>>` `Authorization` headers. Unparseable/empty/oversized FCM `400` bodies classify as `Permanent`, not `InvalidToken`
- Each push is a task until it ends. It has no request in progress while it waits for another try, so failed pushes do not hold up new ones
- A lane knows its provider only through the `Provider` trait (push/mod.rs): how it writes a device token, and how to try once to send a push. The rest is the same code for every provider
- The lane sends a failed push again until it is five minutes old, counted from when the lane accepted it. Clients only say what kind of failure it was, and push/retry.rs how long to wait. What the provider may already have is never sent again; retries cancelled by shutdown record `transponder_push_failed_total{reason="shutdown"}`
- A push is valid for 24 hours from when the lane accepted it. Every try tells the provider this same moment, so another try does not make it last longer
- Every failed try counts against readiness at once, unless the provider only throttles the server (`429` or APNs `403 TooManyProviderTokenUpdates`) or asks it to sign in again. If only pushes that were given up counted, an outage would show minutes late
- Logs at most one warning a minute about failed pushes for each provider
- Batch admission is atomic per lane; a full lane rejects only its own share, and the processor refunds those tokens' rate-limit charges
- Graceful shutdown waits for in-flight requests within `server.shutdown_timeout_secs` (`1..=300`), reserving up to 2 s at the end to disconnect relays and shut down embedded Tor

### Health Server (server/health.rs)
- `/health` - Always returns 200 OK (liveness)
- `/ready` - Returns 200 if a relay has a live gift-wrap subscription (EOSE received) AND at least one push service is configured and delivering
- `/metrics` - Prometheus metrics endpoint (when metrics enabled); simultaneous scrapes coalesce onto one detached blocking render, and `Metrics` is wrapped in `Arc` with lazy `OnceLock` static label handles
- Enforces a 128-connection TCP cap, 10 s header-read / 15 s idle / 5 s write / 5 s request timeouts, a 1 KiB request-body cap, separate 32-request caps for `/health`+`/ready` and `/metrics` (shedding excess `/metrics` scrapes with `503` + `Connection: close`), and disabled redirects in `transponder healthcheck`

### Metrics (metrics.rs)
- All metrics prefixed with `transponder_`
- Event processing: received, processed, deduplicated, failed counts
- Push notifications: dispatched, success, failed (by platform/reason), queue size, retries
- Push client: request duration histogram, response status codes, auth token refreshes
- Relay connections: connected/configured counts by type (clearnet/onion)
- Server info: start time, version
- **Security**: No sensitive data (tokens, user IDs, relay URLs) in metrics

## Security Considerations

- **Never log device tokens or private keys** - these are sensitive
- **`ERROR` logs and panics are forwarded to GlitchTip.** Transponder-target `error!` events, plus any panic, are sent to the error reporter (see `src/telemetry.rs`; panics go through Sentry's global hook and are *not* target-scoped, so they can originate anywhere). Never interpolate a device token, encrypted blob, private key, recipient identity, a provider's error message in free text (FCM's could repeat the device token), or a raw `reqwest::Error` (whose APNs URL contains the device token) into an `error!`, `panic!`, `expect`, or `unwrap` message - fail or log with a redacted id or status instead. The same rule already governs `warn!`/`debug!`, but for anything reportable it is a hard privacy boundary, not just hygiene. As a mechanical backstop, `scrub_event` (`src/telemetry.rs` + `src/redaction.rs`) strips `server_name`, `user`, and non-allowlisted contexts (keeping only `Other` and `Trace`, dropping `os`/`device`/`rust`/etc.), scrubs `culprit`/`exception.ty`/`thread.name`/`frame.vars`/messages/breadcrumbs/requests/tags/extra, and redacts secret-shaped substrings (`/3/device/<hex>` paths, PEM private keys, `ws(s)://` URLs, `http(s)://<userinfo>@` credentials, `>= 100`-char FCM tokens before inner patterns plus `<id>:APA91...`, `Bearer` tokens, `nsec1` keys, bare `eyJ` JWTs, `.onion` hosts, and `64+`-char hex runs) from every outgoing event — this catches dependency panics, which are not target-scoped. The backstop does not relax the no-secrets rule.
- **Configured `.onion` relay hostnames are redacted from console logs.** First-party relay log sites format relay URLs with `redact_onion_relay`, and `init_logging` wraps the console writer in `OnionRedactingMakeWriter` (`ConfiguredOnionHosts` in `src/telemetry.rs`) so configured `.onion` hostnames are replaced with `[REDACTED-ONION]` across both Transponder and dependency crates (`nostr_sdk`, Arti), while ClearNet relay URLs stay visible.
- **Secret and credential file checks.** Server key files (`server.private_key_file`, `server.push_v2_kem_keys_file`) enforce strict `0600` (`mode & 0o077 != 0` refuses startup) and a 64 KiB cap in `src/keys.rs`. Push credential files (`apns.private_key_path`, `fcm.service_account_path`) use fd-based `read_credential_file` in `src/push/mod.rs` capped at 256 KiB in a single preallocated `Zeroizing<Vec<u8>>`: world-accessible modes (`mode & 0o007 != 0`) refuse startup, group-accessible modes (`mode & 0o070 != 0`, e.g. `0640`) log a `WARN` and allow startup, and owner-only (`0600`/`0400`) succeeds silently.
- **Hold keys, device tokens and encrypted tokens in `Zeroizing`.** It wipes them on drop and hides them from `{:?}`, so types that hold them can derive `Debug`. nostr's `Keys` and `SecretKey` do both by themselves; the `SecretKey` of `secp256k1` does not wipe the key.
- **Never persist device tokens, trigger plaintext, trigger/content hashes, group identifiers, or recipient linkage.** The adopted feature permits only short-lived in-memory trigger/content-hash retention needed to dispatch and suppress immediate replay.
- **Silently ignore invalid, stale, and replayed notification triggers** under the adopted push-notification feature
- **Never count an error about a device token against readiness.** Senders choose the tokens, so anyone could make `/ready` fail with tokens of another app
- Use `tracing` at debug level for push results, never include user-identifying info
- All credentials should come from environment variables or config files, never hardcoded
- The server private key enables decryption of all v1 tokens, and each `marmot-push-v2` KEM seed decrypts every v2 token sealed to it - protect them carefully. Never log, print, or interpolate a server private key or KEM seed in runtime output; only the public `server_key_id` and `server_kem_pk` may appear. On the CLI, `transponder generate-keys` and `transponder generate-push-v2-key` hide private keys and KEM seeds by default and print them only when an operator explicitly passes `--show-private-key` in a trusted terminal.

## Key Dependencies

| Crate | Purpose |
|-------|---------|
| `nostr-sdk` | Nostr protocol client; ClearNet and optional direct Arti WebSocket transports are owned by Transponder |
| `tokio-tungstenite` | Bounded 2 MiB WebSocket client for ClearNet and Tor relays |
| `tokio-happy-eyeballs` | Dual-stack Happy Eyeballs TCP connect for ClearNet relays |
| `arti-client`, `tor-rtcompat` | Optional embedded Tor runtime for onion relay connections |
| `chacha20poly1305` | ChaCha20-Poly1305 AEAD encryption |
| `hmac`, `sha2` | HKDF-SHA256 key derivation (manual extract/expand so the PRK is zeroizable; `hkdf` remains a dev-dependency for the test-vector encryption side) and keyed negative-cache digests |
| `secp256k1` | ECDH key agreement |
| `hpke-rs`, `hpke-rs-rust-crypto` | `marmot-push-v2` HPKE with the X-Wing KEM (same provider as MDK) |
| `reqwest` | HTTP client for APNs/FCM |
| `jsonwebtoken` | JWT auth for APNs and FCM OAuth |
| `axum` | Health check HTTP server |
| `tokio` | Async runtime |
| `tracing` | Structured logging |
| `config` | Configuration loading with env overrides |
| `prometheus` | Prometheus metrics collection |
| `sentry` | GlitchTip/Sentry error and panic reporting |
| `rustls` | Shared `ring` + `webpki-roots` TLS config for ClearNet/Tor `wss://` relays and Sentry's `rustls-no-provider` transport (keeps the build off `aws-lc-rs`) |

## Configuration

Config uses TOML files with environment variable overrides. Pattern: `TRANSPONDER_<SECTION>_<KEY>`

Required configuration:
- `server.private_key` - 64-character hex string (secp256k1 private key)
- Optional: `server.push_v2_kem_keys_file` (or inline `server.push_v2_kem_keys`) - `marmot-push-v2` KEM seeds, active first; unset disables v2. `transponder generate-push-v2-key` creates one and `transponder push-v2-public-key` prints the client-facing values
- At least one relay in `relays.clearnet` or `relays.onion`
- At least one push service enabled (`apns.enabled` or `fcm.enabled`)

Example environment overrides:
```bash
TRANSPONDER_SERVER_PRIVATE_KEY=abc123...
TRANSPONDER_APNS_ENABLED=true
TRANSPONDER_APNS_KEY_ID=ABCD123456
TRANSPONDER_APNS_PAYLOAD_MODE=mutable_alert
TRANSPONDER_APNS_ALERT_TITLE="New activity"
TRANSPONDER_APNS_ALERT_BODY="You have a new notification"
TRANSPONDER_APNS_COLLAPSE_ID=message-sync
TRANSPONDER_RELAYS_CLEARNET=wss://relay.example.com
```

APNs supports three payload modes:

- `silent` (default) sends a background push with no visible alert.
- `generic_alert` sends the operator-configured, product-neutral fallback title and body.
- `mutable_alert` sends the same fallback with Apple's `mutable-content` flag, allowing a Notification Service Extension already provided and configured by the iOS app to process and replace it. Transponder does not provide or configure the extension.

`apns.alert_title` and `apns.alert_body` (or `TRANSPONDER_APNS_ALERT_TITLE` and `TRANSPONDER_APNS_ALERT_BODY`) configure the fallback copy for both alert modes. When APNs is enabled in an alert mode, at least one must be non-empty and the serialized payload must fit APNs' 4096-byte limit. `apns.collapse_id` / `TRANSPONDER_APNS_COLLAPSE_ID` is optional and must be at most 64 header-safe bytes.

## PR Guidelines

- Run `just ci` before every commit; this is the standard pre-commit gate for formatting, linting, tests, and audit checks
- If `just ci` fails, fix the issues before committing
- Run `cargo fmt` before committing when working outside the `just ci` flow
- Run `cargo clippy -- -D warnings` and fix all warnings
- All tests must pass (`cargo test`)
- Include tests for new functionality
- Update documentation for public API changes
- Commit messages should describe the "why" not just the "what"
- Don't commit credentials or private keys

## Common Tasks

### Adding a new configuration option
1. Add field to appropriate struct in `config.rs`. The structs are the only list of settings, for the file and the environment
2. Give it a serde default (`#[serde(default = "...")]`)
3. Add to `config/default.toml`
4. Update README.md configuration reference

### Adding a new push service
1. Create new client in `push/` directory and implement `Provider` for it, with a new `Platform`
2. Add configuration struct in `config.rs`
3. Create the client in `PushDispatcher::from_config`, and open a lane for it in `with_metrics`

### Debugging relay connections
```bash
RUST_LOG=info,transponder=debug,nostr_relay_pool=info,reqwest=warn,hyper_util=warn,h2=warn TRANSPONDER_LOGGING_FORMAT=pretty cargo run -- --config config/local.toml
```
