# Transponder

A privacy-preserving push notification server for [Marmot](https://github.com/marmot-protocol/marmot) group messaging. Its canonical protocol target is the adopted [Marmot push-notifications feature](https://github.com/marmot-protocol/marmot/blob/master/features/push-notifications.md).

## Overview

Transponder enables push notifications for Marmot-compatible messaging apps while preserving user privacy. It operates as a Nostr client, subscribing to relays for gift-wrapped notification triggers and dispatching content-free push notifications to APNs (Apple) and FCM (Google). APNs notifications are silent by default, with an optional product-neutral visible alert mode.

### Protocol Status

The adopted Marmot surface documents supersede the deprecated MIP-era documents. For Transponder work, use these sources:

- [Push notifications](https://github.com/marmot-protocol/marmot/blob/master/features/push-notifications.md) — normative token encryption, token gossip, kind `446` trigger, replay, freshness, and retention behavior
- [Nostr transport](https://github.com/marmot-protocol/marmot/blob/master/transports/nostr.md) — normative NIP-59 wrapping, account inbox relays, relay URL profile, and transport encoding rules
- [MIP coverage](https://github.com/marmot-protocol/marmot/blob/master/mip-coverage.md) — historical mapping only; it is not a normative protocol surface

Transponder implements the adopted `marmot-push-v1` server interop surface: token keys use the normative HKDF domain separation, kind `446` rumors require the exact `["v", "marmot-push-v1"]` tag shape, content is standard padded base64, and duplicate suppression uses a short-lived `SHA-256` hash of decoded trigger content rather than the rewrappable outer event ID.

Transponder also implements the draft `marmot-push-v2` server surface side by side with v1. v2 tokens are sealed with HPKE to a post-quantum `MLKEM768-X25519` (X-Wing) server KEM key, and v2 triggers carry `["v", "marmot-push-v2"]` and 2,170-byte chunks. MDK sends only v2 for post-quantum groups, so those groups get push notifications only from a server with v2 enabled. v2 is enabled by configuring a server KEM key ([Marmot Push v2](#marmot-push-v2)); without one, v2 triggers are ignored as an unsupported version and v1 keeps working unchanged.

The release-candidate protocol checklists and executable evidence are recorded in [Marmot Push v1 Conformance](docs/marmot-push-v1-conformance.md) and [Marmot Push v2 Conformance](docs/marmot-push-v2-conformance.md).

MIP-05 support was retired on October 13, 2026. The [`release/mip05-v1`](https://github.com/marmot-protocol/transponder/tree/release/mip05-v1) branch and immutable [`transponder-mip05-v1.0.0`](https://github.com/marmot-protocol/transponder/releases/tag/transponder-mip05-v1.0.0) release are preserved for historical reference, but the line is no longer maintained and receives no security, provider-compatibility, or operational fixes. Existing MIP-05 services and clients should migrate to the adopted `marmot-push-v1` protocol. `master` is the maintained Marmot Push v1 line and does not accept MIP-05 triggers.

### Privacy Properties

- **No persisted secrets or message/user content**: Device tokens, trigger plaintext, content hashes, message content, group identifiers, and recipient linkage are never persisted
- **Cannot learn**: Message content, sender/recipient identities, or group membership
- **Minimal metadata**: Learns which device to wake and when, and remembers that for little more than an hour, in memory only ([Memory of Past Triggers](#memory-of-past-triggers))

## Requirements

- Rust 1.95+
- APNs credentials (for iOS notifications)
- FCM service account (for Android notifications)
- Optional: build with `--features tor` only if you need onion relay support

## Quick Start

```bash
# Clone and build
git clone https://github.com/marmot-protocol/transponder.git
cd transponder
cargo build --release

# Configure (copy and edit the example config)
cp config/default.toml config/local.toml
# Edit config/local.toml with your credentials

# Run
./target/release/transponder --config config/local.toml
```

Tor relay support is disabled in the default build. If you need `.onion` relays, build and run with `--features tor`. The server embeds Arti directly: no Tor daemon or SOCKS proxy is needed. ClearNet relays connect directly without Tor, and APNs/FCM requests keep their existing transport.

Configure `relays.tor_data_dir` (or `TRANSPONDER_RELAYS_TOR_DATA_DIR`) to choose a private writable root for Arti's `cache` and `state` directories; an empty value uses Arti's platform defaults. Arti stores Tor network state there, never notification data. Keep the state across restarts to preserve Tor guard selection. In read-only containers, mount a dedicated directory owned by UID/GID `65532:65532` with mode `0700`, for example at `/var/lib/transponder/tor`, and set the configuration to that path. A cold Tor bootstrap can take longer than a normal relay handshake; onion-only deployments may need to increase `relays.connection_timeout_secs` (up to 300).

## Configuration

Transponder uses TOML configuration files with environment variable overrides. The configuration is loaded in the following order (later sources override earlier ones):

1. Default values built into the application
2. Configuration file specified via `--config`
3. Environment variables with prefix `TRANSPONDER_`

### Configuration File Reference

```toml
[server]
# Server's Nostr private key in hex format (64 hex characters).
# Prefer private_key_file for production: it keeps the secret out of the config
# file and lets the server enforce file permissions on it. An inline value here
# (or in TRANSPONDER_SERVER_PRIVATE_KEY) is read through a dedicated zeroizing
# path that never stores it in the config parser's un-zeroized buffers.
private_key = ""

# Alternative: path to a file containing the private key.
# The file must be mode 0600 (not group/world readable) or the server refuses
# to start, mirroring the 0600 that generate-keys writes.
# Generate with: transponder generate-keys --output /path/to/server.key
# private_key_file = "/run/secrets/transponder_private_key"

# marmot-push-v2 server KEM private keys (MLKEM768-X25519 32-byte seeds as
# 64 hex characters). Setting neither option leaves marmot-push-v2 disabled.
# Prefer the file: one seed per line, `#` comments allowed, mode 0600. The
# first seed is the active key clients are configured with; later seeds are
# retained from earlier rotations and still decrypt.
# Generate with: transponder generate-push-v2-key --output /path/to/push-v2.keys
# push_v2_kem_keys_file = "/run/secrets/transponder_push_v2_kem_keys"
# Inline alternative (comma- or whitespace-separated, first is active):
# push_v2_kem_keys = ""

# Graceful shutdown timeout in seconds (allowed: 1..=300; 0 and values above
# 300 are rejected at startup)
shutdown_timeout_secs = 10

# Volatile decoded-content hash deduplication cache size
# (default: 100000; must be >= 1).
# max_dedup_cache_size = 100000

# Short-lived volatile content-hash retention (allowed: 1..=3600; default: 300 seconds).
# This controls decoded-trigger deduplication only, not relay catch-up.
# Trigger/replay material is never persisted.
# dedup_retention_secs = 300

# Rate limiting to prevent spam and replay attacks. Size fields must be >= 1;
# a value of 0 is rejected at startup (it previously either silently swapped in
# the default or rejected every event).
# max_rate_limit_cache_size = 100000           # Tokens remembered per limiter, about 150 bytes each
# max_tokens_per_event = 32                    # Per trigger; may be lowered, protocol max is 32
# encrypted_token_rate_limit_per_minute = 240  # Per encrypted token (replay protection)
# encrypted_token_rate_limit_per_hour = 5000
# device_token_rate_limit_per_minute = 240     # Per device (spam protection)
# device_token_rate_limit_per_hour = 5000

# Events processed at once. Blocking crypto work is additionally capped at
# available_parallelism().clamp(2, 32).
# max_concurrent_event_processing = 64

[relays]
# ClearNet relays to subscribe to. Clients find them in a public list, which the
# server publishes (kind 10050). Relay URLs must not include credentials
# (user:pass@), ?query strings, or #fragments (rejected at startup).
clearnet = [
    "wss://relay.eu.whitenoise.chat",
    "wss://relay.us.whitenoise.chat"
]

# Reject ws:// ClearNet relays by default. Enable only for local development
# with loopback/mock relays that cannot serve TLS.
allow_unencrypted_clearnet_relays = false

# Tor/onion relays (optional)
# Requires a build with `--features tor` and a host that can support Tor traffic.
# Each entry must be a ws:// or wss:// URL with a canonical .onion host (no
# trailing dot, credentials, ?query string, or #fragment); clearnet or
# malformed entries here are rejected at startup instead of silently degrading
# to clearnet. Configured .onion hostnames are redacted in console logs.
onion = []

# Reconnection settings
# reconnect_interval_secs is the base retry interval and must be between 1 and 300 seconds
# max_reconnect_attempts is a warning threshold; retries continue indefinitely
reconnect_interval_secs = 5
max_reconnect_attempts = 10

# Startup wait for the first relay to connect (must be between 1 and 300 seconds)
# connection_timeout_secs = 30

[apns]
# Enable APNs for iOS push notifications
enabled = false

# Token-based auth credentials:
# - key_id: The 10-character Key ID from Apple Developer Console
# - team_id: Your 10-character Apple Team ID
# - private_key_path: Path to the .p8 file downloaded from Apple (must not be
#   world-readable: mode & 0o007 != 0 refuses startup; 0640 warns; 0600 recommended)
key_id = ""
team_id = ""
private_key_path = ""

# APNs environment: "production" or "sandbox"
# Use "sandbox" for development/testing, "production" for App Store builds
environment = "production"

# Your iOS app's bundle identifier (e.g., "com.example.myapp"; must be a valid HTTP header value)
bundle_id = ""

# APNs payload mode: "silent", "generic_alert", or "mutable_alert".
# Both alert modes use only the product-neutral fallback copy configured below;
# mutable_alert allows a configured iOS Notification Service Extension to
# process and replace that fallback. The app must provide and configure it.
payload_mode = "silent"
alert_title = "New activity"
alert_body = "You have a new notification"
# Optional APNs coalescing key (maximum 64 header-safe bytes)
collapse_id = ""

[fcm]
# Enable FCM for Android push notifications
enabled = false

# Path to the Firebase service account JSON file
# Download from: Firebase Console > Project Settings > Service Accounts
# Must not be world-readable (mode & 0o007 != 0 refuses startup; 0640 warns;
# 0600 recommended). Its token_uri must be empty (defaults to
# https://oauth2.googleapis.com/token) or https://oauth2.googleapis.com/token.
service_account_path = ""

# Firebase project ID (optional if present in service account JSON)
project_id = ""

[health]
# Enable the /health and /ready endpoints
enabled = true

# Address and port to bind the health/metrics listener to. Must be a valid
# IP:port socket address (a hostname like "localhost:8080" or an out-of-range
# port is rejected at startup). Keep this on localhost unless an internal proxy,
# VPN, or load balancer needs it.
bind_address = "127.0.0.1:8080"

[metrics]
# Whether Prometheus metrics are enabled.
# /metrics is served on health.bind_address whenever metrics are enabled, even
# if the health endpoints (health.enabled) are disabled.
enabled = true

[logging]
# Log level: "trace", "debug", "info", "warn", "error", "off".
# level = "off" silences all console output while keeping the subscriber active.
level = "info"

# Log format: "json" (structured, for production) or "pretty" (human-readable).
# Only "json" or "pretty" are accepted; any other value (including "off") is
# rejected at startup. To silence logs, set level = "off".
format = "json"

[glitchtip]
# Error and panic reporting to a GlitchTip (Sentry-compatible) instance.
# Disabled while dsn is blank. Prefer TRANSPONDER_GLITCHTIP_DSN over committing
# the DSN. Only transponder's own ERROR events and panics are sent.
# A blank environment override disables reporting even if a file DSN is set.
dsn = ""
environment = "production"
# traces_sample_rate = 0.0   # 0.0..=1.0; 0.0 = errors only (recommended)
```

Rate-count settings are validated before the limiters are constructed:

| Settings | Minimum | Maximum | Defaults |
| --- | ---: | ---: | ---: |
| `encrypted_token_rate_limit_per_minute`, `device_token_rate_limit_per_minute` | 1 | 1,000 | 240 |
| `encrypted_token_rate_limit_per_hour`, `device_token_rate_limit_per_hour` | 1 | 10,000 | 5,000 |

The ceilings allow roughly four times the default minute burst and twice its
hourly volume. TOML and environment overrides above these ceilings fail at
startup with the offending field's name. There is no limit on events in total,
because anyone could use it up; see [Floods](#floods).

A limit holds in any 60 seconds or 60 minutes, not per calendar minute or hour.
Uses are counted in slots of 10 seconds and 10 minutes, and each use counts until
its whole slot is out of the window. A limit that was reached therefore lifts
60 to 70 seconds, or 60 to 70 minutes, after the uses that filled it.

`max_rate_limit_cache_size` caps how many tokens each of the two token limiters
remembers, at most 1,000,000. A token takes about 150 bytes, however often it is
used, so a full limiter takes about 15 MB at the default size and 150 MB at the
maximum. When a limiter is full, a new token replaces the one unused for longest,
which can then be used up to its limits again.

### Environment Variables

Override any config value using environment variables with the pattern `TRANSPONDER_<SECTION>_<KEY>`.
The first underscore after `TRANSPONDER` separates the section from the key, so
`TRANSPONDER_SERVER_PRIVATE_KEY_FILE` maps to `server.private_key_file`:

```bash
# Recommended: mounted server private key file
export TRANSPONDER_SERVER_PRIVATE_KEY_FILE="/run/secrets/transponder_private_key"

# Also supported, but easier to capture in shell history or logs:
# export TRANSPONDER_SERVER_PRIVATE_KEY="your-64-char-hex-private-key"

# Enable marmot-push-v2 with a mounted KEM key file
export TRANSPONDER_SERVER_PUSH_V2_KEM_KEYS_FILE="/run/secrets/transponder_push_v2_kem_keys"

# Push services
export TRANSPONDER_APNS_ENABLED=true
export TRANSPONDER_APNS_KEY_ID="ABCD123456"
export TRANSPONDER_APNS_TEAM_ID="TEAM123456"
export TRANSPONDER_APNS_PRIVATE_KEY_PATH="/path/to/AuthKey.p8"
export TRANSPONDER_APNS_BUNDLE_ID="com.example.app"
export TRANSPONDER_APNS_PAYLOAD_MODE="silent"
# Optional visible, product-neutral APNs modes:
# export TRANSPONDER_APNS_PAYLOAD_MODE="generic_alert"
# Or allow the app's configured Notification Service Extension to replace it:
# export TRANSPONDER_APNS_PAYLOAD_MODE="mutable_alert"
# export TRANSPONDER_APNS_ALERT_TITLE="New activity"
# export TRANSPONDER_APNS_ALERT_BODY="You have a new notification"
# export TRANSPONDER_APNS_COLLAPSE_ID="message-sync"

export TRANSPONDER_FCM_ENABLED=true
export TRANSPONDER_FCM_SERVICE_ACCOUNT_PATH="/path/to/service-account.json"

# Relays (comma-separated)
export TRANSPONDER_RELAYS_CLEARNET="wss://relay.eu.whitenoise.chat,wss://relay.us.whitenoise.chat"
export TRANSPONDER_RELAYS_ONION="wss://exampleonionrelay.onion" # requires `--features tor`

# Logging
export TRANSPONDER_LOGGING_LEVEL="info"
export TRANSPONDER_LOGGING_FORMAT="pretty"
# RUST_LOG overrides TRANSPONDER_LOGGING_LEVEL when set.
export RUST_LOG="info,transponder=info,nostr_relay_pool=info,nostr_sdk=info,nostr=info,reqwest=warn,hyper=warn,hyper_util=warn,h2=warn,tower=warn,rustls=warn,tungstenite=warn,tokio_tungstenite=warn"
```

An unknown key stops startup, as it does in the TOML file. A variable whose
section does not exist, such as `TRANSPONDER_LOG_LEVEL`, is ignored with a
warning in the log. Variables that Kubernetes adds for services, such as
`TRANSPONDER_METRICS_PORT_9090_TCP`, are ignored.

Relay overrides trim whitespace and ignore empty comma-separated entries.
An override with no relay entries (empty, whitespace-only, or separator-only,
such as `" , , "`) is ignored, preserving the file-configured list. To clear a
relay class, set its list to `[]` in the TOML file and leave its environment
override unset. Bracketed environment values such as `"[]"` are rejected.

### Generating a Server Key Pair

The server requires a secp256k1 private key for Nostr identity and token decryption. Use the built-in command to generate a new key pair and write the secret directly to a restricted file:

```bash
# Using transponder (recommended)
./target/release/transponder generate-keys --output secrets/server_private_key
```

This outputs:
- **Public key (hex)**: For clients that need the raw public key
- **Public key (npub)**: Bech32-encoded format, easier to share

The private key is not printed by default. Use `--show-private-key` only in a secure, non-logged terminal session.

Alternatively, you can use [nak](https://github.com/fiatjaf/nak), a general-purpose Nostr CLI tool:

```bash
# Install nak (requires Go)
go install github.com/fiatjaf/nak@latest

# Generate a new key pair
nak key generate
```

Share the public key with clients so they can encrypt notification tokens for your server.

### Marmot Push v2

`marmot-push-v2` needs a second, post-quantum key: an HPKE `MLKEM768-X25519` (X-Wing, `kem_id = 0x647a`) keypair. Its private key is a 32-byte seed. Generate one straight into a restricted file:

```bash
./target/release/transponder generate-push-v2-key --output secrets/push_v2_kem_keys
```

Then set `server.push_v2_kem_keys_file` (or `TRANSPONDER_SERVER_PUSH_V2_KEM_KEYS_FILE`) to that path. Like the Nostr key file, it must be mode `0600`.

The spec defines no way for clients to discover this key over the protocol. The app ships it in its configuration, tied to the server's Nostr public key. Print the values a client needs from the server's own config:

```bash
./target/release/transponder push-v2-public-key --config config/production.toml
# or, for tooling:
./target/release/transponder push-v2-public-key --config config/production.toml --json
```

This prints the server's Nostr public key (hex and npub), the active 1,216-byte `server_kem_pk` in hex, its 8-byte `server_key_id`, and the ids of any retained keys. MDK hosts pin the key with `set_push_server_kem_public_key(server_pubkey_hex, server_kem_pk)`.

#### Rotating the v2 key

Every v2 token names the key it was sealed to by `server_key_id`, so the server can hold several keys at once:

1. Generate a new key: `transponder generate-push-v2-key --output new.keys`.
2. Put the new seed on the first line of the key file and keep the old seed on a later line. The first seed is active. The others are grace-retained and still decrypt.
3. Restart Transponder. Run `push-v2-public-key` and ship the new `server_kem_pk` in the app config.
4. After clients have refreshed their token records under the new key, remove the old seed and restart. Tokens still sealed to it then fail closed and no longer wake devices.

## Docker

### Building

```bash
docker login dhi.io
docker build -t transponder .
```

To build an image with onion relay support enabled:

```bash
docker login dhi.io
docker build --build-arg CARGO_FEATURES='--features tor' -t transponder:tor .
```

### Running

```bash
docker run -d \
  --name transponder \
  --read-only \
  --tmpfs /tmp:rw,noexec,nosuid,size=16m \
  --cap-drop ALL \
  --security-opt no-new-privileges:true \
  -p 127.0.0.1:8080:8080 \
  -v /path/to/config.toml:/etc/transponder/config.toml:ro \
  -v /path/to/credentials:/credentials:ro \
  -e TRANSPONDER_SERVER_PRIVATE_KEY="your-hex-key" \
  -e TRANSPONDER_HEALTH_BIND_ADDRESS="0.0.0.0:8080" \
  transponder
```

Docker port publishing needs the service to listen on the container interface. The command above still binds the host side to `127.0.0.1`, keeping the endpoints local to the host by default.

### Docker Compose

A hardened `docker-compose.yml` is included. It starts only Transponder.

```bash
docker compose up -d

# View logs
docker compose logs -f transponder
```

Services and ports:
- **Transponder**: `http://localhost:8080` (health, readiness, metrics)

The container runs as UID/GID `65532:65532`, so mounted secret and credential files must be readable by that user while staying restricted (`0600` files in `0700` directories); see [File Ownership and Preflight Check](docs/deployment.md#file-ownership-and-preflight-check).

### Runtime Notes

- The production image now uses Docker Hardened Images for both build and runtime stages.
- Base images are pinned by digest for reproducible deploys.
- Docker health checks use `transponder healthcheck`, so the container does not need `wget` or `curl`.
- The build context intentionally excludes local configs and credentials via `.dockerignore`.
- Marmot Push v1 replay suppression is deliberately volatile; do not add a persistent trigger or event-ID state mount.
- Tor relay support is disabled in the default build and must be enabled explicitly with `--features tor`.

## Production Deployment

The repository now includes a production deployment bundle:

- [compose.prod.yml](compose.prod.yml)
- [config/production.toml.example](config/production.toml.example)
- [deploy/production.env.example](deploy/production.env.example)
- [docs/deployment.md](docs/deployment.md)
- [deploy/transponder.service.example](deploy/transponder.service.example)

Recommended deployment flow:

```bash
cp config/production.toml.example config/production.toml
cp deploy/production.env.example deploy/production.env
mkdir -p credentials secrets
chmod 700 credentials secrets

./target/release/transponder generate-keys --output secrets/server_private_key

docker login dhi.io
docker build -t transponder:local .
docker compose -f compose.prod.yml --env-file deploy/production.env up -d
```

The production bundle uses `TRANSPONDER_SERVER_PRIVATE_KEY_FILE` so the server private key can be mounted as a file instead of injected directly as an environment variable. Replay suppression remains an in-memory cache and resets on restart.

If you plan to configure onion relays, build the image with `--build-arg CARGO_FEATURES='--features tor'` first and point `TRANSPONDER_IMAGE` at that Tor-enabled image tag.

### Machine Sizing

Transponder is lightweight compared with a database-backed service, but it does have real memory and network needs from relay connections, decryption work, push fan-out, and optional Tor support.

Starting guidance:

- Test or evaluation node: `1 vCPU`, `1 GB RAM`
- Small production node, clearnet only: `2 vCPU`, `2 GB RAM`
- Recommended production node, especially with onion relays: `2 vCPU`, `4 GB RAM`
- Higher-traffic or Tor-heavy deployment: `4 vCPU`, `8 GB RAM`

Disk guidance:

- `20 GB` is enough for Transponder alone
- `40 GB` gives you comfortable headroom for logs, credential rotation, and general host overhead

For the full host-prep, `systemd` example, and upgrade flow, see [docs/deployment.md](docs/deployment.md).

### Dependency Audit

Run a local vulnerability audit with:

```bash
just audit
```

or directly:

```bash
cargo audit
```

`just audit` applies the repository audit policy: each ignored advisory is documented in `scripts/cargo-audit.sh` with why it is not exploitable in either server build; most are in the optional Arti dependency tree and none of the ignored code runs in the default build. The default build does not enable Tor. Use `just audit-strict` for the raw unfiltered report.

## Health Checks

When enabled, Transponder exposes HTTP endpoints for monitoring:

| Endpoint | Description | Success |
|----------|-------------|---------|
| `GET /health` | Liveness check - is the server running? | Always 200 OK |
| `GET /ready` | Readiness check - can the server currently deliver notifications? | 200 if at least one relay is connected with a live gift-wrap subscription, and at least one push service is configured and below the delivery-failure score threshold |
| `GET /metrics` | Prometheus metrics (when metrics enabled - served even if the health endpoints are disabled) | 200 with metrics in Prometheus text format |

The default bind address is `127.0.0.1:8080` so these unauthenticated endpoints stay local. If external health checks are required, bind to a specific internal interface or put the endpoints behind a reverse proxy, VPN, or load balancer with access controls. The listener additionally enforces a connection cap, header-read/idle/write timeouts, a per-request timeout, a small request-body limit, and separate concurrency caps for health probes and metrics scrapes.

### Readiness Response

```json
{
  "status": "ready",
  "relays_connected": true,
  "relays_subscribed": true,
  "apns_configured": true,
  "fcm_configured": false,
  "apns_delivering": true,
  "fcm_delivering": false
}
```

The answer shows the state at the moment of the request, and asking for it changes nothing. `relays_subscribed` is true only when at least one relay's live gift-wrap subscription has reached EOSE: a relay can stay connected after closing the subscription (for example `rate-limited`), and it delivers no triggers until Transponder re-subscribes. The `*_delivering` fields expose a passive per-provider signal derived from real send outcomes - a provider is reported as not delivering once its bounded failure score crosses the threshold, and `/ready` returns 503 when no configured provider is delivering. Every failed try increases the score, also when the push [is tried again](#failed-pushes) and gets through later; successful sends and definitive invalid-token responses decay it. A provider that only throttles the server (`429` or APNs `403 TooManyProviderTokenUpdates`), or asks it to sign in again, leaves it as it is. Senders choose the device tokens, so an error about a token never increases the score. A server set up for the wrong app or Firebase project therefore stays ready; it shows as `invalid_token` push failures and as warnings in the log. Bounding the score keeps recovery time independent of outage duration. The signal never probes the providers, so with zero push traffic it retains its last observed state.

## Metrics

Transponder exposes Prometheus metrics at `/metrics` on the health server port (default 8080 on localhost). Metrics are enabled by default and can be disabled via configuration. The `/metrics` endpoint is served whenever metrics are enabled, even when the health endpoints (`health.enabled = false`) are disabled.

### Available Metrics

#### Event Processing

| Metric | Type | Labels | Description |
|--------|------|--------|-------------|
| `transponder_events_received_total` | Counter | - | Total events received from relays |
| `transponder_events_processed_total` | Counter | - | Total events successfully processed |
| `transponder_events_deduplicated_total` | Counter | - | Total events skipped (already processed) |
| `transponder_events_failed_total` | Counter | - | Total events that failed processing, such as events that cannot be decrypted |
| `transponder_events_rate_limited_total` | Counter | - | Total events whose usable tokens were all rate limited |
| `transponder_event_processing_panicked_total` | Counter | - | Total events whose processing panicked. Each panic is also reported to GlitchTip, if a DSN is set |
| `transponder_events_in_flight` | Gauge | - | Current number of events actively being processed |
| `transponder_event_processing_duration_seconds` | Histogram | `outcome` | End-to-end duration of event processing |
| `transponder_gift_wrap_unwrap_duration_seconds` | Histogram | `outcome` | Duration of NIP-59 gift-wrap unwraps |
| `transponder_notification_parse_duration_seconds` | Histogram | `outcome` | Duration of notification tag validation, base64 decode, and token splitting |
| `transponder_tokens_per_event` | Histogram | - | Number of encrypted tokens carried by each parsed event |
| `transponder_triggers_parsed_total` | Counter | `version` | Structurally valid notification triggers parsed, by Marmot Push version (`v1` or `v2`) |
| `transponder_notification_content_size_bytes` | Histogram | - | Size in bytes of the raw base64 token content received in kind 446 notification triggers |
| `transponder_dedup_cache_size` | Gauge | - | Current deduplication cache size |
| `transponder_dedup_cache_evictions_total` | Counter | - | Total dedup cache evictions |
| `transponder_tokens_decrypted_total` | Counter | - | Total tokens successfully decrypted |
| `transponder_tokens_decryption_failed_total` | Counter | - | Total token decryption failures |
| `transponder_token_decrypt_duration_seconds` | Histogram | `outcome` | Duration of individual token decrypt operations |
| `transponder_notifications_admitted_per_event` | Histogram | - | Number of notifications admitted to the push dispatcher per event |

#### Token Rate Limiting

| Metric | Type | Labels | Description |
|--------|------|--------|-------------|
| `transponder_tokens_rate_limited_total` | Counter | `type`, `reason` | Tokens skipped due to rate limiting |
| `transponder_rate_limit_cache_size` | Gauge | `type` | Tokens the limiter currently remembers |
| `transponder_rate_limit_evictions_total` | Counter | `type` | Tokens forgotten because they were unused for over an hour |
| `transponder_rate_limit_admission_evictions_total` | Counter | `type` | Tokens forgotten early to make room for a new one |

Label values: `type` = `encrypted_token` or `device_token`; `reason` = `minute` or `hour`

A full limiter forgets the token unused for longest to make room for a new one, and its use counts start again at zero. If `transponder_rate_limit_admission_evictions_total` keeps growing, raise `max_rate_limit_cache_size`.

`outcome` values vary by metric group:
- Event processing: `processed`, `duplicate`, `rate_limited`, `failed`
- Gift-wrap unwrap, notification parse, token decrypt, and push admission: `success`, `failed`

#### Push Notifications

| Metric | Type | Labels | Description |
|--------|------|--------|-------------|
| `transponder_push_dispatched_total` | Counter | `platform` | Notifications dispatched to push services |
| `transponder_push_success_total` | Counter | `platform` | Successful push notifications |
| `transponder_push_failed_total` | Counter | `platform`, `reason` | Failed push notifications |
| `transponder_push_send_task_panicked_total` | Counter | - | Push send tasks that panicked. Each panic is also reported to GlitchTip, if a DSN is set |
| `transponder_push_queue_size` | Gauge | `platform` | Pushes to the provider that wait for their turn or, after a failure, for another try |
| `transponder_push_queue_capacity` | Gauge | `platform` | Maximum number of pushes to the provider that the server holds, whether they wait or are being sent |
| `transponder_push_semaphore_available` | Gauge | `platform` | Available concurrent push permits for the provider |
| `transponder_push_concurrency_limit` | Gauge | `platform` | Maximum number of concurrent outbound push requests for the provider |
| `transponder_push_queue_rejected_total` | Counter | - | Notifications rejected before admission because the push queue was full or the server was shutting down |
| `transponder_push_dispatch_admission_duration_seconds` | Histogram | `outcome` | Time spent admitting notifications into the push dispatcher |
| `transponder_push_retries_total` | Counter | `platform`, `kind` | Further tries to send a push |
| `transponder_push_request_duration_seconds` | Histogram | `platform` | Time from accepting a push to its end, including all waits |
| `transponder_push_response_status_total` | Counter | `platform`, `status` | Push responses by HTTP status |
| `transponder_auth_token_refreshes_total` | Counter | `service` | Auth token refreshes (JWT/OAuth) |

Label values: `kind` = `transport` (there was no connection) or `provider` (the provider answered with an error). `reason` says why a push failed:

- `invalid_token`: The device token is no longer in use, belongs to another app, or was dropped by the lane's 5-minute negative cache after a recent provider rejection.
- `error`: The provider rejected the push for good, or did not answer.
- `throttled`, `retries_exhausted`: The push [was given up](#failed-pushes) after the provider got too many requests, or after another failure.
- `shutdown`: The push was waiting for a retry when the server began shutting down.
- `expired`: The push got too old before its turn came.
- `invalid_encoding`, `unconfigured`: The push was never queued. Its provider cannot have issued the token, or is not configured.

#### Relay Connections

| Metric | Type | Labels | Description |
|--------|------|--------|-------------|
| `transponder_relays_connected` | Gauge | `type` | Currently connected relays |
| `transponder_relay_live_subscriptions` | Gauge | - | Relays with a live gift-wrap subscription that can deliver triggers |
| `transponder_relays_configured` | Gauge | `type` | Configured relays |
| `transponder_relay_backlog_events_ignored_total` | Counter | - | Stored, pre-EOSE, or stale-subscription relay events ignored before processing |
| `transponder_relay_subscription_lookback_seconds` | Gauge | - | Timestamp-filter lookback retained for the NIP-59 timestamp randomization window |
| `transponder_inbox_relay_publish_failed_total` | Counter | - | Failed per-relay attempts to publish the inbox relay list (kind 10050), which tells clients where to send triggers |

#### Server Info

| Metric | Type | Labels | Description |
|--------|------|--------|-------------|
| `transponder_server_start_time_seconds` | Gauge | - | Unix timestamp when server started |
| `transponder_server_info` | Gauge | `version` | Server version info |

### Security Note

Metrics do not include device tokens, user identifiers, message content, or relay URLs, but aggregate operational data can still reveal traffic patterns and deployment state. Keep `/metrics` internal-only unless it is protected by a deliberate access-control layer.

## Monitoring Integration

Transponder exposes Prometheus-format metrics at `/metrics`, but the repository no longer bundles Prometheus, Grafana, or a reverse proxy. That is intentional: operators can scrape and visualize Transponder using whatever monitoring stack they already trust.

Typical patterns:

- scrape `http://127.0.0.1:8080/metrics` from a local Prometheus, VictoriaMetrics, or similar agent
- forward metrics through an existing reverse proxy or VPN if you need remote scraping
- keep `/metrics` internal-only unless you have a deliberate access-control story

### Error reporting (GlitchTip)

Transponder can report errors and panics to a [GlitchTip](https://glitchtip.com/) instance (or any Sentry-compatible endpoint). It is disabled unless you set a DSN via the `[glitchtip]` config section or `TRANSPONDER_GLITCHTIP_DSN`.

`TRANSPONDER_GLITCHTIP_DSN` overrides the file DSN whenever the variable is present. An empty or whitespace-only override explicitly disables reporting, even when the file contains a nonempty DSN. To use the file DSN, leave the environment variable unset; deployment templates must omit it rather than emit a blank value when reporting should remain enabled. To deliberately disable reporting for a deployment, set `TRANSPONDER_GLITCHTIP_DSN=''`.

The production Compose template passes this variable through only when supplied by the host or `--env-file`. Omit it from both sources to use the file DSN. Run `python3 scripts/test-compose-glitchtip-env.py` to check these cases without starting containers (requires Docker Compose).

To preserve the server's privacy guarantees, only `ERROR`-level events emitted by Transponder's own code, plus panics, are sent — dependency-crate errors (which can embed URLs and device tokens) and all lower log levels are dropped before transmission. Transponder never puts tokens, keys, or message content into log or panic messages (an invariant enforced in review; see AGENTS.md), so none reach GlitchTip. Before transmission, `scrub_event` also strips host- and runtime-identifying metadata (`server_name`, `user`, and non-allowlisted contexts such as `os`, `device`, and `rust`) and applies mechanical secret-pattern redaction as a backstop against dependency panics. TLS trusts bundled roots, so reporting does not depend on the runtime's system CA store. A malformed DSN fails startup rather than silently disabling reporting.

## How It Works

1. **Subscribe**: Transponder connects to configured Nostr relays and, as soon as a relay is connected, opens a live-only `kind:1059` subscription addressed to its public key. Each relay gets a fresh subscription ID with `limit:0`; events are admitted only after that relay's matching EOSE.

2. **Unwrap**: When an event arrives, it unwraps the NIP-59 gift wrap to extract the inner `kind:446` notification trigger, checking that its `rumor.created_at` timestamp is at most 1 hour old and at most 10 minutes in the future (keep the host clock synchronized via NTP).

3. **Decrypt**: Each encrypted token in the request is decrypted under the trigger's version. `marmot-push-v1` tokens use ECDH + HKDF + ChaCha20-Poly1305 with the server's Nostr key. `marmot-push-v2` tokens use HPKE (`MLKEM768-X25519`, HKDF-SHA384, ChaCha20Poly1305) with the server KEM key named by the chunk's `server_key_id`. A chunk that fails decryption, such as random padding, is skipped. The domain-separation values are defined by the [Marmot push-notifications feature](https://github.com/marmot-protocol/marmot/blob/master/features/push-notifications.md); see [Protocol Status](#protocol-status) for the exact implemented surface.

4. **Dispatch**: Tokens are routed to APNs or FCM based on platform identifier, sending content-free push notifications. APNs uses the configured `silent`, `generic_alert`, or `mutable_alert` payload mode. `mutable_alert` includes Apple's `mutable-content` flag so an iOS Notification Service Extension can fetch and replace the product-neutral fallback alert.

5. **Wake**: Client apps wake up, fetch messages from relays, and display notifications locally.

Push hints are advisory. Transponder intentionally does not recover hints
published while it was offline or while a relay was disconnected, and it
ignores any stored events returned before EOSE. Normal Marmot message
synchronization is independent of this push path and still recovers messages
from relays when the client wakes or reconnects.

```
Nostr Relays (ClearNet/Tor)
         │
         │ kind:1059 events
         ▼
    ┌─────────────┐
    │ Transponder │
    │             │
    │  Unwrap     │
    │  Decrypt    │
    │  Dispatch   │
    └─────────────┘
         │
    ┌────┴────┐
    ▼         ▼
  APNs      FCM
```

### Failed Pushes

When APNs or FCM cannot take a push, Transponder tries again until the push is five minutes old. A push only tells an app to look for new messages, so it is not worth sending later than that.

| What went wrong | Wait before the second try |
|---|---|
| No connection to the provider | 1 second |
| An error on the provider's side (`408`, `425` or `5xx`) | 10 seconds |
| Too many requests (`429`, or APNs `403 TooManyProviderTokenUpdates`) | 60 seconds, unless the provider names a time |

This wait at least doubles with every further try. If the provider asks for a longer one (`Retry-After`), that one counts instead. Transponder also adds up to a quarter at random, so that pushes that failed together do not come back together.

A push is not sent again if the provider rejects it for good. The same goes for a request that got no answer: the provider may have taken the push, and the device could show it twice.

### Devices That Are Offline

APNs and FCM keep a push for a device that they cannot reach. With every push, Transponder tells them to give up 24 hours after it accepted the push. Otherwise APNs would keep it for up to 30 days, and FCM for four weeks. This is the same for all payload modes. Apple does not guarantee the exact time, so a push can still arrive a little later.

So a push can wait in two places, and a trigger in none:

| Where | What it waits for | How long |
|---|---|---|
| Nostr relay | Transponder | Not at all: Transponder ignores stored triggers, however long the relay keeps them |
| Transponder | Its turn, or the next try after a [failure](#failed-pushes) | Until it is 5 minutes old |
| APNs or FCM | The device | Until it is 24 hours old |

Only the push expires, not the message. A push only wakes the app, which should then fetch everything it missed, so one push is enough. A longer time offline only matters if no push came in the last 24 hours of it. Then the older messages show up with the next push, or when someone opens the app.

What a device gets when it is back depends on the provider:

- **APNs** keeps only one push for each app, usually the latest. With `payload_mode = "silent"`, iOS then decides whether and when to wake the app. Apple [does not guarantee it](https://developer.apple.com/documentation/usernotifications/pushing-background-updates-to-your-app), and advises against more than two or three silent pushes an hour.
- **FCM** keeps up to 100 pushes. If there are more, it deletes them all and tells the app (`onDeletedMessages`), which should then look for new messages.

Transponder does not ask FCM to merge pushes (`collapse_key`), although one would be enough to wake the app. FCM limits such pushes to 20 in a row and then one every three minutes, so notifications from a busy group would come late.

## Security Considerations

### Credential Management

- **Never commit credentials** to version control
- **Use secret files or a secrets manager** for sensitive values in production
- **Prefer mounted secret files** for the server private key in Docker/Compose
- **Restrict file permissions** on config files: `chmod 600 config/local.toml`
- **Mount credentials read-only** in Docker: `-v /path:/credentials:ro`

### Private Key Security

The server private key is critical:
- It is used to decrypt all notification tokens
- Compromise allows decryption of device tokens (but not message content)
- Store in a secrets manager (HashiCorp Vault, AWS Secrets Manager, etc.) for production
- Rotate periodically and update clients with the new public key

The `marmot-push-v2` KEM private keys are equally sensitive: each one decrypts every v2 token sealed to it. Keep them in a `0600` file next to the Nostr key, and drop retained keys once their rotation grace window ends (see [Rotating the v2 key](#rotating-the-v2-key)).

### Network Security

- **TLS everywhere**: All connections to relays, APNs, and FCM use TLS
- **Relay TLS enforcement**: ClearNet relay URLs must use `wss://`; `ws://` requires an explicit local-development opt-in
- **Health endpoint exposure**: Keep the default localhost bind (`127.0.0.1:8080`) unless an internal proxy, VPN, or load balancer needs it
- **Firewall rules**: Only expose port 8080 if health checks are needed externally
- **Prefer localhost binds** in Compose and publish through a reverse proxy only when needed
- **Default inbound policy**: SSH only
- **Do not publish** the health or metrics port directly to the public internet unless you have a clear access-control plan
- **Outbound policy**: Allow HTTPS egress to relays, APNs, and FCM; onion relay support may require broader Tor-compatible egress
- **Tor is opt-in**: The default build rejects onion relay configuration unless you compile with `--features tor`

### Floods

Anyone who knows the server's public key can send it events, anonymously. The server therefore has no limit on events in total: one sender could use it up and keep everyone else's pushes out. The CPU is the limit. When it is busy, the server reads relays more slowly, and a valid trigger waits its turn, usually for a fraction of a second.

- **CPU**: Blocking crypto work is capped at up to 32 concurrent tasks (`available_parallelism().clamp(2, 32)`) and further bounded by `max_concurrent_event_processing`, while reading can take one more core for each flooded relay. If other programs share the machine, lower `max_concurrent_event_processing` or limit the CPU of the service.
- **Made-up device tokens**: Only APNs and FCM can tell these from real ones. First attempts take up places in the provider's queue, so other pushes can be seconds late, and are dropped while the queue is full. Once a provider rejects a token as invalid, that lane's 5-minute negative cache drops repeated sends to the same token before queueing or contacting the provider again.
- **What to watch**: The rate of `transponder_events_received_total` shows a flood. With made-up device tokens, `transponder_push_failed_total{reason="invalid_token"}` rises too, and `transponder_push_queue_rejected_total` counts the dropped pushes. A flood does not fill the log: events that cannot be used are logged at debug level only.

### Memory of Past Triggers

To ignore repeated triggers and to limit rates, the server remembers a little about past triggers. All of it is in memory only and gone after a restart. None of it is logged, and the metrics only count entries.

| Remembered | As | What it could link | For how long |
|---|---|---|---|
| Gift wraps | Event ID, which is public | Copies of the same gift wrap | Until 35,000 newer ones have arrived |
| Processed triggers | Version and SHA-256 hash of the content | Copies of the same trigger | `dedup_retention_secs` (5 minutes by default; expired on lookup, idle entries swept every 60 seconds) |
| Encrypted tokens | Keyed hash and use counts | Triggers that carry the same encrypted token, such as those of one group for one device | At most 71 minutes after the last use |
| Device tokens | Keyed hash of platform and token, and use counts | All pushes to one app installation, from any group and for any account on it | At most 71 minutes after the last use |
| Rejected device tokens | Keyed 128-bit HMAC-SHA256 digest (up to 100,000 per provider lane) | Repeated triggers carrying a token that the provider recently rejected | 5 minutes (expired on lookup; idle entries swept every 60 seconds) |

- The key of the hashes is random, never leaves the process, and is a different one for each limiter, provider lane, and restart (the negative cache's 32-byte key is wiped on drop). Without it, a hash cannot be matched to a token.
- Deduplication is trigger-level: if some tokens in a multi-token trigger are rate-limited while others are queued, the whole trigger is marked processed and is not re-dispatched on redelivery.
- The use counts say how many uses fell into each 10 seconds of the last minute of use and each 10 minutes of its last hour. The limits need this much: with coarser counts, a device that reached a limit would stay blocked for longer.
- A cleanup runs every minute. It removes everything that is due, whatever the other traffic is.
- A push that waits to be sent is held with its device token, but without anything about the trigger it came from. It waits [five minutes at most](#failed-pushes), and a last try takes a little longer.

### Logging Security

- **Never logged**: Device tokens, private keys, decrypted content
- **Onion relay hostnames**: Configured `.onion` hostnames are redacted as `[REDACTED-ONION]` in console logs across both Transponder and dependency crates, while ClearNet relay URLs remain visible
- **Logged at debug level**: Push success/failure counts (no identifying info)
- **Use JSON format** in production for structured log aggregation
- **Set level to "info"** or higher in production

### Operational Security

- Run as a **non-root user** (the Docker image does this automatically)
- Prefer **rootless Docker** on the host when feasible
- Use **read-only filesystems** where possible
- Enable **health checks** for orchestration systems
- Monitor for **unusual error rates** which may indicate attacks

## Development

```bash
# Run tests
cargo test

# Run the optional Tor relay build
cargo test --features tor

# Optional: verify an operator-supplied live onion relay (needs Tor connectivity)
TRANSPONDER_TEST_ONION_RELAY="ws://your-relay.onion" \
  cargo test --features tor --test tor_smoke -- --ignored

# Run with verbose Transponder logging without dependency debug chatter
RUST_LOG=info,transponder=debug,nostr_relay_pool=info,reqwest=warn,hyper_util=warn,h2=warn cargo run -- --config config/local.toml

# Format code
cargo fmt

# Lint
cargo clippy -- -D warnings

# Build release binary
cargo build --release
```

## Troubleshooting

### "Failed to connect to any relay"
- Check relay URLs are correct and accessible
- If you configured onion relays, confirm the binary was built with `--features tor`
- For onion relays, ensure Tor connectivity
- Verify firewall allows outbound WebSocket connections

### "APNs authentication error"
- Verify key_id, team_id, and bundle_id are correct
- Ensure the .p8 key file is readable and not corrupted
- Check the key hasn't been revoked in Apple Developer Console

### "FCM authentication error"
- Verify service account JSON file is valid
- Ensure the service account has Firebase Cloud Messaging permissions
- Check project_id matches the Firebase project

### Health check returns "not_ready"
- Check relay connections in logs
- Verify at least one push service (APNs or FCM) is properly configured

## License

[MIT](LICENSE)

## Related

- [Marmot Protocol](https://github.com/marmot-protocol/marmot) - Adopted privacy-preserving group-messaging specification
- [Marmot Push Notifications](https://github.com/marmot-protocol/marmot/blob/master/features/push-notifications.md) - Adopted push-notification feature and interop surface
- [MIP Coverage](https://github.com/marmot-protocol/marmot/blob/master/mip-coverage.md) - Historical mapping from deprecated MIPs to adopted spec surfaces
- [NIP-59](https://github.com/nostr-protocol/nips/blob/master/59.md) - Gift wrap specification
