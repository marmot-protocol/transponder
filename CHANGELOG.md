# Changelog

## Unreleased

### Fixed

- Events that cannot be decrypted no longer keep pushes out. All senders shared one limit of 600 decryptions a minute, so 10 junk events a second were enough to use it up and have every trigger dropped. There is no limit on events in total anymore. The server decrypts as much as the CPU allows and reads relays more slowly when it is busy. In a test with 40,000 junk events a second on two CPU cores, every push arrived, at most 0.11 seconds late. Made-up device tokens can still fill a provider's queue: at 39,000 a second, pushes were about 5 seconds late and 3% of them were dropped. [Floods](README.md#floods) says what to watch, and how to keep some CPU for other programs ([#427](https://github.com/marmot-protocol/transponder/pull/427)).
- A full rate limiter no longer refuses new devices. It did when the devices it had not seen for longest were all at a limit, so a sender could bring that about on purpose. Now it forgets the one unused for longest. Tokens that cannot be decrypted, such as the padding of `marmot-push-v1` triggers, no longer take up room in it, and neither does text that cannot be an FCM token. The latter now counts as `transponder_push_failed_total{reason="invalid_encoding"}` instead of `locally_rejected` ([#427](https://github.com/marmot-protocol/transponder/pull/427)).
- Processed triggers are forgotten on time after a flood. A cleanup removed at most 1,000 a minute, so the last hashes of a full cache stayed for an hour and a half instead of five minutes ([#427](https://github.com/marmot-protocol/transponder/pull/427)).
- Valid triggers are no longer lost when several relays carry them or when many arrive at once. The Nostr SDK remembered an event ID before Transponder knew whether that relay's subscription was live, so a relay that had not sent EOSE yet, for example just after a reconnect, could hide the copy a live relay delivered. The SDK also passed events on through a channel that dropped them when the event loop fell behind: in a test burst of 1,000 triggers from one relay, 26% were processed. Transponder now takes gift wraps from each relay connection itself, in the order the relay sent them. When it is busy it reads relays more slowly instead of dropping events; only a relay left unread for about a minute times out and reconnects ([#419](https://github.com/marmot-protocol/transponder/pull/419)).
- Pushes are no longer lost when one of a provider's addresses does not answer. Opening a connection to APNs or FCM had no time limit of its own, so one dead address used up the whole 30-second request timeout, and every push waiting for that connection was dropped. A connection now has 10 seconds to open, divided between the provider's addresses, and a push whose connection does not open is tried once more ([#421](https://github.com/marmot-protocol/transponder/pull/421)).
- Device tokens of another app no longer make `/ready` fail. APNs `DeviceTokenNotForTopic` and FCM `SENDER_ID_MISMATCH` and `THIRD_PARTY_AUTH_ERROR` counted as failures of this server, so anyone could make it look broken with five such tokens. They now count as invalid tokens. As a result, a wrong `apns.bundle_id` or a service account of the wrong Firebase project no longer makes `/ready` fail either: look for `transponder_push_failed_total{reason="invalid_token"}` and for the new warnings in the log, which name the setting to check ([#422](https://github.com/marmot-protocol/transponder/pull/422)).
- A wrong APNs key no longer doubles the requests to APNs. Every rejected push signed a new JWT and was sent again, although Apple allows a new JWT only every 20 minutes. A rejected JWT is now replaced only when it is at least that old ([#422](https://github.com/marmot-protocol/transponder/pull/422)).
- Pushes that failed no longer hold up new ones. A push that had to wait before its next try kept one of its provider's 200 places. When 200 pushes failed within a short time, nothing else went out to that provider until their waits were over: at least 10 seconds after an error from FCM, and a minute or longer when FCM throttled the server. Now each provider has only two limits: 100 requests at the same time, and 10,000 pushes in total ([#430](https://github.com/marmot-protocol/transponder/pull/430)).
- The log no longer repeats how FCM explains an error. That is free text, which could contain the device token. The log now shows the codes of the error, such as `PERMISSION_DENIED SERVICE_DISABLED` ([#431](https://github.com/marmot-protocol/transponder/pull/431)).
- Short failures of APNs no longer cost pushes. A push that got an error was tried three more times within a second and then dropped, unless APNs named a time. Now APNs and FCM are treated the same: a push is tried again until it is five minutes old, with [longer and longer waits](README.md#failed-pushes). That also helps when no connection opens, where a push had only one more try after 0.1 seconds, and when FCM fails for longer than a minute and a half ([#432](https://github.com/marmot-protocol/transponder/pull/432)).

### Removed

- Removed the metrics `transponder_push_live_tasks_available` and `transponder_push_live_tasks_limit` together with that limit, so remove them from dashboards and alerts. `transponder_push_queue_size` now also counts the pushes that wait for another try, so it grows when a provider fails ([#430](https://github.com/marmot-protocol/transponder/pull/430)).
- Removed the settings `server.global_unwrap_rate_limit_per_minute` and `server.global_unwrap_rate_limit_per_hour` together with the limit. If they are still set, the server ignores them and says so in the log. The metric `transponder_events_shed_total` and the label values `outcome="shed"`, `type="global_decrypt"` and `reason="capacity"` are gone as well, so remove them from dashboards and alerts. To notice a flood, watch the rate of `transponder_events_received_total` ([#427](https://github.com/marmot-protocol/transponder/pull/427)).
- Removed the `transponder_relay_notifications_lagged_total` and `transponder_relay_notifications_dropped_total` metrics. Relay events can no longer be dropped that way, so remove these two from dashboards and alerts ([#419](https://github.com/marmot-protocol/transponder/pull/419)).

### Changed

- The server now stops at startup if a setting makes every push fail: a Firebase project ID that cannot be one, or a key that cannot sign, such as a public key. Before, it started anyway ([#434](https://github.com/marmot-protocol/transponder/pull/434)).
- If the server stops at startup, the log now gives the whole reason. Part of it was only on stderr: the log said, for example, that the health server could not start, but not that its port was in use ([#435](https://github.com/marmot-protocol/transponder/pull/435)).
- APNs and FCM no longer keep a push for weeks when a device is offline. Transponder tells them to give up 24 hours after it accepted the push. Before, that took up to 30 days for APNs and four weeks for FCM. The messages themselves are not affected. The README says [what an offline device gets](README.md#devices-that-are-offline) when it is back ([#433](https://github.com/marmot-protocol/transponder/pull/433)).
- `/ready` now counts every failed try to send a push, and not only the pushes that were given up. With the longer retries, an outage would otherwise show only after minutes. The log now says at most once a minute for each provider that pushes fail, and why; before, one failed push could cause four warnings ([#432](https://github.com/marmot-protocol/transponder/pull/432)).
- `transponder_push_failed_total` has a new reason, `expired`, for a push that got too old before its turn came. A push that is given up after a `408` counts as `retries_exhausted` instead of `throttled`. `transponder_push_request_duration_seconds` starts when a push is accepted, so it now includes the wait for its turn ([#432](https://github.com/marmot-protocol/transponder/pull/432)).
- Events that the server cannot use are logged at debug level instead of as warnings. A full push queue is logged once until it has been empty, and a device token of another app once after each start. Before, senders decided how much was logged: a flood could write tens of thousands of lines a second ([#427](https://github.com/marmot-protocol/transponder/pull/427)).
- The rate limiters remember less about devices. They kept the time of every push to a device for an hour or longer. Now they keep a hash that means nothing outside the process and a few counters, and forget a device at most 71 minutes after its last push. The README lists [everything the server remembers](README.md#memory-of-past-triggers) about past triggers. Memory use no longer grows with traffic either: a token takes about 150 bytes. Limits still hold in any 60 seconds and any 60 minutes, but a limit that was reached now lifts after 60 to 70 seconds, or 60 to 70 minutes ([#425](https://github.com/marmot-protocol/transponder/pull/425)).
- A mistyped environment variable, such as `TRANSPONDER_SERVER_PRVATE_KEY`, now stops startup with an error that names it, as the same key in the TOML file does. Before, it was ignored without a trace: the message about it was written before logging started. A variable whose section does not exist, such as `TRANSPONDER_LOG_LEVEL`, is still ignored, now with a warning in the log. Variables that Kubernetes adds for services are ignored as before. `docker-compose.yml` no longer sets `TRANSPONDER_SERVER_DEDUP_STATE_PATH` or mounts a `./state` folder for it, because that setting is long gone. If you still set it, it is ignored with a warning. You can delete the folder; it may still hold event IDs that an old version wrote ([#423](https://github.com/marmot-protocol/transponder/pull/423)).

### Security

- Updated `nostr-sdk` from 0.45.4 to 0.45.7 and removed the patched copy of it from this repository. crates.io has withdrawn versions 0.45.2 to 0.45.6, and the copy hid that from `cargo audit`. The newer versions fix a flaw that let a relay pass off a changed event as verified. Transponder now also verifies every event it uses itself ([#420](https://github.com/marmot-protocol/transponder/pull/420)).
- Gift wraps whose tags hold more than 2,000 values in total are now dropped. Parsed tags take up to 27 times their size in the message, so gift wraps full of short tags could make the server hold hundreds of megabytes. A trigger's gift wrap needs one `p` tag ([#419](https://github.com/marmot-protocol/transponder/pull/419)).
- Errors at startup no longer show a private key. They did if someone had put the key itself where the path of its file belongs, be it for APNs, FCM or the server's own keys. They also did if the JSON of a service account was encoded twice, which can happen in a secret store. Now they name the setting instead ([#434](https://github.com/marmot-protocol/transponder/pull/434), [#435](https://github.com/marmot-protocol/transponder/pull/435)).
- Log lines about a broken trigger no longer quote what the client sent. A client that put its encrypted token in the wrong field got the start of it into the log ([#424](https://github.com/marmot-protocol/transponder/pull/424)).

## 0.3.0 - 2026-12-13

### Added

- Added draft `marmot-push-v2` support beside `marmot-push-v1`. Transponder decrypts 2,170-byte `EncryptedTokenV2` chunks with HPKE (`MLKEM768-X25519` X-Wing, HKDF-SHA384, ChaCha20Poly1305) and accepts kind `446` triggers tagged `["v", "marmot-push-v2"]`. MDK sends only v2 for post-quantum groups, so those groups need a v2-enabled server to get push notifications. Chunks naming a foreign `kem_id` or an unknown `server_key_id`, including padding, are skipped without HPKE work. Replay suppression is keyed by `(v, SHA-256(decoded content))`. v1 behavior is unchanged ([#403](https://github.com/marmot-protocol/transponder/pull/403)).
- Added `server.push_v2_kem_keys_file` / `TRANSPONDER_SERVER_PUSH_V2_KEM_KEYS_FILE` (and an inline `server.push_v2_kem_keys` secret). The file holds the active KEM seed first and any grace-retained seeds after it, so tokens sealed to a rotated-out key keep decrypting. Without a key, v2 stays disabled and startup logs a warning ([#403](https://github.com/marmot-protocol/transponder/pull/403)).
- Added `transponder generate-push-v2-key` to write a new KEM seed to a `0600` file, and `transponder push-v2-public-key [--json]` to print the client-facing values: the server Nostr pubkey, the active `server_kem_pk`, and its `server_key_id` ([#403](https://github.com/marmot-protocol/transponder/pull/403)).
- Added the `transponder_triggers_parsed_total{version}` counter ([#403](https://github.com/marmot-protocol/transponder/pull/403)).
- Added the `transponder_relay_live_subscriptions` gauge and the `relays_subscribed` readiness field ([#408](https://github.com/marmot-protocol/transponder/pull/408)).

### Fixed

- Re-subscribe on any relay `CLOSED` of the live gift-wrap subscription, not only `auth-required`. A relay that closed it for another reason, such as `rate-limited`, stayed connected but delivered no triggers until it disconnected ([#408](https://github.com/marmot-protocol/transponder/pull/408)).
- Retry a relay's first live subscription when the REQ cannot be sent, instead of leaving that connected relay deaf until it reconnects ([#408](https://github.com/marmot-protocol/transponder/pull/408)).
- `/ready` now requires at least one relay with a live gift-wrap subscription (EOSE received), not just a connected socket, so a deaf instance no longer reports ready ([#408](https://github.com/marmot-protocol/transponder/pull/408)).
- Retry the kind 10050 inbox relay list with capped backoff when no relay accepts it at startup, instead of waiting for the next restart ([#408](https://github.com/marmot-protocol/transponder/pull/408)).
- Reject `marmot-push-v2` padding and other chunks that name no local key before charging the per-token rate limiter. Each v2 trigger used to add fresh, never-reused keys to its bounded cache, evicting real per-token histories ([#409](https://github.com/marmot-protocol/transponder/pull/409)).
- Accept an enabled FCM configuration with a blank `fcm.project_id`, which falls back to the service account's project, as the configuration reference documents. [#260](https://github.com/marmot-protocol/transponder/issues/260) had made it required ([#409](https://github.com/marmot-protocol/transponder/pull/409)).
- Deployment docs back up the `marmot-push-v2` KEM key and keep its native install step optional ([#406](https://github.com/marmot-protocol/transponder/issues/406), [#409](https://github.com/marmot-protocol/transponder/pull/409)).
- Graceful shutdown no longer waits out push retries parked in provider backoff. Shutdown drops parked retries at once, and queued notifications still get their first attempt ([#411](https://github.com/marmot-protocol/transponder/pull/411)).

### Changed

- APNs and FCM now have separate dispatch lanes, each with its own queue, concurrency limit and live-task limit. Before, the providers shared one queue and one pool, so a throttled or failing FCM could hold every slot and stall APNs delivery. A full lane rejects only its own share of a trigger; the rest is still delivered, and the rejected tokens' rate-limit charges are refunded. Each lane keeps the previous limits, so total capacity doubles when both providers are configured ([#410](https://github.com/marmot-protocol/transponder/pull/410)).
- The push capacity gauges (`transponder_push_queue_size`, `_queue_capacity`, `_semaphore_available`, `_concurrency_limit`, `_live_tasks_available` and `_live_tasks_limit`) now carry a `platform` label, with one series per configured provider. Dashboards and alerts that read them without a label need to sum or select by `platform` ([#410](https://github.com/marmot-protocol/transponder/pull/410)).
- FCM retries now follow Google's published retry guidance. Transponder honors `Retry-After` in full, waits 60 seconds after a `429` without one and at least 10 seconds before any other retry, doubles each wait with jitter, and drops the push once its total backoff would pass five minutes. Previously FCM retried after 100 ms and could retry sooner than a long `Retry-After` asked, which invites further throttling. APNs retry timing is unchanged. `transponder_push_request_duration_seconds`, which includes retry backoff, gains 30, 60, 120 and 300 second buckets ([#411](https://github.com/marmot-protocol/transponder/pull/411)).

### Security

- Bounded relay input before any trigger check runs. Relay messages are capped near the largest gift wrap a valid trigger can produce (about 390 KiB, with room for senders and relays that JSON-escape base64; down from the SDK's 5 MiB), onion WebSocket frames use the same cap, the notification buffer holds 1,024 entries instead of 4,096, and gift-wrap and seal payloads too large to hold a valid trigger are rejected before NIP-44 decryption. A permissive relay could previously make Transponder buffer gigabytes of oversized events. The vendored SDK now logs the size of a rejected relay message instead of the message itself ([#412](https://github.com/marmot-protocol/transponder/pull/412)).
- Updated dependencies to clear the RustSec advisories published since 0.2.1, including rustls (TLS downgrade, secret-exposing `Debug`), rustls-webpki (distrusted intermediates), quinn, and negentropy (remote DoS) ([#404](https://github.com/marmot-protocol/transponder/issues/404), [#407](https://github.com/marmot-protocol/transponder/pull/407)). The remaining advisories are not exploitable in either server build; `scripts/cargo-audit.sh` documents why for each.

## 0.2.1 - 2026-10-13

### Added

- Added `relays.tor_data_dir` / `TRANSPONDER_RELAYS_TOR_DATA_DIR` to select a private writable root for Arti's network cache and state. Read-only containers must mount a writable directory owned by the runtime user; keeping this state across restarts preserves Tor guard selection.

### Changed

- Migrated to `nostr-sdk` 0.45.4 and `nostr` 0.45.5 while retaining optional embedded Tor support through a direct Arti 0.47 transport ([#401](https://github.com/marmot-protocol/transponder/pull/401)). Onion connections share a lazily initialized Tor client and wait for bootstrap; failed onion connections never fall back to ClearNet. Build with `--features tor` to enable Tor. Marmot Push v1 wire compatibility is unchanged.
- Vendored a narrowly patched Nostr SDK snapshot to expose its fallible notification receiver, preserving detection and recovery when relay notifications overflow.
- Raised the minimum supported Rust version to 1.95 and updated the Docker builder accordingly ([#392](https://github.com/marmot-protocol/transponder/pull/392)).
- Retired maintenance of the historical MIP-05 line. Existing MIP-05 services and clients should migrate to `marmot-push-v1`; the historical branch and immutable release remain available for reference ([#393](https://github.com/marmot-protocol/transponder/pull/393)).

### Fixed

- Re-subscribe live gift-wrap notifications on relays that require NIP-42 authentication, with relay-local recovery, duplicate-close suppression, and bounded retry backoff ([#387](https://github.com/marmot-protocol/transponder/pull/387)).
- Reuse still-valid provider credentials after transient proactive refresh failures, and scale refresh margins to short credential lifetimes ([#394](https://github.com/marmot-protocol/transponder/pull/394), [#395](https://github.com/marmot-protocol/transponder/pull/395)).
- Preserve configured relay lists when environment overrides contain only empty entries ([#396](https://github.com/marmot-protocol/transponder/pull/396)).
- Preserve file-configured GlitchTip DSNs in Docker Compose unless an explicit environment override is supplied; an explicit blank override disables reporting ([#398](https://github.com/marmot-protocol/transponder/pull/398)).
- Bound configured rates to limit admitted-hit storage growth and clarify shared global rate-limit sizing ([#399](https://github.com/marmot-protocol/transponder/pull/399)).
- Keep push-task panic metrics and capacity gauges accurate when a task unwinds ([#400](https://github.com/marmot-protocol/transponder/pull/400)).
- Pass the Docker Tor build argument into the builder stage, preserving Tor-enabled image builds ([#401](https://github.com/marmot-protocol/transponder/pull/401)).
- Allow coverage checks on fork pull requests to succeed without permission to post a PR comment ([#391](https://github.com/marmot-protocol/transponder/pull/391)).

### Security

- Updated Nostr, TLS, and cache dependencies to address security advisories and restored the dependency audit gate ([#390](https://github.com/marmot-protocol/transponder/pull/390), [#393](https://github.com/marmot-protocol/transponder/pull/393), [#401](https://github.com/marmot-protocol/transponder/pull/401)).
- Preserve relay URL redaction beside bearer credentials in outgoing error reports ([#397](https://github.com/marmot-protocol/transponder/pull/397)).

## 0.2.0 - 2026-07-26

### Added

- Added opt-in, product-neutral APNs `generic_alert` and `mutable_alert` payload modes with configurable title/body copy and optional `apns-collapse-id` coalescing. `mutable_alert` sets Apple's `mutable-content` flag so an iOS Notification Service Extension configured by the app can replace the fallback alert. For enabled APNs configurations, startup validation rejects empty alerts, oversized serialized payloads, overlong collapse identifiers, and invalid header values.
- Optional error and panic reporting to a GlitchTip (Sentry-compatible) instance, enabled by setting `glitchtip.dsn` (or `TRANSPONDER_GLITCHTIP_DSN`). Only Transponder's own `ERROR` events and panics are sent, over a self-contained TLS transport (bundled roots, no system CA store dependency); dependency-crate errors and lower log levels are dropped, and Transponder never logs or panics with secret material.

### Fixed

- Bound each provider's delivery-health failure score so `/ready` recovers after a fixed number of processed requests instead of remaining at 503 in proportion to the duration and traffic volume of a prior outage ([#372](https://github.com/marmot-protocol/transponder/issues/372)).
- Drain every admitted push notification before closing the outbound concurrency semaphore during graceful shutdown, preventing a backlogged queue from being silently shed.
- Protect in-flight Marmot Push deduplication reservations from LRU eviction so a waiting relay redelivery cannot re-acquire and dispatch the same trigger concurrently.
- Made the deduplication reservation lifecycle unwind-safe: the owning task now holds an RAII guard, so a panic (or a task dropped mid-processing) gives the reservation up instead of stranding the content hash in flight forever. Previously such a reservation was never evicted or expired, every later delivery of that content blocked on it permanently while holding an event-processing permit, and enough redeliveries could exhaust the permit pool into a silent notification outage ([#370](https://github.com/marmot-protocol/transponder/issues/370)).
- Reject invalid APNs `environment` configuration values at startup instead of silently routing pushes to the sandbox gateway; only `production` and `sandbox` are accepted ([#143](https://github.com/marmot-protocol/transponder/pull/143)).
- Limit each notification trigger to the adopted Marmot Push v1 maximum of 32 encrypted-token or padding chunks before base64 decoding, reducing the earlier 100-token safety cap so configuration cannot admit protocol-invalid oversized triggers ([#38](https://github.com/marmot-protocol/transponder/pull/38)).
- Validate configuration at load time so misconfiguration fails loudly at startup with a named-field error instead of silently coercing or detonating later: `server.max_dedup_cache_size`, `server.max_rate_limit_cache_size`, and `server.max_tokens_per_event` now reject `0`; `health.bind_address` must parse as a socket address; `logging.format` accepts only `json`/`pretty` (unknown values, including `off`, are rejected — silence console logs with `logging.level = "off"`); and `relays.onion` entries must be `ws://`/`wss://` URLs with a `.onion` host. Change-detection for the kind-10050 inbox relay list now normalizes URLs through `RelayUrl` and selects the newest event by `created_at`, avoiding spurious republishes.

### Changed

- Updated MIP-05 token handling for the expanded 1084-byte encrypted token format and variable-length APNs/FCM device tokens introduced in [marmot-protocol/mdk#254](https://github.com/marmot-protocol/mdk/pull/254) ([#40](https://github.com/marmot-protocol/transponder/pull/40)).
- Centralized configuration defaults on the serde `default_*` functions as the single source of truth, removing the parallel `set_default` ladder that could silently drift out of sync.

### Security

- Redact truncated or unterminated PEM private keys from GlitchTip events by scrubbing from the private-key BEGIN marker through the end of the captured text when no END marker is present ([#376](https://github.com/marmot-protocol/transponder/issues/376)).
- Changed `generate-keys` to hide the private key by default, write secrets with `0600` file permissions via `--output`, and require `--show-private-key` for explicit display, addressing marmot-security#77 ([#51](https://github.com/marmot-protocol/transponder/pull/51)).
- Removed the unwrapped notification sender public key from event processing state and trace logs, addressing marmot-security#79.
- Store the server secp256k1 secret key in zeroizing memory and erase temporary `SecretKey` values used during token decryption, addressing the long-term key retention risk reported in marmot-security#24 ([#36](https://github.com/marmot-protocol/transponder/pull/36)).
- Changed the default health server bind address to localhost and documented internal-only exposure for the unauthenticated health, readiness, and metrics endpoints ([#39](https://github.com/marmot-protocol/transponder/pull/39)).
- Redacted FCM service account private keys from debug output and zeroized the service account JSON buffer after loading [#35](https://github.com/marmot-protocol/transponder/pull/35)
- Zeroized the server Nostr private key in config state and shortened the lifetime of resolved key material during startup ([#37](https://github.com/marmot-protocol/transponder/pull/37)).
- Refused to start when the server `private_key_file` grants group or other read access (mode `& 0o077`), mirroring the `0600` the `generate-keys` write path enforces, so an accidentally world-readable key file is rejected instead of loaded silently.
- Kept the inline server private key (`server.private_key` / `TRANSPONDER_SERVER_PRIVATE_KEY`) out of the `config` crate's un-zeroized `Value` tree by resolving it through a dedicated `Zeroizing` path before the rest of the configuration is parsed.
