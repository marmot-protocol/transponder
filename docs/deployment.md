# Production Deployment

This guide covers practical single-VM deployments of Transponder using either Docker Compose or a native `systemd` service.

## Recommended Machine Size

Transponder does not run a database or persist tokens/user data, so it is relatively light. The main costs are:

- Nostr relay connections
- token decryption and verification
- outbound TLS connections to APNs and FCM
- optional Tor relay support through the Cargo `tor` feature

Reasonable starting points:

- Small production, clearnet relays only: `2 vCPU`, `2 GB RAM`, `20 GB disk`
- Recommended production, especially if you enable onion relays: `2 vCPU`, `4 GB RAM`, `40 GB disk`
- If you enable onion relays/Tor: start at `2 vCPU`, `4 GB RAM`, and prefer `4 vCPU` if traffic is non-trivial
- Very small test node: `1 vCPU`, `1 GB RAM` can work for evaluation, but it leaves little room for spikes

Why these numbers make sense today:

- each push provider (APNs, FCM) has its own lane: up to 100 concurrent outbound requests, and at most 10,000 pushes that wait or are being sent, so one throttled or failing provider cannot stall the other; while a provider fails, its lane keeps pushes for up to five minutes, and a full lane takes about 20 MB
- the event deduplication and rate-limit caches default to 100,000 entries each
- replay suppression retains only decoded-content hashes in memory for the configured short window; it intentionally resets on restart
- a full rate-limit cache takes about 15 MB at the default size, whatever the traffic; when it is full, new tokens push out the ones unused for longest, so watch `transponder_rate_limit_admission_evictions_total`
- anyone can send the server events, and it decrypts as many as the CPU allows; if other programs share the machine, set `server.max_concurrent_event_processing` below the number of CPU cores or limit the CPU of the service (see [Floods](../README.md#floods))
- Tor adds noticeable memory and connection-management overhead, which is why the default build leaves it disabled

If you need to run on a smaller VM, lower the cache sizes in `config/production.toml`.

## Host Recommendations

- Use a modern Linux host such as Ubuntu 24.04 LTS or Debian 12
- Prefer rootless Docker if it fits your ops model
- Keep SSH key-only and disable password auth
- Use a host firewall; do not expose the health or metrics port publicly. If it
  must be reachable beyond loopback, place it behind an access-controlled proxy:
  the listener enforces connection, header-read, idle (15 s keep-alive on health
  probes; `/metrics` closes after each response), write, body, and
  per-route-group concurrency limits, but all routes are unauthenticated. If the
  proxy keeps upstream connections open to `/health` or `/ready`, set its
  upstream idle timeout below 15 s (or enable idempotent GET retries) so it does
  not reuse a socket as Transponder closes it.
- Keep Transponder bound to localhost unless an external health endpoint is genuinely required
- Keep the host clock synchronized with NTP (for example `systemd-timesyncd` or `chrony`): inner kind `446` notification rumors are accepted only within `[now - 1 hour, now + 10 minutes]`, and APNs/FCM JWT authentication also relies on accurate wall-clock time
- Put APNs and FCM credential files in a directory readable only by the Transponder runtime user (UID `65532` in Docker, or the `transponder` service user under `systemd`)

## Firewall Guidance

Recommended inbound posture:

- Always allow `22/tcp` for SSH
- Do not expose `8080` publicly unless you deliberately want remote access to `/health`, `/ready`, or `/metrics`

Example `ufw` policy for a host that keeps Transponder internal:

```bash
ufw default deny incoming
ufw default allow outgoing
ufw allow 22/tcp
ufw enable
```

Outbound requirements depend on how you deploy:

- Clearnet-only baseline: outbound `443/tcp` to your configured Nostr relay hosts, `api.push.apple.com`, `api.sandbox.push.apple.com` if you use APNs sandbox, `fcm.googleapis.com`, and `oauth2.googleapis.com`
- If your relays use non-standard ports, allow those ports too
- If you enable onion relays, do not assume a strict `443/tcp`-only egress policy will work; Tor circuit building requires broader outbound access to the Tor network

In practice, most teams use a tight inbound firewall and leave outbound open unless they have a tested egress-filtering requirement.

## Files Included

- `compose.prod.yml`: hardened production Compose stack
- `config/production.toml.example`: production-oriented app config
- `deploy/production.env.example`: variable file for Compose
- `deploy/transponder.service.example`: example `systemd` unit for non-Docker deployments

## First-Time Setup

1. Create the runtime files:

```bash
cp config/production.toml.example config/production.toml
cp deploy/production.env.example deploy/production.env
mkdir -p credentials secrets
chmod 700 credentials secrets
```

2. Create the server private key secret file:

```bash
./target/release/transponder generate-keys --output secrets/server_private_key
```

   To serve `marmot-push-v2` (required for push in post-quantum groups), also create the KEM key file:

```bash
./target/release/transponder generate-push-v2-key --output secrets/push_v2_kem_keys
```

3. Place push credentials in `credentials/`:

- APNs: `credentials/AuthKey_XXXXXXXXXX.p8`
- FCM: `credentials/service-account.json`

   `generate-keys` and `generate-push-v2-key` create mode `0600` files owned by the invoking user. Server Nostr and KEM key files (`server.private_key_file`, `server.push_v2_kem_keys_file`) require strict `0600` permissions — Transponder refuses to start if they grant group or other access (`mode & 0o077 != 0`). Push provider credentials (`apns.private_key_path`, `fcm.service_account_path`) refuse startup when world-accessible (`mode & 0o007 != 0`), log a warning while still starting when group-accessible (`mode & 0o070 != 0`, such as `0640`), and load silently at `0600` owned by the runtime user (recommended). For Docker Compose, transfer ownership of `secrets/` and `credentials/` to UID/GID `65532:65532` while keeping `0700` directories and `0600` files before starting the stack (see [Docker Compose Deployment](#docker-compose-deployment)). For native `systemd`, the `install` commands in [Native systemd Deployment](#native-systemd-deployment) copy these files into `/etc/transponder/` with the required service-user ownership and modes.

4. Edit `config/production.toml`:

- set relay URLs
- enable APNs and/or FCM
- set APNs identifiers and bundle ID
- set FCM project ID if you want to override the service-account value
- if you add any `relays.onion` entries, plan to build a Tor-enabled image or binary
- keep `health.bind_address` on `127.0.0.1:8080` for native deployments unless an internal proxy, VPN, or load balancer needs it

5. Edit `deploy/production.env`:

- confirm paths
- set a different image tag if you build a Tor-enabled image
- set `RUST_LOG` for the Transponder and dependency log levels you want at runtime

## Docker Compose Deployment

The Dockerfile uses Docker Hardened Images and requires authentication to `dhi.io`.

Build the default image:

```bash
docker login dhi.io
docker build -t transponder:local .
```

If you need onion relay support, build a Tor-enabled image instead:

```bash
docker login dhi.io
docker build --build-arg CARGO_FEATURES='--features tor' -t transponder:tor .
```

The Dockerfile pins the DHI base images by digest, and `compose.prod.yml` runs only the Transponder container. Marmot Push does not require a writable persistent data mount.

To enable `marmot-push-v2`, uncomment `TRANSPONDER_SERVER_PUSH_V2_KEM_KEYS_FILE` and the two `transponder_push_v2_kem_keys` secret entries in `compose.prod.yml`. They are commented out so existing deployments keep starting without a KEM key file. Set `TRANSPONDER_PUSH_V2_KEM_KEYS_SECRET_FILE` in `deploy/production.env` if the file is not at `./secrets/push_v2_kem_keys`.

### File Ownership and Preflight Check

The container image runs as `USER 65532:65532`, and Docker Compose bind mounts and file-backed secrets preserve host UID/GID and mode. Host-owned `0700` directories and `0600` secret files therefore fail with `EACCES` at startup, while widening permissions triggers Transponder's permission checks: `0640`/`0644` is refused on server and KEM key files (`mode & 0o077 != 0`), world-readable modes (`mode & 0o007 != 0`) are refused on APNs/FCM credential files, and group-readable modes (`mode & 0o070 != 0`, such as `0640`) log a warning on APNs/FCM credential files.

On standard Linux Docker Engine, assign ownership to `65532:65532` while keeping `0700` directories and `0600` secret/credential files (and ensure `config/production.toml` is readable by `65532:65532`):

```bash
sudo chmod 600 secrets/server_private_key
# If marmot-push-v2 is enabled:
# sudo chmod 600 secrets/push_v2_kem_keys
# Restrict push credential files too (APNs .p8 / FCM service-account.json);
# use `sudo find` rather than shell globbing so this stays safe even after
# credentials/ is owned by 65532 with mode 0700:
sudo find credentials -type f -exec chmod 600 {} +
sudo chown -R 65532:65532 secrets credentials
sudo chmod 700 secrets credentials
```

If you run rootless Docker or Docker Engine with user-namespace remapping (`userns-remap`), container UID/GID `65532:65532` maps to a subordinate host ID from `/etc/subuid` and `/etc/subgid` (`subuid_start + 65531` under rootless Docker, where container UID `0` maps to the invoking user and UID `1` starts at `subuid_start`; `subuid_start + 65532` under daemon `userns-remap`). Run `chown` with that mapped host UID/GID instead of literal `65532:65532`.

Before starting the stack, verify that the runtime container UID `65532:65532` can read the config, secret, and credential files (the distroless `dhi.io/static` image has no shell):

```bash
docker run --rm --user 65532:65532 \
  -v "$PWD/config/production.toml:/etc/transponder/config.toml:ro" \
  -v "$PWD/secrets/server_private_key:/run/secrets/transponder_private_key:ro" \
  -v "$PWD/credentials:/credentials:ro" \
  alpine:3 sh -ec '
    for f in /etc/transponder/config.toml /run/secrets/transponder_private_key; do
      test -r "$f" || { echo "not readable as UID 65532: $f" >&2; exit 1; }
    done
    test -r /credentials -a -x /credentials || { echo "not accessible as UID 65532: /credentials" >&2; exit 1; }
    for f in /credentials/*; do
      [ -e "$f" ] || continue
      test -r "$f" || { echo "not readable as UID 65532: $f" >&2; exit 1; }
    done
    ls -ln /run/secrets/transponder_private_key /credentials
    echo "preflight OK"
  '
```

If `marmot-push-v2` is enabled, also mount and check `secrets/push_v2_kem_keys` (or run `docker compose -f compose.prod.yml --env-file deploy/production.env run --rm transponder push-v2-public-key --config /etc/transponder/config.toml` to verify both key files through the Transponder binary).

### Start the Service

```bash
docker compose -f compose.prod.yml --env-file deploy/production.env up -d
```

If you built a Tor-enabled image, set `TRANSPONDER_IMAGE=transponder:tor` in `deploy/production.env` before starting the stack.

`compose.prod.yml` and `docker-compose.yml` set `stop_grace_period: 30s`, which must exceed `server.shutdown_timeout_secs` (`20` in `config/production.toml.example`, `10` in `config/default.toml`) so Transponder can finish draining in-flight pushes, disconnect relays, and flush GlitchTip before Docker sends `SIGKILL` (Docker's default grace period is `10s`). If you increase `server.shutdown_timeout_secs`, raise `stop_grace_period` to keep margin above it.

The Compose stack publishes Transponder on `127.0.0.1:${TRANSPONDER_PUBLISHED_PORT}` by default and sets `TRANSPONDER_HEALTH_BIND_ADDRESS=0.0.0.0:8080` inside the container so Docker port publishing can reach it. If you need remote access to `/health`, `/ready`, or `/metrics`, put it behind your existing proxy, VPN, or SSH tunnel rather than publishing it broadly.

## Native systemd Deployment

For operators who do not want Docker at all, a native `systemd` deployment is a good fit. Transponder is a single binary with a config file and a small set of credential files.

Example host layout:

- `/usr/local/bin/transponder`
- `/etc/transponder/config.toml`
- `/etc/transponder/secrets/server_private_key`
- `/etc/transponder/secrets/push_v2_kem_keys` (only with `marmot-push-v2`)
- `/etc/transponder/credentials/AuthKey_XXXXXXXXXX.p8`
- `/etc/transponder/credentials/service-account.json`

Build and install the binary:

```bash
cargo build --release
install -m 0755 target/release/transponder /usr/local/bin/transponder
getent group transponder >/dev/null || groupadd --system transponder
id -u transponder >/dev/null 2>&1 || useradd --system --gid transponder --home-dir /var/lib/transponder --shell /usr/sbin/nologin transponder
install -d -m 0750 -o root -g transponder /etc/transponder /etc/transponder/secrets /etc/transponder/credentials
install -d -m 0700 -o transponder -g transponder /var/lib/transponder
install -m 0640 -o root -g transponder config/production.toml /etc/transponder/config.toml
# The server refuses key files that are group- or world-readable, so each
# must be 0600 and owned by the service user.
install -m 0600 -o transponder -g transponder secrets/server_private_key /etc/transponder/secrets/server_private_key
# Optional, enables marmot-push-v2; uncomment after `generate-push-v2-key`.
# install -m 0600 -o transponder -g transponder secrets/push_v2_kem_keys /etc/transponder/secrets/push_v2_kem_keys
# Push provider credentials (install whichever provider(s) you enable):
# install -m 0600 -o transponder -g transponder credentials/AuthKey_XXXXXXXXXX.p8 /etc/transponder/credentials/AuthKey_XXXXXXXXXX.p8
# install -m 0600 -o transponder -g transponder credentials/service-account.json /etc/transponder/credentials/service-account.json
```

For `marmot-push-v2`, also uncomment `TRANSPONDER_SERVER_PUSH_V2_KEM_KEYS_FILE` in the service unit.

If you need onion relay support, build with:

```bash
cargo build --release --features tor
```

The example unit sets `ProtectSystem=strict`, which keeps `/var/lib/transponder` read-only for clearnet-only deployments. When running with onion relays (`--features tor`), uncomment `StateDirectory=transponder` and `StateDirectoryMode=0700` in `/etc/systemd/system/transponder.service` and set `relays.tor_data_dir = "/var/lib/transponder/tor"` in `/etc/transponder/config.toml` so Arti can write its cache and state there.

Copy `deploy/transponder.service.example` to `/etc/systemd/system/transponder.service`, adjust paths if needed, then enable it:

```bash
systemctl daemon-reload
systemctl enable --now transponder
systemctl status transponder
journalctl -u transponder -f
```

`systemd` defaults to `TimeoutStopSec=90s`, which already exceeds `server.shutdown_timeout_secs = 20`. If you configure a custom `TimeoutStopSec=` or raise `server.shutdown_timeout_secs`, keep `TimeoutStopSec=` above `server.shutdown_timeout_secs`.

If you need OpenRC or BSD jails, the same binary/config/credentials layout applies, but this repository currently provides a first-class example only for `systemd`.

### Publishing the marmot-push-v2 key to clients

Clients cannot discover the v2 KEM public key over the protocol. The app ships it in its configuration, tied to the server's Nostr public key. Print the values from the deployed config:

```bash
# Native systemd: the unit's Environment= lines do not reach a shell, so pass
# the key paths and run as the service user that can read them.
sudo -u transponder env \
  TRANSPONDER_SERVER_PRIVATE_KEY_FILE=/etc/transponder/secrets/server_private_key \
  TRANSPONDER_SERVER_PUSH_V2_KEM_KEYS_FILE=/etc/transponder/secrets/push_v2_kem_keys \
  transponder push-v2-public-key --config /etc/transponder/config.toml
# Docker Compose (exec inherits the container's environment):
docker compose -f compose.prod.yml --env-file deploy/production.env exec transponder /bin/transponder push-v2-public-key --config /etc/transponder/config.toml
```

At startup the server logs `marmot-push-v2 enabled` with the active `server_key_id`. If no KEM key is configured, it logs a warning that v2 is disabled instead.

To rotate the KEM key, put the new seed first in the key file and keep the old seed on a later line until clients have refreshed their token records; see "Rotating the v2 key" in the README.

## Verify the Deployment

Docker:

```bash
docker compose -f compose.prod.yml --env-file deploy/production.env ps
docker compose -f compose.prod.yml --env-file deploy/production.env logs -f transponder
curl http://127.0.0.1:${TRANSPONDER_PUBLISHED_PORT:-8080}/health
curl http://127.0.0.1:${TRANSPONDER_PUBLISHED_PORT:-8080}/ready
curl http://127.0.0.1:${TRANSPONDER_PUBLISHED_PORT:-8080}/metrics
```

systemd:

```bash
systemctl status transponder
journalctl -u transponder -f
curl http://127.0.0.1:<HEALTH_PORT>/health
curl http://127.0.0.1:<HEALTH_PORT>/ready
curl http://127.0.0.1:<HEALTH_PORT>/metrics
```

For Docker, `TRANSPONDER_PUBLISHED_PORT` defaults to `8080` if unset. For native deployments, use the port from `health.bind_address`; the production example defaults to `127.0.0.1:8080`.

`/ready` should return HTTP 200 only when at least one relay is connected with a live gift-wrap subscription and at least one push provider is configured and delivering.

## Upgrade Procedure

Docker:

```bash
docker login dhi.io

# Default deployment
docker build -t transponder:local .

# Tor-enabled deployment for onion relays
docker build --build-arg CARGO_FEATURES='--features tor' -t transponder:tor .

docker compose -f compose.prod.yml --env-file deploy/production.env up -d
```

Build `transponder:local` for the default deployment path, or `transponder:tor` when `TRANSPONDER_IMAGE` points at a Tor-enabled image for onion relays.

systemd:

```bash
cargo build --release
install -m 0755 target/release/transponder /usr/local/bin/transponder
systemctl restart transponder
```

## Operational Notes

- Treat Tor relay support as optional and somewhat experimental from an ops perspective:
  - the default build leaves it disabled
  - the Tor-enabled build currently carries documented upstream audit exceptions in `scripts/cargo-audit.sh`
  - only enable it if you specifically need onion relays
- Back up only what matters:
  - `config/production.toml`
  - `deploy/production.env`
  - `secrets/server_private_key`
  - `secrets/push_v2_kem_keys`, if `marmot-push-v2` is enabled. Losing it breaks every v2 token sealed to it until a new `server_kem_pk` ships and clients refresh their tokens.
  - `credentials/`
- Rotate the Transponder private key carefully because clients need the new public key
- Relay URLs must not contain credentials, `?query` strings (including a bare `?`), or `#fragments` — startup rejects them because Transponder publishes configured relay URLs in its public kind `10050` list (rotate any token previously placed in a relay query string). Configured `.onion` relay hostnames are automatically redacted as `[REDACTED-ONION]` from console logs across Transponder and dependency crates, while ClearNet relay URLs stay visible
- Keep logging at `info` unless debugging an issue
- Review unusual growth in queue size, token decryption failures, relay disconnects, or push failure rates
- If you do not need onion relays, keep the default non-Tor build to reduce dependency and attack surface
- Bring your own monitoring:
  - scrape `/metrics` with the Prometheus-compatible stack you already operate
  - keep that endpoint private unless you have an explicit access-control layer
