#!/usr/bin/env bash
set -euo pipefail

# Each exception below is documented as not exploitable in either server
# build. In the default build none of the ignored code runs: the Arti crates
# are not compiled, and heapless is compiled but unused. The Tor build does run
# some of it (bundled SQLite, curve25519-dalek); those entries rely on the
# conditions described per advisory. Keep the unfiltered report available
# through just audit-strict.
#
# RUSTSEC-2023-0071 (`rsa`): private-key timing leakage. Arti's tor-llcrypto
# explicitly notes that Tor clients never need RSA private keys; this server
# enables onion-service-client, not onion-service-service.
#
# RUSTSEC-2024-0436 (`paste`): unmaintained macro dependency of Arti.
#
# RUSTSEC-2025-0141 (`bincode`): unmaintained optional dependency of
# typed-index-collections, locked through Arti. Its `bincode` feature is not
# enabled in either server build (cargo tree --features tor -i bincode is empty).
#
# SDK 0.45 and Arti 0.47 remove the retired relay crates, lru 0.16, instant,
# and old ring/x509-signature path; their previous ignores have been removed.
#
# RUSTSEC-2026-0620 (`curve25519-dalek` 4.1.3, via Arti's ed25519-dalek, tor
# builds only): the bug is in the AVX-512 backend, which 4.x selects only on
# nightly. Release builds use stable (Dockerfile: rust 1.95, no RUSTFLAGS).
#
# RUSTSEC-2026-0459 (`libsqlite3-sys`, via Arti's tor-dirmgr, tor builds only):
# exposure requires opening a database and `-wal` file written by a less
# trusted party; Arti only opens its own directory cache in our state dir.
#
# RUSTSEC-2026-0387 (`crypto-bigint` 0.5.5): locked through elliptic-curve
# 0.13 for features neither server build enables; it is not compiled
# (cargo tree [--features tor] -i crypto-bigint@0.5.5 is empty).
#
# RUSTSEC-2026-0574..0582 (`heapless` 0.8): faster-hex (via nostr) uses
# heapless only under cfg(not(feature = "alloc")), and nostr enables `alloc`,
# so no heapless code runs; the advisories also concern types it never uses.

exec cargo audit \
  --ignore RUSTSEC-2023-0071 \
  --ignore RUSTSEC-2024-0436 \
  --ignore RUSTSEC-2025-0141 \
  --ignore RUSTSEC-2026-0620 \
  --ignore RUSTSEC-2026-0459 \
  --ignore RUSTSEC-2026-0387 \
  --ignore RUSTSEC-2026-0574 \
  --ignore RUSTSEC-2026-0575 \
  --ignore RUSTSEC-2026-0576 \
  --ignore RUSTSEC-2026-0577 \
  --ignore RUSTSEC-2026-0578 \
  --ignore RUSTSEC-2026-0579 \
  --ignore RUSTSEC-2026-0580 \
  --ignore RUSTSEC-2026-0581 \
  --ignore RUSTSEC-2026-0582
