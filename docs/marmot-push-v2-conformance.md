# Marmot Push v2 Conformance

`marmot-push-v2` is a draft in the Marmot push-notifications feature. Transponder
implements its server surface against Marmot commit
[`5befe84d6c7ef8f9ce8a90b084e35053974bf63d`](https://github.com/marmot-protocol/marmot/tree/5befe84d6c7ef8f9ce8a90b084e35053974bf63d),
sections "Notification servers", "Push v2 token encryption", "Notification
trigger", "Replay and freshness", "Server retention", "Padding and batching",
"Validation", and "Coexistence, anti-downgrade, and migration from v1" of
[`features/push-notifications.md`](https://github.com/marmot-protocol/marmot/blob/5befe84d6c7ef8f9ce8a90b084e35053974bf63d/features/push-notifications.md).

Client interoperability was checked against MDK commit
[`0f7d0e1dcb061e390aad0363125a4c5d464eea06`](https://github.com/marmot-protocol/mdk/tree/0f7d0e1dcb061e390aad0363125a4c5d464eea06),
module `crates/marmot-app/src/notifications.rs::push_v2`.

v2 runs beside v1. It is enabled only when a server KEM key is configured
(`server.push_v2_kem_keys_file`); otherwise v2 triggers are rejected as an
unsupported version, as the spec requires for versions a server has not enabled.

## Implemented Wire Contract

- Server KEM: HPKE `MLKEM768-X25519` (X-Wing, `kem_id = 0x647a`), 1,216-byte
  public key, 32-byte private seed. The server holds one active keypair plus any
  grace-retained keypairs and selects one by `server_key_id`.
- `server_key_id = SHA-256("marmot-push-server-key-v2" || 0x647a || server_kem_pk)[..8]`
- `EncryptedTokenV2 = kem_id[2] || server_key_id[8] || enc[1120] || ciphertext[1040]`,
  exactly 2,170 bytes
- HPKE Base mode, `kdf_id = 0x0002` (HKDF-SHA384), `aead_id = 0x0003`
  (ChaCha20Poly1305), empty AAD
- `info = "marmot-push-token-v2" || 0x647a || server_pubkey[32] || server_key_id[8]`
  (62 bytes), where `server_pubkey` is the server's raw Nostr account key
- the same 1,024-byte `TokenPlaintext` as v1: platform `0x01`/`0x02`, big-endian
  `token_length` in `1..=1021`, token, random padding
- kind `446` rumor inside the NIP-59 gift wrap (kind `13` seal with empty tags;
  optional rumor `id` verified when present) with exactly one tag,
  `["v", "marmot-push-v2"]`; a rumor is one version, never both, and any other
  `v` is rejected. Inner `rumor.created_at` must fall within
  `[now - 1 hour, now + 10 minutes]`, and relay intake locally enforces an exact
  lowercase `p` tag matching the server's canonical hex public key and an outer
  `created_at` age limit of 48 hours and 15 minutes (48-hour NIP-59
  timestamp-randomization window plus 15-minute grace) before deduplication or
  signature verification.
- standard padded base64 content decoding to 1 to 32 concatenated 2,170-byte
  chunks; the encoded length is bounded before decoding, and the decoded length
  must be a non-zero multiple of 2,170. Both checks run before any HPKE work.
- chunks are processed independently. A chunk with `kem_id != 0x647a` or an
  unknown `server_key_id` is skipped by a header check without HPKE work. Failed
  decapsulation, failed AEAD authentication, and an invalid platform or token
  length are skipped after decryption. Random padding takes the same path. A
  trigger is never rejected for appearing to carry no padding.
- one APNs/FCM wake per successfully decrypted token, through the same rate
  limits and dispatcher as v1
- replay suppression keyed by `(v, SHA-256(decoded content))`, padding
  included, never by the outer gift-wrap ID; v1 and v2 hashes live in separate
  namespaces of the same short-lived, in-memory cache
- decrypted plaintext and device tokens are held in zeroizing buffers and
  dropped after the dispatch attempt; nothing derived from a trigger is persisted

## Key Distribution

The spec defines no protocol-level discovery for `server_kem_pk`. The app ships
it in its configuration, tied to the server's Nostr public key.
`transponder push-v2-public-key --config <path> [--json]` prints the server
Nostr public key, the active `server_kem_pk`, its `server_key_id`, and the ids of
retained keys. MDK hosts pin the key with
`set_push_server_kem_public_key(server_pubkey_hex, server_kem_pk)`.

## Executable Evidence

- `crypto::token_v2::tests::spec_derivation_vector`: the spec's
  `server_key_id = 619b2acaaac3e4d4` and 62-byte `hpke_info` vector, using the
  Recovery Key v2 public key from `features/account-sync.md`
- `crypto::token_v2::tests::keypair_from_seed_matches_spec_vector`: that
  vector's 32-byte `sk` regenerates its published 1,216-byte `pk`, confirming
  the stored private key is the X-Wing seed
- `crypto::token_v2::tests`: round trips at token lengths 1, 32, and 1,021, the
  full fail-closed matrix (length, `kem_id`, `server_key_id`, tampered `enc`,
  tampered tag, foreign server pubkey, invalid plaintext, random padding),
  rotation, and keyring parsing
- `crypto::nip59::tests::test_parse_v2_*`: tag, base64, and length validation,
  including rejection of oversized content before decoding
- `nostr::events::processor::tests::push_v2`: mixed triggers (valid tokens,
  padding, wrong `kem_id`, unknown `server_key_id`), re-wrapped replay,
  grace-retained keys, length rejection with zero decrypt attempts, v2
  disabled, unknown versions, and v1 regression with v2 enabled
- `nostr::events::processor::tests::push_v2::mdk_built_trigger_reaches_both_devices`:
  a trigger built end to end by MDK's v2 sender (`encrypted_push_token_v2`,
  `padded_notification_trigger_chunks_v2`, `build_notification_rumor_v2`, and
  the NIP-59 wrap), stored in `src/crypto/fixtures/mdk_push_v2_interop.json`,
  decrypts and dispatches its APNs and FCM tokens and discards its padding chunk
- `tests/push_v2_keys.rs`: key generation, `0600` key files, public-key output,
  and rotation reporting

Run the release gate with:

```bash
just ci
cargo build --release
```
