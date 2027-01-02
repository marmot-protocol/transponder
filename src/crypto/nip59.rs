//! NIP-59 Gift Wrap handling for Nostr events.
//!
//! Implements the gift wrap protocol for extracting kind 446 notification requests
//! from encrypted Nostr events.
//!
//! Errors from this module are logged, so they never include text the sender
//! wrote. A JSON error from a library can: it quotes the value it failed on.

use std::fmt;
use std::slice::ChunksExact;

use nostr_sdk::prelude::*;
use zeroize::Zeroizing;

use crate::crypto::token::ENCRYPTED_TOKEN_SIZE;
use crate::crypto::token_v2::ENCRYPTED_TOKEN_V2_SIZE;
use crate::defaults::MAX_TOKENS_PER_EVENT;
use crate::error::{Error, Result};

/// Kind for Marmot Push notification requests (rumor inside seal).
pub const KIND_NOTIFICATION_REQUEST: u16 = 446;

/// Maximum age of a kind 446 notification rumor relative to current wall-clock
/// time (1 hour).
///
/// While NIP-59 randomizes the outer gift-wrap `created_at` up to 48 hours in
/// the past, the inner rumor carries the sender's creation time. Enforcing a
/// freshness window limits replay after short-lived deduplication expires or
/// across restarts.
pub const MAX_RUMOR_AGE_SECS: u64 = 60 * 60;

/// Maximum future clock skew permitted for a kind 446 notification rumor
/// relative to current wall-clock time (10 minutes).
pub const MAX_RUMOR_FUTURE_SKEW_SECS: u64 = 10 * 60;

const TAG_VERSION: &str = "v";
const VERSION_MARMOT_PUSH_V1: &str = "marmot-push-v1";
const VERSION_MARMOT_PUSH_V2: &str = "marmot-push-v2";

/// Marmot Push wire version named by a kind 446 rumor's `v` tag.
///
/// A rumor carries exactly one version; v1 and v2 chunks are never mixed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PushVersion {
    /// `marmot-push-v1`: 1,084-byte secp256k1 `EncryptedToken` chunks.
    V1,
    /// `marmot-push-v2`: 2,170-byte HPKE X-Wing `EncryptedTokenV2` chunks.
    V2,
}

impl PushVersion {
    /// The `v` tag value naming this version.
    #[must_use]
    pub const fn tag_value(self) -> &'static str {
        match self {
            PushVersion::V1 => VERSION_MARMOT_PUSH_V1,
            PushVersion::V2 => VERSION_MARMOT_PUSH_V2,
        }
    }

    /// Size of one trigger chunk (encrypted token or padding) for this version.
    #[must_use]
    pub const fn chunk_size(self) -> usize {
        match self {
            PushVersion::V1 => ENCRYPTED_TOKEN_SIZE,
            PushVersion::V2 => ENCRYPTED_TOKEN_V2_SIZE,
        }
    }

    /// Low-cardinality metric label for this version.
    #[must_use]
    pub const fn metric_label(self) -> &'static str {
        match self {
            PushVersion::V1 => "v1",
            PushVersion::V2 => "v2",
        }
    }

    fn from_tag_value(value: &str) -> Option<Self> {
        match value {
            VERSION_MARMOT_PUSH_V1 => Some(PushVersion::V1),
            VERSION_MARMOT_PUSH_V2 => Some(PushVersion::V2),
            _ => None,
        }
    }
}

/// A structurally valid kind 446 trigger.
#[derive(Debug)]
pub struct ParsedTrigger {
    /// The rumor's Marmot Push version.
    pub version: PushVersion,
    /// The decoded content: one or more chunks, padding included.
    pub content: Zeroizing<Vec<u8>>,
}

impl ParsedTrigger {
    /// The encrypted tokens and padding, `version.chunk_size()` bytes each.
    pub fn chunks(&self) -> ChunksExact<'_, u8> {
        self.content.chunks_exact(self.version.chunk_size())
    }
}

const fn max_encoded_token_blob_len(max_tokens: usize, chunk_size: usize) -> usize {
    max_tokens
        .saturating_mul(chunk_size)
        .div_ceil(3)
        .saturating_mul(4)
}

/// Largest encrypted-token chunk of any supported push version.
const MAX_CHUNK_SIZE: usize = if ENCRYPTED_TOKEN_V2_SIZE > ENCRYPTED_TOKEN_SIZE {
    ENCRYPTED_TOKEN_V2_SIZE
} else {
    ENCRYPTED_TOKEN_SIZE
};

/// JSON allowance around a rumor's or seal's content: ids, keys, signature,
/// timestamp, kind, and tags.
const NIP59_LAYER_JSON_SLACK: usize = 4096;

/// Upper bound on the length of JSON text that serializes base64-heavy
/// strings totalling `len` unescaped bytes.
///
/// JSON lets a serializer escape any character, and common ones escape some
/// of the base64 alphabet: .NET writes `+` as `\u002B`, and PHP writes `/` as
/// `\/`. Escaping every `+` and `/` as a six-byte `\u` sequence grows
/// ciphertext-derived base64 by about 16% (2/64 of characters, five extra
/// bytes each), so a 25% allowance keeps such senders' maximal triggers
/// inside every ceiling below. Serializers that escape more than that are
/// not supported at the protocol ceiling.
pub(crate) const fn json_escaped_len_bound(len: usize) -> usize {
    len.saturating_add(len / 4)
}

/// Longest rumor JSON a valid notification trigger can produce.
const MAX_RUMOR_JSON_LEN: usize = json_escaped_len_bound(
    max_encoded_token_blob_len(MAX_TOKENS_PER_EVENT, MAX_CHUNK_SIZE) + NIP59_LAYER_JSON_SLACK,
);

/// Longest seal content (the NIP-44 payload carrying the rumor) a valid
/// notification trigger can produce.
const MAX_SEAL_CONTENT_LEN: usize = nip44_encoded_len(MAX_RUMOR_JSON_LEN);

/// Longest seal JSON a valid notification trigger can produce.
const MAX_SEAL_JSON_LEN: usize =
    json_escaped_len_bound(MAX_SEAL_CONTENT_LEN + NIP59_LAYER_JSON_SLACK);

/// Longest gift-wrap content (the NIP-44 payload carrying the seal) a valid
/// notification trigger can produce: about 306 KB for 32 v2 chunks.
///
/// Anything longer cannot decrypt to a trigger `parse_trigger` would accept,
/// so [`Nip59Handler::unwrap`] rejects it before decrypting, and the relay
/// client sizes its message limit from it.
pub const MAX_GIFT_WRAP_CONTENT_LEN: usize = nip44_encoded_len(MAX_SEAL_JSON_LEN);

/// Base64 length of a NIP-44 v2 payload for a plaintext of `len` bytes.
///
/// Mirrors the `nostr` crate's encoder: version byte, 32-byte nonce, a 2-byte
/// length prefix (6 bytes from 65,536 bytes up), the padded plaintext, and a
/// 32-byte MAC. Padding never shrinks as `len` grows, so this is also an upper
/// bound for every shorter plaintext.
const fn nip44_encoded_len(len: usize) -> usize {
    let prefix = if len < 65_536 { 2 } else { 6 };
    let padded = if len <= 32 {
        32
    } else {
        let next_power = 1_usize << (usize::BITS - (len - 1).leading_zeros());
        let chunk = if next_power <= 256 {
            32
        } else {
            next_power / 8
        };
        chunk * ((len - 1) / chunk + 1)
    };
    (1 + 32 + prefix + padded + 32).div_ceil(3) * 4
}

/// Handler for NIP-59 gift wrap operations.
pub struct Nip59Handler {
    keys: Keys,
}

impl Nip59Handler {
    /// Create a new NIP-59 handler with the given server keys.
    pub fn new(keys: Keys) -> Self {
        Self { keys }
    }

    /// Unwrap a gift-wrapped event and extract the notification request rumor.
    ///
    /// The unwrap is performed manually with nostr-sdk primitives instead of
    /// delegating to `UnwrappedGift::from_gift_wrap` so this function can
    /// enforce pre-decrypt payload ceilings on both layers, hold decrypted
    /// `seal_json` and `rumor_json` in [`Zeroizing`] buffers, and keep error
    /// messages free of sender-supplied text. Every NIP-59 check below is
    /// enforced in this function.
    ///
    /// Process:
    /// 1. Verify the event is kind 1059 (gift wrap)
    /// 2. Decrypt the gift wrap content (NIP-44) to get the seal event
    /// 3. Verify the seal is kind 13 with empty tags and a valid signature
    /// 4. Decrypt the seal content (NIP-44) to get the rumor and verify its
    ///    optional `id` when present
    /// 5. Verify the rumor author matches the seal signer (the rumor is
    ///    unsigned, so its `pubkey` field is otherwise attacker-chosen)
    /// 6. Verify the rumor is kind 446
    /// 7. Verify the rumor's `created_at` timestamp falls within the accepted
    ///    freshness window (`[now - MAX_RUMOR_AGE_SECS, now + MAX_RUMOR_FUTURE_SKEW_SECS]`)
    pub async fn unwrap(&self, event: &Event) -> Result<UnwrappedNotification> {
        self.unwrap_sync(event)
    }

    /// Synchronous core of [`Self::unwrap`] so callers running on a Tokio
    /// runtime can offload the CPU-heavy NIP-44 decrypts, JSON parses, and
    /// Schnorr verification onto the blocking pool.
    pub(crate) fn unwrap_sync(&self, event: &Event) -> Result<UnwrappedNotification> {
        self.unwrap_sync_at(event, Timestamp::now())
    }

    /// Deterministic core of [`Self::unwrap_sync`] evaluated against `now`.
    pub(crate) fn unwrap_sync_at(
        &self,
        event: &Event,
        now: Timestamp,
    ) -> Result<UnwrappedNotification> {
        // Step 1: verify this is a gift wrap event.
        if event.kind != Kind::GiftWrap {
            return Err(Error::Crypto(format!(
                "Expected gift wrap (kind 1059), got kind {}",
                event.kind.as_u16()
            )));
        }

        // No trigger this server accepts fits in a longer payload, so refuse
        // it before spending NIP-44 work and allocations on attacker input.
        if event.content.len() > MAX_GIFT_WRAP_CONTENT_LEN {
            return Err(Error::Crypto(format!(
                "Gift wrap content too large: exceeds {MAX_GIFT_WRAP_CONTENT_LEN} bytes"
            )));
        }

        // Step 2: decrypt the gift wrap content to get the seal event.
        let seal_json = self
            .keys
            .nip44_decrypt(&event.pubkey, &event.content)
            .map(Zeroizing::new)
            .map_err(|_| Error::Crypto("Failed to decrypt gift wrap".to_string()))?;
        let seal = Event::from_json(&seal_json)
            .map_err(|_| Error::Crypto("Failed to parse seal event".to_string()))?;

        // Step 3: verify the seal kind, empty tags (NIP-59), and signature.
        if seal.kind != Kind::Seal {
            return Err(Error::Crypto(format!(
                "Expected seal (kind 13), got kind {}",
                seal.kind.as_u16()
            )));
        }
        if !seal.tags.is_empty() {
            return Err(Error::Crypto(
                "Seal event must not contain tags".to_string(),
            ));
        }
        seal.verify()
            .map_err(|_| Error::Crypto("Invalid seal ID or signature".to_string()))?;

        if seal.content.len() > MAX_SEAL_CONTENT_LEN {
            return Err(Error::Crypto(format!(
                "Seal content too large: exceeds {MAX_SEAL_CONTENT_LEN} bytes"
            )));
        }

        // Step 4: decrypt the seal content to get the rumor.
        let rumor_json = self
            .keys
            .nip44_decrypt(&seal.pubkey, &seal.content)
            .map(Zeroizing::new)
            .map_err(|_| Error::Crypto("Failed to decrypt seal".to_string()))?;
        let rumor = UnsignedEvent::from_json(&rumor_json)
            .map_err(|_| Error::Crypto("Failed to parse rumor".to_string()))?;
        // Verify `rumor.id` when present (NIP-59 rumors may omit `id`, in
        // which case `verify_id` succeeds). Move `rumor.content` into
        // `Zeroizing` before returning on mismatch so it is still wiped.
        let rumor_id_valid = rumor.verify_id().is_ok();
        let content = Zeroizing::new(rumor.content);
        if !rumor_id_valid {
            return Err(Error::Crypto("Invalid rumor ID".to_string()));
        }

        // Step 5: bind the rumor author to the seal signer. The rumor is
        // unsigned, so its `pubkey` is attacker-chosen; the seal signer is the
        // only authenticated identity in the wrap.
        if rumor.pubkey != seal.pubkey {
            return Err(Error::Crypto(
                "Rumor author does not match seal signer".to_string(),
            ));
        }

        // Step 6: verify the rumor is kind 446 (notification request).
        if rumor.kind.as_u16() != KIND_NOTIFICATION_REQUEST {
            return Err(Error::Crypto(format!(
                "Expected notification request (kind 446), got kind {}",
                rumor.kind.as_u16()
            )));
        }

        // Step 7: enforce inner rumor freshness relative to `now`.
        // `rumor.content` is already moved into `Zeroizing` above so rejected
        // rumors still wipe decrypted content on drop.
        let min_created_at = Timestamp::from_secs(now.as_secs().saturating_sub(MAX_RUMOR_AGE_SECS));
        if rumor.created_at < min_created_at {
            return Err(Error::Crypto(
                "Notification rumor timestamp is stale".to_string(),
            ));
        }
        let max_created_at =
            Timestamp::from_secs(now.as_secs().saturating_add(MAX_RUMOR_FUTURE_SKEW_SECS));
        if rumor.created_at > max_created_at {
            return Err(Error::Crypto(
                "Notification rumor timestamp is too far in the future".to_string(),
            ));
        }

        Ok(UnwrappedNotification {
            content,
            tags: rumor.tags,
        })
    }
}

/// Unwrapped notification request data.
pub struct UnwrappedNotification {
    /// Content containing encrypted tokens as a single base64 blob.
    pub content: Zeroizing<String>,
    /// Rumor tags used for exact version validation.
    pub tags: Tags,
}

/// Shows nothing: extra tags from a faulty client could name the recipient.
impl fmt::Debug for UnwrappedNotification {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UnwrappedNotification")
            .finish_non_exhaustive()
    }
}

impl UnwrappedNotification {
    /// Require the exact trigger tag set and return the version it names.
    ///
    /// The interop surface permits one tag only: `["v", "marmot-push-v1"]`
    /// or `["v", "marmot-push-v2"]`. Rejecting extra and duplicate tags keeps
    /// the server from accepting pre-standard or ambiguous trigger shapes.
    fn version(&self) -> Result<PushVersion> {
        let [tag] = self.tags.as_slice() else {
            return Err(Error::InvalidToken(
                "Notification rumor must contain exactly one version tag".to_string(),
            ));
        };

        if tag.kind() != TAG_VERSION {
            return Err(Error::InvalidToken(
                "Notification rumor contains an unsupported tag".to_string(),
            ));
        }

        let version = match tag.as_slice() {
            [_] => {
                return Err(Error::InvalidToken(
                    "Missing value for required version tag".to_string(),
                ));
            }
            [_, value] => PushVersion::from_tag_value(value),
            _ => None,
        };
        version.ok_or_else(|| Error::InvalidToken("Unsupported version tag value".to_string()))
    }

    /// Validate the trigger's version tag and split its content into chunks.
    ///
    /// `enabled` lists the versions this server handles; any other `v` is
    /// rejected before the content is touched. The base64 input length is
    /// checked against the version's chunk ceiling before decoding, so an
    /// oversized trigger is rejected before allocating a decoded blob and
    /// before any ECDH or HPKE work.
    #[must_use = "parsed tokens must be handled or parsing errors will be ignored"]
    pub fn parse_trigger(
        &self,
        max_tokens: usize,
        enabled: &[PushVersion],
    ) -> Result<ParsedTrigger> {
        use base64::prelude::*;

        let version = self.version()?;
        if !enabled.contains(&version) {
            return Err(Error::InvalidToken(format!(
                "Version {} is not enabled on this server",
                version.tag_value()
            )));
        }
        let chunk_size = version.chunk_size();

        // Configuration may lower the operational limit, but no internal
        // caller may raise the Marmot Push ceiling of 32 chunks.
        let max_tokens = max_tokens.min(MAX_TOKENS_PER_EVENT);
        let max_encoded_len = max_encoded_token_blob_len(max_tokens, chunk_size);
        if self.content.len() > max_encoded_len {
            return Err(Error::InvalidToken(format!(
                "Token blob too large: exceeds maximum of {max_tokens} tokens"
            )));
        }

        let mut decoded = Zeroizing::new(Vec::new());
        BASE64_STANDARD
            .decode_vec(&self.content, &mut decoded)
            .map_err(|e| Error::InvalidToken(format!("Failed to decode token blob: {e}")))?;

        if decoded.is_empty() {
            return Err(Error::InvalidToken(
                "Notification request contains no encrypted tokens".to_string(),
            ));
        }

        if decoded.len() % chunk_size != 0 {
            return Err(Error::InvalidToken(format!(
                "Decoded token blob length {} is not a multiple of {chunk_size}",
                decoded.len()
            )));
        }

        // The encoded-length bound admits at most two decoded bytes beyond
        // `max_tokens * chunk_size`, so with the multiple check above the
        // chunk count cannot exceed `max_tokens`.
        Ok(ParsedTrigger {
            version,
            content: decoded,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::prelude::*;

    fn exceeds_max_tokens_message(max_tokens: usize) -> String {
        format!("exceeds maximum of {max_tokens} tokens")
    }

    fn version_only_tags() -> Tags {
        Tags::parse([[TAG_VERSION, VERSION_MARMOT_PUSH_V1]]).unwrap()
    }

    fn notification(content: String) -> UnwrappedNotification {
        UnwrappedNotification {
            content: content.into(),
            tags: version_only_tags(),
        }
    }

    const BOTH: &[PushVersion] = &[PushVersion::V1, PushVersion::V2];

    fn parse(notification: &UnwrappedNotification) -> Result<Vec<Vec<u8>>> {
        let trigger = notification.parse_trigger(MAX_TOKENS_PER_EVENT, BOTH)?;
        Ok(trigger.chunks().map(<[u8]>::to_vec).collect())
    }

    #[test]
    fn debug_output_hides_what_the_sender_wrote() {
        let content = BASE64_STANDARD.encode([0xab; ENCRYPTED_TOKEN_SIZE]);
        let mut notification = notification(content.clone());
        let trigger = notification.parse_trigger(1, BOTH).unwrap();
        let debug = format!("{trigger:?}");
        assert!(!debug.contains("171, 171"), "{debug}");

        notification
            .tags
            .push(Tag::parse(["p", "a-recipient"]).unwrap());
        let debug = format!("{notification:?}");
        assert!(!debug.contains(&content), "{debug}");
        assert!(!debug.contains("a-recipient"), "{debug}");
    }

    /// Build a kind 446 rumor claiming the given author.
    fn notification_rumor(author: PublicKey) -> UnsignedEvent {
        EventBuilder::new(Kind::Custom(KIND_NOTIFICATION_REQUEST), "token-blob")
            .finalize_unsigned(author)
    }

    /// Gift-wrap the given seal JSON to `receiver` with an ephemeral key,
    /// mirroring the NIP-59 outer layer.
    async fn wrap_seal_json(receiver: &Keys, seal_json: &str) -> Event {
        let ephemeral = Keys::generate();
        let content = ephemeral
            .nip44_encrypt(&receiver.public_key(), seal_json)
            .unwrap();
        EventBuilder::new(Kind::GiftWrap, content)
            .tag(Tag::public_key(receiver.public_key()))
            .finalize(&ephemeral)
            .unwrap()
    }

    /// Build a full gift wrap manually so the seal kind can be controlled.
    async fn manual_gift_wrap(
        seal_signer: &Keys,
        receiver: &Keys,
        mut rumor: UnsignedEvent,
        seal_kind: Kind,
    ) -> Event {
        rumor.ensure_id();
        let seal_content = seal_signer
            .nip44_encrypt(&receiver.public_key(), &rumor.as_json())
            .unwrap();
        let seal = EventBuilder::new(seal_kind, seal_content)
            .finalize(seal_signer)
            .unwrap();
        wrap_seal_json(receiver, &seal.as_json()).await
    }

    #[tokio::test]
    async fn test_unwrap_accepts_valid_gift_wrap() {
        let server_keys = Keys::generate();
        let sender_keys = Keys::generate();
        let handler = Nip59Handler::new(server_keys.clone());

        let rumor = notification_rumor(sender_keys.public_key());
        let gift_wrap = GiftWrapBuilder::new(server_keys.public_key(), rumor)
            .finalize(&sender_keys)
            .unwrap();

        let unwrapped = handler.unwrap(&gift_wrap).await.unwrap();
        assert_eq!(*unwrapped.content, "token-blob");
    }

    #[tokio::test]
    async fn test_unwrap_accepts_manually_built_seal_of_kind_13() {
        // Sanity-check the manual construction against the real unwrap path,
        // so the rejection tests below fail for the intended reason only.
        let server_keys = Keys::generate();
        let sender_keys = Keys::generate();
        let handler = Nip59Handler::new(server_keys.clone());

        let rumor = notification_rumor(sender_keys.public_key());
        let gift_wrap = manual_gift_wrap(&sender_keys, &server_keys, rumor, Kind::Seal).await;

        let unwrapped = handler.unwrap(&gift_wrap).await.unwrap();
        assert_eq!(*unwrapped.content, "token-blob");
    }

    /// A trigger at the protocol ceiling: 32 v2-sized chunks of random bytes,
    /// gift-wrapped exactly as a client would send it.
    fn maximal_v2_gift_wrap(server_keys: &Keys, sender_keys: &Keys) -> Event {
        let blob: Vec<u8> = (0..MAX_TOKENS_PER_EVENT * ENCRYPTED_TOKEN_V2_SIZE)
            .map(|_| rand::random::<u8>())
            .collect();
        let rumor = EventBuilder::new(
            Kind::Custom(KIND_NOTIFICATION_REQUEST),
            BASE64_STANDARD.encode(blob),
        )
        .tag(Tag::parse([TAG_VERSION, VERSION_MARMOT_PUSH_V2]).unwrap())
        .finalize_unsigned(sender_keys.public_key());
        GiftWrapBuilder::new(server_keys.public_key(), rumor)
            .finalize(sender_keys)
            .unwrap()
    }

    #[test]
    fn nip44_encoded_len_matches_the_nostr_encoder() {
        let sender = Keys::generate();
        let receiver = Keys::generate();
        for len in [
            1,
            32,
            33,
            255,
            256,
            257,
            65_535,
            65_536,
            100_000,
            MAX_RUMOR_JSON_LEN,
        ] {
            let payload = sender
                .nip44_encrypt(&receiver.public_key(), &"a".repeat(len))
                .unwrap();
            assert_eq!(
                payload.len(),
                nip44_encoded_len(len),
                "plaintext length {len}"
            );
        }
    }

    #[tokio::test]
    async fn test_unwrap_accepts_a_trigger_at_the_protocol_ceiling() {
        let server_keys = Keys::generate();
        let sender_keys = Keys::generate();
        let handler = Nip59Handler::new(server_keys.clone());
        let gift_wrap = maximal_v2_gift_wrap(&server_keys, &sender_keys);

        assert!(gift_wrap.content.len() <= MAX_GIFT_WRAP_CONTENT_LEN);
        let trigger = handler
            .unwrap(&gift_wrap)
            .await
            .unwrap()
            .parse_trigger(MAX_TOKENS_PER_EVENT, &[PushVersion::V2])
            .unwrap();
        assert_eq!(trigger.version, PushVersion::V2);
    }

    /// Escape every `+` and `/` as a `\u` sequence, as .NET's default encoder
    /// does for `+`. Both characters only occur inside base64 strings here.
    fn escape_base64_json(json: &str) -> String {
        json.replace('+', "\\u002B").replace('/', "\\u002F")
    }

    #[tokio::test]
    async fn test_unwrap_accepts_a_maximal_trigger_from_an_escaping_serializer() {
        let server_keys = Keys::generate();
        let sender_keys = Keys::generate();
        let handler = Nip59Handler::new(server_keys.clone());
        let blob: Vec<u8> = (0..MAX_TOKENS_PER_EVENT * ENCRYPTED_TOKEN_V2_SIZE)
            .map(|_| rand::random::<u8>())
            .collect();
        let mut rumor = EventBuilder::new(
            Kind::Custom(KIND_NOTIFICATION_REQUEST),
            BASE64_STANDARD.encode(blob),
        )
        .tag(Tag::parse([TAG_VERSION, VERSION_MARMOT_PUSH_V2]).unwrap())
        .finalize_unsigned(sender_keys.public_key());
        rumor.ensure_id();

        let rumor_json = escape_base64_json(&rumor.as_json());
        assert!(rumor_json.len() > rumor.as_json().len());
        let seal = EventBuilder::new(
            Kind::Seal,
            sender_keys
                .nip44_encrypt(&server_keys.public_key(), &rumor_json)
                .unwrap(),
        )
        .finalize(&sender_keys)
        .unwrap();
        let gift_wrap = wrap_seal_json(&server_keys, &escape_base64_json(&seal.as_json())).await;

        let trigger = handler
            .unwrap(&gift_wrap)
            .await
            .unwrap()
            .parse_trigger(MAX_TOKENS_PER_EVENT, &[PushVersion::V2])
            .unwrap();
        assert_eq!(trigger.version, PushVersion::V2);
    }

    #[tokio::test]
    async fn test_unwrap_rejects_oversized_gift_wrap_before_decrypting() {
        let server_keys = Keys::generate();
        let handler = Nip59Handler::new(server_keys.clone());
        // Content addressed to this server that would decrypt, so only the
        // length check can reject it.
        let gift_wrap = wrap_seal_json(&server_keys, &"a".repeat(MAX_GIFT_WRAP_CONTENT_LEN)).await;
        assert!(gift_wrap.content.len() > MAX_GIFT_WRAP_CONTENT_LEN);

        let error = handler.unwrap(&gift_wrap).await.unwrap_err().to_string();
        assert!(error.contains("Gift wrap content too large"), "{error}");
    }

    #[tokio::test]
    async fn test_unwrap_rejects_oversized_seal_before_decrypting() {
        let server_keys = Keys::generate();
        let sender_keys = Keys::generate();
        let handler = Nip59Handler::new(server_keys.clone());
        let seal = EventBuilder::new(Kind::Seal, "a".repeat(MAX_SEAL_CONTENT_LEN + 1))
            .finalize(&sender_keys)
            .unwrap();
        let gift_wrap = wrap_seal_json(&server_keys, &seal.as_json()).await;

        let error = handler.unwrap(&gift_wrap).await.unwrap_err().to_string();
        assert!(error.contains("Seal content too large"), "{error}");
    }

    #[tokio::test]
    async fn test_unwrap_rejects_non_gift_wrap_event() {
        let server_keys = Keys::generate();
        let sender_keys = Keys::generate();
        let handler = Nip59Handler::new(server_keys);

        let event = EventBuilder::new(Kind::TextNote, "not a gift wrap")
            .finalize(&sender_keys)
            .unwrap();

        let error = handler.unwrap(&event).await.unwrap_err().to_string();
        assert!(error.contains("Expected gift wrap (kind 1059), got kind 1"));
    }

    #[tokio::test]
    async fn test_unwrap_rejects_gift_wrap_for_other_recipient() {
        let server_keys = Keys::generate();
        let other_keys = Keys::generate();
        let sender_keys = Keys::generate();
        let handler = Nip59Handler::new(server_keys);

        let rumor = notification_rumor(sender_keys.public_key());
        let gift_wrap = GiftWrapBuilder::new(other_keys.public_key(), rumor)
            .finalize(&sender_keys)
            .unwrap();

        let error = handler.unwrap(&gift_wrap).await.unwrap_err().to_string();
        assert!(error.contains("Failed to decrypt gift wrap"));
    }

    #[tokio::test]
    async fn test_unwrap_rejects_tampered_seal() {
        let server_keys = Keys::generate();
        let sender_keys = Keys::generate();
        let handler = Nip59Handler::new(server_keys.clone());

        let mut rumor = notification_rumor(sender_keys.public_key());
        rumor.ensure_id();
        let seal_content = sender_keys
            .nip44_encrypt(&server_keys.public_key(), &rumor.as_json())
            .unwrap();
        let seal = EventBuilder::new(Kind::Seal, seal_content)
            .finalize(&sender_keys)
            .unwrap();

        let other_seal = EventBuilder::new(Kind::Seal, "").finalize(&sender_keys);
        for (field, value) in [
            // Then the ID is wrong.
            ("created_at", (seal.created_at.as_secs() + 1).into()),
            // The ID is still right.
            ("sig", other_seal.unwrap().sig.to_string().into()),
        ] {
            let mut tampered: serde_json::Value = serde_json::from_str(&seal.as_json()).unwrap();
            tampered[field] = value;
            let gift_wrap = wrap_seal_json(&server_keys, &tampered.to_string()).await;

            let error = handler.unwrap(&gift_wrap).await.unwrap_err().to_string();
            assert!(error.contains("Invalid seal"), "{field}: {error}");
        }
    }

    #[tokio::test]
    async fn test_unwrap_rejects_seal_of_wrong_kind() {
        let server_keys = Keys::generate();
        let sender_keys = Keys::generate();
        let handler = Nip59Handler::new(server_keys.clone());

        let rumor = notification_rumor(sender_keys.public_key());
        let gift_wrap = manual_gift_wrap(&sender_keys, &server_keys, rumor, Kind::TextNote).await;

        let error = handler.unwrap(&gift_wrap).await.unwrap_err().to_string();
        assert!(error.contains("Expected seal (kind 13), got kind 1"));
    }

    #[tokio::test]
    async fn test_unwrap_rejects_seal_with_tags() {
        let server_keys = Keys::generate();
        let sender_keys = Keys::generate();
        let handler = Nip59Handler::new(server_keys.clone());

        let mut rumor = notification_rumor(sender_keys.public_key());
        rumor.ensure_id();
        let seal_content = sender_keys
            .nip44_encrypt(&server_keys.public_key(), &rumor.as_json())
            .unwrap();
        let seal = EventBuilder::new(Kind::Seal, seal_content)
            .tag(Tag::public_key(server_keys.public_key()))
            .finalize(&sender_keys)
            .unwrap();
        let gift_wrap = wrap_seal_json(&server_keys, &seal.as_json()).await;

        let error = handler.unwrap(&gift_wrap).await.unwrap_err().to_string();
        assert!(
            error.contains("Seal event must not contain tags"),
            "{error}"
        );
    }

    #[tokio::test]
    async fn test_unwrap_accepts_rumor_without_id() {
        let server_keys = Keys::generate();
        let sender_keys = Keys::generate();
        let handler = Nip59Handler::new(server_keys.clone());

        let rumor = notification_rumor(sender_keys.public_key());
        assert!(rumor.id.is_none());
        let seal_content = sender_keys
            .nip44_encrypt(&server_keys.public_key(), &rumor.as_json())
            .unwrap();
        let seal = EventBuilder::new(Kind::Seal, seal_content)
            .finalize(&sender_keys)
            .unwrap();
        let gift_wrap = wrap_seal_json(&server_keys, &seal.as_json()).await;

        let unwrapped = handler.unwrap(&gift_wrap).await.unwrap();
        assert_eq!(*unwrapped.content, "token-blob");
    }

    #[tokio::test]
    async fn test_unwrap_rejects_rumor_with_mismatched_id() {
        let server_keys = Keys::generate();
        let sender_keys = Keys::generate();
        let handler = Nip59Handler::new(server_keys.clone());

        let mut rumor = notification_rumor(sender_keys.public_key());
        rumor.ensure_id();
        rumor.content = "tampered-blob".to_string();
        let seal_content = sender_keys
            .nip44_encrypt(&server_keys.public_key(), &rumor.as_json())
            .unwrap();
        let seal = EventBuilder::new(Kind::Seal, seal_content)
            .finalize(&sender_keys)
            .unwrap();
        let gift_wrap = wrap_seal_json(&server_keys, &seal.as_json()).await;

        let error = handler.unwrap(&gift_wrap).await.unwrap_err().to_string();
        assert!(error.contains("Invalid rumor ID"), "{error}");
    }

    #[tokio::test]
    async fn test_unwrap_rejects_undecryptable_seal_content() {
        let server_keys = Keys::generate();
        let sender_keys = Keys::generate();
        let handler = Nip59Handler::new(server_keys.clone());

        let seal = EventBuilder::new(Kind::Seal, "not a nip44 payload")
            .finalize(&sender_keys)
            .unwrap();
        let gift_wrap = wrap_seal_json(&server_keys, &seal.as_json()).await;

        let error = handler.unwrap(&gift_wrap).await.unwrap_err().to_string();
        assert!(error.contains("Failed to decrypt seal"));
    }

    #[tokio::test]
    async fn errors_hide_what_the_sender_wrote() {
        // The processor logs these errors. In each case the client put its
        // encrypted token where something else belongs.
        let server_keys = Keys::generate();
        let sender_keys = Keys::generate();
        let handler = Nip59Handler::new(server_keys.clone());
        let secret = "an-encrypted-token";
        let misplaced = serde_json::json!({
            "pubkey": sender_keys.public_key(),
            "created_at": secret,
            "kind": 446,
            "tags": [],
            "content": "",
        })
        .to_string();

        let in_seal = wrap_seal_json(&server_keys, &misplaced).await;
        let seal_content = sender_keys
            .nip44_encrypt(&server_keys.public_key(), &misplaced)
            .unwrap();
        let seal = EventBuilder::new(Kind::Seal, seal_content)
            .finalize(&sender_keys)
            .unwrap();
        let in_rumor = wrap_seal_json(&server_keys, &seal.as_json()).await;
        let in_version = UnwrappedNotification {
            content: "".to_string().into(),
            tags: Tags::parse([[TAG_VERSION, secret]]).unwrap(),
        };

        for (error, text) in [
            (
                handler.unwrap(&in_seal).await.unwrap_err(),
                "Crypto error: Failed to parse seal event",
            ),
            (
                handler.unwrap(&in_rumor).await.unwrap_err(),
                "Crypto error: Failed to parse rumor",
            ),
            (
                parse(&in_version).unwrap_err(),
                "Invalid token: Unsupported version tag value",
            ),
        ] {
            assert_eq!(error.to_string(), text);
        }
    }

    #[tokio::test]
    async fn test_unwrap_rejects_forged_rumor_author() {
        let server_keys = Keys::generate();
        let sender_keys = Keys::generate();
        let impersonated_keys = Keys::generate();
        let handler = Nip59Handler::new(server_keys.clone());

        // Seal signed by the sender, but the (unsigned) rumor claims another
        // author. The rumor pubkey is attacker-chosen and must be rejected.
        let rumor = notification_rumor(impersonated_keys.public_key());
        let gift_wrap = GiftWrapBuilder::new(server_keys.public_key(), rumor)
            .finalize(&sender_keys)
            .unwrap();

        let error = handler.unwrap(&gift_wrap).await.unwrap_err().to_string();
        assert!(error.contains("Rumor author does not match seal signer"));
    }

    #[tokio::test]
    async fn test_unwrap_rejects_wrong_rumor_kind() {
        let server_keys = Keys::generate();
        let sender_keys = Keys::generate();
        let handler = Nip59Handler::new(server_keys.clone());

        let rumor = EventBuilder::new(Kind::TextNote, "wrong kind")
            .finalize_unsigned(sender_keys.public_key());
        let gift_wrap = GiftWrapBuilder::new(server_keys.public_key(), rumor)
            .finalize(&sender_keys)
            .unwrap();

        let error = handler.unwrap(&gift_wrap).await.unwrap_err().to_string();
        assert!(error.contains("Expected notification request (kind 446), got kind 1"));
    }

    fn notification_wrap_at(
        server_keys: &Keys,
        sender_keys: &Keys,
        created_at: Timestamp,
        content: &str,
    ) -> Event {
        let rumor = EventBuilder::new(Kind::Custom(KIND_NOTIFICATION_REQUEST), content)
            .custom_created_at(created_at)
            .finalize_unsigned(sender_keys.public_key());
        GiftWrapBuilder::new(server_keys.public_key(), rumor)
            .finalize(sender_keys)
            .unwrap()
    }

    #[tokio::test]
    async fn test_unwrap_rejects_stale_and_future_rumors() {
        let server_keys = Keys::generate();
        let sender_keys = Keys::generate();
        let handler = Nip59Handler::new(server_keys.clone());
        let now = Timestamp::now().as_secs();
        let secret = "secret-encrypted-token-payload";

        let stale = notification_wrap_at(
            &server_keys,
            &sender_keys,
            Timestamp::from_secs(now.saturating_sub(3600 + 60)),
            secret,
        );
        let stale_err = handler.unwrap(&stale).await.unwrap_err().to_string();
        assert_eq!(
            stale_err,
            "Crypto error: Notification rumor timestamp is stale"
        );
        assert!(!stale_err.contains(secret));

        let future = notification_wrap_at(
            &server_keys,
            &sender_keys,
            Timestamp::from_secs(now.saturating_add(600 + 60)),
            secret,
        );
        let future_err = handler.unwrap(&future).await.unwrap_err().to_string();
        assert_eq!(
            future_err,
            "Crypto error: Notification rumor timestamp is too far in the future"
        );
        assert!(!future_err.contains(secret));
    }

    #[test]
    fn test_unwrap_sync_at_enforces_exact_freshness_boundaries() {
        let server_keys = Keys::generate();
        let sender_keys = Keys::generate();
        let handler = Nip59Handler::new(server_keys.clone());
        let now = Timestamp::from_secs(1_800_000_000);

        for created_at in [
            now,
            Timestamp::from_secs(now.as_secs() - MAX_RUMOR_AGE_SECS),
            Timestamp::from_secs(now.as_secs() + MAX_RUMOR_FUTURE_SKEW_SECS),
        ] {
            let wrap = notification_wrap_at(&server_keys, &sender_keys, created_at, "token-blob");
            let unwrapped = handler.unwrap_sync_at(&wrap, now).unwrap();
            assert_eq!(*unwrapped.content, "token-blob");
        }

        let too_old = notification_wrap_at(
            &server_keys,
            &sender_keys,
            Timestamp::from_secs(now.as_secs() - MAX_RUMOR_AGE_SECS - 1),
            "secret-old",
        );
        assert_eq!(
            handler
                .unwrap_sync_at(&too_old, now)
                .unwrap_err()
                .to_string(),
            "Crypto error: Notification rumor timestamp is stale"
        );

        let too_new = notification_wrap_at(
            &server_keys,
            &sender_keys,
            Timestamp::from_secs(now.as_secs() + MAX_RUMOR_FUTURE_SKEW_SECS + 1),
            "secret-future",
        );
        assert_eq!(
            handler
                .unwrap_sync_at(&too_new, now)
                .unwrap_err()
                .to_string(),
            "Crypto error: Notification rumor timestamp is too far in the future"
        );

        // Verify saturating arithmetic at u64 boundaries.
        let epoch_wrap =
            notification_wrap_at(&server_keys, &sender_keys, Timestamp::from_secs(0), "ok");
        assert!(
            handler
                .unwrap_sync_at(&epoch_wrap, Timestamp::from_secs(0))
                .is_ok()
        );
        let past_epoch_future = notification_wrap_at(
            &server_keys,
            &sender_keys,
            Timestamp::from_secs(MAX_RUMOR_FUTURE_SKEW_SECS + 1),
            "future",
        );
        assert_eq!(
            handler
                .unwrap_sync_at(&past_epoch_future, Timestamp::from_secs(0))
                .unwrap_err()
                .to_string(),
            "Crypto error: Notification rumor timestamp is too far in the future"
        );

        let max_ts = Timestamp::from_secs(u64::MAX);
        let max_wrap = notification_wrap_at(&server_keys, &sender_keys, max_ts, "ok");
        assert!(handler.unwrap_sync_at(&max_wrap, max_ts).is_ok());
        let max_stale = notification_wrap_at(
            &server_keys,
            &sender_keys,
            Timestamp::from_secs(u64::MAX - MAX_RUMOR_AGE_SECS - 1),
            "stale",
        );
        assert_eq!(
            handler
                .unwrap_sync_at(&max_stale, max_ts)
                .unwrap_err()
                .to_string(),
            "Crypto error: Notification rumor timestamp is stale"
        );
    }

    #[test]
    fn test_parse_tokens() {
        let token1 = vec![0x01; ENCRYPTED_TOKEN_SIZE];
        let token2 = vec![0x02; ENCRYPTED_TOKEN_SIZE];
        let mut concatenated = token1.clone();
        concatenated.extend_from_slice(&token2);

        let notification = notification(BASE64_STANDARD.encode(&concatenated));

        let tokens = parse(&notification).unwrap();
        assert_eq!(tokens.len(), 2);
        assert_eq!(tokens[0], token1);
        assert_eq!(tokens[1], token2);
    }

    #[test]
    fn test_parse_rejects_non_version_tag() {
        let notification = UnwrappedNotification {
            content: BASE64_STANDARD
                .encode(vec![0x01; ENCRYPTED_TOKEN_SIZE])
                .into(),
            tags: Tags::parse([["encoding", "base64"]]).unwrap(),
        };

        let result = parse(&notification);
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("unsupported tag"));
    }

    #[test]
    fn test_parse_rejects_missing_version_tag_value() {
        let notification = UnwrappedNotification {
            content: BASE64_STANDARD
                .encode(vec![0x01; ENCRYPTED_TOKEN_SIZE])
                .into(),
            tags: Tags::from_list(vec![Tag::parse([TAG_VERSION]).unwrap()]),
        };

        let result = parse(&notification);
        assert!(result.is_err());
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("Missing value for required version tag")
        );
    }

    #[test]
    fn test_parse_invalid_base64() {
        let notification = notification("not valid base64!!!".to_string());

        let result = parse(&notification);
        assert!(result.is_err());
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("Failed to decode token blob")
        );
    }

    #[test]
    fn test_parse_empty_token_blob() {
        let notification = notification(String::new());

        let result = parse(&notification);
        assert!(result.is_err());
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("no encrypted tokens")
        );
    }

    #[test]
    fn test_parse_single_token() {
        let token = vec![0xde; ENCRYPTED_TOKEN_SIZE];
        let notification = notification(BASE64_STANDARD.encode(&token));

        let tokens = parse(&notification).unwrap();
        assert_eq!(tokens.len(), 1);
        assert_eq!(tokens[0], token);
    }

    #[test]
    fn test_parse_many_tokens() {
        let token_data: Vec<Vec<u8>> = (0..10)
            .map(|i| vec![i as u8; ENCRYPTED_TOKEN_SIZE])
            .collect();
        let concatenated: Vec<u8> = token_data.iter().flatten().copied().collect();
        let notification = notification(BASE64_STANDARD.encode(&concatenated));

        let tokens = parse(&notification).unwrap();
        assert_eq!(tokens.len(), 10);
        for (i, token) in tokens.iter().enumerate() {
            assert_eq!(token, &vec![i as u8; ENCRYPTED_TOKEN_SIZE]);
        }
    }

    #[test]
    fn test_parse_accepts_default_max_tokens() {
        let concatenated = vec![0x42; MAX_TOKENS_PER_EVENT * ENCRYPTED_TOKEN_SIZE];
        let notification = notification(BASE64_STANDARD.encode(&concatenated));

        let tokens = parse(&notification).unwrap();
        assert_eq!(tokens.len(), MAX_TOKENS_PER_EVENT);
    }

    #[test]
    fn test_parse_rejects_more_than_default_max_tokens_before_decode() {
        let concatenated = vec![0x42; (MAX_TOKENS_PER_EVENT + 1) * ENCRYPTED_TOKEN_SIZE];
        let notification = notification(BASE64_STANDARD.encode(&concatenated));

        let result = parse(&notification);
        assert!(result.is_err());
        let expected_error = exceeds_max_tokens_message(MAX_TOKENS_PER_EVENT);
        assert!(result.unwrap_err().to_string().contains(&expected_error));
    }

    #[test]
    fn test_parse_tokens_with_custom_limit() {
        const MAX_TOKENS: usize = 2;

        let concatenated = vec![0x24; MAX_TOKENS * ENCRYPTED_TOKEN_SIZE];
        let within_limit = notification(BASE64_STANDARD.encode(&concatenated));

        let trigger = within_limit.parse_trigger(MAX_TOKENS, BOTH).unwrap();
        assert_eq!(trigger.chunks().len(), MAX_TOKENS);

        let concatenated = vec![0x42; (MAX_TOKENS + 1) * ENCRYPTED_TOKEN_SIZE];
        let over_limit = notification(BASE64_STANDARD.encode(&concatenated));

        let result = over_limit.parse_trigger(MAX_TOKENS, BOTH);
        assert!(result.is_err());
        let expected_error = exceeds_max_tokens_message(MAX_TOKENS);
        assert!(result.unwrap_err().to_string().contains(&expected_error));
    }

    #[test]
    fn test_parse_custom_limit_cannot_raise_protocol_ceiling() {
        let concatenated = vec![0x42; (MAX_TOKENS_PER_EVENT + 1) * ENCRYPTED_TOKEN_SIZE];
        let notification = notification(BASE64_STANDARD.encode(&concatenated));

        let result = notification.parse_trigger(MAX_TOKENS_PER_EVENT + 1, BOTH);
        assert!(result.is_err());
        let expected_error = exceeds_max_tokens_message(MAX_TOKENS_PER_EVENT);
        assert!(result.unwrap_err().to_string().contains(&expected_error));
    }

    #[test]
    fn test_parse_rejects_invalid_blob_length() {
        let invalid_len = ENCRYPTED_TOKEN_SIZE - 1;
        let notification = notification(BASE64_STANDARD.encode(vec![0xAA; invalid_len]));

        let result = parse(&notification);
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("not a multiple"));
    }

    #[test]
    fn test_parse_accepts_exact_version_tag() {
        let token = vec![0x01; ENCRYPTED_TOKEN_SIZE];
        let notification = notification(BASE64_STANDARD.encode(&token));

        let tokens = parse(&notification).unwrap();
        assert_eq!(tokens.len(), 1);
        assert_eq!(tokens[0], token);
    }

    #[test]
    fn test_parse_rejects_encoding_tag() {
        let token = vec![0x01; ENCRYPTED_TOKEN_SIZE];
        let notification = UnwrappedNotification {
            content: BASE64_STANDARD.encode(&token).into(),
            tags: Tags::parse([
                [TAG_VERSION, VERSION_MARMOT_PUSH_V1],
                ["encoding", "base64"],
            ])
            .unwrap(),
        };

        assert!(parse(&notification).is_err());
    }

    #[test]
    fn test_parse_rejects_missing_version_tag() {
        let notification = UnwrappedNotification {
            content: BASE64_STANDARD
                .encode(vec![0x01; ENCRYPTED_TOKEN_SIZE])
                .into(),
            tags: Tags::new(),
        };

        assert!(parse(&notification).is_err());
    }

    #[test]
    fn test_parse_rejects_duplicate_version_tags() {
        let notification = UnwrappedNotification {
            content: BASE64_STANDARD
                .encode(vec![0x01; ENCRYPTED_TOKEN_SIZE])
                .into(),
            tags: Tags::from_list(vec![
                Tag::parse([TAG_VERSION, VERSION_MARMOT_PUSH_V1]).unwrap(),
                Tag::parse([TAG_VERSION, VERSION_MARMOT_PUSH_V1]).unwrap(),
            ]),
        };

        assert!(parse(&notification).is_err());
    }

    #[test]
    fn test_parse_rejects_legacy_version() {
        let notification = UnwrappedNotification {
            content: BASE64_STANDARD
                .encode(vec![0x11; ENCRYPTED_TOKEN_SIZE])
                .into(),
            tags: Tags::parse([[TAG_VERSION, "mip05-v1"]]).unwrap(),
        };

        let result = parse(&notification);
        assert!(result.is_err());
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("Unsupported version tag value")
        );
    }

    fn v2_notification(content: String) -> UnwrappedNotification {
        UnwrappedNotification {
            content: content.into(),
            tags: Tags::parse([[TAG_VERSION, VERSION_MARMOT_PUSH_V2]]).unwrap(),
        }
    }

    #[test]
    fn test_parse_v2_trigger_splits_2170_byte_chunks() {
        let chunks: Vec<Vec<u8>> = (0..3u8).map(|i| vec![i; ENCRYPTED_TOKEN_V2_SIZE]).collect();
        let content = BASE64_STANDARD.encode(chunks.concat());
        let trigger = v2_notification(content)
            .parse_trigger(MAX_TOKENS_PER_EVENT, BOTH)
            .unwrap();

        assert_eq!(trigger.version, PushVersion::V2);
        assert!(trigger.chunks().eq(&chunks));
    }

    #[test]
    fn test_parse_v2_accepts_one_and_thirty_two_chunks() {
        for count in [1, MAX_TOKENS_PER_EVENT] {
            let content = BASE64_STANDARD.encode(vec![0x5a; count * ENCRYPTED_TOKEN_V2_SIZE]);
            let trigger = v2_notification(content)
                .parse_trigger(MAX_TOKENS_PER_EVENT, BOTH)
                .unwrap();
            assert_eq!(trigger.chunks().len(), count);
        }
    }

    #[test]
    fn test_parse_v2_rejects_bad_lengths() {
        // Empty, not a multiple of 2,170 (including a v1-sized chunk), and
        // over 32 chunks are all rejected.
        for len in [
            0,
            1,
            ENCRYPTED_TOKEN_SIZE,
            ENCRYPTED_TOKEN_V2_SIZE - 1,
            ENCRYPTED_TOKEN_V2_SIZE + 1,
            (MAX_TOKENS_PER_EVENT + 1) * ENCRYPTED_TOKEN_V2_SIZE,
        ] {
            let content = BASE64_STANDARD.encode(vec![0x5a; len]);
            assert!(
                v2_notification(content)
                    .parse_trigger(MAX_TOKENS_PER_EVENT, BOTH)
                    .is_err(),
                "decoded length {len} must be rejected"
            );
        }
    }

    #[test]
    fn test_parse_v2_rejects_oversized_content_before_decode() {
        // Not even valid base64: only the encoded-length bound can reject it,
        // so this proves the check runs before decoding (and before any HPKE).
        let max_encoded = max_encoded_token_blob_len(MAX_TOKENS_PER_EVENT, ENCRYPTED_TOKEN_V2_SIZE);
        let content = "!".repeat(max_encoded + 1);
        let error = v2_notification(content)
            .parse_trigger(MAX_TOKENS_PER_EVENT, BOTH)
            .unwrap_err()
            .to_string();
        assert!(error.contains(&exceeds_max_tokens_message(MAX_TOKENS_PER_EVENT)));
    }

    #[test]
    fn test_parse_v1_rejects_v2_sized_chunks() {
        let content = BASE64_STANDARD.encode(vec![0x5a; ENCRYPTED_TOKEN_V2_SIZE]);
        assert!(
            notification(content)
                .parse_trigger(MAX_TOKENS_PER_EVENT, BOTH)
                .is_err()
        );
    }

    #[test]
    fn test_parse_rejects_disabled_version() {
        let content = BASE64_STANDARD.encode(vec![0x5a; ENCRYPTED_TOKEN_V2_SIZE]);
        let error = v2_notification(content)
            .parse_trigger(MAX_TOKENS_PER_EVENT, &[PushVersion::V1])
            .unwrap_err()
            .to_string();
        assert!(error.contains("marmot-push-v2 is not enabled"), "{error}");
    }

    #[test]
    fn test_parse_rejects_mixed_or_extra_version_tags() {
        let content = BASE64_STANDARD.encode(vec![0x5a; ENCRYPTED_TOKEN_V2_SIZE]);
        for tags in [
            Tags::from_list(vec![
                Tag::parse([TAG_VERSION, VERSION_MARMOT_PUSH_V1]).unwrap(),
                Tag::parse([TAG_VERSION, VERSION_MARMOT_PUSH_V2]).unwrap(),
            ]),
            Tags::parse([[TAG_VERSION, VERSION_MARMOT_PUSH_V2, "extra"]]).unwrap(),
            Tags::parse([[TAG_VERSION, "marmot-push-v3"]]).unwrap(),
        ] {
            let notification = UnwrappedNotification {
                content: content.clone().into(),
                tags,
            };
            assert!(
                notification
                    .parse_trigger(MAX_TOKENS_PER_EVENT, BOTH)
                    .is_err()
            );
        }
    }
}
