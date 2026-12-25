//! Test vectors and utilities for testing the Marmot Push v1 and v2 notification flows.
//!
//! This module provides:
//! - Token encryption (the inverse of what the server does for decryption)
//! - Gift-wrapped event creation for kind 446 notification requests
//!
//! These utilities allow creating realistic test data that exercises the full
//! event processing pipeline from relay receipt to push dispatch.

use ::hkdf::Hkdf;
use ::secp256k1::{Parity, PublicKey, Secp256k1, SecretKey, XOnlyPublicKey};
use base64::prelude::*;
use chacha20poly1305::{
    ChaCha20Poly1305, Nonce,
    aead::{Aead, KeyInit},
};
use nostr_sdk::prelude::*;
use sha2::Sha256;

use crate::crypto::ServerKemKeypair;
use crate::crypto::token::{
    ENCRYPTED_TOKEN_SIZE, MAX_DEVICE_TOKEN_SIZE, PLATFORM_APNS, PLATFORM_FCM, TOKEN_PLAINTEXT_SIZE,
};
use crate::crypto::token_v2::{ENCRYPTED_TOKEN_V2_SIZE, SERVER_KEM_PUBLIC_KEY_SIZE, seal_token_v2};

/// Marmot Push v1 HKDF salt for key derivation (same as in token.rs).
const HKDF_SALT: &[u8] = b"marmot-push-token-v1";

/// Marmot Push v1 HKDF info string for token encryption key.
const HKDF_INFO: &[u8] = b"marmot-push-token-encryption";

/// Kind for Marmot Push v1 notification requests.
pub const KIND_NOTIFICATION_REQUEST: u16 = 446;

const TAG_VERSION: &str = "v";
const VERSION_MARMOT_PUSH_V1: &str = "marmot-push-v1";
const VERSION_MARMOT_PUSH_V2: &str = "marmot-push-v2";

/// A test token that can be encrypted for the server.
#[derive(Debug, Clone)]
pub struct TestToken {
    /// Platform identifier (0x01 = APNs, 0x02 = FCM).
    pub platform: u8,
    /// Device token bytes.
    pub device_token: Vec<u8>,
}

impl TestToken {
    /// Create a test APNs token with a hex device token.
    #[must_use]
    pub fn apns(device_token_hex: &str) -> Self {
        Self {
            platform: PLATFORM_APNS,
            device_token: hex::decode(device_token_hex).expect("valid hex"),
        }
    }

    /// Create a test APNs token with random bytes.
    #[must_use]
    pub fn apns_random() -> Self {
        let mut device_token = vec![0u8; 32];
        getrandom::fill(&mut device_token).expect("random bytes");
        Self {
            platform: PLATFORM_APNS,
            device_token,
        }
    }

    /// Create a test FCM token with a random string-like token.
    #[must_use]
    pub fn fcm_random() -> Self {
        let mut random_bytes = [0u8; 32];
        getrandom::fill(&mut random_bytes).expect("random bytes");
        let device_token = format!("fcm-token-{}", hex::encode(random_bytes));
        Self {
            platform: PLATFORM_FCM,
            device_token: device_token.into_bytes(),
        }
    }

    /// Get the fixed-size token plaintext used by Marmot Push v1.
    ///
    /// Format: platform || token_length || device_token || random_padding
    fn to_plaintext(&self) -> Vec<u8> {
        let token_length = self.device_token.len();
        assert!((1..=MAX_DEVICE_TOKEN_SIZE).contains(&token_length));
        let mut plaintext = vec![0u8; TOKEN_PLAINTEXT_SIZE];
        plaintext[0] = self.platform;
        plaintext[1..3].copy_from_slice(&(token_length as u16).to_be_bytes());
        plaintext[3..(3 + token_length)].copy_from_slice(&self.device_token);
        getrandom::fill(&mut plaintext[(3 + token_length)..]).expect("random bytes");
        plaintext
    }
}

/// `marmot-push-v2` token encryptor, mirroring MDK's `encrypted_push_token_v2`.
pub struct TokenEncryptorV2 {
    server_pubkey: [u8; 32],
    server_kem_pk: [u8; SERVER_KEM_PUBLIC_KEY_SIZE],
}

impl TokenEncryptorV2 {
    /// Seal tokens to `keypair`'s public key, bound to `server_keys`' Nostr account.
    #[must_use]
    pub fn new(server_keys: &Keys, keypair: &ServerKemKeypair) -> Self {
        Self {
            server_pubkey: server_keys.public_key().to_bytes(),
            server_kem_pk: *keypair.public_key(),
        }
    }

    /// Encrypt a token into a 2,170-byte `EncryptedTokenV2`.
    #[must_use]
    pub fn encrypt(&self, token: &TestToken) -> Vec<u8> {
        let plaintext: [u8; TOKEN_PLAINTEXT_SIZE] = token
            .to_plaintext()
            .try_into()
            .expect("plaintext is 1,024 bytes");
        seal_token_v2(&self.server_pubkey, &self.server_kem_pk, &plaintext)
    }
}

/// A fresh random `marmot-push-v2` padding chunk.
///
/// It never starts with `0x647a`, so it always fails the header check, as all
/// but a 2^-16 fraction of real padding does.
#[must_use]
pub fn random_v2_padding_chunk() -> Vec<u8> {
    let mut chunk = vec![0u8; ENCRYPTED_TOKEN_V2_SIZE];
    getrandom::fill(&mut chunk[1..]).expect("random bytes");
    chunk
}

/// Concatenate trigger chunks into standard base64 kind 446 content.
#[must_use]
pub fn trigger_content(chunks: &[Vec<u8>]) -> String {
    BASE64_STANDARD.encode(chunks.concat())
}

/// Token encryptor for creating test tokens.
///
/// This is the inverse of `TokenDecryptor` - it encrypts tokens that the server
/// can then decrypt.
pub struct TokenEncryptor {
    /// Server's public key (we encrypt to this).
    server_pubkey: PublicKey,
    secp: Secp256k1<secp256k1::All>,
}

impl TokenEncryptor {
    /// Create a new token encryptor targeting the given server public key.
    #[must_use]
    pub fn new(server_pubkey: PublicKey) -> Self {
        Self {
            server_pubkey,
            secp: Secp256k1::new(),
        }
    }

    /// Create from a server's nostr Keys.
    #[must_use]
    pub fn from_keys(keys: &Keys) -> Self {
        let xonly =
            XOnlyPublicKey::from_slice(&keys.public_key().to_bytes()).expect("valid pubkey");
        let server_pubkey = PublicKey::from_x_only_public_key(xonly, Parity::Even);
        Self::new(server_pubkey)
    }

    /// Encrypt a test token.
    ///
    /// Returns the encrypted token bytes.
    pub fn encrypt(&self, token: &TestToken) -> Vec<u8> {
        // Generate ephemeral keypair
        let mut ephemeral_secret_bytes = [0u8; 32];
        getrandom::fill(&mut ephemeral_secret_bytes).expect("random bytes");
        let ephemeral_secret =
            SecretKey::from_slice(&ephemeral_secret_bytes).expect("valid secret key");
        let ephemeral_pubkey = PublicKey::from_secret_key(&self.secp, &ephemeral_secret);
        let ephemeral_xonly = XOnlyPublicKey::from(ephemeral_pubkey);

        // Perform ECDH to get shared secret
        let shared_point =
            ::secp256k1::ecdh::shared_secret_point(&self.server_pubkey, &ephemeral_secret);
        let shared_x = &shared_point[..32];

        // Derive encryption key using HKDF
        let hkdf = Hkdf::<Sha256>::new(Some(HKDF_SALT), shared_x);
        let mut encryption_key = [0u8; 32];
        hkdf.expand(HKDF_INFO, &mut encryption_key)
            .expect("HKDF expansion should not fail");

        // Generate random nonce
        let mut nonce_bytes = [0u8; 12];
        getrandom::fill(&mut nonce_bytes).expect("random bytes");
        let nonce = Nonce::from_slice(&nonce_bytes);

        // Encrypt using ChaCha20-Poly1305
        let cipher = ChaCha20Poly1305::new_from_slice(&encryption_key).expect("valid key size");
        let plaintext = token.to_plaintext();
        let ciphertext = cipher
            .encrypt(nonce, plaintext.as_ref())
            .expect("encryption should not fail");

        // Assemble encrypted token: ephemeral_pubkey || nonce || ciphertext
        let mut encrypted = Vec::with_capacity(ENCRYPTED_TOKEN_SIZE);
        encrypted.extend_from_slice(&ephemeral_xonly.serialize()); // 32 bytes
        encrypted.extend_from_slice(&nonce_bytes); // 12 bytes
        encrypted.extend_from_slice(&ciphertext);

        assert_eq!(encrypted.len(), ENCRYPTED_TOKEN_SIZE);
        encrypted
    }
}

/// Builder for creating gift-wrapped notification events.
///
/// Creates the full NIP-59 gift wrap structure:
/// - Kind 1059 (gift wrap) containing
/// - Kind 13 (seal) containing
/// - Kind 446 (notification request rumor)
pub struct GiftWrapBuilder {
    server_keys: Keys,
    sender_keys: Keys,
}

impl GiftWrapBuilder {
    /// Create a new gift wrap builder.
    ///
    /// # Arguments
    /// * `server_keys` - The server's keys (recipient of the gift wrap)
    /// * `sender_keys` - The sender's keys (who is sending the notification request)
    #[must_use]
    pub fn new(server_keys: Keys, sender_keys: Keys) -> Self {
        Self {
            server_keys,
            sender_keys,
        }
    }

    /// Build a gift-wrapped Marmot Push v1 notification request event.
    ///
    /// # Arguments
    /// * `content` - The base64 content (concatenated encrypted tokens)
    #[must_use = "event must be used or creation effort is wasted"]
    pub async fn build(&self, content: &str) -> Event {
        self.build_with_version_tag(content, VERSION_MARMOT_PUSH_V1)
    }

    /// Build a gift-wrapped `marmot-push-v2` notification request event.
    #[must_use = "event must be used or creation effort is wasted"]
    pub async fn build_v2(&self, content: &str) -> Event {
        self.build_with_version_tag(content, VERSION_MARMOT_PUSH_V2)
    }

    /// Build a gift-wrapped notification request with an arbitrary `v` tag value.
    #[must_use = "event must be used or creation effort is wasted"]
    pub fn build_with_version_tag(&self, content: &str, version: &str) -> Event {
        let rumor = EventBuilder::new(Kind::Custom(KIND_NOTIFICATION_REQUEST), content)
            .tags([Tag::parse([TAG_VERSION, version]).expect("valid version tag")])
            .finalize_unsigned(self.sender_keys.public_key());
        nostr_sdk::prelude::GiftWrapBuilder::new(self.server_keys.public_key(), rumor)
            .finalize(&self.sender_keys)
            .expect("gift wrap creation should not fail")
    }
}

/// A `marmot-push-v1` trigger with these chunks, from a sender of its own.
pub async fn trigger(server_keys: &Keys, chunks: &[Vec<u8>]) -> Event {
    let gift_wraps = GiftWrapBuilder::new(server_keys.clone(), Keys::generate());
    gift_wraps.build(&trigger_content(chunks)).await
}

/// A `marmot-push-v1` trigger for one APNs device.
pub async fn apns_trigger(server_keys: &Keys, device_token_hex: &str) -> Event {
    let token = TestToken::apns(device_token_hex);
    let token = TokenEncryptor::from_keys(server_keys).encrypt(&token);
    trigger(server_keys, &[token]).await
}
