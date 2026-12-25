//! Marmot Push v1 token decryption implementation.
//!
//! Handles encrypted token parsing and decryption using:
//! - ECDH key agreement with secp256k1
//! - HKDF-SHA256 key derivation
//! - ChaCha20-Poly1305 authenticated encryption
//!
//! # Security
//!
//! Sensitive cryptographic material is stored in zeroizing buffers where possible;
//! temporary secp256k1 secret keys are erased with the crate's erasure hook. The
//! HKDF extract/expand steps are performed manually so the PRK lives in a
//! `Zeroizing` buffer rather than un-erasable state inside an `Hkdf` value (see
//! `docs/zeroization-plan.md` for the residual gaps the pinned crates leave).

use chacha20poly1305::{
    ChaCha20Poly1305, Nonce,
    aead::{Aead, KeyInit},
};
use hmac::{Hmac, Mac};
use secp256k1::{
    Parity, PublicKey, Secp256k1, SecretKey, XOnlyPublicKey, constants::SECRET_KEY_SIZE,
};
use sha2::Sha256;
use zeroize::{Zeroize, Zeroizing};

use crate::error::{Error, Result};

/// Marmot Push v1 HKDF salt for key derivation.
const HKDF_SALT: &[u8] = b"marmot-push-token-v1";

/// Marmot Push v1 HKDF info string for token encryption key.
const HKDF_INFO: &[u8] = b"marmot-push-token-encryption";

/// Expected size of the encrypted token (1084 bytes total).
/// - 32 bytes: x-only ephemeral public key
/// - 12 bytes: nonce
/// - 1040 bytes: ciphertext (1024-byte plaintext + 16-byte auth tag)
pub const ENCRYPTED_TOKEN_SIZE: usize = 1084;

/// Size of x-only secp256k1 public key.
const PUBKEY_SIZE: usize = 32;

/// Size of ChaCha20-Poly1305 nonce.
const NONCE_SIZE: usize = 12;

/// Size of decrypted token plaintext.
pub(crate) const TOKEN_PLAINTEXT_SIZE: usize = 1024;

/// Maximum allowed device token length in bytes.
pub(crate) const MAX_DEVICE_TOKEN_SIZE: usize = TOKEN_PLAINTEXT_SIZE - 3;

/// Platform identifier for APNs (iOS).
pub const PLATFORM_APNS: u8 = 0x01;

/// Platform identifier for FCM (Android).
pub const PLATFORM_FCM: u8 = 0x02;

/// Push notification platform.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Platform {
    /// Apple Push Notification Service (iOS).
    Apns,
    /// Firebase Cloud Messaging (Android).
    Fcm,
}

impl Platform {
    /// Parse platform from byte identifier.
    pub fn from_byte(byte: u8) -> Result<Self> {
        match byte {
            PLATFORM_APNS => Ok(Platform::Apns),
            PLATFORM_FCM => Ok(Platform::Fcm),
            _ => Err(Error::InvalidToken(format!(
                "Unknown platform identifier: 0x{byte:02x}"
            ))),
        }
    }

    /// Convert platform to byte identifier.
    #[must_use]
    pub const fn as_byte(self) -> u8 {
        match self {
            Platform::Apns => PLATFORM_APNS,
            Platform::Fcm => PLATFORM_FCM,
        }
    }
}

/// Decrypted token payload.
#[derive(Debug)]
pub struct TokenPayload {
    /// Target platform (APNs or FCM).
    pub platform: Platform,
    /// Device token for push notification.
    pub device_token: Zeroizing<Vec<u8>>,
}

impl TokenPayload {
    /// Parse a decrypted token plaintext.
    ///
    /// Token plaintext format:
    /// - Byte 0: Platform identifier (0x01 = APNs, 0x02 = FCM)
    /// - Bytes 1-2: Device token length (big-endian)
    /// - Bytes 3..(3+token_length): Device token
    /// - Remaining: Random padding
    pub fn from_decrypted(data: &[u8]) -> Result<Self> {
        if data.len() != TOKEN_PLAINTEXT_SIZE {
            return Err(Error::InvalidToken(format!(
                "Invalid token plaintext size: expected {TOKEN_PLAINTEXT_SIZE}, got {}",
                data.len()
            )));
        }

        let platform = Platform::from_byte(data[0])?;
        let token_length = u16::from_be_bytes([data[1], data[2]]) as usize;

        if !(1..=MAX_DEVICE_TOKEN_SIZE).contains(&token_length) {
            return Err(Error::InvalidToken(format!(
                "Invalid device token length: expected 1..={MAX_DEVICE_TOKEN_SIZE}, got {token_length}"
            )));
        }

        // The `data.len() == TOKEN_PLAINTEXT_SIZE` and `token_length <= MAX_DEVICE_TOKEN_SIZE`
        // checks above already guarantee `payload_end <= data.len()`, so the slice is in bounds.
        let payload_end = 3 + token_length;
        debug_assert!(payload_end <= data.len());

        Ok(Self {
            platform,
            device_token: Zeroizing::new(data[3..payload_end].to_vec()),
        })
    }

    /// Get the device token as a zeroized hex string (for APNs).
    #[must_use]
    pub fn device_token_hex(&self) -> Zeroizing<String> {
        Zeroizing::new(hex::encode(&self.device_token))
    }

    /// Get the device token as a zeroized string (for FCM).
    #[must_use]
    pub fn device_token_string(&self) -> Option<Zeroizing<String>> {
        std::str::from_utf8(&self.device_token)
            .ok()
            .map(|token| Zeroizing::new(token.to_owned()))
    }
}

/// Token decryptor using server's private key.
pub struct TokenDecryptor {
    // secp256k1::SecretKey is Copy and does not zeroize on drop in 0.29.x.
    secret_key: Zeroizing<[u8; SECRET_KEY_SIZE]>,
}

struct ZeroizingSecretKey(SecretKey);

impl ZeroizingSecretKey {
    fn from_bytes(bytes: &[u8; SECRET_KEY_SIZE]) -> Result<Self> {
        SecretKey::from_slice(bytes)
            .map(Self)
            .map_err(|e| Error::Crypto(format!("Invalid server secret key: {e}")))
    }

    fn as_ref(&self) -> &SecretKey {
        &self.0
    }
}

impl Drop for ZeroizingSecretKey {
    fn drop(&mut self) {
        self.0.non_secure_erase();
    }
}

/// Drain an HMAC-SHA256 tag into a fixed array, wiping the intermediate output
/// buffer so the only surviving copy is the caller's (which the caller wraps in
/// `Zeroizing`). The consumed `Hmac` value itself is dropped without erasure —
/// hmac 0.12 has no zeroize support — see `docs/zeroization-plan.md`.
fn finalize_hmac(mac: Hmac<Sha256>) -> Zeroizing<[u8; 32]> {
    let mut tag = mac.finalize().into_bytes();
    let mut output = [0u8; 32];
    output.copy_from_slice(&tag);
    tag.as_mut_slice().zeroize();
    Zeroizing::new(output)
}

/// Derive the Marmot Push v1 AEAD key from the raw ECDH X coordinate.
fn derive_encryption_key(shared_x: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    // Extract: PRK = HMAC-SHA256(salt, IKM).
    let prk = {
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(HKDF_SALT)
            .expect("HMAC-SHA256 accepts keys of any length");
        mac.update(shared_x);
        finalize_hmac(mac)
    };

    // Expand: the derived key is exactly one hash block long, so
    // OKM = T(1) = HMAC-SHA256(PRK, info || 0x01).
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(prk.as_ref())
        .expect("HMAC-SHA256 accepts keys of any length");
    mac.update(HKDF_INFO);
    mac.update(&[0x01]);
    finalize_hmac(mac)
}

impl TokenDecryptor {
    /// Create a new token decryptor with the given secret key.
    ///
    /// # Arguments
    ///
    /// * `secret_key` - The server's secp256k1 secret key for ECDH key agreement.
    ///   The supplied key is erased before this function returns.
    pub fn new(secret_key: &mut SecretKey) -> Self {
        let secret_key_bytes = Zeroizing::new(secret_key.secret_bytes());
        secret_key.non_secure_erase();

        Self {
            secret_key: secret_key_bytes,
        }
    }

    /// Decrypt one `EncryptedToken`: an ephemeral public key, a nonce and the
    /// ciphertext with its auth tag.
    ///
    /// Process:
    /// 1. Parse ephemeral public key from token
    /// 2. Perform ECDH to get shared secret
    /// 3. Derive encryption key using HKDF
    /// 4. Decrypt ciphertext using ChaCha20-Poly1305
    /// 5. Parse and return the payload
    ///
    /// # Security
    ///
    /// All intermediate cryptographic material (shared secrets, derived keys,
    /// plaintext buffers) is automatically zeroed when this function returns.
    pub fn decrypt_bytes(&self, data: &[u8]) -> Result<TokenPayload> {
        if data.len() != ENCRYPTED_TOKEN_SIZE {
            return Err(Error::InvalidToken(format!(
                "Invalid token size: expected {ENCRYPTED_TOKEN_SIZE}, got {}",
                data.len()
            )));
        }
        let (ephemeral_pubkey, rest) = data.split_at(PUBKEY_SIZE);
        let (nonce, ciphertext) = rest.split_at(NONCE_SIZE);

        // Parse x-only ephemeral public key and normalize it to even-Y for ECDH.
        let ephemeral_xonly = XOnlyPublicKey::from_slice(ephemeral_pubkey)
            .map_err(|e| Error::Crypto(format!("Invalid ephemeral public key: {e}")))?;
        let ephemeral_pubkey = PublicKey::from_x_only_public_key(ephemeral_xonly, Parity::Even);
        let secret_key = ZeroizingSecretKey::from_bytes(&self.secret_key)?;

        // Perform ECDH to get shared point (wrapped for zeroization)
        let shared_point: Zeroizing<[u8; 64]> = Zeroizing::new(
            secp256k1::ecdh::shared_secret_point(&ephemeral_pubkey, secret_key.as_ref()),
        );

        // Use only the x-coordinate (first 32 bytes) as the shared secret
        let shared_x: Zeroizing<[u8; 32]> = {
            let mut x = [0u8; 32];
            x.copy_from_slice(&shared_point[..32]);
            Zeroizing::new(x)
        };

        // Derive the encryption key with HKDF-SHA256 (RFC 5869), performing the
        // extract and expand steps manually so the PRK lives in a `Zeroizing`
        // buffer. `Hkdf::new` would store the PRK (as PRK-keyed HMAC state)
        // inside the returned value, which hkdf 0.12 drops without erasure.
        //
        // Extract: PRK = HMAC-SHA256(salt, IKM).
        // (`<_ as Mac>` disambiguates from the `chacha20poly1305::KeyInit`
        // import, which also provides a `new_from_slice`.)
        let encryption_key = derive_encryption_key(&shared_x);

        // Decrypt using ChaCha20-Poly1305
        let cipher = ChaCha20Poly1305::new_from_slice(encryption_key.as_ref())
            .map_err(|e| Error::Crypto(format!("Failed to create cipher: {e}")))?;
        let nonce = Nonce::from_slice(nonce);

        // Wrap plaintext for zeroization
        let plaintext: Zeroizing<Vec<u8>> = Zeroizing::new(
            cipher
                .decrypt(nonce, ciphertext)
                .map_err(|e| Error::Crypto(format!("Decryption failed: {e}")))?,
        );

        // Parse the decrypted payload
        TokenPayload::from_decrypted(&plaintext)
    }

    /// Get the public key corresponding to this decryptor's secret key.
    #[must_use]
    #[allow(dead_code)]
    pub fn public_key(&self) -> PublicKey {
        let secret_key = ZeroizingSecretKey::from_bytes(&self.secret_key)
            .expect("TokenDecryptor stores a validated secp256k1 secret key");
        let secp = Secp256k1::signing_only();
        PublicKey::from_secret_key(&secp, secret_key.as_ref())
    }

    /// Get the public key as a hex string (x-only, 32 bytes).
    #[must_use]
    #[allow(dead_code)]
    pub fn public_key_hex(&self) -> String {
        let (xonly, _parity) = self.public_key().x_only_public_key();
        hex::encode(xonly.serialize())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn marmot_push_v1_hkdf_conformance_vector() {
        let shared_x = std::array::from_fn(|index| index as u8);
        let derived = derive_encryption_key(&shared_x);

        assert_eq!(
            hex::encode(derived.as_ref()),
            "954b9d7be996c0e74517fe49e41e1278f44395d2855a52f50b5e322976dd168d"
        );
    }

    fn build_plaintext(platform: u8, token_length: u16, token_bytes: &[u8]) -> Vec<u8> {
        let mut plaintext = vec![0u8; TOKEN_PLAINTEXT_SIZE];
        plaintext[0] = platform;
        plaintext[1..3].copy_from_slice(&token_length.to_be_bytes());
        let end = 3 + token_bytes.len();
        plaintext[3..end].copy_from_slice(token_bytes);
        plaintext
    }

    #[test]
    fn test_platform_from_byte() {
        assert_eq!(Platform::from_byte(0x01).unwrap(), Platform::Apns);
        assert_eq!(Platform::from_byte(0x02).unwrap(), Platform::Fcm);
        assert!(Platform::from_byte(0x00).is_err());
        assert!(Platform::from_byte(0x03).is_err());
    }

    #[test]
    fn test_token_payload_parsing() {
        let device_token = [0xAA; 32];
        let data = build_plaintext(PLATFORM_APNS, device_token.len() as u16, &device_token);
        let payload = TokenPayload::from_decrypted(&data).unwrap();
        assert_eq!(payload.platform, Platform::Apns);
        assert_eq!(*payload.device_token, device_token);
    }

    #[test]
    fn test_token_payload_accepts_variable_apns_length() {
        let data = build_plaintext(PLATFORM_APNS, 31, &[0xAA; 31]);
        let payload = TokenPayload::from_decrypted(&data).unwrap();
        assert_eq!(payload.platform, Platform::Apns);
        assert_eq!(*payload.device_token, [0xAA; 31]);

        let max_device_token = vec![0xBB; MAX_DEVICE_TOKEN_SIZE];
        let data = build_plaintext(
            PLATFORM_APNS,
            max_device_token.len() as u16,
            &max_device_token,
        );
        let payload = TokenPayload::from_decrypted(&data).unwrap();
        assert_eq!(payload.platform, Platform::Apns);
        assert_eq!(*payload.device_token, max_device_token);
    }

    #[test]
    fn debug_output_hides_the_device_token() {
        let data = build_plaintext(PLATFORM_APNS, 32, &[0xab; 32]);
        let debug = format!("{:?}", TokenPayload::from_decrypted(&data).unwrap());
        assert!(!debug.contains("171, 171"), "{debug}");
    }

    #[test]
    fn an_encrypted_token_of_another_size_is_rejected() {
        let mut secret_key = SecretKey::from_slice(&[0x11; SECRET_KEY_SIZE]).unwrap();
        let decryptor = TokenDecryptor::new(&mut secret_key);
        for size in [0, ENCRYPTED_TOKEN_SIZE - 1, ENCRYPTED_TOKEN_SIZE + 1] {
            let error = decryptor.decrypt_bytes(&vec![0; size]).unwrap_err();
            let expected =
                format!("Invalid token size: expected {ENCRYPTED_TOKEN_SIZE}, got {size}");
            assert!(error.to_string().contains(&expected), "{error}");
        }
    }

    #[test]
    fn test_token_decryptor_creation() {
        use nostr_sdk::prelude::Keys;

        let keys = Keys::generate();
        let secret_bytes = keys.secret_key().to_secret_bytes();
        let mut secret_key = SecretKey::from_slice(&secret_bytes).unwrap();
        let decryptor = TokenDecryptor::new(&mut secret_key);
        assert_eq!(decryptor.public_key_hex(), keys.public_key().to_hex());
    }

    #[test]
    fn test_token_decryptor_stores_secret_as_zeroizing_bytes() {
        let secret_bytes = [0x11; SECRET_KEY_SIZE];
        let mut secret_key = SecretKey::from_slice(&secret_bytes).unwrap();
        let decryptor = TokenDecryptor::new(&mut secret_key);

        let stored_secret: &Zeroizing<[u8; SECRET_KEY_SIZE]> = &decryptor.secret_key;
        assert_eq!(stored_secret.as_ref(), &secret_bytes);
        assert_ne!(secret_key.secret_bytes(), secret_bytes);
    }

    #[test]
    fn test_device_token_hex() {
        let payload = TokenPayload {
            platform: Platform::Apns,
            device_token: vec![0xde, 0xad, 0xbe, 0xef].into(),
        };
        let token: Zeroizing<String> = payload.device_token_hex();
        assert_eq!(token.as_str(), "deadbeef");
    }

    #[test]
    fn test_device_token_string() {
        let payload = TokenPayload {
            platform: Platform::Fcm,
            device_token: b"test-token-123".to_vec().into(),
        };
        let token: Option<Zeroizing<String>> = payload.device_token_string();
        assert_eq!(token.as_ref().map(|s| s.as_str()), Some("test-token-123"));
    }

    #[test]
    fn test_device_token_string_invalid_utf8() {
        let payload = TokenPayload {
            platform: Platform::Fcm,
            device_token: vec![0xff, 0xfe, 0x00, 0x01].into(), // Invalid UTF-8
        };
        assert_eq!(payload.device_token_string(), None);
    }

    #[test]
    fn test_token_payload_empty_data() {
        let data: Vec<u8> = vec![];
        let result = TokenPayload::from_decrypted(&data);
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert!(err.to_string().contains("Invalid token plaintext size"));
    }

    #[test]
    fn test_token_payload_fcm_platform() {
        let device_token = b"device";
        let data = build_plaintext(PLATFORM_FCM, device_token.len() as u16, device_token);
        let payload = TokenPayload::from_decrypted(&data).unwrap();
        assert_eq!(payload.platform, Platform::Fcm);
        assert_eq!(*payload.device_token, device_token);
    }

    #[test]
    fn test_token_payload_fcm_length_zero() {
        let data = build_plaintext(PLATFORM_FCM, 0, &[]);
        let result = TokenPayload::from_decrypted(&data);
        assert!(result.is_err());
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("Invalid device token length")
        );
    }

    #[test]
    fn test_token_payload_accepts_large_fcm_token() {
        let device_token = vec![0x11; 201];
        let data = build_plaintext(PLATFORM_FCM, device_token.len() as u16, &device_token);
        let payload = TokenPayload::from_decrypted(&data).unwrap();
        assert_eq!(payload.platform, Platform::Fcm);
        assert_eq!(*payload.device_token, device_token);
    }

    #[test]
    fn test_token_payload_device_token_length_too_large() {
        let data = build_plaintext(PLATFORM_FCM, (MAX_DEVICE_TOKEN_SIZE + 1) as u16, &[]);
        let result = TokenPayload::from_decrypted(&data);
        assert!(result.is_err());
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("Invalid device token length")
        );
    }

    #[test]
    fn test_token_payload_wrong_size() {
        let data = vec![0u8; TOKEN_PLAINTEXT_SIZE - 1];
        let result = TokenPayload::from_decrypted(&data);
        assert!(result.is_err());
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("Invalid token plaintext size")
        );
    }

    #[test]
    fn test_token_payload_empty_device_token() {
        let data = build_plaintext(PLATFORM_FCM, 0, &[]);
        let result = TokenPayload::from_decrypted(&data);
        assert!(result.is_err());
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("Invalid device token length")
        );
    }

    #[test]
    fn test_platform_display_coverage() {
        // Test that unknown platforms give informative error messages
        let err = Platform::from_byte(0xff).unwrap_err();
        assert!(err.to_string().contains("0xff"));

        let err = Platform::from_byte(0x00).unwrap_err();
        assert!(err.to_string().contains("0x00"));
    }

    #[test]
    fn test_platform_byte_roundtrip() {
        assert_eq!(
            Platform::from_byte(Platform::Apns.as_byte()).unwrap(),
            Platform::Apns
        );
        assert_eq!(
            Platform::from_byte(Platform::Fcm.as_byte()).unwrap(),
            Platform::Fcm
        );
    }
}
