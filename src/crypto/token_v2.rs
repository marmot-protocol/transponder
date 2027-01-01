//! Marmot Push v2 token decryption (`marmot-push-v2`).
//!
//! `EncryptedTokenV2` is a fixed 2,170-byte blob:
//!
//! ```text
//! EncryptedTokenV2 = kem_id[2] || server_key_id[8] || enc[1120] || ciphertext[1040]
//! ```
//!
//! sealed with RFC 9180 HPKE Base mode under `MLKEM768-X25519` (X-Wing,
//! `kem_id = 0x647a`), `HKDF-SHA384` (`0x0002`), and `ChaCha20Poly1305`
//! (`0x0003`) with empty AAD. The HPKE `info` binds the token to this server's
//! Nostr account and to the KEM keypair it was sealed for:
//!
//! ```text
//! server_key_id = SHA-256("marmot-push-server-key-v2" || 0x647a || server_kem_pk)[..8]
//! info          = "marmot-push-token-v2" || 0x647a || server_pubkey[32] || server_key_id[8]
//! ```
//!
//! The recovered plaintext is the same 1,024-byte `TokenPlaintext` as
//! `marmot-push-v1`, so it is parsed by [`TokenPayload::from_decrypted`].
//!
//! A server holds one *active* KEM keypair (the one clients are told to seal
//! to) plus any number of *grace-retained* keypairs from earlier rotations, so
//! token records clients cached before a rotation keep decrypting until their
//! owners refresh them. Every chunk names its keypair by `server_key_id`, so a
//! lookup — not trial decryption — picks the key.
//!
//! # Security
//!
//! The 32-byte X-Wing private seeds live in [`Zeroizing`] buffers. The
//! decrypted `TokenPlaintext` is held in a `Zeroizing` buffer and dropped as
//! soon as the device token is parsed out of it. hpke-rs zeroizes its own
//! `HpkePrivateKey` and context secrets on drop, and the crate enables
//! `x-wing`'s `zeroize` feature so the decapsulation key the provider expands
//! from the seed on each decrypt is wiped too. See `docs/zeroization-plan.md`
//! for what remains.

use std::fmt;

use hpke_rs::hpke_types::{AeadAlgorithm, KdfAlgorithm, KemAlgorithm};
use hpke_rs::{Hpke, HpkePrivateKey, Mode};
use hpke_rs_crypto::HpkeCrypto;
use hpke_rs_rust_crypto::HpkeRustCrypto;
use rand::RngCore;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::crypto::token::{TOKEN_PLAINTEXT_SIZE, TokenPayload};
use crate::error::{Error, Result};

/// HPKE KEM identifier for `MLKEM768-X25519` (X-Wing).
pub const KEM_ID_XWING: u16 = 0x647a;

/// Size of an `MLKEM768-X25519` public key (`Npk`).
pub const SERVER_KEM_PUBLIC_KEY_SIZE: usize = 1_216;

/// Size of an `MLKEM768-X25519` private key: the 32-byte decapsulation seed.
pub const SERVER_KEM_PRIVATE_KEY_SIZE: usize = 32;

/// Size of a `server_key_id`.
pub const SERVER_KEY_ID_SIZE: usize = 8;

/// Size of the HPKE encapsulated key (`Nenc`).
const ENC_SIZE: usize = 1_120;

/// Size of the AEAD ciphertext: the 1,024-byte plaintext plus a 16-byte tag.
const CIPHERTEXT_SIZE: usize = TOKEN_PLAINTEXT_SIZE + 16;

/// Size of the fixed `kem_id || server_key_id` chunk header.
const HEADER_SIZE: usize = 2 + SERVER_KEY_ID_SIZE;

/// Expected size of an `EncryptedTokenV2` (2,170 bytes total).
pub const ENCRYPTED_TOKEN_V2_SIZE: usize = HEADER_SIZE + ENC_SIZE + CIPHERTEXT_SIZE;

/// Size of the HPKE `info` binding context.
pub const HPKE_INFO_SIZE: usize = HPKE_INFO_DOMAIN.len() + 2 + 32 + SERVER_KEY_ID_SIZE;

/// Domain prefix for [`server_key_id`].
const SERVER_KEY_ID_DOMAIN: &[u8] = b"marmot-push-server-key-v2";

/// Domain prefix for [`hpke_info`].
const HPKE_INFO_DOMAIN: &[u8] = b"marmot-push-token-v2";

const _: () = assert!(ENCRYPTED_TOKEN_V2_SIZE == 2_170);
const _: () = assert!(HPKE_INFO_SIZE == 62);

/// An 8-byte identifier for one server KEM keypair.
pub type ServerKeyId = [u8; SERVER_KEY_ID_SIZE];

/// Derive `server_key_id` for a 1,216-byte `MLKEM768-X25519` public key.
#[must_use]
pub fn server_key_id(server_kem_pk: &[u8; SERVER_KEM_PUBLIC_KEY_SIZE]) -> ServerKeyId {
    let mut hasher = Sha256::new();
    hasher.update(SERVER_KEY_ID_DOMAIN);
    hasher.update(KEM_ID_XWING.to_be_bytes());
    hasher.update(server_kem_pk);
    let digest = hasher.finalize();
    let mut key_id = [0u8; SERVER_KEY_ID_SIZE];
    key_id.copy_from_slice(&digest[..SERVER_KEY_ID_SIZE]);
    key_id
}

/// Build the 62-byte HPKE `info` binding context for one server keypair.
#[must_use]
pub fn hpke_info(server_pubkey: &[u8; 32], key_id: &ServerKeyId) -> [u8; HPKE_INFO_SIZE] {
    let mut info = [0u8; HPKE_INFO_SIZE];
    let (domain, rest) = info.split_at_mut(HPKE_INFO_DOMAIN.len());
    domain.copy_from_slice(HPKE_INFO_DOMAIN);
    let (kem, rest) = rest.split_at_mut(2);
    kem.copy_from_slice(&KEM_ID_XWING.to_be_bytes());
    let (pubkey, id) = rest.split_at_mut(32);
    pubkey.copy_from_slice(server_pubkey);
    id.copy_from_slice(key_id);
    info
}

fn hpke_suite() -> Result<Hpke<HpkeRustCrypto>> {
    Hpke::<HpkeRustCrypto>::try_new(
        Mode::Base,
        KemAlgorithm::XWingDraft06,
        KdfAlgorithm::HkdfSha384,
        AeadAlgorithm::ChaCha20Poly1305,
    )
    .map_err(|_| Error::Crypto("marmot-push-v2 HPKE suite initialization failed".to_string()))
}

/// One server `MLKEM768-X25519` keypair.
pub struct ServerKemKeypair {
    seed: Zeroizing<[u8; SERVER_KEM_PRIVATE_KEY_SIZE]>,
    hpke_private_key: HpkePrivateKey,
    public_key: Box<[u8; SERVER_KEM_PUBLIC_KEY_SIZE]>,
    key_id: ServerKeyId,
}

/// Redacting `Debug`: prints the public `server_key_id` only.
impl fmt::Debug for ServerKemKeypair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServerKemKeypair")
            .field("key_id", &hex::encode(self.key_id))
            .field("seed", &"[REDACTED]")
            .finish_non_exhaustive()
    }
}

impl ServerKemKeypair {
    /// Rebuild a keypair from its 32-byte X-Wing private seed.
    ///
    /// The public key is recomputed with X-Wing's deterministic key
    /// generation, so only the seed needs to be stored.
    #[must_use]
    pub fn from_seed(seed: Zeroizing<[u8; SERVER_KEM_PRIVATE_KEY_SIZE]>) -> Self {
        let (public_key, private_key) =
            HpkeRustCrypto::kem_key_gen_derand(KemAlgorithm::XWingDraft06, seed.as_ref())
                .expect("any 32 bytes are an X-Wing private key");
        // Keep the provider's private-key buffer inside `HpkePrivateKey` (which
        // zeroizes on drop) so decrypts do not reallocate it on every chunk.
        let hpke_private_key = HpkePrivateKey::new(private_key);
        let public_key: Box<[u8; SERVER_KEM_PUBLIC_KEY_SIZE]> = public_key
            .into_boxed_slice()
            .try_into()
            .expect("an X-Wing public key has a fixed size");
        let key_id = server_key_id(&public_key);

        Self {
            seed,
            hpke_private_key,
            public_key,
            key_id,
        }
    }

    /// Generate a fresh keypair from the operating system RNG.
    #[must_use]
    pub fn generate() -> Self {
        let mut seed = Zeroizing::new([0u8; SERVER_KEM_PRIVATE_KEY_SIZE]);
        rand::rng().fill_bytes(seed.as_mut());
        Self::from_seed(seed)
    }

    /// Parse a keypair from a 64-character hex seed.
    pub fn from_seed_hex(seed_hex: &str) -> Result<Self> {
        let mut seed = Zeroizing::new([0u8; SERVER_KEM_PRIVATE_KEY_SIZE]);
        hex::decode_to_slice(seed_hex, seed.as_mut()).map_err(|_| {
            Error::Crypto(
                "marmot-push-v2 server KEM private key must be 64 hex characters".to_string(),
            )
        })?;
        Ok(Self::from_seed(seed))
    }

    /// The 1,216-byte `server_kem_pk` clients seal tokens to.
    #[must_use]
    pub fn public_key(&self) -> &[u8; SERVER_KEM_PUBLIC_KEY_SIZE] {
        &self.public_key
    }

    /// This keypair's `server_key_id`.
    #[must_use]
    pub fn key_id(&self) -> ServerKeyId {
        self.key_id
    }

    /// The private seed as zeroizing lowercase hex, for writing a key file.
    #[must_use]
    pub fn seed_hex(&self) -> Zeroizing<String> {
        Zeroizing::new(hex::encode(self.seed.as_ref()))
    }
}

/// The server's `marmot-push-v2` KEM keyring: one active keypair plus any
/// grace-retained keypairs from earlier rotations, bound to the server's Nostr
/// account public key.
pub struct PushV2Keyring {
    server_pubkey: [u8; 32],
    /// `keys[0]` is active; the rest are grace-retained. Never empty.
    keys: Vec<ServerKemKeypair>,
    /// Precomputed 62-byte HPKE `info` per entry, parallel to `keys`.
    hpke_infos: Vec<[u8; HPKE_INFO_SIZE]>,
    /// Cached HPKE suite (`open` takes `&self` and does not touch the PRNG).
    hpke: Hpke<HpkeRustCrypto>,
}

/// Redacting `Debug`: prints only public identifiers.
impl fmt::Debug for PushV2Keyring {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PushV2Keyring")
            .field("server_pubkey", &hex::encode(self.server_pubkey))
            .field("keys", &self.keys)
            .finish_non_exhaustive()
    }
}

impl PushV2Keyring {
    /// Build a keyring. The first keypair is active; the rest are retained
    /// for the rotation grace window.
    ///
    /// Fails if `keys` is empty or two entries share a `server_key_id`
    /// (a duplicated seed is a configuration mistake, not a rotation).
    pub fn new(server_pubkey: [u8; 32], keys: Vec<ServerKemKeypair>) -> Result<Self> {
        if keys.is_empty() {
            return Err(Error::Crypto(
                "marmot-push-v2 keyring needs at least one KEM keypair".to_string(),
            ));
        }
        for (index, key) in keys.iter().enumerate() {
            if keys[..index].iter().any(|other| other.key_id == key.key_id) {
                return Err(Error::Crypto(format!(
                    "marmot-push-v2 keyring lists server_key_id {} more than once",
                    hex::encode(key.key_id)
                )));
            }
        }
        let hpke = hpke_suite()?;
        let hpke_infos = keys
            .iter()
            .map(|key| hpke_info(&server_pubkey, &key.key_id))
            .collect();
        Ok(Self {
            server_pubkey,
            keys,
            hpke_infos,
            hpke,
        })
    }

    /// Parse a keyring from text holding one 64-character hex seed per entry.
    ///
    /// Entries are separated by newlines, commas, or other whitespace; text
    /// from `#` to the end of a line is a comment. The first entry is the
    /// active keypair.
    pub fn parse(server_pubkey: [u8; 32], text: &str) -> Result<Self> {
        let mut keys = Vec::new();
        for line in text.lines() {
            let line = line.split_once('#').map_or(line, |(data, _)| data);
            for entry in line
                .split(|ch: char| ch == ',' || ch.is_whitespace())
                .filter(|entry| !entry.is_empty())
            {
                keys.push(ServerKemKeypair::from_seed_hex(entry).map_err(|_| {
                    Error::Crypto(format!(
                        "marmot-push-v2 KEM key entry {} is not a 64-character hex seed",
                        keys.len() + 1
                    ))
                })?);
            }
        }
        Self::new(server_pubkey, keys)
    }

    /// The active keypair: the one clients should be configured with.
    #[must_use]
    pub fn active(&self) -> &ServerKemKeypair {
        &self.keys[0]
    }

    /// Grace-retained keypairs from earlier rotations.
    #[must_use]
    pub fn retained(&self) -> &[ServerKemKeypair] {
        &self.keys[1..]
    }

    fn select_index(&self, chunk: &[u8]) -> Result<usize> {
        if chunk.len() != ENCRYPTED_TOKEN_V2_SIZE {
            return Err(Error::InvalidToken(format!(
                "Invalid v2 token size: expected {ENCRYPTED_TOKEN_V2_SIZE}, got {}",
                chunk.len()
            )));
        }
        let kem_id = u16::from_be_bytes([chunk[0], chunk[1]]);
        if kem_id != KEM_ID_XWING {
            return Err(Error::InvalidToken(format!(
                "Unsupported v2 token kem_id 0x{kem_id:04x}"
            )));
        }
        let key_id = &chunk[2..HEADER_SIZE];
        self.keys
            .iter()
            .position(|key| key.key_id == key_id)
            .ok_or_else(|| Error::InvalidToken("Unknown v2 token server_key_id".to_string()))
    }

    /// Return the keypair a chunk names, after the cheap structural checks.
    ///
    /// Rejects a chunk of the wrong length, an unsupported `kem_id`, or an
    /// unknown `server_key_id` without any HPKE work. Random padding chunks
    /// almost always stop here.
    pub fn select(&self, chunk: &[u8]) -> Result<&ServerKemKeypair> {
        let index = self.select_index(chunk)?;
        Ok(&self.keys[index])
    }

    /// Validate a v2 chunk's header and bind it to its matched keyring entry.
    ///
    /// Callers can run this before per-token rate limiting and then call
    /// [`SelectedV2Chunk::decrypt`] without repeating key selection.
    pub(crate) fn select_chunk<'a>(&'a self, chunk: &'a [u8]) -> Result<SelectedV2Chunk<'a>> {
        let index = self.select_index(chunk)?;
        let (enc, ciphertext) = chunk[HEADER_SIZE..].split_at(ENC_SIZE);
        Ok(SelectedV2Chunk {
            hpke: &self.hpke,
            private_key: &self.keys[index].hpke_private_key,
            info: &self.hpke_infos[index],
            enc,
            ciphertext,
        })
    }

    /// Decrypt one `EncryptedTokenV2`, failing closed on any check.
    pub fn decrypt_bytes(&self, chunk: &[u8]) -> Result<TokenPayload> {
        self.select_chunk(chunk)?.decrypt()
    }
}

/// A v2 chunk whose length, `kem_id`, and `server_key_id` matched a key in a
/// [`PushV2Keyring`], ready for HPKE decryption.
pub(crate) struct SelectedV2Chunk<'a> {
    hpke: &'a Hpke<HpkeRustCrypto>,
    private_key: &'a HpkePrivateKey,
    info: &'a [u8; HPKE_INFO_SIZE],
    enc: &'a [u8],
    ciphertext: &'a [u8],
}

impl SelectedV2Chunk<'_> {
    /// Decrypt this matched v2 chunk and parse the resulting token plaintext.
    ///
    /// Transponder caches the HPKE suite, `HpkePrivateKey`, and `info` across
    /// calls — everything `hpke-rs` exposes. Internally `x-wing 0.1.1` still
    /// re-expands the decapsulation key from the 32-byte seed inside
    /// `DecapsulationKey::decapsulate` while staying on MDK's shared
    /// `hpke-rs` provider.
    pub(crate) fn decrypt(self) -> Result<TokenPayload> {
        let plaintext = Zeroizing::new(
            self.hpke
                .open(
                    self.enc,
                    self.private_key,
                    self.info,
                    &[],
                    self.ciphertext,
                    None,
                    None,
                    None,
                )
                .map_err(|_| Error::Crypto("marmot-push-v2 token decryption failed".to_string()))?,
        );

        TokenPayload::from_decrypted(&plaintext)
    }
}

/// Seal side of `marmot-push-v2`, mirroring MDK's `encrypted_push_token_v2`.
///
/// Test-only: the server never encrypts tokens.
#[cfg(test)]
pub(crate) fn seal_token_v2(
    server_pubkey: &[u8; 32],
    server_kem_pk: &[u8; SERVER_KEM_PUBLIC_KEY_SIZE],
    plaintext: &[u8; TOKEN_PLAINTEXT_SIZE],
) -> Vec<u8> {
    let key_id = server_key_id(server_kem_pk);
    let info = hpke_info(server_pubkey, &key_id);
    let mut hpke = hpke_suite().expect("HPKE suite");
    let (enc, ciphertext) = hpke
        .seal(
            &hpke_rs::HpkePublicKey::new(server_kem_pk.to_vec()),
            &info,
            &[],
            plaintext,
            None,
            None,
            None,
        )
        .expect("HPKE seal");
    assert_eq!(enc.len(), ENC_SIZE);
    assert_eq!(ciphertext.len(), CIPHERTEXT_SIZE);

    let mut out = Vec::with_capacity(ENCRYPTED_TOKEN_V2_SIZE);
    out.extend_from_slice(&KEM_ID_XWING.to_be_bytes());
    out.extend_from_slice(&key_id);
    out.extend_from_slice(&enc);
    out.extend_from_slice(&ciphertext);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::token::{PLATFORM_APNS, PLATFORM_FCM, Platform};

    /// Spec derivation vector: the Recovery Key v2 `MLKEM768-X25519` public key
    /// from `features/account-sync.md#recovery-key-v2-current-profile`.
    pub(crate) const SPEC_KEM_PK_HEX: &str = concat!(
        "7788969e13549e3a4d03bcc0a3010600f6b36b7041023506dc359c95640cae33",
        "0cc3d9b94b374402fc87cc71259800c6ce3244f1d104d22cc187042755998c74",
        "a0bc66895fc6483e64934834618bb09354b85c54a9603fb49a9e8be67c30565c",
        "96983cbee870c08c27a6890d2d3a9243b59f7339a4e6c03045828045e730bd52",
        "a72558112bd8258ea772f0917f62b753c634bb5c4245cf26259cb44ef42abc66",
        "b28f52ecce249a5a95907f3696b86b38b663044492d75575a41947c5348db832",
        "86c687cf55289e8c59bc503e319b0a7ce1be7eb4bde1224a54907db090c918e9",
        "0bbcca81ed660d9a760588605bee2b631a27c5a1c8b8baf17088864d6bf4b02b",
        "3c03f99999426cb2d7a57c49c0132d16a89c0b49c9e33ec50a1d65db5a5c5c90",
        "86031be245b5e44a06dbdabb0f651a91ba57605a73ef8c4414d0048693b6cc07",
        "8e935c6e5975abf71a34c5841706cb23835821950a2d2560628e043b4c01adb5",
        "53abe6a7382428bc40a5af159a12829811df0243450980b5894e142451566c99",
        "f22b6b5b21423214597f3a8666ca367a21632a822b4bc34ad3d1acbd994d105a",
        "0b9d8ace2633cab8036f07f52062e00563e65e3d4c8daf38178947a3ddf4bc7f",
        "b8c3578c915036c4993532da49ce08c323b93184e4c8a0b6949b3d27a6274557",
        "8d87a565e6909a624c678ab413d378975b21e29411bbb7c0fe6aba7ef74a7116",
        "41012044e301851c4a5a7ecc15d1a08730a439461792708403d8b6b563f14fcc",
        "9cb937b642335029617b3236708aba3224c5496fb8dc9a214a90c267c96926c7",
        "0d6c834cd5825f078d212c16584bc16754bad6e81aae80abe5540807e1618734",
        "6e649acf349126ff4a9ae1843a973280bc1ca442a4285709bc1ae95171c50e96",
        "40388a6828963b64b1a5664d006721cc16e1d0302aa99c43e469f2158fcb90b0",
        "8d6536f9f79c84e07502d93f1d237af605a85f65c15fb464c1596561c451b438",
        "4493c156db763b372732af8042e828a735f0ae0bab53608469de9ccf95c68b22",
        "2802ed0b9e84a96816516bd05b456d7296aae630d1582ae29b1153415d9c301c",
        "f7e49c880bac97db273bca108c850e6007b31c47c029499285f80cdcc57c8deb",
        "15484411fd57a013a4742bc6446458c293a515c7034833c6b23ff0be08a72c0e",
        "e7ba71603131f0a6df6b95caf7692037bb1e62b7cbe1a902cb9860b6b4d7c406",
        "ee2a9112d4423d9aa685f411c3a9a2957a1dc1ec35344cb124c703974563f82c",
        "b2cd32a9c064aae41ba413a3c841903d0d7206d84b8dc6804084f59f96631dc7",
        "2a84d0940b105c0657c5b499e1913898941bb553c3f1b54b162c98eb5d56051b",
        "20e5810b03268dc1bb1014cf5542af4bcb394a78a9ab9969c62cc0373836e5c7",
        "84e0746782423d8268ad2ae4b51ebc982fb2959b285acd6c1af71a745ac268ac",
        "01cf502c7f837329023c233ea640b393c9dce47a50bba39c320384db3ac84b36",
        "d9e3ac968c6435bbb3f3b61a364044f8ca67d0c20dc6810881f3bed61542309a",
        "114cf26e8eec3a69e59c1eb4bfaecabfdc5780a730a8a6c63d9739480a944c3e",
        "42bb73e713a25282c4f4447b41c4dac3b139faba978395b9347c8ec01ebb51b2",
        "08c445d52d8a8ce0ebaf6a826afb19e0995c1ff46fcfdff93434ad9bcd6eb435",
        "5757ecb5c26d56d2bf1df7efdda55999541708b6b1677a9cb0028566e7ba376d",
    );

    /// The Recovery Key v2 vector's 32-byte private seed (`sk`) for the key above.
    const SPEC_KEM_SK_HEX: &str =
        "e9d414a7f8af00840fc0497146b3db82e97742c618690631d3a17c2fe003a7a0";

    const SPEC_SERVER_PUBKEY_HEX: &str =
        "2f8bde4d1a07209355b4a7250a5c5128e88b84bddc619ab7cba8d569b240efe4";

    fn spec_server_pubkey() -> [u8; 32] {
        hex::decode(SPEC_SERVER_PUBKEY_HEX)
            .unwrap()
            .try_into()
            .unwrap()
    }

    fn plaintext(platform: u8, token: &[u8]) -> [u8; TOKEN_PLAINTEXT_SIZE] {
        let mut plaintext = [0u8; TOKEN_PLAINTEXT_SIZE];
        plaintext[0] = platform;
        plaintext[1..3].copy_from_slice(&(token.len() as u16).to_be_bytes());
        plaintext[3..3 + token.len()].copy_from_slice(token);
        rand::rng().fill_bytes(&mut plaintext[3 + token.len()..]);
        plaintext
    }

    fn keyring(server_pubkey: [u8; 32], count: usize) -> PushV2Keyring {
        let keys = (0..count).map(|_| ServerKemKeypair::generate()).collect();
        PushV2Keyring::new(server_pubkey, keys).unwrap()
    }

    #[test]
    fn spec_derivation_vector() {
        let pk: [u8; SERVER_KEM_PUBLIC_KEY_SIZE] =
            hex::decode(SPEC_KEM_PK_HEX).unwrap().try_into().unwrap();
        assert_eq!(
            hex::encode(Sha256::digest(pk)),
            "ee20511931146eba686eda55417051ab6b4fc46ba9cdb64e76d85059065fcb67"
        );

        let key_id = server_key_id(&pk);
        assert_eq!(hex::encode(key_id), "619b2acaaac3e4d4");
        assert_eq!(
            hex::encode(hpke_info(&spec_server_pubkey(), &key_id)),
            "6d61726d6f742d707573682d746f6b656e2d7632647a2f8bde4d1a07209355b4a7250a5c5128e88b84bddc619ab7cba8d569b240efe4619b2acaaac3e4d4"
        );
    }

    /// The stored private key is the X-Wing seed: rebuilding the keypair from
    /// the spec vector's `sk` must reproduce its published `pk`.
    #[test]
    fn keypair_from_seed_matches_spec_vector() {
        let keypair = ServerKemKeypair::from_seed_hex(SPEC_KEM_SK_HEX).unwrap();
        assert_eq!(hex::encode(keypair.public_key()), SPEC_KEM_PK_HEX);
        assert_eq!(hex::encode(keypair.key_id()), "619b2acaaac3e4d4");
        assert_eq!(keypair.seed_hex().as_str(), SPEC_KEM_SK_HEX);
    }

    #[test]
    fn round_trip_both_platforms_and_token_length_bounds() {
        let server_pubkey = spec_server_pubkey();
        let keyring = keyring(server_pubkey, 1);
        let pk = keyring.active().public_key();

        for (platform, byte, token) in [
            (Platform::Apns, PLATFORM_APNS, vec![0xaa; 1]),
            (Platform::Apns, PLATFORM_APNS, vec![0xbb; 32]),
            (
                Platform::Fcm,
                PLATFORM_FCM,
                vec![b'f'; TOKEN_PLAINTEXT_SIZE - 3],
            ),
        ] {
            let blob = seal_token_v2(&server_pubkey, pk, &plaintext(byte, &token));
            assert_eq!(blob.len(), ENCRYPTED_TOKEN_V2_SIZE);
            let payload = keyring.decrypt_bytes(&blob).unwrap();
            assert_eq!(payload.platform, platform);
            assert_eq!(*payload.device_token, token);
        }
    }

    #[test]
    fn fails_closed_on_every_spec_check() {
        let server_pubkey = spec_server_pubkey();
        let keyring = keyring(server_pubkey, 1);
        let pk = keyring.active().public_key();
        let valid = seal_token_v2(&server_pubkey, pk, &plaintext(PLATFORM_APNS, &[0xcc; 32]));
        assert!(keyring.decrypt_bytes(&valid).is_ok());

        // Wrong length either way.
        assert!(keyring.decrypt_bytes(&valid[..valid.len() - 1]).is_err());
        let mut extended = valid.clone();
        extended.push(0);
        assert!(keyring.decrypt_bytes(&extended).is_err());

        // kem_id != 0x647a.
        let mut wrong_kem = valid.clone();
        wrong_kem[1] ^= 0x01;
        assert!(keyring.select(&wrong_kem).is_err());

        // Unknown server_key_id.
        let mut unknown_id = valid.clone();
        unknown_id[2] ^= 0x01;
        assert!(keyring.select(&unknown_id).is_err());

        // Tampered enc (decapsulates to a different secret) and tampered tag.
        let mut tampered_enc = valid.clone();
        tampered_enc[HEADER_SIZE + 5] ^= 0x01;
        assert!(keyring.decrypt_bytes(&tampered_enc).is_err());
        let mut tampered_tag = valid.clone();
        *tampered_tag.last_mut().unwrap() ^= 0x01;
        assert!(keyring.decrypt_bytes(&tampered_tag).is_err());

        // Sealed for a different server Nostr account: info mismatch.
        let other_server = [0x42; 32];
        let foreign = seal_token_v2(&other_server, pk, &plaintext(PLATFORM_APNS, &[0xcc; 32]));
        assert!(keyring.decrypt_bytes(&foreign).is_err());

        // Authenticated but invalid TokenPlaintext.
        for (platform, len) in [(0x03u8, 10u16), (PLATFORM_APNS, 0), (PLATFORM_APNS, 1022)] {
            let mut bad = [0u8; TOKEN_PLAINTEXT_SIZE];
            bad[0] = platform;
            bad[1..3].copy_from_slice(&len.to_be_bytes());
            let blob = seal_token_v2(&server_pubkey, pk, &bad);
            assert!(keyring.decrypt_bytes(&blob).is_err());
        }

        // Random padding.
        let mut padding = vec![0u8; ENCRYPTED_TOKEN_V2_SIZE];
        rand::rng().fill_bytes(&mut padding);
        assert!(keyring.decrypt_bytes(&padding).is_err());
    }

    #[test]
    fn grace_retained_keys_still_decrypt() {
        let server_pubkey = spec_server_pubkey();
        let old = ServerKemKeypair::generate();
        let old_pk = *old.public_key();
        let old_seed = Zeroizing::new(*old.seed);
        let new = ServerKemKeypair::generate();
        let new_pk = *new.public_key();

        // Before rotation the old key is active.
        let before = PushV2Keyring::new(server_pubkey, vec![old]).unwrap();
        let cached = seal_token_v2(&server_pubkey, &old_pk, &plaintext(PLATFORM_FCM, b"cached"));
        assert_eq!(
            *before.decrypt_bytes(&cached).unwrap().device_token,
            b"cached"
        );

        // After rotation the new key is active and the old one is retained.
        let after = PushV2Keyring::new(
            server_pubkey,
            vec![new, ServerKemKeypair::from_seed(old_seed)],
        )
        .unwrap();
        assert_eq!(after.active().public_key(), &new_pk);
        assert_eq!(after.retained().len(), 1);
        assert_eq!(
            *after.decrypt_bytes(&cached).unwrap().device_token,
            b"cached"
        );
        let fresh = seal_token_v2(&server_pubkey, &new_pk, &plaintext(PLATFORM_FCM, b"fresh"));
        assert_eq!(*after.decrypt_bytes(&fresh).unwrap().device_token, b"fresh");

        // Once the grace window ends and the old key is dropped, it fails closed.
        let expired = PushV2Keyring::new(
            server_pubkey,
            vec![ServerKemKeypair::from_seed_hex(&after.active().seed_hex()).unwrap()],
        )
        .unwrap();
        assert!(expired.select(&cached).is_err());
    }

    #[test]
    fn parse_keyring_text() {
        let a = ServerKemKeypair::generate();
        let b = ServerKemKeypair::generate();
        let text = format!(
            "# active\n{}\n\n  # retired 2026-12-01\n{}  # trailing comment\n",
            a.seed_hex().as_str(),
            b.seed_hex().as_str()
        );
        let keyring = PushV2Keyring::parse([1; 32], &text).unwrap();
        assert_eq!(keyring.active().key_id(), a.key_id());
        assert_eq!(keyring.retained()[0].key_id(), b.key_id());

        let inline = format!("{},{}", a.seed_hex().as_str(), b.seed_hex().as_str());
        let keyring = PushV2Keyring::parse([1; 32], &inline).unwrap();
        assert_eq!(keyring.retained().len(), 1);

        assert!(PushV2Keyring::parse([1; 32], "# nothing\n").is_err());
        assert!(PushV2Keyring::parse([1; 32], "abcd").is_err());
        let duplicated = format!("{0}\n{0}", a.seed_hex().as_str());
        assert!(PushV2Keyring::parse([1; 32], &duplicated).is_err());
    }

    #[test]
    fn parse_errors_and_debug_never_echo_seeds() {
        let a = ServerKemKeypair::generate();
        let seed = a.seed_hex();
        let mut corrupted = seed.to_string();
        corrupted.push('0');
        let error = PushV2Keyring::parse([1; 32], &corrupted).unwrap_err();
        assert!(!error.to_string().contains(seed.as_str()));

        let keyring = PushV2Keyring::new([1; 32], vec![a]).unwrap();
        let debug = format!("{keyring:?}");
        assert!(!debug.contains(seed.as_str()));
        assert!(debug.contains(&hex::encode(keyring.active().key_id())));
    }
}
