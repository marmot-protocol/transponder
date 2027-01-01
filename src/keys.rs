//! The server's own keys: reading them from the configuration or a file, and the
//! commands that create and show them.

use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::path::Path;

use anyhow::{Context, Result};
use nostr_sdk::prelude::*;
use zeroize::Zeroizing;

use crate::config::{AppConfig, ServerConfig};
use crate::crypto::{PushV2Keyring, ServerKemKeypair};

/// The server's Nostr keys. Clients address triggers to them, and
/// `marmot-push-v1` tokens are encrypted for them.
pub(crate) fn load_server_keys(config: &mut ServerConfig) -> Result<Keys> {
    let secret = take_secret(
        &mut config.private_key,
        &config.private_key_file,
        "server.private_key",
    )?
    .context("Server private key is required")?;
    let secret_key = SecretKey::parse(secret.trim()).context("Invalid server private key")?;
    Ok(Keys::new(secret_key))
}

/// The keys for `marmot-push-v2` tokens, bound to the server's Nostr account.
/// Without a key, v2 is off.
pub(crate) fn load_push_v2_keyring(
    config: &mut ServerConfig,
    keys: &Keys,
) -> Result<Option<PushV2Keyring>> {
    take_secret(
        &mut config.push_v2_kem_keys,
        &config.push_v2_kem_keys_file,
        "server.push_v2_kem_keys",
    )?
    .map(|secret| PushV2Keyring::parse(keys.public_key().to_bytes(), &secret))
    .transpose()
    .context("Invalid marmot-push-v2 KEM key configuration")
}

/// Upper bound on a secret file (a 64-character hex key or a file holding
/// rotated v2 KEM seeds fits comfortably within 64 KiB).
const MAX_SECRET_FILE_BYTES: usize = 64 * 1024;

/// Takes a secret out of the configuration: the value itself or, if it is blank,
/// what is in the file. `None` if neither is set.
fn take_secret(
    value: &mut Zeroizing<String>,
    file: &str,
    setting: &str,
) -> Result<Option<Zeroizing<String>>> {
    if !value.trim().is_empty() {
        return Ok(Some(std::mem::take(value)));
    }
    let path = file.trim();
    if path.is_empty() {
        return Ok(None);
    }

    // Not the path: someone may have put the secret itself there.
    let failed = || format!("Failed to read the file in {setting}_file");
    let mut file = File::open(path).with_context(failed)?;
    let metadata = file.metadata().with_context(failed)?;
    // Whoever can read the file can decrypt device tokens, so a file that is open
    // to others must not go unnoticed. The commands below create it with 0600.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = metadata.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            anyhow::bail!(
                "Refusing to load the file in {setting}_file: permissions {mode:03o} allow group/other access; restrict with `chmod 600 {path}`"
            );
        }
    }

    let file_len = metadata.len();
    if file_len > MAX_SECRET_FILE_BYTES as u64 {
        anyhow::bail!(
            "Refusing to load the file in {setting}_file: size exceeds {MAX_SECRET_FILE_BYTES} bytes"
        );
    }

    // Preallocate one fixed buffer sized for the file plus an EOF probe byte
    // (or the full cap when metadata reports 0 bytes, such as a non-regular
    // file). Reading directly into this slice avoids growing `String`
    // reallocations that would leave earlier secret copies unzeroized in freed
    // heap memory, and avoids std's unzeroized stack probe buffer.
    let buf_len = if file_len == 0 {
        MAX_SECRET_FILE_BYTES
    } else {
        file_len as usize
    } + 1;
    let mut buf = Zeroizing::new(vec![0u8; buf_len]);
    let mut total = 0;
    while total < buf.len() {
        match file.read(&mut buf[total..]) {
            Ok(0) => break,
            Ok(n) => total += n,
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err).with_context(failed),
        }
    }
    if total == buf.len() {
        anyhow::bail!(
            "Refusing to load the file in {setting}_file: size exceeds {MAX_SECRET_FILE_BYTES} bytes or grew while reading"
        );
    }

    buf.truncate(total);
    let secret = match String::from_utf8(std::mem::take(&mut *buf)) {
        Ok(secret) => Zeroizing::new(secret),
        Err(err) => {
            let utf8_err = err.utf8_error();
            drop(Zeroizing::new(err.into_bytes()));
            return Err(anyhow::Error::new(utf8_err).context(failed()));
        }
    };
    if secret.trim().is_empty() {
        anyhow::bail!("The file in {setting}_file is empty");
    }
    Ok(Some(secret))
}

/// Generate a new Nostr key pair.
pub fn generate_keys(output: Option<&Path>, show_private_key: bool) -> Result<()> {
    let keys = Keys::generate();
    let secret_hex = Zeroizing::new(keys.secret_key().to_secret_hex());

    if let Some(path) = output {
        write_private_key_file(path, secret_hex.as_str())?;
    }

    println!("Generated new Nostr key pair:\n");
    println!("Public key (hex):  {}", keys.public_key().to_hex());
    println!("Public key (npub): {}", keys.public_key().to_bech32()?);
    println!();

    if show_private_key {
        eprintln!(
            "WARNING: The private key below enables decryption of ALL notification tokens. Do not share, log, or commit it."
        );
        println!("Private key (hex): {}", secret_hex.as_str());
        println!();
    }

    if let Some(path) = output {
        println!("Secret written to: {}", path.display());
        println!("Configure the server with:");
        println!("  [server]");
        println!("  private_key_file = \"{}\"", path.display());
    } else if !show_private_key {
        println!("Secret material was not printed.");
        println!("Store a fresh secret directly in a restricted file:");
        println!("  transponder generate-keys --output /path/to/transponder-server.key");
        println!("Use --show-private-key only in a secure, non-logged terminal.");
    }

    println!();
    println!("Share the public key (hex or npub) with clients so they can");
    println!("encrypt notification tokens for your server.");

    Ok(())
}

/// Generate a new `marmot-push-v2` server KEM keypair (`MLKEM768-X25519`).
pub fn generate_push_v2_key(output: Option<&Path>, show_private_key: bool) -> Result<()> {
    let keypair = ServerKemKeypair::generate();
    let seed_hex = keypair.seed_hex();

    if let Some(path) = output {
        write_private_key_file(path, seed_hex.as_str())?;
    }

    println!("Generated new marmot-push-v2 server KEM keypair (MLKEM768-X25519, kem_id 0x647a):\n");
    println!("server_key_id:  {}", hex::encode(keypair.key_id()));
    println!("server_kem_pk:  {}", hex::encode(keypair.public_key()));
    println!();

    if show_private_key {
        eprintln!(
            "WARNING: The private key below decrypts every marmot-push-v2 token sealed to it. Do not share, log, or commit it."
        );
        println!("Private key (hex seed): {}", seed_hex.as_str());
        println!();
    }

    if let Some(path) = output {
        println!("Secret written to: {}", path.display());
        println!("Configure the server with:");
        println!("  [server]");
        println!("  push_v2_kem_keys_file = \"{}\"", path.display());
        println!();
        println!("To rotate, put the new seed on the first line of the existing key file and keep");
        println!("the old seed on a later line until clients have refreshed their token records.");
    } else if !show_private_key {
        println!("Secret material was not printed.");
        println!("Store a fresh secret directly in a restricted file:");
        println!("  transponder generate-push-v2-key --output /path/to/transponder-push-v2.keys");
        println!("Use --show-private-key only in a secure, non-logged terminal.");
    }

    println!();
    println!("Run `transponder push-v2-public-key` against the server config to print the");
    println!("values clients need (server_kem_pk, server_key_id, and the server Nostr pubkey).");

    Ok(())
}

fn create_private_key_file(path: &Path) -> Result<File> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);

    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }

    options
        .open(path)
        .with_context(|| format!("Failed to create private key file {}", path.display()))
}

fn write_private_key_file(path: &Path, secret_hex: &str) -> Result<()> {
    let mut file = create_private_key_file(path)?;
    file.write_all(secret_hex.as_bytes())
        .with_context(|| format!("Failed to write private key file {}", path.display()))?;
    file.write_all(b"\n")
        .with_context(|| format!("Failed to write private key file {}", path.display()))?;
    file.sync_all()
        .with_context(|| format!("Failed to sync private key file {}", path.display()))
}

/// The public `marmot-push-v2` values a client must be configured with.
#[derive(serde::Serialize)]
struct PushV2PublicInfo {
    /// The server's Nostr account public key (hex).
    server_pubkey_hex: String,
    /// The server's Nostr account public key (npub).
    server_npub: String,
    /// HPKE KEM identifier (`0x647a`, `MLKEM768-X25519`).
    kem_id: String,
    /// The active 1,216-byte `server_kem_pk` (hex).
    server_kem_pk_hex: String,
    /// The active keypair's `server_key_id` (hex).
    server_key_id_hex: String,
    /// `server_key_id`s of grace-retained keypairs that still decrypt (hex).
    retained_server_key_ids_hex: Vec<String>,
}

/// Compute the client-facing `marmot-push-v2` values from a loaded config.
fn push_v2_public_info(config: &mut AppConfig) -> Result<PushV2PublicInfo> {
    let keys = load_server_keys(&mut config.server)?;
    let keyring = load_push_v2_keyring(&mut config.server, &keys)?.context(
        "marmot-push-v2 is not configured: set server.push_v2_kem_keys_file (see `transponder generate-push-v2-key`)",
    )?;

    Ok(PushV2PublicInfo {
        server_pubkey_hex: keys.public_key().to_hex(),
        server_npub: keys.public_key().to_bech32()?,
        kem_id: format!("0x{:04x}", crate::crypto::token_v2::KEM_ID_XWING),
        server_kem_pk_hex: hex::encode(keyring.active().public_key()),
        server_key_id_hex: hex::encode(keyring.active().key_id()),
        retained_server_key_ids_hex: keyring
            .retained()
            .iter()
            .map(|key| hex::encode(key.key_id()))
            .collect(),
    })
}

/// Print the client-facing `marmot-push-v2` values for a server config.
pub fn show_push_v2_public_key(config: &mut AppConfig, json: bool) -> Result<()> {
    let info = push_v2_public_info(config)?;
    if json {
        println!("{}", serde_json::to_string_pretty(&info)?);
        return Ok(());
    }

    println!("marmot-push-v2 public configuration for clients:\n");
    println!("Server Nostr pubkey (hex):  {}", info.server_pubkey_hex);
    println!("Server Nostr pubkey (npub): {}", info.server_npub);
    println!(
        "kem_id:                     {} (MLKEM768-X25519)",
        info.kem_id
    );
    println!("server_key_id (active):     {}", info.server_key_id_hex);
    if info.retained_server_key_ids_hex.is_empty() {
        println!("server_key_id (retained):   none");
    } else {
        println!(
            "server_key_id (retained):   {}",
            info.retained_server_key_ids_hex.join(", ")
        );
    }
    println!();
    println!("server_kem_pk (active, 1216 bytes, hex):");
    println!("{}", info.server_kem_pk_hex);
    println!();
    println!("Clients pin this key for the server pubkey above, for example with MDK's");
    println!("set_push_server_kem_public_key(server_pubkey_hex, server_kem_pk).");

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{default_server_config, file_with};

    #[test]
    fn a_key_in_the_configuration_is_taken_out_of_it() {
        let keys = Keys::generate();
        let mut config = default_server_config();
        config.private_key = Zeroizing::new(format!(" {}\n", keys.secret_key().to_secret_hex()));
        config.private_key_file = "/not/looked/at".to_string();

        assert_eq!(load_server_keys(&mut config).unwrap(), keys);
        assert_eq!(config.private_key.as_str(), "");
    }

    #[test]
    fn a_blank_key_in_the_configuration_leaves_it_to_the_file() {
        let keys = Keys::generate();
        let file = file_with(&format!("  {}\n", keys.secret_key().to_bech32().unwrap()));
        let mut config = default_server_config();
        config.private_key = Zeroizing::new(" \n".to_string());
        config.private_key_file = format!(" {} ", file.path().display());

        assert_eq!(load_server_keys(&mut config).unwrap(), keys);
    }

    #[test]
    fn only_the_nostr_key_is_required() {
        let mut config = default_server_config();

        let error = load_server_keys(&mut config).unwrap_err();
        assert_eq!(error.to_string(), "Server private key is required");
        let keyring = load_push_v2_keyring(&mut config, &Keys::generate()).unwrap();
        assert!(keyring.is_none());
    }

    #[test]
    fn a_kem_key_that_cannot_be_used_does_not_turn_v2_off() {
        let empty_file = file_with(" \n");
        let empty_file = empty_file.path().to_str().unwrap();

        for (key, file, expected) in [
            ("no key", "", "Invalid marmot-push-v2 KEM key configuration"),
            (
                "",
                empty_file,
                "The file in server.push_v2_kem_keys_file is empty",
            ),
        ] {
            let mut config = default_server_config();
            config.push_v2_kem_keys = Zeroizing::new(key.to_string());
            config.push_v2_kem_keys_file = file.to_string();

            let error = load_push_v2_keyring(&mut config, &Keys::generate()).unwrap_err();
            assert_eq!(error.to_string(), expected);
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_key_file_that_others_can_open_is_refused() {
        use std::fs::{Permissions, set_permissions};
        use std::os::unix::fs::PermissionsExt;

        let file = file_with(&Keys::generate().secret_key().to_secret_hex());
        let mut config = default_server_config();
        config.private_key_file = file.path().display().to_string();
        let mut load_with = |mode| {
            set_permissions(file.path(), Permissions::from_mode(mode)).unwrap();
            load_server_keys(&mut config)
        };

        for mode in [0o600, 0o400] {
            assert!(load_with(mode).is_ok(), "{mode:o}");
        }
        for mode in [0o640, 0o620, 0o604, 0o602] {
            let error = load_with(mode).unwrap_err().to_string();
            assert!(error.contains("group/other access"), "{mode:o}: {error}");
        }
    }

    #[test]
    fn oversized_secret_file_is_rejected_and_valid_file_fits_preallocated_buffer() {
        let secret_text = format!("{}\n", Keys::generate().secret_key().to_secret_hex());
        let valid_file = file_with(&secret_text);
        let mut empty = Zeroizing::new(String::new());
        let loaded = take_secret(
            &mut empty,
            valid_file.path().to_str().unwrap(),
            "server.private_key",
        )
        .unwrap()
        .unwrap();
        assert_eq!(loaded.as_str(), secret_text);
        assert_eq!(loaded.capacity(), secret_text.len() + 1);

        let oversized_file = file_with(&"a".repeat(MAX_SECRET_FILE_BYTES + 1));
        let mut empty = Zeroizing::new(String::new());
        let error = take_secret(
            &mut empty,
            oversized_file.path().to_str().unwrap(),
            "server.private_key",
        )
        .unwrap_err()
        .to_string();
        assert!(error.contains("exceeds"), "{error}");

        let zero_byte_file = file_with("");
        let mut empty = Zeroizing::new(String::new());
        let error = take_secret(
            &mut empty,
            zero_byte_file.path().to_str().unwrap(),
            "server.private_key",
        )
        .unwrap_err()
        .to_string();
        assert_eq!(error, "The file in server.private_key_file is empty");

        let mut invalid_utf8 = tempfile::NamedTempFile::new().unwrap();
        #[cfg(unix)]
        {
            use std::fs::{Permissions, set_permissions};
            use std::os::unix::fs::PermissionsExt;
            set_permissions(invalid_utf8.path(), Permissions::from_mode(0o600)).unwrap();
        }
        invalid_utf8.write_all(&[0xff, 0xfe]).unwrap();
        let mut empty = Zeroizing::new(String::new());
        let error = take_secret(
            &mut empty,
            invalid_utf8.path().to_str().unwrap(),
            "server.private_key",
        )
        .unwrap_err()
        .to_string();
        assert_eq!(error, "Failed to read the file in server.private_key_file");
    }
}
