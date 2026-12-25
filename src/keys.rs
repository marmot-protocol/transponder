//! The server's own keys: reading them from the configuration or a file, and the
//! commands that create and show them.

use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::path::Path;

use anyhow::{Context, Result};
use nostr_sdk::prelude::*;
use zeroize::Zeroizing;

use crate::config::AppConfig;
use crate::crypto::{PushV2Keyring, ServerKemKeypair};

const SERVER_PRIVATE_KEY_LABEL: &str = "server private key";
const PUSH_V2_KEM_KEYS_LABEL: &str = "marmot-push-v2 KEM key";

pub(crate) fn parse_server_secret_key(server_private_key: &str) -> Result<SecretKey> {
    SecretKey::parse(server_private_key).context("Invalid server private key")
}

/// Resolve the server private key from config or a mounted secret file.
pub fn resolve_server_private_key(
    config: &mut crate::config::ServerConfig,
) -> Result<Zeroizing<String>> {
    let private_key = config.private_key.trim();
    if !private_key.is_empty() {
        let private_key = Zeroizing::new(std::mem::take(&mut *config.private_key));

        return if private_key.trim().len() == private_key.len() {
            Ok(private_key)
        } else {
            Ok(Zeroizing::new(private_key.trim().to_string()))
        };
    }

    let private_key_file = config.private_key_file.trim();
    if private_key_file.is_empty() {
        return Ok(Zeroizing::new(String::new()));
    }

    let key_path = Path::new(private_key_file);
    let key = read_secret_file(key_path, SERVER_PRIVATE_KEY_LABEL)?;

    if key.trim().len() == key.len() {
        Ok(key)
    } else {
        Ok(Zeroizing::new(key.trim().to_string()))
    }
}

/// Resolve the `marmot-push-v2` KEM key text from config or a mounted secret
/// file. Returns an empty string when neither is set (v2 disabled); a
/// configured file that is empty is an error.
///
/// Mirrors [`resolve_server_private_key`]: a non-blank inline value wins over
/// the file, and the file must not be group/other readable.
pub fn resolve_push_v2_kem_keys(
    config: &mut crate::config::ServerConfig,
) -> Result<Zeroizing<String>> {
    if !config.push_v2_kem_keys.trim().is_empty() {
        return Ok(Zeroizing::new(std::mem::take(
            &mut *config.push_v2_kem_keys,
        )));
    }

    let keys_file = config.push_v2_kem_keys_file.trim();
    if keys_file.is_empty() {
        return Ok(Zeroizing::new(String::new()));
    }

    let path = Path::new(keys_file);
    let text = read_secret_file(path, PUSH_V2_KEM_KEYS_LABEL)?;
    // A configured file must hold a key: an empty one would silently disable
    // v2 instead of reporting the misconfiguration.
    if text.trim().is_empty() {
        anyhow::bail!("{PUSH_V2_KEM_KEYS_LABEL} file {} is empty", path.display());
    }
    Ok(text)
}

/// Build the `marmot-push-v2` keyring bound to the server's Nostr account, or
/// `None` when no KEM key is configured.
pub fn load_push_v2_keyring(
    config: &mut crate::config::ServerConfig,
    keys: &Keys,
) -> Result<Option<PushV2Keyring>> {
    let text = resolve_push_v2_kem_keys(config)?;
    if text.trim().is_empty() {
        return Ok(None);
    }

    let keyring = PushV2Keyring::parse(keys.public_key().to_bytes(), text.as_str())
        .context("Invalid marmot-push-v2 KEM key configuration")?;
    Ok(Some(keyring))
}

fn read_secret_file(path: &Path, label: &str) -> Result<Zeroizing<String>> {
    let mut file = File::open(path)
        .with_context(|| format!("Failed to read {label} file {}", path.display()))?;

    #[cfg(unix)]
    verify_secret_file_permissions(&file, path, label)?;

    let mut key = Zeroizing::new(String::new());
    file.read_to_string(&mut key)
        .with_context(|| format!("Failed to read {label} file {}", path.display()))?;
    Ok(key)
}

/// Refuse to load a private key file whose permissions grant group/other access.
///
/// Mirrors the `0600` mode enforced by the `generate-keys` write path (and the
/// ssh/gpg convention): the server private key decrypts every notification
/// token, so a group/world-readable key file is a standing compromise. Failing
/// startup makes the exposure visible instead of silently loading the key.
#[cfg(unix)]
pub fn verify_private_key_file_permissions(file: &File, path: &Path) -> Result<()> {
    verify_secret_file_permissions(file, path, SERVER_PRIVATE_KEY_LABEL)
}

#[cfg(unix)]
fn verify_secret_file_permissions(file: &File, path: &Path, label: &str) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;

    let metadata = file
        .metadata()
        .with_context(|| format!("Failed to inspect {label} file {}", path.display()))?;

    let mode = metadata.permissions().mode() & 0o777;
    if mode & 0o077 != 0 {
        anyhow::bail!(
            "Refusing to load {label} file {path}: permissions {mode:03o} allow group/other access; restrict with `chmod 600 {path}`",
            path = path.display(),
            mode = mode
        );
    }

    Ok(())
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
    let keypair = ServerKemKeypair::generate().context("Failed to generate KEM keypair")?;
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
#[derive(Debug, serde::Serialize, PartialEq, Eq)]
pub struct PushV2PublicInfo {
    /// The server's Nostr account public key (hex).
    pub server_pubkey_hex: String,
    /// The server's Nostr account public key (npub).
    pub server_npub: String,
    /// HPKE KEM identifier (`0x647a`, `MLKEM768-X25519`).
    pub kem_id: String,
    /// The active 1,216-byte `server_kem_pk` (hex).
    pub server_kem_pk_hex: String,
    /// The active keypair's `server_key_id` (hex).
    pub server_key_id_hex: String,
    /// `server_key_id`s of grace-retained keypairs that still decrypt (hex).
    pub retained_server_key_ids_hex: Vec<String>,
}

/// Compute the client-facing `marmot-push-v2` values from a loaded config.
pub fn push_v2_public_info(config: &mut AppConfig) -> Result<PushV2PublicInfo> {
    let server_private_key = resolve_server_private_key(&mut config.server)?;
    if server_private_key.is_empty() {
        anyhow::bail!("Server private key is required");
    }
    let keys = Keys::new(parse_server_secret_key(server_private_key.as_str())?);
    drop(server_private_key);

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
    use crate::test_support::{default_server_config, server_config_with};
    use tempfile::NamedTempFile;

    #[test]
    fn resolve_server_private_key_prefers_inline_value() {
        let mut config = server_config_with(default_server_config(), |config| {
            config.private_key = Zeroizing::new("abc123".to_string());
            config.private_key_file = "/tmp/ignored".to_string();
        });

        assert_eq!(
            resolve_server_private_key(&mut config).unwrap().as_str(),
            "abc123"
        );
        assert_eq!(config.private_key.as_str(), "");
    }

    #[test]
    fn resolve_server_private_key_reads_secret_file() {
        let mut file = NamedTempFile::new().unwrap();
        writeln!(file, "abc123").unwrap();

        let mut config = server_config_with(default_server_config(), |config| {
            config.private_key_file = file.path().display().to_string();
        });

        assert_eq!(
            resolve_server_private_key(&mut config).unwrap().as_str(),
            "abc123"
        );
    }

    #[test]
    fn resolve_server_private_key_treats_whitespace_inline_value_as_empty() {
        let mut file = NamedTempFile::new().unwrap();
        writeln!(file, "abc123").unwrap();

        let mut config = server_config_with(default_server_config(), |config| {
            config.private_key = Zeroizing::new("   \n\t  ".to_string());
            config.private_key_file = format!("  {}  ", file.path().display());
        });

        assert_eq!(
            resolve_server_private_key(&mut config).unwrap().as_str(),
            "abc123"
        );
    }

    #[test]
    fn resolve_server_private_key_returns_empty_when_unset() {
        let mut config = default_server_config();

        assert_eq!(
            resolve_server_private_key(&mut config).unwrap().as_str(),
            ""
        );
    }

    #[test]
    fn resolve_server_private_key_reports_missing_secret_file() {
        let mut config = server_config_with(default_server_config(), |config| {
            config.private_key_file = "/tmp/definitely-missing-transponder-key".to_string();
        });

        let error = resolve_server_private_key(&mut config)
            .expect_err("missing secret file should return an error");
        assert!(
            error
                .to_string()
                .contains("Failed to read server private key file")
        );
    }

    #[test]
    fn parse_server_secret_key_accepts_nsec_format() {
        let secret_key = Keys::generate().secret_key().to_bech32().unwrap();

        let parsed_key = parse_server_secret_key(&secret_key).unwrap();

        assert_eq!(parsed_key.to_bech32().unwrap(), secret_key);
    }

    #[test]
    fn parse_server_secret_key_accepts_resolved_file_value() {
        let secret_key = Keys::generate().secret_key().to_bech32().unwrap();
        let mut file = NamedTempFile::new().unwrap();
        writeln!(file, "  {secret_key}  ").unwrap();

        let mut config = server_config_with(default_server_config(), |config| {
            config.private_key_file = file.path().display().to_string();
        });

        let resolved_key = resolve_server_private_key(&mut config).unwrap();
        let parsed_key = parse_server_secret_key(resolved_key.as_str()).unwrap();

        assert_eq!(parsed_key.to_bech32().unwrap(), secret_key);
    }

    #[cfg(unix)]
    fn write_key_file_with_mode(mode: u32) -> NamedTempFile {
        use std::os::unix::fs::PermissionsExt;
        let file = NamedTempFile::new().unwrap();
        std::fs::write(file.path(), "abc123\n").unwrap();
        let mut perms = std::fs::metadata(file.path()).unwrap().permissions();
        perms.set_mode(mode);
        std::fs::set_permissions(file.path(), perms).unwrap();
        file
    }

    #[cfg(unix)]
    #[test]
    fn verify_private_key_file_permissions_accepts_0600() {
        let file = write_key_file_with_mode(0o600);
        let handle = File::open(file.path()).unwrap();
        assert!(verify_private_key_file_permissions(&handle, file.path()).is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn verify_private_key_file_permissions_rejects_group_readable() {
        let file = write_key_file_with_mode(0o640);
        let handle = File::open(file.path()).unwrap();
        let error = verify_private_key_file_permissions(&handle, file.path())
            .expect_err("group-readable key file must be rejected");
        assert!(error.to_string().contains("group/other access"), "{error}");
    }

    #[cfg(unix)]
    #[test]
    fn verify_private_key_file_permissions_rejects_world_readable() {
        let file = write_key_file_with_mode(0o644);
        let handle = File::open(file.path()).unwrap();
        let error = verify_private_key_file_permissions(&handle, file.path())
            .expect_err("world-readable key file must be rejected");
        assert!(error.to_string().contains("group/other access"), "{error}");
    }

    #[cfg(unix)]
    #[test]
    fn resolve_server_private_key_rejects_permissive_key_file() {
        // End-to-end: a permissive key file must fail the whole resolve path,
        // not just the standalone permission check.
        let file = write_key_file_with_mode(0o644);
        let mut config = server_config_with(default_server_config(), |config| {
            config.private_key_file = file.path().display().to_string();
        });

        let error = resolve_server_private_key(&mut config)
            .expect_err("a group/world-readable key file must refuse to load");
        assert!(error.to_string().contains("group/other access"), "{error}");
    }

    #[cfg(unix)]
    #[test]
    fn resolve_server_private_key_reads_0600_key_file() {
        let file = write_key_file_with_mode(0o600);
        let mut config = server_config_with(default_server_config(), |config| {
            config.private_key_file = file.path().display().to_string();
        });

        assert_eq!(
            resolve_server_private_key(&mut config).unwrap().as_str(),
            "abc123"
        );
    }

    #[cfg(unix)]
    #[test]
    fn load_push_v2_keyring_rejects_blank_configured_key_file() {
        // A configured key file that is empty must fail startup, not silently
        // disable v2; only an unset key source means "v2 off".
        let file = write_key_file_with_mode(0o600);
        std::fs::write(file.path(), " \n").unwrap();
        let mut config = server_config_with(default_server_config(), |config| {
            config.push_v2_kem_keys_file = file.path().display().to_string();
        });

        let error = load_push_v2_keyring(&mut config, &Keys::generate())
            .expect_err("a blank configured KEM key file must refuse to load");
        assert!(error.to_string().contains("is empty"), "{error}");

        let mut unset = default_server_config();
        assert!(
            load_push_v2_keyring(&mut unset, &Keys::generate())
                .unwrap()
                .is_none()
        );
    }
}
