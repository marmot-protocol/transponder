//! CLI coverage for the `marmot-push-v2` operator commands.

use std::{fs, path::Path, process::Command};

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

use common::transponder;
use nostr_sdk::prelude::{Keys, ToBech32};

mod common;

const NOSTR_SECRET_HEX: &str = "7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f";

/// The output of a command that succeeds. Nothing may be on stderr, least of all a key.
fn stdout_of(command: &mut Command) -> String {
    let output = command.output().unwrap();
    assert!(output.status.success(), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    String::from_utf8(output.stdout).unwrap()
}

fn generate_key_file(path: &Path) -> String {
    stdout_of(
        transponder()
            .args(["generate-push-v2-key", "--output"])
            .arg(path),
    )
}

fn line_value<'a>(stdout: &'a str, label: &str) -> &'a str {
    stdout
        .lines()
        .find_map(|line| line.strip_prefix(label))
        .map(str::trim)
        .unwrap_or_else(|| panic!("missing {label} in {stdout}"))
}

fn write_config(dir: &Path, keys_file: &Path) -> std::path::PathBuf {
    let config = dir.join("config.toml");
    fs::write(
        &config,
        format!(
            "[server]\nprivate_key = \"{NOSTR_SECRET_HEX}\"\npush_v2_kem_keys_file = \"{}\"\n\n[relays]\nclearnet = [\"wss://relay.example.com\"]\n",
            keys_file.display()
        ),
    )
    .unwrap();
    config
}

fn public_info(config: &Path) -> serde_json::Value {
    let args = ["push-v2-public-key", "--json", "--config"];
    serde_json::from_str(&stdout_of(transponder().args(args).arg(config))).unwrap()
}

/// The same as text.
fn public_info_text(config: &Path) -> String {
    let args = ["push-v2-public-key", "--config"];
    stdout_of(transponder().args(args).arg(config))
}

#[test]
fn generate_push_v2_key_writes_restricted_seed_and_prints_only_public_values() {
    let dir = tempfile::tempdir().unwrap();
    let key_path = dir.path().join("push-v2.keys");
    let stdout = generate_key_file(&key_path);

    let seed = fs::read_to_string(&key_path).unwrap();
    let seed = seed.trim();
    assert_eq!(seed.len(), 64);
    assert!(seed.chars().all(|ch| ch.is_ascii_hexdigit()));
    assert!(!stdout.contains(seed), "seed must not be printed");
    assert!(stdout.contains("push_v2_kem_keys_file ="));
    assert_eq!(line_value(&stdout, "server_key_id:").len(), 16);
    assert_eq!(line_value(&stdout, "server_kem_pk:").len(), 2 * 1216);

    #[cfg(unix)]
    {
        let mode = fs::metadata(&key_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }
}

#[test]
fn generate_push_v2_key_prints_the_seed_only_on_request() {
    let dir = tempfile::tempdir().unwrap();
    let key_path = dir.path().join("push-v2.keys");
    let printed = |args: &[&str]| {
        let output = transponder()
            .arg("generate-push-v2-key")
            .args(args)
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        [output.stdout, output.stderr].map(|text| String::from_utf8(text).unwrap())
    };

    // The public key and its ID have other lengths.
    let has_a_seed = |text: &String| text.split_whitespace().any(|word| word.len() == 64);
    let by_default = printed(&[]);
    assert!(!by_default.iter().any(has_a_seed), "{by_default:?}");

    let [stdout, stderr] = printed(&["--show-private-key", "--output", key_path.to_str().unwrap()]);
    let seed = fs::read_to_string(&key_path).unwrap();
    assert_eq!(line_value(&stdout, "Private key (hex seed):"), seed.trim());
    assert!(!stderr.contains(seed.trim()), "{stderr}");
}

#[test]
fn generate_push_v2_key_refuses_to_overwrite_existing_file() {
    let dir = tempfile::tempdir().unwrap();
    let key_path = dir.path().join("push-v2.keys");
    fs::write(&key_path, "already here\n").unwrap();

    let output = transponder()
        .args(["generate-push-v2-key", "--output"])
        .arg(&key_path)
        .output()
        .unwrap();

    assert!(!output.status.success());
    assert_eq!(fs::read_to_string(&key_path).unwrap(), "already here\n");
}

#[test]
fn push_v2_public_key_prints_active_key_and_server_pubkey() {
    let dir = tempfile::tempdir().unwrap();
    let key_path = dir.path().join("push-v2.keys");
    let generated = generate_key_file(&key_path);
    let config = write_config(dir.path(), &key_path);

    let info = public_info(&config);
    let server = Keys::parse(NOSTR_SECRET_HEX).unwrap().public_key();
    let server_kem_pk = line_value(&generated, "server_kem_pk:");
    // And nothing else, such as a private key.
    let expected = serde_json::json!({
        "server_pubkey_hex": server.to_hex(),
        "server_npub": server.to_bech32().unwrap(),
        "kem_id": "0x647a",
        "server_kem_pk_hex": server_kem_pk,
        "server_key_id_hex": line_value(&generated, "server_key_id:"),
        "retained_server_key_ids_hex": [],
    });
    assert_eq!(info, expected);

    let text = public_info_text(&config);
    let seed = fs::read_to_string(&key_path).unwrap();
    assert!(!text.contains(seed.trim()));
    assert!(!text.contains(NOSTR_SECRET_HEX));
    assert!(text.contains(server_kem_pk));
}

#[test]
fn push_v2_public_key_reports_rotation() {
    let dir = tempfile::tempdir().unwrap();
    let old_path = dir.path().join("old.keys");
    let new_path = dir.path().join("new.keys");
    let old = generate_key_file(&old_path);
    let new = generate_key_file(&new_path);

    // Rotation: the new seed first (active), the old one retained below it.
    let keyring = dir.path().join("push-v2.keys");
    fs::write(
        &keyring,
        format!(
            "# active\n{}# retained until clients refresh\n{}",
            fs::read_to_string(&new_path).unwrap(),
            fs::read_to_string(&old_path).unwrap()
        ),
    )
    .unwrap();
    #[cfg(unix)]
    fs::set_permissions(&keyring, fs::Permissions::from_mode(0o600)).unwrap();

    let config = write_config(dir.path(), &keyring);
    let info = public_info(&config);
    let new_id = line_value(&new, "server_key_id:");
    let old_id = line_value(&old, "server_key_id:");
    assert_eq!(info["server_key_id_hex"], new_id);
    assert_eq!(
        info["retained_server_key_ids_hex"],
        serde_json::json!([old_id])
    );

    let text = public_info_text(&config);
    assert_eq!(line_value(&text, "server_key_id (active):"), new_id);
    assert_eq!(line_value(&text, "server_key_id (retained):"), old_id);

    let printed = info.to_string() + &text;
    for path in [old_path, new_path] {
        let seed = fs::read_to_string(path).unwrap();
        assert!(!printed.contains(seed.trim()));
    }
}

#[cfg(unix)]
#[test]
fn push_v2_public_key_refuses_group_readable_key_file() {
    let dir = tempfile::tempdir().unwrap();
    let key_path = dir.path().join("push-v2.keys");
    generate_key_file(&key_path);
    fs::set_permissions(&key_path, fs::Permissions::from_mode(0o640)).unwrap();

    let output = transponder()
        .args(["push-v2-public-key", "--config"])
        .arg(write_config(dir.path(), &key_path))
        .output()
        .unwrap();
    assert!(!output.status.success());
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(stderr.contains("group/other access"), "{stderr}");
}

#[test]
fn push_v2_public_key_explains_missing_configuration() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("config.toml");
    fs::write(
        &config,
        format!("[server]\nprivate_key = \"{NOSTR_SECRET_HEX}\"\n"),
    )
    .unwrap();

    let output = transponder()
        .args(["push-v2-public-key", "--config"])
        .arg(&config)
        .output()
        .unwrap();
    assert!(!output.status.success());
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(
        stderr.contains("marmot-push-v2 is not configured"),
        "{stderr}"
    );
}
