//! What an operator sees when the server starts.

use std::{env, process::Command};

#[test]
fn a_variable_without_an_effect_is_reported_in_the_log() {
    // Leave out the developer's own settings, such as a real GlitchTip DSN.
    let env =
        env::vars_os().filter(|(name, _)| !name.to_string_lossy().starts_with("TRANSPONDER_"));
    let output = Command::new(env!("CARGO_BIN_EXE_transponder"))
        .args(["--config", "config/default.toml"])
        .env_clear()
        .envs(env)
        .env_remove("RUST_LOG")
        .env("TRANSPONDER_LOG_LEVEL", "debug")
        .env("TRANSPONDER_SERVER_DEDUP_STATE_PATH", "/state/dedup")
        .output()
        .expect("transponder should run");

    let log = String::from_utf8(output.stdout).expect("stdout should be utf-8");
    // The first names no section, the second a setting that no longer exists.
    for name in ["TRANSPONDER_LOG_LEVEL", "server.dedup_state_path"] {
        assert!(log.contains(name), "{name} is not in:\n{log}");
    }
    // The default config has no private key, so the server stops right after.
    assert!(!output.status.success(), "{log}");
}
