//! For the tests that run the program.

use std::env;
use std::process::Command;

/// The program, without the developer's own settings, such as a real GlitchTip DSN.
pub fn transponder() -> Command {
    let env =
        env::vars_os().filter(|(name, _)| !name.to_string_lossy().starts_with("TRANSPONDER_"));
    let mut command = Command::new(env!("CARGO_BIN_EXE_transponder"));
    command.env_clear().envs(env).env_remove("RUST_LOG");
    command
}
