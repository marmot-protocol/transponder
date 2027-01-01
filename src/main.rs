//! Transponder binary entry point.

use std::{env, path::PathBuf};

use anyhow::{Context, Result};
use clap::Parser;
use tracing::{error, info, warn};

use transponder::app::run;
use transponder::config::{AppConfig, unused_env_vars};
use transponder::keys::{generate_keys, generate_push_v2_key, show_push_v2_public_key};
use transponder::server::health::run_healthcheck;
use transponder::telemetry;

/// Transponder - Marmot Push v1 and v2 notification server.
#[derive(Parser, Debug)]
#[command(author, version, about, long_about = None)]
struct Args {
    #[command(subcommand)]
    command: Option<Command>,

    /// Path to configuration file
    #[arg(short, long, default_value = "config/default.toml", global = true)]
    config: String,
}

#[derive(clap::Subcommand, Debug)]
enum Command {
    /// Generate a new Nostr key pair for the server
    GenerateKeys {
        /// Write the generated private key to this file with 0600 permissions
        #[arg(short, long, value_name = "PATH")]
        output: Option<PathBuf>,

        /// Print the generated private key to stdout
        #[arg(long)]
        show_private_key: bool,
    },
    /// Generate a new marmot-push-v2 server KEM keypair (MLKEM768-X25519)
    GeneratePushV2Key {
        /// Write the generated private seed to this file with 0600 permissions
        #[arg(short, long, value_name = "PATH")]
        output: Option<PathBuf>,

        /// Print the generated private seed to stdout
        #[arg(long)]
        show_private_key: bool,
    },
    /// Print the marmot-push-v2 values clients need: the active server_kem_pk,
    /// its server_key_id, and the server's Nostr pubkey (reads --config)
    PushV2PublicKey {
        /// Print machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Probe a running Transponder instance for container health checks
    Healthcheck {
        /// Health endpoint URL to probe
        #[arg(long, default_value = "http://127.0.0.1:8080/health")]
        url: String,
    },
}

/// Blocking-pool thread ceiling for the server Tokio runtime.
///
/// Tokio defaults to 512 blocking threads, which exceeds Compose's
/// `pids_limit: 256`. Capping the blocking pool at 64 leaves headroom for async
/// workers, GlitchTip's background worker, optional Arti threads, and
/// `healthcheck` probes while keeping DNS and file `spawn_blocking` calls
/// unstarved beside bounded crypto offload (`<= 32` event-processing + `<= 16`
/// relay-intake permits).
const MAX_BLOCKING_THREADS: usize = 64;

/// Blocking-pool thread ceiling for the one-shot `healthcheck` CLI probe.
const HEALTHCHECK_MAX_BLOCKING_THREADS: usize = 4;

fn main() -> Result<()> {
    let args = Args::parse();

    if let Some(command) = args.command {
        return match command {
            Command::GenerateKeys {
                output,
                show_private_key,
            } => generate_keys(output.as_deref(), show_private_key),
            Command::GeneratePushV2Key {
                output,
                show_private_key,
            } => generate_push_v2_key(output.as_deref(), show_private_key),
            Command::PushV2PublicKey { json } => {
                let mut config = AppConfig::load(&args.config)
                    .with_context(|| format!("Failed to load config from {}", args.config))?;
                show_push_v2_public_key(&mut config, json)
            }
            Command::Healthcheck { url } => tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .max_blocking_threads(HEALTHCHECK_MAX_BLOCKING_THREADS)
                .build()
                .context("Failed to build healthcheck Tokio runtime")?
                .block_on(run_healthcheck(&url)),
        };
    }

    let config = AppConfig::load(&args.config)
        .with_context(|| format!("Failed to load config from {}", args.config))?;

    // The guard must stay in `main` and be created before the Tokio runtime so
    // it outlives `run` and flushes GlitchTip events after the runtime drops.
    let _glitchtip_guard = telemetry::init(&config.glitchtip)?;

    telemetry::init_logging(&config.logging)?;

    for name in unused_env_vars(env::vars_os()) {
        warn!(
            name,
            "Ignoring an environment variable that names no configuration section"
        );
    }
    for name in config.server.removed_settings() {
        warn!(name, "Ignoring a setting that no longer exists");
    }

    info!(
        version = env!("CARGO_PKG_VERSION"),
        config_path = %args.config,
        "Starting Transponder"
    );

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .max_blocking_threads(MAX_BLOCKING_THREADS)
        .build()
        .context("Failed to build Tokio runtime")?;

    let result = runtime.block_on(run(config));
    if let Err(error) = &result {
        // `{:#}` includes the causes.
        error!(error = %format!("{error:#}"), "Fatal error, shutting down");
    }
    result
}
