//! The signals that ask the server to stop: SIGTERM, and SIGINT from Ctrl+C.

use std::future::Future;
use std::io;

use tracing::warn;

/// Listen for a signal to stop. The future ends with the name of the first one.
///
/// After this call, such a signal no longer ends the process by itself, and one
/// that comes before the future is awaited is not lost.
#[cfg(unix)]
pub(crate) fn stop_signal() -> io::Result<impl Future<Output = &'static str> + Send> {
    use tokio::signal::unix::{SignalKind, signal};

    let mut interrupt = signal(SignalKind::interrupt())?;
    let mut terminate = signal(SignalKind::terminate())?;
    Ok(async move {
        tokio::select! {
            _ = interrupt.recv() => "SIGINT",
            _ = terminate.recv() => "SIGTERM",
        }
    })
}

/// The same for Ctrl+C on Windows.
#[cfg(windows)]
pub(crate) fn stop_signal() -> io::Result<impl Future<Output = &'static str> + Send> {
    let mut ctrl_c = tokio::signal::windows::ctrl_c()?;
    Ok(async move {
        ctrl_c.recv().await;
        "Ctrl+C"
    })
}

/// From now on, another signal to stop ends the process at once.
///
/// Call this only after [`stop_signal`] has worked.
pub(crate) fn force_quit_on_next_signal() {
    let signal = stop_signal().expect("listening can fail only the first time");
    // Nothing waits for this task, so it also works if the shutdown is stuck.
    tokio::spawn(async move {
        let signal = signal.await;
        warn!(signal, "Received a signal during shutdown, forcing exit");
        std::process::exit(1);
    });
}
