//! Nostr relay client and event handling.

pub mod client;
pub mod events;

mod intake;
mod relays;
#[cfg(feature = "tor")]
mod tor_transport;
mod transport;

pub(crate) use transport::redact_onion_relay;
