//! Event processing for incoming Nostr events.
//!
//! Handles deduplication and processing of gift-wrapped notification requests,
//! including rate limiting to prevent spam and replay attacks.

mod admission;
mod dedup;
mod processor;

pub use processor::EventProcessor;
