# Transponder SDK patch

Source: crates.io `nostr-sdk` 0.45.4, upstream commit
`3140cc74e40f5c1a7b777419e069e2998202f211` in
https://github.com/nostrdevkit/nostr. Upstream MIT license is preserved.

There is one Rust source change, in `src/relay/inner.rs`. It keeps rejected relay
messages out of the logs: the "Impossible to handle relay message" error records
the message size instead of the raw message, and `handle_raw_relay_message`
checks the size limit before its debug line formats the message.

Transponder's relay intake (`src/nostr/intake.rs`) already drops oversized and
unreadable messages and takes every gift wrap before the SDK sees them. What can
still reach that error is an invalid event of another kind.

To upgrade, replace the published source snapshot, reapply the change, and run
the relay tests. `Cargo.toml` uses a `[patch.crates-io]` entry so every SDK
consumer resolves to the same source. The root SDK version is pinned exactly so a
registry patch release cannot silently bypass the change.
