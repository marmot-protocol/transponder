//! Opt-in verification against an operator-supplied live onion relay.

#![cfg(feature = "tor")]

use std::time::Duration;

use nostr_sdk::prelude::*;
use transponder::config::RelayConfig;
use transponder::metrics::Metrics;
use transponder::nostr::client::RelayClient;

#[tokio::test]
#[ignore = "requires Tor connectivity and TRANSPONDER_TEST_ONION_RELAY"]
async fn live_onion_relay_delivers_eose() {
    let relay = std::env::var("TRANSPONDER_TEST_ONION_RELAY")
        .expect("set TRANSPONDER_TEST_ONION_RELAY to a reachable onion relay");
    let data = tempfile::tempdir().unwrap();
    let config: RelayConfig = serde_json::from_value(serde_json::json!({
        "onion": [relay],
        "tor_data_dir": data.path().to_string_lossy(),
        "connection_timeout_secs": 180,
        "reconnect_interval_secs": 2,
    }))
    .unwrap();
    let client = RelayClient::new(Keys::generate(), config, Metrics::new()).await;
    let (client, _events) = client.unwrap();
    let connected = client.connect().await;
    if connected.is_err() {
        client.disconnect().await;
        panic!("live Tor relay did not connect within the startup deadline");
    }
    let eose = async {
        while !client.is_receiving() {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    };
    let eose = tokio::select! {
        never = client.stay_subscribed() => match never {},
        eose = tokio::time::timeout(Duration::from_secs(30), eose) => eose,
    };
    client.disconnect().await;
    assert!(eose.is_ok(), "live Tor relay did not deliver EOSE");
}
