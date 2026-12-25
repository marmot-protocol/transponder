//! Publication of the server's NIP-17 inbox relay list (kind 10050).

use std::time::Duration;

use nostr_sdk::local_relay::MockRelay;
use nostr_sdk::prelude::*;
use transponder::config::RelayConfig;
use transponder::metrics::Metrics;
use transponder::nostr::client::RelayClient;

#[tokio::test]
async fn inbox_relay_publication_uses_nip17_wire_tags() {
    let mock = MockRelay::run().await.unwrap();
    let url = mock.url().await;
    let config: RelayConfig = serde_json::from_value(serde_json::json!({
        "clearnet": [url.as_str()], "allow_unencrypted_clearnet_relays": true,
        "connection_timeout_secs": 5,
    }))
    .unwrap();
    let keys = Keys::generate();
    let client = RelayClient::new(keys.clone(), config, Metrics::new()).await;
    let (client, _events) = client.unwrap();
    client.connect().await.unwrap();
    client.publish_inbox_relays().await.unwrap();
    let observer = Client::default();
    observer.add_relay(&url).await.unwrap();
    observer.connect().await;
    let events = observer
        .fetch_events(
            Filter::new()
                .kind(Kind::Custom(10050))
                .author(keys.public_key())
                .limit(1),
        )
        .timeout(Duration::from_secs(5))
        .await
        .unwrap();
    let event = events.first().expect("inbox relay publication must exist");
    // Independent NIP-17 reader, rather than Transponder's own change detector.
    let relays = nip17::extract_relay_list(event).collect::<Vec<_>>();
    assert_eq!(relays, vec![url.clone()]);
    assert_eq!(
        event.tags.as_slice()[0].as_slice(),
        &["relay".to_owned(), url.to_string()]
    );
    client.disconnect().await;
    mock.shutdown();
}
