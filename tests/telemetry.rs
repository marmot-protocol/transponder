//! What reaches GlitchTip.
//!
//! Reporting is set up once for the whole process, so this has its own process.

use transponder::config::GlitchtipConfig;
use transponder::telemetry;
use wiremock::matchers::any;
use wiremock::{Mock, MockServer, ResponseTemplate};

/// The server does not look at how its tasks for events and pushes end, so the
/// panic itself must be reported.
#[tokio::test]
async fn a_panic_in_a_task_is_reported_without_the_device_token() {
    let glitchtip = MockServer::builder().start().await;
    Mock::given(any())
        .respond_with(ResponseTemplate::new(200))
        .mount(&glitchtip)
        .await;
    let config = GlitchtipConfig {
        dsn: format!("http://key@{}/1", glitchtip.address()).into(),
        environment: "test".to_string(),
        traces_sample_rate: 0.0,
    };
    let reporting = telemetry::init(&config).unwrap();
    assert!(reporting.is_some());

    let device_token = "aabbccdd".repeat(8);
    let url = format!("https://api.push.apple.com/3/device/{device_token}");
    let task = tokio::spawn(async move { panic!("error sending request for url ({url})") });
    assert!(task.await.unwrap_err().is_panic());
    // This waits until the reports are sent, as the server does when it stops.
    drop(reporting);

    let reports = glitchtip.received_requests().await.unwrap();
    assert_eq!(reports.len(), 1);
    let report = String::from_utf8_lossy(&reports[0].body);
    assert!(report.contains("error sending request"), "{report}");
    assert!(!report.contains(&device_token), "{report}");
}
