//! Whether a push that failed gets another try, and when.

use std::time::{Duration, SystemTime};

use reqwest::{Response, StatusCode};

use crate::error::Error;

/// How a try to send a push ended.
#[derive(Debug)]
pub(crate) enum SendAttemptResult {
    /// The provider took the push.
    Sent,
    /// The provider looked at the push, but the device token is wrong or no
    /// longer in use.
    InvalidToken,
    /// The push may get through later.
    Retriable(TemporaryFailure),
    /// The provider rejected the server's credential (an APNs `403` with a
    /// provider-token `reason`, or an FCM `401`). The client has thrown it away,
    /// so the next try uses a new one (#85).
    AuthRejected(Error),
    /// The push would fail again, or people could see it twice.
    Permanent(Error),
}

impl SendAttemptResult {
    /// The result of a push that got no answer.
    ///
    /// If there was no connection, nothing was sent. After any other error the
    /// provider may have taken the push, so it is not sent again.
    pub(crate) fn without_answer(error: reqwest::Error) -> Self {
        if error.is_connect() {
            Self::Retriable(TemporaryFailure::without_answer(error))
        } else {
            Self::Permanent(Error::from(error).redact_transport_url())
        }
    }
}

/// A failure that may pass.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TemporaryFailure {
    /// The status of the answer, if one came.
    pub(crate) status: Option<StatusCode>,
    /// How long the provider asks to wait at least.
    pub(crate) retry_after: Option<Duration>,
    /// Whether the provider is throttling requests (e.g. HTTP `429` or APNs
    /// `403 TooManyProviderTokenUpdates`).
    pub(crate) throttled: bool,
    /// What to write to the log.
    pub(crate) error: String,
}

impl TemporaryFailure {
    /// Returns `None` if the same request would get the same answer again.
    pub(crate) fn from_response(response: &Response) -> Option<Self> {
        let status = response.status();
        let may_pass = status.is_server_error()
            || matches!(
                status,
                StatusCode::REQUEST_TIMEOUT | StatusCode::TOO_EARLY | StatusCode::TOO_MANY_REQUESTS
            );
        may_pass.then(|| Self {
            status: Some(status),
            retry_after: retry_after_from_headers(response.headers()),
            throttled: status == StatusCode::TOO_MANY_REQUESTS,
            error: status.to_string(),
        })
    }

    /// Build a throttled temporary failure for non-`429` responses that signal
    /// provider-side rate limiting (such as APNs `403 TooManyProviderTokenUpdates`).
    pub(crate) fn throttled(
        status: StatusCode,
        retry_after: Option<Duration>,
        error: String,
    ) -> Self {
        Self {
            status: Some(status),
            retry_after,
            throttled: true,
            error,
        }
    }

    pub(crate) fn without_answer(error: reqwest::Error) -> Self {
        Self {
            status: None,
            retry_after: None,
            throttled: false,
            // The URL of an APNs request contains the device token (#172).
            error: Error::from(error).redact_transport_url().to_string(),
        }
    }

    /// Whether the provider says that it gets too many requests.
    pub(crate) fn is_throttled(&self) -> bool {
        self.throttled
    }
}

/// How long a push waits before its next try.
#[derive(Debug, Default)]
pub(crate) struct Backoff {
    /// The last wait, not counting that the provider may have asked for more.
    last: Duration,
}

impl Backoff {
    /// The wait after `failure`.
    ///
    /// It at least doubles with every failure, so a provider that is down gets
    /// fewer and fewer requests. If the provider asks for a longer one, that one
    /// counts instead.
    pub(crate) fn next(&mut self, failure: &TemporaryFailure) -> Duration {
        let least = Duration::from_secs(match failure.status {
            // The push was not sent, so the provider has nothing to recover from.
            None => 1,
            // Google: "starting with a minimum initial delay of 60 seconds".
            Some(_) if failure.is_throttled() && failure.retry_after.is_none() => 60,
            // Google: "Wait at least 10 seconds before retrying a failed
            // request." Apple even suggests 15 minutes for its own errors, but
            // a push is not worth sending that late.
            Some(_) => 10,
        });
        self.last = least.max(self.last.saturating_mul(2));
        let wait = self.last.max(failure.retry_after.unwrap_or_default());
        // Pushes that failed together should not come back together.
        wait.saturating_add(wait.mul_f64(rand::random_range(0.0..0.25)))
    }
}

/// Parse a Retry-After header value into a Duration.
///
/// Supports both forms allowed by RFC 7231: delay-seconds (e.g., `"120"`) and
/// HTTP-date (e.g., `"Wed, 21 Oct 2015 07:28:00 GMT"`). An HTTP-date is
/// converted to a delay relative to the current time; a date at or in the past
/// clamps to [`Duration::ZERO`]. Returns `None` if the header is missing or
/// matches neither form.
fn parse_retry_after(header_value: Option<&str>) -> Option<Duration> {
    parse_retry_after_at(header_value, SystemTime::now())
}

/// [`parse_retry_after`] with an injectable `now` so the HTTP-date branch is
/// deterministically testable.
fn parse_retry_after_at(header_value: Option<&str>, now: SystemTime) -> Option<Duration> {
    let value = header_value?;

    // Try parsing as seconds first (most common for API rate limiting).
    if let Ok(seconds) = value.parse::<u64>() {
        return Some(Duration::from_secs(seconds));
    }

    // Fall back to the RFC 7231 HTTP-date form, converting it to a delay
    // relative to `now`. A date at or before `now` yields a zero delay.
    if let Ok(when) = httpdate::parse_http_date(value) {
        return Some(when.duration_since(now).unwrap_or(Duration::ZERO));
    }

    None
}

/// The wait that the provider asks for in the `Retry-After` header, if
/// [`parse_retry_after`] understands it.
pub(crate) fn retry_after_from_headers(headers: &reqwest::header::HeaderMap) -> Option<Duration> {
    headers
        .get("retry-after")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| parse_retry_after(Some(v)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn response(status: u16, retry_after: Option<&str>) -> Response {
        let mut response = axum::http::Response::builder().status(status);
        if let Some(retry_after) = retry_after {
            response = response.header("retry-after", retry_after);
        }
        response.body("").unwrap().into()
    }

    fn failure(status: u16, retry_after: Option<&str>) -> TemporaryFailure {
        TemporaryFailure::from_response(&response(status, retry_after)).unwrap()
    }

    fn no_connection() -> TemporaryFailure {
        TemporaryFailure {
            status: None,
            retry_after: None,
            throttled: false,
            error: "no connection".to_string(),
        }
    }

    #[test]
    fn non_429_throttled_failure_preserves_status_and_uses_throttle_backoff() {
        let failure = TemporaryFailure::throttled(
            StatusCode::FORBIDDEN,
            None,
            "403 Forbidden: TooManyProviderTokenUpdates".to_string(),
        );
        assert_eq!(failure.status, Some(StatusCode::FORBIDDEN));
        assert!(failure.is_throttled());

        let mut backoff = Backoff::default();
        let wait = backoff.next(&failure);
        assert!(
            Duration::from_secs(60) <= wait && wait <= Duration::from_secs(75),
            "expected 60s..=75s throttle backoff, got {wait:?}"
        );

        let with_retry_after = TemporaryFailure::throttled(
            StatusCode::FORBIDDEN,
            Some(Duration::from_secs(90)),
            "403 Forbidden: TooManyProviderTokenUpdates".to_string(),
        );
        let wait = Backoff::default().next(&with_retry_after);
        assert!(
            Duration::from_secs(90) <= wait && wait <= Duration::from_secs(113),
            "expected Retry-After backoff, got {wait:?}"
        );
    }

    #[test]
    fn only_some_answers_are_worth_another_try() {
        for status in [408, 425, 429, 500, 502, 503, 504] {
            let failure = failure(status, Some("120"));
            assert_eq!(failure.status.unwrap().as_u16(), status);
            assert_eq!(failure.retry_after, Some(Duration::from_secs(120)));
            assert_eq!(failure.is_throttled(), status == 429);
        }
        assert_eq!(failure(503, None).retry_after, None);
        assert_eq!(failure(503, None).error, "503 Service Unavailable");

        for status in [200, 301, 400, 401, 403, 404, 410, 413] {
            let failure = TemporaryFailure::from_response(&response(status, Some("120")));
            assert_eq!(failure, None, "{status}");
        }
    }

    #[test]
    fn waits_double_unless_the_provider_asks_for_longer_ones() {
        let server_error = || failure(503, None);
        let throttled = || failure(429, None);
        for (failures, waits) in [
            ([(); 4].map(|()| no_connection()), [1, 2, 4, 8]),
            ([(); 4].map(|()| server_error()), [10, 20, 40, 80]),
            ([(); 4].map(|()| throttled()), [60, 120, 240, 480]),
            ([(); 4].map(|()| failure(429, Some("30"))), [30, 30, 40, 80]),
            // It could ask for no wait at all, again and again (#269).
            ([(); 4].map(|()| failure(503, Some("0"))), [10, 20, 40, 80]),
            // Another kind of failure does not start over, or make a leap.
            (
                [no_connection(), server_error(), server_error(), throttled()],
                [1, 10, 20, 60],
            ),
            (
                [server_error(), server_error(), server_error(), throttled()],
                [10, 20, 40, 80],
            ),
        ] {
            let mut backoff = Backoff::default();
            for (failure, least) in failures.iter().zip(waits) {
                let least = Duration::from_secs(least);
                let wait = backoff.next(failure);
                assert!(
                    least <= wait && wait <= least * 5 / 4,
                    "{wait:?} instead of {least:?} after {failures:?}"
                );
            }
        }
    }

    #[test]
    fn pushes_that_failed_together_do_not_come_back_together() {
        let wait = || Backoff::default().next(&no_connection());
        let first = wait();
        assert!((0..100).any(|_| wait() != first));
    }

    #[test]
    fn the_provider_can_ask_for_any_wait() {
        let forever = failure(503, Some(&u64::MAX.to_string()));
        let wait = Backoff::default().next(&forever);
        assert!(wait >= Duration::from_secs(u64::MAX));
    }

    #[test]
    fn test_parse_retry_after_seconds() {
        assert_eq!(parse_retry_after(Some("60")), Some(Duration::from_secs(60)));
        assert_eq!(parse_retry_after(Some("0")), Some(Duration::from_secs(0)));
        assert_eq!(
            parse_retry_after(Some("120")),
            Some(Duration::from_secs(120))
        );
    }

    #[test]
    fn test_parse_retry_after_none() {
        assert_eq!(parse_retry_after(None), None);
    }

    #[test]
    fn test_parse_retry_after_invalid() {
        assert_eq!(parse_retry_after(Some("invalid")), None);
        assert_eq!(parse_retry_after(Some("not-a-number")), None);
    }

    #[test]
    fn test_parse_retry_after_http_date_future() {
        // A fixed `now` keeps the delta deterministic regardless of wall clock.
        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_445_412_180); // 2015-10-21 07:23:00 GMT
        assert_eq!(
            parse_retry_after_at(Some("Wed, 21 Oct 2015 07:28:00 GMT"), now),
            Some(Duration::from_secs(300))
        );
    }

    #[test]
    fn test_parse_retry_after_http_date_past_clamps_to_zero() {
        // `now` is after the header's date, so the delay clamps to zero rather
        // than underflowing.
        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_445_500_000);
        assert_eq!(
            parse_retry_after_at(Some("Wed, 21 Oct 2015 07:28:00 GMT"), now),
            Some(Duration::ZERO)
        );
    }

    #[test]
    fn test_parse_retry_after_http_date_equal_now_is_zero() {
        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_445_412_480); // 2015-10-21 07:28:00 GMT
        assert_eq!(
            parse_retry_after_at(Some("Wed, 21 Oct 2015 07:28:00 GMT"), now),
            Some(Duration::ZERO)
        );
    }

    #[test]
    fn test_parse_retry_after_http_date_via_headers() {
        // The full header path (used by the push clients) must also honor the
        // HTTP-date form, not just the direct parser.
        let mut headers = reqwest::header::HeaderMap::new();
        headers.insert(
            "retry-after",
            "Wed, 21 Oct 2015 07:28:00 GMT".parse().unwrap(),
        );
        assert!(retry_after_from_headers(&headers).is_some());
    }

    #[test]
    fn test_parse_retry_after_seconds_unchanged_by_now() {
        // The delay-seconds form must remain independent of the clock.
        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_445_500_000);
        assert_eq!(
            parse_retry_after_at(Some("60"), now),
            Some(Duration::from_secs(60))
        );
    }

    #[test]
    fn test_retry_after_from_headers() {
        let mut headers = reqwest::header::HeaderMap::new();
        assert_eq!(retry_after_from_headers(&headers), None);

        headers.insert("retry-after", "120".parse().unwrap());
        assert_eq!(
            retry_after_from_headers(&headers),
            Some(Duration::from_secs(120))
        );

        headers.insert("retry-after", "not-a-number".parse().unwrap());
        assert_eq!(retry_after_from_headers(&headers), None);
    }
}
