//! Mechanical, conservative redaction of secret-shaped substrings.
//!
//! The primary privacy guarantee is discipline at first-party log/error sites
//! ("never log secrets", AGENTS.md) plus the first-party target scope on the
//! GlitchTip tracing path. This module is the mechanical backstop for the one
//! path that discipline provably does not cover: panic payloads originating in
//! dependencies, which Sentry's global hook captures without target scoping
//! (applied in [`crate::telemetry`]'s `scrub_event`).
//!
//! The patterns are deliberately conservative — over-redaction is preferred to
//! leaking — and cover the secret shapes transponder handles:
//!
//! - APNs device-token URL paths (`/3/device/<hex>`)
//! - FCM registration tokens (`<app-instance>:<opaque-token>` and `<id>:APA91…`)
//! - Provider auth JWTs and opaque bearer credentials
//! - PEM-encoded private keys
//! - Nostr bech32 secret keys (`nsec1…`)
//! - `ws://` / `wss://` relay URLs (the host can identify a private relay)
//! - `http://` / `https://` URL credentials (`http(s)://<userinfo>@`)
//! - `.onion` hostnames
//! - Long hex runs (64+ chars: device tokens, keys, event ids)

use std::borrow::Cow;
use std::sync::LazyLock;

use regex::Regex;

use crate::nostr::{OnionHost, classify_onion_domain};

/// Patterns applied before [`redact_fcm_registration_tokens`].
///
/// Order matters:
/// - The APNs path pattern runs before the generic hex-run pattern so device
///   tokens shorter than 64 hex chars are still caught in request URLs.
/// - Relay URLs and authenticated HTTP(S) URLs run before FCM tokens, bearer
///   credentials, and `nsec` keys so a greedy token pattern cannot consume an
///   adjacent `ws(s)://` or `http(s)://` scheme and expose a relay host or
///   HTTP(S) credentials. Relay URLs also run before `.onion` so an onion relay
///   URL is redacted as a whole.
/// - Every pattern here requires at least one character outside
///   `[A-Za-z0-9_.:-]` (`/`, whitespace, or `@`), so none of them can match
///   inside and fracture an FCM registration token.
static PRE_FCM_REDACTIONS: LazyLock<[(Regex, &'static str); 4]> = LazyLock::new(|| {
    [
        (
            Regex::new(r"(?i)/3/device/[0-9a-f]+").expect("static redaction regex is valid"),
            "/3/device/[REDACTED]",
        ),
        (
            Regex::new(
                r"(?is)-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|\z)",
            )
            .expect("static redaction regex is valid"),
            "[REDACTED-PRIVATE-KEY]",
        ),
        (
            Regex::new(r#"(?i)(wss?)://[^\s"']+"#).expect("static redaction regex is valid"),
            "[REDACTED-RELAY-URL]",
        ),
        (
            // Keep apostrophes (valid unencoded URL userinfo per RFC 3986 /
            // WHATWG) and allow greedy matching through any unescaped `@` in
            // raw passwords up to the final authority `@`.
            Regex::new(r#"(?i)(https?)://[^\s/?#"\\]+@"#).expect("static redaction regex is valid"),
            "$1://[REDACTED]@",
        ),
    ]
});

/// Candidate FCM registration tokens.
///
/// FCM tokens are opaque, but the registration-token shape accepted by the push
/// client is ASCII token punctuation with a colon separator. Keep the expensive
/// "contains a colon" check outside the regex because Rust regexes deliberately
/// do not support look-ahead.
static FCM_REGISTRATION_TOKEN_CANDIDATE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"[A-Za-z0-9_.:-]{100,}").expect("static redaction regex is valid")
});

/// Patterns applied after [`redact_fcm_registration_tokens`].
///
/// These patterns either match shorter `<instance>:APA91…` FCM tokens or use
/// characters wholly inside `[A-Za-z0-9_.:-]` (`nsec1`, JWT, `.onion`, 64+ hex
/// runs). Running them after the `>= 100`-char FCM pass — and placing the
/// shorter `:APA91` pattern first here — ensures an inner hex run or `nsec1`
/// substring cannot insert `[REDACTED-…]` brackets that fracture an enclosing
/// FCM token and leak its `<app-instance-id>:` prefix. `Bearer` stays ahead of
/// bare JWTs so `Authorization: Bearer <jwt>` redacts as a single credential.
static POST_FCM_REDACTIONS: LazyLock<[(Regex, &'static str); 6]> = LazyLock::new(|| {
    [
        (
            Regex::new(r"[A-Za-z0-9_.-]+:APA91[A-Za-z0-9_.-]+")
                .expect("static redaction regex is valid"),
            "[REDACTED-FCM]",
        ),
        (
            Regex::new(r"(?i)\bbearer\s+[A-Za-z0-9._~+/=-]{20,}")
                .expect("static redaction regex is valid"),
            "Bearer [REDACTED]",
        ),
        (
            Regex::new(r"(?i)nsec1[0-9a-z]+").expect("static redaction regex is valid"),
            "[REDACTED-NSEC]",
        ),
        (
            Regex::new(r"eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+")
                .expect("static redaction regex is valid"),
            "[REDACTED-JWT]",
        ),
        (
            Regex::new(r#"(?i)[^\s/:"']+\.onion"#).expect("static redaction regex is valid"),
            "[REDACTED].onion",
        ),
        (
            Regex::new(r"(?i)[0-9a-f]{64,}").expect("static redaction regex is valid"),
            "[REDACTED-HEX]",
        ),
    ]
});

/// Redact secret-shaped substrings from `input`.
///
/// Returns the input untouched (borrowed, no allocation) when no pattern
/// matches — the common case for ordinary error and panic messages.
pub(crate) fn redact(input: &str) -> Cow<'_, str> {
    let mut output = Cow::Borrowed(input);
    apply_patterns(&mut output, PRE_FCM_REDACTIONS.as_slice());
    if contains_fcm_registration_token(&output) {
        output = Cow::Owned(redact_fcm_registration_tokens(&output));
    }
    apply_patterns(&mut output, POST_FCM_REDACTIONS.as_slice());
    output
}

fn apply_patterns(output: &mut Cow<'_, str>, patterns: &[(Regex, &'static str)]) {
    for (pattern, replacement) in patterns {
        // Gate `replace_all` behind `is_match`: replacements that expand
        // captures (`$1`) allocate capture slots inside `captures_iter` even
        // when the pattern does not match, which would break zero-allocation
        // passthrough on clean strings.
        if pattern.is_match(output) {
            *output = Cow::Owned(pattern.replace_all(output, *replacement).into_owned());
        }
    }
}

fn contains_fcm_registration_token(input: &str) -> bool {
    FCM_REGISTRATION_TOKEN_CANDIDATE
        .find_iter(input)
        .any(|candidate| candidate.as_str().contains(':'))
}

fn redact_fcm_registration_tokens(input: &str) -> String {
    FCM_REGISTRATION_TOKEN_CANDIDATE
        .replace_all(input, |captures: &regex::Captures<'_>| {
            let candidate = captures
                .get(0)
                .expect("the full regex match is always present")
                .as_str();
            if candidate.contains(':') {
                "[REDACTED-FCM]".to_string()
            } else {
                candidate.to_string()
            }
        })
        .into_owned()
}

/// Redact secret-shaped substrings in place, leaving clean strings untouched.
pub(crate) fn redact_in_place(value: &mut String) {
    let redacted = match redact(value) {
        Cow::Borrowed(_) => return,
        Cow::Owned(redacted) => redacted,
    };
    *value = redacted;
}

/// Single-pass token matcher used by [`redact_onion_in_text`] when a line
/// contains `.onion`.
///
/// Case-insensitive mode (`(?i)`) is intentionally omitted and ASCII classes
/// (`[A-Za-z]`, `[0-9]`, `[Oo][Nn][Ii][Oo][Nn]`) are written explicitly so
/// hostname matching never folds multi-byte Unicode code points such as U+212A
/// (`K`). Consuming ANSI SGR sequences, JSON escape sequences, and complete
/// `<scheme>://…` URL spans before bare hostnames protects ClearNet URLs (such
/// as `wss://relay.example/path.onion`) and preserves ANSI/JSON structure
/// without a brittle punctuation allowlist.
static CONSOLE_ONION_TOKEN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"\x1b\[[0-9;]*m|\\(?:["\\/bfnrt]|u[0-9A-Fa-f]{4})|(?P<scheme>[A-Za-z][A-Za-z0-9+.-]*)://(?P<rest>\[[0-9A-Fa-f:.]+\][^\s"'\\<>,;)\]}\x00-\x1f]*|[^\s"'\\<>,;)\]}\x00-\x1f]+)|(?P<bare>[A-Za-z0-9_.-]+\.[Oo][Nn][Ii][Oo][Nn][A-Za-z0-9_.-]*(?::[0-9]+)?)"#,
    )
    .expect("static console onion redaction regex is valid")
});

fn contains_onion_ascii(input: &str) -> bool {
    input
        .as_bytes()
        .windows(6)
        .any(|window| window.eq_ignore_ascii_case(b".onion"))
}

fn is_bare_onion_host(token: &str) -> bool {
    // Keep Transponder's own TOML config key name readable in startup
    // validation errors while still redacting port-qualified or scheme-prefixed
    // addresses (e.g. `ws://relays.onion`, `relays.onion:80`).
    if token.eq_ignore_ascii_case("relays.onion") {
        return false;
    }
    let host = token.split(':').next().unwrap_or(token);
    let trimmed = host.trim_end_matches('.');
    // Require a non-empty label before `.onion` so prose like
    // `"must have a .onion host"` or `"..onion"` is left readable.
    trimmed.rsplit_once('.').is_some_and(|(prefix, tld)| {
        tld.eq_ignore_ascii_case("onion") && prefix.bytes().any(|b| b != b'.')
    })
}

fn is_hostname_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.')
}

fn is_url_tail_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'-' | b'.'
                | b'_'
                | b'~'
                | b':'
                | b'/'
                | b'?'
                | b'#'
                | b'@'
                | b'!'
                | b'$'
                | b'&'
                | b'('
                | b'*'
                | b'+'
                | b'='
                | b'%'
        )
}

/// Inspect `<scheme>://<rest>` independently of surrounding prose punctuation.
/// Returns `Some(replacement)` when the URL targets an `.onion` host or when
/// non-URL trailing text attached to a ClearNet URL contains an `.onion` host.
fn redact_onion_url(scheme: &str, rest: &str) -> Option<String> {
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let host_offset = rest[..authority_end].rfind('@').map_or(0, |at| at + 1);
    let after_userinfo = &rest[host_offset..];

    let (host, after_host) = if let Some(bracket_end) = after_userinfo
        .strip_prefix('[')
        .and_then(|tail| tail.find(']'))
    {
        // Bracketed IPv6 literal (`[::1]`), never an `.onion` domain.
        let end = bracket_end + 2;
        (&after_userinfo[..end], &after_userinfo[end..])
    } else {
        let host_len = after_userinfo
            .bytes()
            .take_while(|&b| is_hostname_byte(b))
            .count();
        (&after_userinfo[..host_len], &after_userinfo[host_len..])
    };

    // Consume an optional `:port` only when followed by ASCII digits.
    let after_port = match after_host.strip_prefix(':') {
        Some(port_rest) => {
            let digits = port_rest.bytes().take_while(u8::is_ascii_digit).count();
            if digits > 0 {
                &port_rest[digits..]
            } else {
                after_host
            }
        }
        None => after_host,
    };

    // Consume an optional path/query/fragment, leaving trailing prose
    // punctuation (`.`, `:`, `!`) outside the URL span.
    let trailing = if after_port.starts_with(['/', '?', '#']) {
        let tail_len = after_port
            .bytes()
            .take_while(|&b| is_url_tail_byte(b))
            .count();
        let trimmed_len = after_port[..tail_len]
            .trim_end_matches(['.', ':', '!'])
            .len();
        &after_port[trimmed_len..]
    } else {
        after_port
    };

    if classify_onion_domain(host) != OnionHost::NotOnion {
        let trailing = redact_onion_in_text(trailing);
        return Some(format!(
            "{}://[REDACTED-ONION]{trailing}",
            scheme.to_ascii_lowercase()
        ));
    }

    if let Cow::Owned(redacted_trailing) = redact_onion_in_text(trailing) {
        let url_len = rest.len() - trailing.len();
        return Some(format!(
            "{scheme}://{}{redacted_trailing}",
            &rest[..url_len]
        ));
    }

    None
}

/// Redact `.onion` relay URLs and bare `.onion` hostnames in console log lines
/// while preserving ClearNet relay URLs for operations debugging.
///
/// Returns the input borrowed without allocating when no `.onion` substring is
/// present (the common case for ClearNet and already-redacted first-party logs).
pub(crate) fn redact_onion_in_text(input: &str) -> Cow<'_, str> {
    if !contains_onion_ascii(input) {
        return Cow::Borrowed(input);
    }

    let mut changed = false;
    let replaced = CONSOLE_ONION_TOKEN.replace_all(input, |captures: &regex::Captures<'_>| {
        if let (Some(scheme), Some(rest)) = (captures.name("scheme"), captures.name("rest")) {
            if let Some(redacted) = redact_onion_url(scheme.as_str(), rest.as_str()) {
                changed = true;
                return redacted;
            }
        } else if let Some(bare) = captures.name("bare")
            && is_bare_onion_host(bare.as_str())
        {
            changed = true;
            return "[REDACTED-ONION]".to_string();
        }
        captures
            .get(0)
            .expect("the full regex match is always present")
            .as_str()
            .to_string()
    });

    if changed {
        Cow::Owned(replaced.into_owned())
    } else {
        Cow::Borrowed(input)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_runs_of_64_or_more_chars_are_redacted() {
        let token = "a1b2".repeat(16); // 64 hex chars
        let input = format!("delivery failed for token {token} after 3 tries");

        let output = redact(&input);

        assert!(!output.contains(&token));
        assert_eq!(
            output,
            "delivery failed for token [REDACTED-HEX] after 3 tries"
        );
    }

    #[test]
    fn uppercase_hex_runs_are_redacted() {
        let token = "A1B2C3D4".repeat(8); // 64 hex chars
        let output = redact(&token);
        assert_eq!(output, "[REDACTED-HEX]");
    }

    #[test]
    fn short_hex_runs_pass_through() {
        // 63 hex chars: below the conservative threshold, kept verbatim so
        // ordinary ids (short hashes, status codes) stay debuggable.
        let input = format!("request id {}", "f".repeat(63));
        assert_eq!(redact(&input), input.as_str());
    }

    #[test]
    fn apns_device_paths_are_redacted_even_when_the_token_is_short() {
        // 32 hex chars — too short for the generic hex rule; the URL-path rule
        // must catch it on its own.
        let input = "https://api.push.apple.com/3/device/0a1B2c3D4e5F60718293a4b5c6d7e8f9 -> 410";

        let output = redact(input);

        assert!(!output.contains("0a1B2c3D4e5F60718293a4b5c6d7e8f9"));
        assert_eq!(
            output,
            "https://api.push.apple.com/3/device/[REDACTED] -> 410"
        );
    }

    #[test]
    fn fcm_registration_tokens_are_redacted() {
        let token = format!("{}:APA91{}", "fzd".repeat(12), "AbC_-.123".repeat(8));
        assert!(token.len() >= 100);
        let input = format!("panic while sending to FCM token {token}");

        let output = redact(&input);

        assert!(!output.contains(&token));
        assert_eq!(output, "panic while sending to FCM token [REDACTED-FCM]");
    }

    #[test]
    fn fcm_token_containing_hex_or_nsec_substrings_is_not_fractured() {
        // Use a non-APA91 opaque suffix so these prove the >=100-char FCM pass
        // itself runs before hex/nsec redaction rather than relying on `:APA91`.
        let hex_run = "a1b2c3d4".repeat(8); // 64 hex chars
        let token_with_hex = format!("appInstanceId01:opaque_{hex_run}_tail0123456789");
        assert!(token_with_hex.len() >= 100);
        let hex_input = format!("FCM failure for {token_with_hex}");
        let hex_output = redact(&hex_input);
        assert_eq!(hex_output, "FCM failure for [REDACTED-FCM]");
        assert!(!hex_output.contains("appInstanceId01"));

        let nsec_like = format!("nsec1{}", "q".repeat(60));
        let token_with_nsec = format!("appInstanceId02:opaque_{nsec_like}_tail0123456789");
        assert!(token_with_nsec.len() >= 100);
        let nsec_input = format!("FCM failure for {token_with_nsec}");
        let nsec_output = redact(&nsec_input);
        assert_eq!(nsec_output, "FCM failure for [REDACTED-FCM]");
        assert!(!nsec_output.contains("appInstanceId02"));
    }

    #[test]
    fn short_apa91_fcm_tokens_are_redacted() {
        let short_token = "cZx1AbC-dEf:APA91bH-Token_value.with-allowed_chars0123456789";
        assert!(short_token.len() < 100);
        let input = format!("FCM rejected token {short_token}");
        let output = redact(&input);
        assert_eq!(output, "FCM rejected token [REDACTED-FCM]");
        assert!(!output.contains("cZx1AbC-dEf"));

        // Adjacent relay URL still stays redacted too.
        let adjacent = format!("{short_token}wss://relay.secret.example/path");
        assert_eq!(redact(&adjacent), "[REDACTED-FCM][REDACTED-RELAY-URL]");

        // A short (<100 char) APA91 token containing a 64-hex run must not fracture.
        let short_with_hex = format!("inst1:APA91b{}", "ab".repeat(32));
        assert!(short_with_hex.len() < 100);
        assert_eq!(redact(&short_with_hex), "[REDACTED-FCM]");
    }

    #[test]
    fn http_url_credentials_are_redacted_without_matching_clean_urls() {
        let dsn_key = "a1b2c3d4e5f60718293a4b5c6d7e8f90"; // 32 hex chars (< 64)
        let dsn = format!("failed sending to https://{dsn_key}@glitchtip.example/1");
        let output = redact(&dsn);
        assert!(!output.contains(dsn_key));
        assert_eq!(
            output,
            "failed sending to https://[REDACTED]@glitchtip.example/1"
        );

        let basic_auth = "proxy http://user:s3cr3t@proxy.internal:8080/path refused";
        let output = redact(basic_auth);
        assert!(!output.contains("s3cr3t"));
        assert!(!output.contains("user:"));
        assert_eq!(
            output,
            "proxy http://[REDACTED]@proxy.internal:8080/path refused"
        );

        // Apostrophes are valid unencoded URL userinfo and must not bypass redaction.
        let apostrophe_auth = "https://alice:don'tshare@proxy.example/";
        let output = redact(apostrophe_auth);
        assert!(!output.contains("don'tshare"));
        assert_eq!(output, "https://[REDACTED]@proxy.example/");

        // Unescaped `@` inside a raw password must be consumed up to the final `@`.
        let at_in_password = "proxy http://user:p@ss@proxy.internal refused";
        let output = redact(at_in_password);
        assert!(!output.contains("p@ss"));
        assert!(!output.contains("ss@"));
        assert_eq!(output, "proxy http://[REDACTED]@proxy.internal refused");

        // An adjacent FCM token must not consume `https:` and leave credentials exposed.
        let fcm = format!("{}:APA91{}", "fzd".repeat(12), "AbC_-.123".repeat(8));
        let adjacent_http = format!("{fcm}https://user:s3cr3t@proxy.example/");
        let output = redact(&adjacent_http);
        assert!(!output.contains("s3cr3t"));
        assert!(!output.contains(&fcm));
        assert_eq!(output, "[REDACTED-FCM]//[REDACTED]@proxy.example/");

        // Onion host behind authenticated HTTPS URL is also redacted.
        let onion_auth = "GET https://user:s3cr3t@vwxyz234abcdefgh.onion/path failed";
        let output = redact(onion_auth);
        assert!(!output.contains("s3cr3t"));
        assert!(!output.contains("vwxyz234abcdefgh"));
        assert_eq!(output, "GET https://[REDACTED].onion/path failed");

        // Clean URLs followed by email addresses or query params with `@` pass through borrowed.
        for clean in [
            "https://api.example.com/v1/notify?email=alice@example.com",
            "https://api.example.com?email=alice@example.com",
            "https://api.example.com#alice@example.com",
            r#"{"url":"https://api.example.com","email":"alice@example.com"}"#,
        ] {
            let output = redact(clean);
            assert!(matches!(output, Cow::Borrowed(_)), "{clean} -> {output}");
            assert_eq!(output, clean);
        }
    }

    #[test]
    fn provider_auth_jwts_are_redacted() {
        let jwt = "eyJhbGciOiJFUzI1NiIsImtpZCI6IkFCQ0QxMjM0NTYifQ.\
                   eyJpc3MiOiJURUFNSUQxMjMiLCJpYXQiOjE3ODMzNTAwMDB9.\
                   ZXhhbXBsZVNpZ25hdHVyZUJ5dGVzXzEyMzQ1Njc4OTA";
        let input = format!("authorization: bearer {jwt}");

        let output = redact(&input);

        assert!(!output.contains(jwt));
        assert_eq!(output, "authorization: Bearer [REDACTED]");
    }

    #[test]
    fn opaque_oauth_bearer_tokens_are_redacted() {
        let token = "ya29.a0AfH6SMB-opaque_fcm_access_token_123456789";
        let input = format!("authorization: Bearer {token}");

        let output = redact(&input);

        assert!(!output.contains(token));
        assert_eq!(output, "authorization: Bearer [REDACTED]");
    }

    #[test]
    fn adjacent_bearer_token_does_not_hide_relay_url() {
        let token = "AAAAAAAAAAAAAAAAAAAA";
        for scheme in ["wss", "ws", "WSS", "WS"] {
            let input = format!("Bearer {token}{scheme}://relay.secret.example/path");

            let output = redact(&input);

            assert_eq!(output, "Bearer [REDACTED][REDACTED-RELAY-URL]");
        }
    }

    #[test]
    fn adjacent_fcm_token_does_not_hide_relay_url() {
        let token = format!("{}:APA91{}", "fzd".repeat(12), "AbC_-.123".repeat(8));
        let input = format!("{token}wss://relay.secret.example/path");

        let output = redact(&input);

        assert_eq!(output, "[REDACTED-FCM][REDACTED-RELAY-URL]");
    }

    #[test]
    fn pem_private_keys_are_redacted_across_lines() {
        let pem = "-----BEGIN PRIVATE KEY-----\nMIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQg\nsecret+/base64material==\n-----END PRIVATE KEY-----";
        let input = format!("signing failed with key {pem} while loading provider");

        let output = redact(&input);

        assert!(!output.contains("secret+/base64material"));
        assert_eq!(
            output,
            "signing failed with key [REDACTED-PRIVATE-KEY] while loading provider"
        );
    }

    #[test]
    fn truncated_pem_private_keys_are_redacted_to_end_of_input() {
        let pem = "-----BEGIN PRIVATE KEY-----\nMIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEH\nsecret+/base64material==";
        let input = format!("dependency panic included truncated key {pem}");

        let output = redact(&input);

        assert!(!output.contains("secret+/base64material"));
        assert_eq!(
            output,
            "dependency panic included truncated key [REDACTED-PRIVATE-KEY]"
        );
    }

    #[test]
    fn bare_oauth_access_jwts_are_redacted() {
        let jwt = "eyJ0eXAiOiJKV1QiLCJhbGciOiJSUzI1NiJ9.\
                   eyJhdWQiOiJodHRwczovL29hdXRoMi5nb29nbGVhcGlzLmNvbS90b2tlbiJ9.\
                   c2lnbmF0dXJlLXNoYXBlLWJhc2U2NHVybA";
        let input = format!("dependency panic included token {jwt}");

        let output = redact(&input);

        assert!(!output.contains(jwt));
        assert_eq!(output, "dependency panic included token [REDACTED-JWT]");
    }

    #[test]
    fn long_token_shaped_text_without_fcm_separator_passes_through() {
        let input = format!("opaque id {}", "abcDEF0123_-.".repeat(8));

        let output = redact(&input);

        assert!(matches!(output, Cow::Borrowed(_)));
        assert_eq!(output, input.as_str());
    }

    #[test]
    fn short_colon_separated_text_passes_through() {
        let input = "retry policy tiny:example stayed debuggable";

        let output = redact(input);

        assert!(matches!(output, Cow::Borrowed(_)));
        assert_eq!(output, input);
    }

    #[test]
    fn wss_relay_urls_are_redacted() {
        let input = "connect to wss://relay.example.com/v1?auth=abc timed out";

        let output = redact(input);

        assert!(!output.contains("relay.example.com"));
        assert_eq!(output, "connect to [REDACTED-RELAY-URL] timed out");
    }

    #[test]
    fn plaintext_ws_relay_urls_are_redacted() {
        let input = "connect to ws://relay.internal.example.com:4848 failed";

        let output = redact(input);

        assert!(!output.contains("relay.internal.example.com"));
        assert_eq!(output, "connect to [REDACTED-RELAY-URL] failed");
    }

    #[test]
    fn onion_hostnames_are_redacted() {
        let input = "GET http://vwxyz234abcdefgh.onion/path failed";

        let output = redact(input);

        assert!(!output.contains("vwxyz234abcdefgh"));
        assert_eq!(output, "GET http://[REDACTED].onion/path failed");
    }

    #[test]
    fn nsec_keys_are_redacted() {
        let input = "loaded key nsec1qyfxxqmxq8gcrqvpsxqcrqvpsxqcrqvps from env";

        let output = redact(input);

        assert!(!output.contains("nsec1q"));
        assert_eq!(output, "loaded key [REDACTED-NSEC] from env");
    }

    #[test]
    fn adjacent_secret_does_not_hide_relay_url() {
        let input = "nsec1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqwss://relay.secret.example/path";

        let output = redact(input);

        assert!(!output.contains("relay.secret.example"));
        assert_eq!(output, "[REDACTED-NSEC][REDACTED-RELAY-URL]");
    }

    #[test]
    fn multiple_patterns_in_one_message_are_all_redacted() {
        let token = "ab".repeat(32); // 64 hex chars
        let input =
            format!("panicked: wss://relay.onionhost123456.onion failed; retry token {token}");

        let output = redact(&input);

        assert!(!output.contains("onionhost123456"));
        assert!(!output.contains(&token));
        assert_eq!(
            output,
            "panicked: [REDACTED-RELAY-URL] failed; retry token [REDACTED-HEX]"
        );
    }

    #[test]
    fn clean_text_is_returned_borrowed_and_unchanged() {
        let input = "connection refused (os error 111) after 2 retries";

        let output = redact(input);

        assert!(matches!(output, Cow::Borrowed(_)));
        assert_eq!(output, input);
    }

    #[test]
    fn redact_in_place_rewrites_only_dirty_strings() {
        let mut dirty = format!("token {}", "0f".repeat(32));
        redact_in_place(&mut dirty);
        assert_eq!(dirty, "token [REDACTED-HEX]");

        let mut clean = String::from("push dispatch failed with status 503");
        redact_in_place(&mut clean);
        assert_eq!(clean, "push dispatch failed with status 503");
    }

    #[test]
    fn redact_onion_in_text_redacts_onion_urls_and_hosts_while_keeping_clearnet() {
        // Clean ClearNet and already-redacted lines pass through borrowed.
        for clean in [
            "Connected to 'wss://relay.example.com'",
            "Failed to subscribe relay=ws://[REDACTED-ONION]",
            "Connected to 'wss://relay.example/path.onion'",
            "Connected to 'ws://[::1]:8080/path.onion'",
            "Connected to 'wss://foo.onion.example.com'",
            "Entry 1 of relays.onion must have a .onion host",
            "host=foo.onion.example.com",
            "host=..onion",
        ] {
            let output = redact_onion_in_text(clean);
            assert!(matches!(output, Cow::Borrowed(_)), "{clean} -> {output}");
            assert_eq!(output, clean);
        }
        assert!(!is_bare_onion_host("a.onion\u{212A}xxxx"));

        for (input, expected) in [
            (
                "Connected to 'ws://secret123456.onion:8080/relay'",
                "Connected to 'ws://[REDACTED-ONION]'",
            ),
            (
                r#"{"url":"wss://secret123456.onion:443/v1","msg":"Connected to 'ws://other.onion'"}"#,
                r#"{"url":"wss://[REDACTED-ONION]","msg":"Connected to 'ws://[REDACTED-ONION]'"}"#,
            ),
            (
                r#"Sending '["EVENT",{"tags":[["relay","ws://secret.onion"]]}]' to 'ws://secret.onion'"#,
                r#"Sending '["EVENT",{"tags":[["relay","ws://[REDACTED-ONION]"]]}]' to 'ws://[REDACTED-ONION]'"#,
            ),
            (
                "url=wss://secret.onion. and ws://.onion and https://user:pass@secret.onion/api",
                "url=wss://[REDACTED-ONION] and ws://[REDACTED-ONION] and https://[REDACTED-ONION]",
            ),
            (
                "\x1b[3murl\x1b[0m\x1b[2m=\x1b[0mws://secret.onion:8080/relay\x1b[0m",
                "\x1b[3murl\x1b[0m\x1b[2m=\x1b[0mws://[REDACTED-ONION]\x1b[0m",
            ),
            (
                "dialing secret123456.onion:80 and other.onion. failed",
                "dialing [REDACTED-ONION] and [REDACTED-ONION] failed",
            ),
            (
                "\x1b[0msecret123456.onion\x1b[0m",
                "\x1b[0m[REDACTED-ONION]\x1b[0m",
            ),
            (
                "ws://relays.onion and relays.onion:80",
                "ws://[REDACTED-ONION] and [REDACTED-ONION]",
            ),
            (
                "relays=[ws://a.onion/path, wss://b.onion/path]",
                "relays=[ws://[REDACTED-ONION], wss://[REDACTED-ONION]]",
            ),
            (
                "dialing <secret.onion> and hosts=first.onion;second.onion",
                "dialing <[REDACTED-ONION]> and hosts=[REDACTED-ONION];[REDACTED-ONION]",
            ),
            (
                "ws://secret.onion:8080: timed out",
                "ws://[REDACTED-ONION]: timed out",
            ),
            (
                "ws://secret.onion: timed out",
                "ws://[REDACTED-ONION]: timed out",
            ),
            (
                "failed to reach ws://secret.onion:8080.",
                "failed to reach ws://[REDACTED-ONION].",
            ),
            (
                "ws://secret.onion; retrying",
                "ws://[REDACTED-ONION]; retrying",
            ),
            (
                "dialing `ws://secret.onion`",
                "dialing `ws://[REDACTED-ONION]`",
            ),
            (
                "dialing `ws://secret.onion:8080/relay`",
                "dialing `ws://[REDACTED-ONION]`",
            ),
            ("ws://secret.onion!", "ws://[REDACTED-ONION]!"),
            ("ws://secret.onion/relay!", "ws://[REDACTED-ONION]!"),
            ("ws://secret.onion|next", "ws://[REDACTED-ONION]|next"),
            (
                "ws://secret.onion|ws://other.onion",
                "ws://[REDACTED-ONION]|ws://[REDACTED-ONION]",
            ),
            (
                "wss://relay.example.com|secret.onion",
                "wss://relay.example.com|[REDACTED-ONION]",
            ),
            ("tcp://secret.onion:80", "tcp://[REDACTED-ONION]"),
            (
                r#"{"msg":"line1\nsecret.onion\tother.onion\u001bthird.onion"}"#,
                r#"{"msg":"line1\n[REDACTED-ONION]\t[REDACTED-ONION]\u001b[REDACTED-ONION]"}"#,
            ),
            // Unicode Kelvin sign U+212A must not panic under case-insensitive matching.
            ("a.onion\u{212A}xxxx", "[REDACTED-ONION]\u{212A}xxxx"),
        ] {
            let output = redact_onion_in_text(input);
            assert_eq!(output, expected, "{input}");
            assert!(!output.to_ascii_lowercase().contains(".onion"), "{output}");
        }
    }
}
