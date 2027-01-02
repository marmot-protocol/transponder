//! Error and panic reporting to a GlitchTip (Sentry-compatible) instance.
//!
//! Reporting is opt-in: it activates only when a DSN is configured. Transponder's
//! own `ERROR` events are forwarded — first-party only, see `glitchtip_layer` —
//! together with panics, which Sentry's global hook captures from anywhere in the
//! process (not just first-party code). First-party message content is kept clean
//! by the "never log secrets" invariant in AGENTS.md; because the panic hook is
//! not target-scoped, every outgoing event additionally passes through the
//! mechanical redaction backstop in `scrub_event` (see [`crate::redaction`]).

use std::borrow::Cow;
use std::io;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use sentry::integrations::tracing::EventFilter;
use sentry::protocol::{
    Breadcrumb, Context as SentryContext, Envelope, EnvelopeItem, ItemContainer, Log, Request,
    Span, Stacktrace, Transaction, Value,
};
use sentry::{Transport, TransportFactory, TransportOptions};
use tracing::{Level, Subscriber};
use tracing_subscriber::filter::LevelFilter;
use tracing_subscriber::fmt::MakeWriter;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::registry::LookupSpan;
use tracing_subscriber::util::SubscriberInitExt;
use tracing_subscriber::{EnvFilter, Layer, fmt};

use crate::config::GlitchtipConfig;
use crate::redaction;

/// Initialize GlitchTip reporting from configuration.
///
/// Returns `Ok(None)` when no DSN is configured, leaving reporting disabled.
/// When a DSN is set, returns a guard that must be held for the lifetime of the
/// process; dropping it flushes any buffered events. A malformed DSN is a hard
/// startup error rather than a silent no-op, so a misconfiguration surfaces
/// immediately instead of quietly dropping telemetry.
pub fn init(config: &GlitchtipConfig) -> Result<Option<sentry::ClientInitGuard>> {
    let dsn = config.dsn.trim();
    if dsn.is_empty() {
        return Ok(None);
    }

    let dsn: sentry::types::Dsn = dsn.parse().context("Invalid GlitchTip DSN")?;

    let guard = sentry::init(sentry::ClientOptions {
        dsn: Some(dsn),
        release: sentry::release_name!(),
        environment: Some(config.environment.clone().into()),
        traces_sample_rate: config.traces_sample_rate,
        // Never attach request/user PII. This is the default; set explicitly so
        // the intent survives future edits.
        send_default_pii: false,
        before_send: Some(Arc::new(scrub_event)),
        // Send over a transport whose TLS trusts the bundled webpki roots, so
        // error reporting does not depend on the runtime image shipping a system
        // CA store — the same posture as the app's own reqwest client.
        transport: Some(Arc::new(GlitchtipTransportFactory)),
        // `default_integrations` stays enabled (via `..Default::default()`); it
        // registers the panic hook that captures panics. Session tracking is
        // deliberately not compiled in — the `release-health` feature is left
        // off in Cargo.toml.
        ..Default::default()
    });

    Ok(Some(guard))
}

/// Sentry transport factory whose HTTP client trusts the bundled webpki roots.
///
/// reqwest 0.13 (sentry's transport client) verifies TLS against the OS trust
/// store by default; on the distroless runtime that store may be absent, which
/// would make GlitchTip delivery fail silently. Injecting a client built with
/// the bundled Mozilla roots keeps reporting self-contained.
struct GlitchtipTransportFactory;

impl TransportFactory for GlitchtipTransportFactory {
    fn create_transport_with_options(&self, options: TransportOptions) -> Arc<dyn Transport> {
        let transport = sentry::transports::ReqwestHttpTransportOptions::from(options)
            .with_client(glitchtip_http_client())
            .build();
        Arc::new(ScrubbingTransport::new(Arc::new(transport)))
    }
}

/// Final outbound redaction guard for envelope item types that do not pass
/// through `before_send`, such as performance transactions.
struct ScrubbingTransport {
    inner: Arc<dyn Transport>,
}

impl ScrubbingTransport {
    fn new(inner: Arc<dyn Transport>) -> Self {
        Self { inner }
    }
}

impl Transport for ScrubbingTransport {
    fn send_envelope(&self, envelope: Envelope) {
        self.inner.send_envelope(scrub_envelope(envelope));
    }

    fn flush(&self, timeout: Duration) -> bool {
        self.inner.flush(timeout)
    }

    fn shutdown(&self, timeout: Duration) -> bool {
        self.inner.shutdown(timeout)
    }
}

/// Build the GlitchTip HTTP client: rustls with the `ring` provider, trusting
/// only the bundled webpki root certificates (no dependency on a system CA
/// store). The explicit provider keeps this off `aws-lc-rs` and independent of
/// any process-wide default.
fn glitchtip_http_client() -> reqwest13::Client {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());

    // rustls deprecates `ring` (no post-quantum key exchange); it is still the
    // chosen provider so the build stays off aws-lc-rs. Behaviour is unchanged.
    #[allow(deprecated)]
    let tls_config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .expect("ring provider supports the default TLS protocol versions")
    .with_root_certificates(roots)
    .with_no_client_auth();

    reqwest13::Client::builder()
        .tls_backend_preconfigured(tls_config)
        .build()
        .expect("building the GlitchTip HTTP client should not fail")
}

/// Tracing layer that forwards events to GlitchTip.
///
/// Captures **only** `ERROR` events emitted by transponder's own code; every
/// other level and every dependency-crate event is dropped before it can reach
/// GlitchTip. The target scope is the privacy boundary: dependency errors
/// (`reqwest`, `hyper`, `nostr_sdk`, `tungstenite`, …) routinely embed URLs, and
/// the APNs request URL carries a device token. Restricting capture to the
/// `transponder` target — whose `ERROR` sites are audited to carry no secret
/// material — keeps that data out of the sink.
///
/// The layer is a no-op when no client is initialized, so it is always safe to
/// attach whether or not GlitchTip is configured.
pub(crate) fn glitchtip_layer<S>() -> impl Layer<S>
where
    S: Subscriber + for<'a> LookupSpan<'a>,
{
    sentry::integrations::tracing::layer()
        .event_filter(|metadata| capture_decision(*metadata.level(), metadata.target()))
        // Independent of the console `EnvFilter`/`RUST_LOG`: only `ERROR` events
        // are ever handed to this layer, and they always are.
        .with_filter(LevelFilter::ERROR)
}

/// The GlitchTip capture policy: forward only first-party `ERROR` events as
/// events; drop everything else. This is the privacy boundary — dependency-crate
/// events and non-error levels never reach the sink. (`glitchtip_layer` also
/// pre-filters to `ERROR` via `with_filter`; this stays self-contained so the
/// policy is correct regardless of that.)
fn capture_decision(level: Level, target: &str) -> EventFilter {
    if level == Level::ERROR && is_first_party_target(target) {
        EventFilter::Event
    } else {
        EventFilter::Ignore
    }
}

/// Whether a tracing target belongs to transponder's own crate.
///
/// This is the privacy boundary for error reporting: only first-party events are
/// forwarded, so dependency-crate messages (which can embed relay URLs or the
/// APNs device-token URL) never reach GlitchTip. Matches the crate root and any
/// of its modules, but not an unrelated crate whose name merely begins with
/// `transponder`.
fn is_first_party_target(target: &str) -> bool {
    target == "transponder" || target.starts_with("transponder::")
}

/// Scrub every outgoing event immediately before it is sent.
///
/// This runs for both tracing-captured errors and panic events, so it is the one
/// choke point that sees everything leaving the process. It drops host- and
/// identity-bearing metadata (`server_name`, `user`, and non-allowlisted typed
/// contexts such as `Os`/`Device`/`Runtime`) and mechanically redacts
/// secret-shaped substrings (see [`crate::redaction`]) from the event culprit,
/// transaction, message, log-entry fields, exception types and values, thread
/// names, stack-frame locals, breadcrumbs, request fields, tags, allowlisted
/// contexts (`Other` and `Trace`), and extra values.
///
/// The redaction is a backstop, not the primary guarantee: first-party sites
/// still must never put secrets in `error!`/`panic!`/`expect`/`unwrap` messages
/// (see AGENTS.md). The backstop exists for the one path that discipline cannot
/// reach — panics raised inside dependencies, which the global panic hook
/// forwards without target scoping.
fn scrub_event(
    mut event: sentry::protocol::Event<'static>,
) -> Option<sentry::protocol::Event<'static>> {
    scrub_event_fields(&mut event);
    Some(event)
}

fn scrub_event_fields(event: &mut sentry::protocol::Event<'static>) {
    event.server_name = None;
    event.user = None;

    if let Some(culprit) = event.culprit.as_mut() {
        redaction::redact_in_place(culprit);
    }

    if let Some(transaction) = event.transaction.as_mut() {
        redaction::redact_in_place(transaction);
    }

    if let Some(message) = event.message.as_mut() {
        redaction::redact_in_place(message);
    }

    if let Some(logentry) = event.logentry.as_mut() {
        redaction::redact_in_place(&mut logentry.message);
        for param in &mut logentry.params {
            redact_value(param);
        }
    }

    for exception in &mut event.exception.values {
        redaction::redact_in_place(&mut exception.ty);
        if let Some(value) = exception.value.as_mut() {
            redaction::redact_in_place(value);
        }
        if let Some(stacktrace) = exception.stacktrace.as_mut() {
            scrub_stacktrace(stacktrace);
        }
        if let Some(raw_stacktrace) = exception.raw_stacktrace.as_mut() {
            scrub_stacktrace(raw_stacktrace);
        }
    }

    if let Some(stacktrace) = event.stacktrace.as_mut() {
        scrub_stacktrace(stacktrace);
    }

    for thread in &mut event.threads.values {
        if let Some(name) = thread.name.as_mut() {
            redaction::redact_in_place(name);
        }
        if let Some(stacktrace) = thread.stacktrace.as_mut() {
            scrub_stacktrace(stacktrace);
        }
        if let Some(raw_stacktrace) = thread.raw_stacktrace.as_mut() {
            scrub_stacktrace(raw_stacktrace);
        }
    }

    for breadcrumb in &mut event.breadcrumbs.values {
        scrub_breadcrumb(breadcrumb);
    }

    if let Some(request) = event.request.as_mut() {
        scrub_request(request);
    }

    scrub_tags(&mut event.tags);
    scrub_contexts(&mut event.contexts);
    scrub_values(&mut event.extra);
}

fn scrub_envelope(envelope: Envelope) -> Envelope {
    if envelope.items().next().is_none() {
        return envelope;
    }

    let headers = envelope.headers().clone();
    let mut scrubbed = Envelope::new().with_headers(headers);
    for item in envelope.into_items() {
        if let Some(item) = scrub_envelope_item(item) {
            scrubbed.add_item(item);
        }
    }
    scrubbed
}

fn scrub_envelope_item(item: EnvelopeItem) -> Option<EnvelopeItem> {
    match item {
        // Events already passed through `before_send`; scrubbing them again
        // would duplicate the entire regex walk and allocation pipeline.
        EnvelopeItem::Event(event) => Some(EnvelopeItem::Event(event)),
        EnvelopeItem::Transaction(mut transaction) => {
            scrub_transaction(&mut transaction);
            Some(EnvelopeItem::Transaction(transaction))
        }
        EnvelopeItem::ItemContainer(ItemContainer::Logs(mut logs)) => {
            for log in &mut logs {
                scrub_log(log);
            }
            Some(EnvelopeItem::ItemContainer(ItemContainer::Logs(logs)))
        }
        // No other envelope category is enabled by this service. Drop any that
        // nevertheless appears instead of letting a future Sentry integration
        // create a new, unredacted secret-egress path.
        _ => None,
    }
}

fn scrub_transaction(transaction: &mut Transaction<'static>) {
    transaction.server_name = None;
    transaction.user = None;

    if let Some(name) = transaction.name.as_mut() {
        redaction::redact_in_place(name);
    }

    if let Some(request) = transaction.request.as_mut() {
        scrub_request(request);
    }

    scrub_tags(&mut transaction.tags);
    scrub_contexts(&mut transaction.contexts);
    scrub_values(&mut transaction.extra);

    for span in &mut transaction.spans {
        scrub_span(span);
    }
}

fn scrub_span(span: &mut Span) {
    if let Some(op) = span.op.as_mut() {
        redaction::redact_in_place(op);
    }
    if let Some(description) = span.description.as_mut() {
        redaction::redact_in_place(description);
    }

    scrub_tags(&mut span.tags);
    scrub_values(&mut span.data);
}

fn scrub_breadcrumb(breadcrumb: &mut Breadcrumb) {
    redaction::redact_in_place(&mut breadcrumb.ty);
    if let Some(category) = breadcrumb.category.as_mut() {
        redaction::redact_in_place(category);
    }
    if let Some(message) = breadcrumb.message.as_mut() {
        redaction::redact_in_place(message);
    }

    scrub_values(&mut breadcrumb.data);
}

fn scrub_log(log: &mut Log) {
    redaction::redact_in_place(&mut log.body);
    for attribute in log.attributes.values_mut() {
        redact_value(&mut attribute.0);
    }
}

fn scrub_request(request: &mut Request) {
    if let Some(url) = request.url.as_mut()
        && let std::borrow::Cow::Owned(redacted) = redaction::redact(url.as_str())
    {
        // Redaction replacements are URL-safe in the request shapes we handle.
        // If that invariant changes, dropping the URL is safer than forwarding
        // the original secret-bearing value.
        request.url = redacted.parse().ok();
    }
    if let Some(method) = request.method.as_mut() {
        redaction::redact_in_place(method);
    }
    if let Some(data) = request.data.as_mut() {
        redaction::redact_in_place(data);
    }
    if let Some(query_string) = request.query_string.as_mut() {
        redaction::redact_in_place(query_string);
    }
    if let Some(cookies) = request.cookies.as_mut() {
        redaction::redact_in_place(cookies);
    }

    scrub_tags(&mut request.headers);
    scrub_tags(&mut request.env);
}

fn scrub_tags(tags: &mut sentry::protocol::Map<String, String>) {
    for value in tags.values_mut() {
        redaction::redact_in_place(value);
    }
}

fn scrub_stacktrace(stacktrace: &mut Stacktrace) {
    for frame in &mut stacktrace.frames {
        scrub_values(&mut frame.vars);
    }
}

fn scrub_contexts(contexts: &mut sentry::protocol::Map<String, SentryContext>) {
    contexts.retain(|_, context| match context {
        SentryContext::Other(fields) => {
            scrub_values(fields);
            true
        }
        SentryContext::Trace(trace) => {
            if let Some(op) = trace.op.as_mut() {
                redaction::redact_in_place(op);
            }
            if let Some(description) = trace.description.as_mut() {
                redaction::redact_in_place(description);
            }
            if let Some(origin) = trace.origin.as_mut() {
                redaction::redact_in_place(origin);
            }
            scrub_values(&mut trace.data);
            true
        }
        // Drop host- and environment-identifying contexts (`Os`, `Device`,
        // `Runtime`, `Gpu`, `Browser`, `App`, `Otel`, `Response`) as well as
        // any future `#[non_exhaustive]` variant. `ContextIntegration` injects
        // `Os`/`Device`/`Runtime` by default; dropping non-allowlisted contexts
        // keeps host topology out of reports (matching `server_name = None`)
        // and fails closed against future typed contexts.
        _ => false,
    });
}

fn scrub_values(values: &mut sentry::protocol::Map<String, Value>) {
    for value in values.values_mut() {
        redact_value(value);
    }
}

fn redact_value(value: &mut Value) {
    match value {
        Value::String(text) => redaction::redact_in_place(text),
        Value::Array(values) => {
            for value in values {
                redact_value(value);
            }
        }
        Value::Object(fields) => {
            for value in fields.values_mut() {
                redact_value(value);
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
}

/// Initialize the tracing subscriber based on configuration.
///
/// Configured `.onion` relay hostnames in `onion_relays` are redacted from
/// formatted console output across both first-party code and dependency crates
/// (such as `nostr_sdk` and Arti), while ClearNet relay URLs stay visible.
pub fn init_logging(config: &crate::config::LoggingConfig, onion_relays: &[String]) -> Result<()> {
    let filter = logging_filter(config)?;

    // `logging.format` is a validated enum, so there is no silent fallthrough
    // for typos and no undocumented "off" blackout arm: silencing console
    // output is `logging.level = "off"`, which keeps the subscriber installed.
    // The `EnvFilter` is attached per-layer to the fmt layer only, so it never
    // gates the GlitchTip layer: error reporting stays independent of console
    // verbosity — a tightened `RUST_LOG` or `level = "off"` does not silence
    // it. The GlitchTip layer carries its own ERROR-level filter (see
    // `telemetry`).
    let console_layer = console_layer(config.format, filter, std::io::stdout, onion_relays);

    tracing_subscriber::registry()
        .with(console_layer)
        .with(glitchtip_layer())
        .init();

    Ok(())
}

/// Validated, deduplicated list of configured lowercase pure-ASCII `.onion`
/// hostnames ordered longest-first so a configured subdomain matches before a
/// shorter configured suffix.
#[derive(Clone, Debug, Default)]
struct ConfiguredOnionHosts(Arc<[String]>);

impl ConfiguredOnionHosts {
    fn from_relays(onion_relays: &[String]) -> Self {
        let mut hosts: Vec<String> = onion_relays
            .iter()
            .filter_map(|raw| {
                let url = nostr_sdk::prelude::Url::parse(raw.trim()).ok()?;
                let domain = url.domain()?;
                let normalized = domain.trim_end_matches('.').to_ascii_lowercase();
                let prefix = normalized.strip_suffix(".onion")?;
                if prefix.is_empty()
                    || !normalized.is_ascii()
                    || prefix.split('.').any(str::is_empty)
                {
                    return None;
                }
                Some(normalized)
            })
            .collect();
        // Longest-first guarantees a configured subdomain matches before any
        // shorter configured suffix; lexicographic tie-breaking makes `dedup`
        // remove duplicates deterministically.
        hosts.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
        hosts.dedup();
        Self(Arc::from(hosts))
    }

    fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Replace ASCII case-insensitive occurrences of any configured `.onion`
    /// hostname in `input` with `[REDACTED-ONION]` using a single-pass,
    /// O(1)-stack iterative byte scan.
    ///
    /// Because every pattern byte is pure ASCII (`0x00..=0x7F`), matches inside
    /// valid UTF-8 always start and end on UTF-8 character boundaries.
    fn redact<'a>(&self, input: &'a str) -> Cow<'a, str> {
        if self.0.is_empty() || !contains_onion_ascii(input) {
            return Cow::Borrowed(input);
        }

        let bytes = input.as_bytes();
        let mut output: Option<String> = None;
        let mut copied_up_to = 0;
        let mut i = 0;

        while i < bytes.len() {
            let remaining = &bytes[i..];
            let matched_len = self.0.iter().find_map(|host| {
                let needle = host.as_bytes();
                (remaining.len() >= needle.len()
                    && remaining[..needle.len()].eq_ignore_ascii_case(needle))
                .then_some(needle.len())
            });

            if let Some(len) = matched_len {
                let buf = output.get_or_insert_with(|| String::with_capacity(input.len()));
                buf.push_str(&input[copied_up_to..i]);
                buf.push_str("[REDACTED-ONION]");
                i += len;
                copied_up_to = i;
            } else {
                i += 1;
            }
        }

        match output {
            Some(mut buf) => {
                buf.push_str(&input[copied_up_to..]);
                Cow::Owned(buf)
            }
            None => Cow::Borrowed(input),
        }
    }
}

fn contains_onion_ascii(input: &str) -> bool {
    input
        .as_bytes()
        .windows(6)
        .any(|window| window.eq_ignore_ascii_case(b".onion"))
}

/// `MakeWriter` adapter that buffers each rendered console log event and
/// redacts configured `.onion` hostnames before flushing to the underlying
/// writer.
///
/// When no `.onion` relays are configured, writes pass straight through without
/// buffering, scanning, or allocating. When `.onion` relays are configured,
/// every crate writing to the console subscriber — including `nostr_sdk` and
/// Arti — is covered regardless of `RUST_LOG`, while ClearNet URLs stay intact.
struct OnionRedactingMakeWriter<M> {
    inner: M,
    hosts: ConfiguredOnionHosts,
}

impl<'a, M> MakeWriter<'a> for OnionRedactingMakeWriter<M>
where
    M: MakeWriter<'a>,
{
    type Writer = OnionRedactingWriter<M::Writer>;

    fn make_writer(&'a self) -> Self::Writer {
        OnionRedactingWriter {
            inner: self.inner.make_writer(),
            hosts: self.hosts.clone(),
            buf: Vec::new(),
        }
    }
}

struct OnionRedactingWriter<W: io::Write> {
    inner: W,
    hosts: ConfiguredOnionHosts,
    buf: Vec<u8>,
}

impl<W: io::Write> OnionRedactingWriter<W> {
    fn flush_redacted(&mut self) -> io::Result<()> {
        if self.buf.is_empty() {
            return Ok(());
        }
        let text = String::from_utf8_lossy(&self.buf);
        let redacted = self.hosts.redact(&text);
        let result = self.inner.write_all(redacted.as_bytes());
        self.buf.clear();
        result
    }
}

impl<W: io::Write> io::Write for OnionRedactingWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.hosts.is_empty() {
            return self.inner.write(buf);
        }
        self.buf.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.flush_redacted()?;
        self.inner.flush()
    }
}

impl<W: io::Write> Drop for OnionRedactingWriter<W> {
    fn drop(&mut self) {
        let _ = self.flush_redacted();
    }
}

/// Build the formatted console tracing layer with configured `.onion` hostname
/// redaction applied to every rendered log event (first-party and dependency
/// crates alike).
pub(crate) fn console_layer<S, M>(
    format: crate::config::LogFormat,
    filter: EnvFilter,
    writer: M,
    onion_relays: &[String],
) -> Box<dyn Layer<S> + Send + Sync>
where
    S: Subscriber + for<'a> LookupSpan<'a>,
    M: for<'a> MakeWriter<'a> + Send + Sync + 'static,
{
    let writer = OnionRedactingMakeWriter {
        inner: writer,
        hosts: ConfiguredOnionHosts::from_relays(onion_relays),
    };
    match format {
        crate::config::LogFormat::Json => fmt::layer()
            .json()
            .with_writer(writer)
            .with_filter(filter)
            .boxed(),
        crate::config::LogFormat::Pretty => fmt::layer()
            .pretty()
            .with_writer(writer)
            .with_filter(filter)
            .boxed(),
    }
}

fn logging_filter(config: &crate::config::LoggingConfig) -> Result<EnvFilter> {
    logging_filter_from_env(config, std::env::var(EnvFilter::DEFAULT_ENV))
}

fn logging_filter_from_env(
    config: &crate::config::LoggingConfig,
    env_filter: std::result::Result<String, std::env::VarError>,
) -> Result<EnvFilter> {
    match env_filter {
        Ok(env_filter) => EnvFilter::try_new(&env_filter)
            .with_context(|| format!("invalid RUST_LOG filter: {env_filter}")),
        Err(std::env::VarError::NotPresent) => configured_logging_filter(&config.level),
        Err(error) => Err(error).context("invalid RUST_LOG environment variable"),
    }
}

fn configured_logging_filter(level: &str) -> Result<EnvFilter> {
    EnvFilter::try_new(level).with_context(|| format!("invalid logging.level filter: {level}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config_with_dsn(dsn: &str) -> GlitchtipConfig {
        GlitchtipConfig {
            dsn: zeroize::Zeroizing::new(dsn.to_string()),
            environment: "test".to_string(),
            traces_sample_rate: 0.0,
        }
    }

    #[test]
    fn init_is_disabled_without_a_dsn() {
        let guard = init(&config_with_dsn("")).expect("an empty DSN should disable, not error");
        assert!(guard.is_none());
    }

    #[test]
    fn init_treats_a_whitespace_dsn_as_disabled() {
        let guard = init(&config_with_dsn("   \n\t ")).expect("a blank DSN should disable");
        assert!(guard.is_none());
    }

    #[test]
    fn init_rejects_a_malformed_dsn() {
        // `expect_err` is unavailable here: `ClientInitGuard` is not `Debug`, so
        // inspect the error through `.err()` instead.
        let error = init(&config_with_dsn("not-a-valid-dsn"))
            .err()
            .expect("a malformed DSN must fail loudly");
        assert!(error.to_string().contains("Invalid GlitchTip DSN"));
    }

    // `EventFilter` is a bitflags type without `PartialEq`, so compare `.bits()`.
    #[test]
    fn capture_decision_forwards_first_party_errors() {
        let event = EventFilter::Event.bits();
        assert_eq!(capture_decision(Level::ERROR, "transponder").bits(), event);
        assert_eq!(
            capture_decision(Level::ERROR, "transponder::push::retry").bits(),
            event
        );
    }

    #[test]
    fn capture_decision_drops_non_errors_and_third_party() {
        let ignore = EventFilter::Ignore.bits();
        // Lower levels are dropped even from first-party code (they may carry
        // tokens/URLs per AGENTS.md).
        assert_eq!(capture_decision(Level::WARN, "transponder").bits(), ignore);
        assert_eq!(
            capture_decision(Level::INFO, "transponder::nostr::client").bits(),
            ignore
        );
        // Dependency-crate errors never reach the sink, even at ERROR level.
        assert_eq!(capture_decision(Level::ERROR, "reqwest").bits(), ignore);
        assert_eq!(
            capture_decision(Level::ERROR, "hyper::client::conn").bits(),
            ignore
        );
    }

    #[test]
    fn first_party_targets_are_captured() {
        assert!(is_first_party_target("transponder"));
        assert!(is_first_party_target("transponder::push::retry"));
        assert!(is_first_party_target("transponder::nostr::client"));
    }

    #[test]
    fn third_party_and_lookalike_targets_are_excluded() {
        assert!(!is_first_party_target("nostr_sdk"));
        assert!(!is_first_party_target("reqwest"));
        assert!(!is_first_party_target("hyper::client::conn"));
        // A crate whose name merely starts with "transponder" is not first-party.
        assert!(!is_first_party_target("transponderx"));
        assert!(!is_first_party_target("transponder_utils"));
    }

    #[test]
    fn glitchtip_http_client_builds_with_bundled_roots() {
        // Exercises the load-bearing transport path: a rustls config using the
        // `ring` provider + bundled webpki roots, injected into a reqwest client.
        // Hermetic — constructs the client, makes no network call.
        let _client = glitchtip_http_client();
    }

    #[test]
    fn scrub_event_drops_the_server_name() {
        let event = sentry::protocol::Event {
            server_name: Some("internal-host-01".into()),
            ..Default::default()
        };

        let scrubbed = scrub_event(event).expect("the scrubber keeps the event");

        assert!(scrubbed.server_name.is_none());
    }

    #[test]
    fn scrub_event_redacts_a_device_token_url_in_the_message() {
        // The shape of a dependency panic that embeds an APNs request URL.
        let event = sentry::protocol::Event {
            message: Some(
                "request to https://api.push.apple.com/3/device/0a1b2c3d4e5f60718293a4b5c6d7e8f9 \
                 failed"
                    .into(),
            ),
            ..Default::default()
        };

        let scrubbed = scrub_event(event).expect("the scrubber keeps the event");

        let message = scrubbed.message.expect("the message is kept");
        assert!(!message.contains("0a1b2c3d4e5f60718293a4b5c6d7e8f9"));
        assert!(message.contains("/3/device/[REDACTED]"));
    }

    #[test]
    fn scrub_event_redacts_request_url_and_method() {
        let token = "0a1b2c3d4e5f60718293a4b5c6d7e8f9";
        let event = sentry::protocol::Event {
            request: Some(sentry::protocol::Request {
                url: Some(
                    format!("https://api.push.apple.com/3/device/{token}")
                        .parse()
                        .expect("test URL is valid"),
                ),
                method: Some(format!("Bearer ya29.{token}")),
                ..Default::default()
            }),
            ..Default::default()
        };

        let scrubbed = scrub_event(event).expect("the scrubber keeps the event");
        let request = scrubbed.request.expect("the request is kept");

        assert!(
            !request
                .url
                .expect("the URL remains valid")
                .as_str()
                .contains(token)
        );
        assert_eq!(request.method.as_deref(), Some("Bearer [REDACTED]"));
    }

    #[test]
    fn scrub_envelope_drops_unsupported_item_categories() {
        let attachment = sentry::protocol::Attachment {
            buffer: b"secret attachment".to_vec(),
            filename: "panic.txt".to_string(),
            ..Default::default()
        };
        let scrubbed = scrub_envelope(EnvelopeItem::Attachment(attachment).into());

        assert!(scrubbed.into_items().next().is_none());
    }

    #[test]
    fn scrub_event_redacts_exception_values_and_log_entries() {
        let hex_token = "ab".repeat(32); // 64 hex chars
        let event = sentry::protocol::Event {
            logentry: Some(sentry::protocol::LogEntry {
                message: format!("relay wss://relay.example.com/ws dropped; token {hex_token}"),
                params: vec![
                    sentry::protocol::Value::String("key nsec1qs0v6yz2mwqzzz9".into()),
                    sentry::protocol::Value::from(42),
                    sentry::protocol::Value::Object({
                        let mut fields = sentry::protocol::value::Map::new();
                        fields.insert(
                            "relays".to_string(),
                            sentry::protocol::Value::Array(vec![sentry::protocol::Value::String(
                                "wss://nestedrelay23456789.onion".into(),
                            )]),
                        );
                        fields
                    }),
                ],
            }),
            breadcrumbs: sentry::protocol::Values {
                values: vec![sentry::protocol::Breadcrumb {
                    timestamp: std::time::SystemTime::UNIX_EPOCH,
                    ty: "default".into(),
                    category: None,
                    level: sentry::Level::Info,
                    message: Some("sent via wss://breadcrumb23456789.onion".into()),
                    data: sentry::protocol::Map::from_iter([(
                        "key".to_string(),
                        sentry::protocol::Value::String("nsec1qqqqqqqqqqqqqqq".into()),
                    )]),
                }],
            },
            exception: sentry::protocol::Values {
                values: vec![sentry::protocol::Exception {
                    ty: "panic".into(),
                    value: Some(format!("connect to abcdefgh23456789.onion: {hex_token}")),
                    ..Default::default()
                }],
            },
            ..Default::default()
        };

        let scrubbed = scrub_event(event).expect("the scrubber keeps the event");

        let logentry = scrubbed.logentry.expect("the log entry is kept");
        assert!(!logentry.message.contains("relay.example.com"));
        assert!(!logentry.message.contains(&hex_token));
        assert!(logentry.message.contains("[REDACTED-RELAY-URL]"));
        assert_eq!(
            logentry.params[0],
            sentry::protocol::Value::String("key [REDACTED-NSEC]".into())
        );
        // Non-string params pass through untouched.
        assert_eq!(logentry.params[1], sentry::protocol::Value::from(42));
        assert_eq!(
            logentry.params[2],
            sentry::protocol::Value::Object({
                let mut fields = sentry::protocol::value::Map::new();
                fields.insert(
                    "relays".to_string(),
                    sentry::protocol::Value::Array(vec![sentry::protocol::Value::String(
                        "[REDACTED-RELAY-URL]".into(),
                    )]),
                );
                fields
            })
        );

        let exception = &scrubbed.exception.values[0];
        let value = exception.value.as_deref().expect("the value is kept");
        assert!(!value.contains("abcdefgh23456789"));
        assert!(!value.contains(&hex_token));
        assert!(value.contains("[REDACTED].onion"));
        assert!(value.contains("[REDACTED-HEX]"));

        let breadcrumb = &scrubbed.breadcrumbs.values[0];
        assert_eq!(
            breadcrumb.message.as_deref(),
            Some("sent via [REDACTED-RELAY-URL]")
        );
        assert_eq!(
            breadcrumb.data.get("key"),
            Some(&sentry::protocol::Value::String("[REDACTED-NSEC]".into()))
        );
    }

    #[test]
    fn scrub_event_redacts_structured_tags_contexts_and_extra_values() {
        let mut context_fields = sentry::protocol::Map::new();
        context_fields.insert(
            "relay".to_string(),
            sentry::protocol::Value::String("wss://secretrelay23456789.onion".into()),
        );
        context_fields.insert(
            "nested".to_string(),
            sentry::protocol::Value::Array(vec![sentry::protocol::Value::Object({
                let mut fields = sentry::protocol::value::Map::new();
                fields.insert(
                    "key".to_string(),
                    sentry::protocol::Value::String("nsec1qs0v6yz2mwqzzz9".into()),
                );
                fields
            })]),
        );

        let mut extra = sentry::protocol::Map::new();
        extra.insert(
            "transport".to_string(),
            sentry::protocol::Value::String(
                "https://api.push.apple.com/3/device/0a1b2c3d4e5f60718293a4b5c6d7e8f9".into(),
            ),
        );

        let event = sentry::protocol::Event {
            tags: sentry::protocol::Map::from_iter([(
                "relay".to_string(),
                "wss://tagrelay23456789.onion".to_string(),
            )]),
            contexts: sentry::protocol::Map::from_iter([(
                "Rust Tracing Fields".to_string(),
                sentry::protocol::Context::Other(context_fields),
            )]),
            extra,
            ..Default::default()
        };

        let scrubbed = scrub_event(event).expect("the scrubber keeps the event");

        let tag = scrubbed.tags.get("relay").expect("the tag is kept");
        assert_eq!(tag, "[REDACTED-RELAY-URL]");

        let sentry::protocol::Context::Other(fields) = scrubbed
            .contexts
            .get("Rust Tracing Fields")
            .expect("the context is kept")
        else {
            panic!("structured tracing fields should stay in an Other context");
        };
        assert_eq!(
            fields.get("relay"),
            Some(&sentry::protocol::Value::String(
                "[REDACTED-RELAY-URL]".into()
            ))
        );
        let nested = fields
            .get("nested")
            .expect("the nested context value is kept");
        assert_eq!(
            nested,
            &sentry::protocol::Value::Array(vec![sentry::protocol::Value::Object({
                let mut fields = sentry::protocol::value::Map::new();
                fields.insert(
                    "key".to_string(),
                    sentry::protocol::Value::String("[REDACTED-NSEC]".into()),
                );
                fields
            })])
        );

        let extra_value = scrubbed
            .extra
            .get("transport")
            .expect("the extra value is kept");
        assert_eq!(
            extra_value,
            &sentry::protocol::Value::String(
                "https://api.push.apple.com/3/device/[REDACTED]".into()
            )
        );
    }

    #[test]
    fn scrub_envelope_redacts_transaction_and_span_payloads() {
        let mut span = sentry::protocol::Span::new();
        span.op = Some("connect wss://span-op23456789.onion".into());
        span.description = Some("relay wss://span-description23456789.onion".into());
        span.tags = sentry::protocol::Map::from_iter([(
            "relay".to_string(),
            "wss://span-tag23456789.onion".to_string(),
        )]);
        span.data = sentry::protocol::Map::from_iter([(
            "nested".to_string(),
            sentry::protocol::Value::Array(vec![sentry::protocol::Value::String(
                "nsec1spansecret".into(),
            )]),
        )]);

        let mut context_fields = sentry::protocol::Map::new();
        context_fields.insert(
            "relay".to_string(),
            sentry::protocol::Value::String("wss://transaction-context23456789.onion".into()),
        );

        let transaction = sentry::protocol::Transaction {
            name: Some("publish wss://transaction-name23456789.onion".into()),
            tags: sentry::protocol::Map::from_iter([(
                "relay".to_string(),
                "wss://transaction-tag23456789.onion".to_string(),
            )]),
            extra: sentry::protocol::Map::from_iter([(
                "request".to_string(),
                sentry::protocol::Value::String(
                    "https://api.push.apple.com/3/device/0a1b2c3d4e5f60718293a4b5c6d7e8f9".into(),
                ),
            )]),
            spans: vec![span],
            contexts: sentry::protocol::Map::from_iter([
                (
                    "Rust Tracing Fields".to_string(),
                    sentry::protocol::Context::Other(context_fields),
                ),
                (
                    "os".to_string(),
                    sentry::protocol::OsContext {
                        name: Some("Linux".into()),
                        ..Default::default()
                    }
                    .into(),
                ),
                (
                    "trace".to_string(),
                    sentry::protocol::TraceContext {
                        description: Some("wss://tx-trace23456789.onion".into()),
                        ..Default::default()
                    }
                    .into(),
                ),
            ]),
            user: Some(sentry::protocol::User {
                id: Some("tx-user".into()),
                ..Default::default()
            }),
            server_name: Some("internal-host-01".into()),
            ..Default::default()
        };

        let scrubbed = scrub_envelope(transaction.into());
        let mut items = scrubbed.into_items();
        let Some(sentry::protocol::EnvelopeItem::Transaction(transaction)) = items.next() else {
            panic!("the scrubbed envelope should retain the transaction item");
        };
        assert!(items.next().is_none());

        assert!(transaction.server_name.is_none());
        assert!(transaction.user.is_none());
        assert!(!transaction.contexts.contains_key("os"));
        let sentry::protocol::Context::Trace(trace) = transaction
            .contexts
            .get("trace")
            .expect("the trace context is kept")
        else {
            panic!("trace context should stay a Trace variant");
        };
        assert_eq!(trace.description.as_deref(), Some("[REDACTED-RELAY-URL]"));
        assert_eq!(
            transaction.name.as_deref(),
            Some("publish [REDACTED-RELAY-URL]")
        );
        assert_eq!(
            transaction.tags.get("relay"),
            Some(&"[REDACTED-RELAY-URL]".to_string())
        );
        assert_eq!(
            transaction.extra.get("request"),
            Some(&sentry::protocol::Value::String(
                "https://api.push.apple.com/3/device/[REDACTED]".into()
            ))
        );

        let sentry::protocol::Context::Other(fields) = transaction
            .contexts
            .get("Rust Tracing Fields")
            .expect("the transaction context is kept")
        else {
            panic!("transaction context should stay in an Other context");
        };
        assert_eq!(
            fields.get("relay"),
            Some(&sentry::protocol::Value::String(
                "[REDACTED-RELAY-URL]".into()
            ))
        );

        let span = &transaction.spans[0];
        assert_eq!(span.op.as_deref(), Some("connect [REDACTED-RELAY-URL]"));
        assert_eq!(
            span.description.as_deref(),
            Some("relay [REDACTED-RELAY-URL]")
        );
        assert_eq!(
            span.tags.get("relay"),
            Some(&"[REDACTED-RELAY-URL]".to_string())
        );
        assert_eq!(
            span.data.get("nested"),
            Some(&sentry::protocol::Value::Array(vec![
                sentry::protocol::Value::String("[REDACTED-NSEC]".into())
            ]))
        );
    }

    #[test]
    fn scrub_event_leaves_clean_messages_untouched() {
        let event = sentry::protocol::Event {
            message: Some("push dispatch failed with status 503".into()),
            exception: sentry::protocol::Values {
                values: vec![sentry::protocol::Exception {
                    ty: "panic".into(),
                    value: Some("index out of bounds: the len is 3".into()),
                    ..Default::default()
                }],
            },
            ..Default::default()
        };

        let scrubbed = scrub_event(event).expect("the scrubber keeps the event");

        assert_eq!(
            scrubbed.message.as_deref(),
            Some("push dispatch failed with status 503")
        );
        assert_eq!(
            scrubbed.exception.values[0].value.as_deref(),
            Some("index out of bounds: the len is 3")
        );
    }

    #[test]
    fn scrub_event_strips_user_and_redacts_culprit_exception_ty_and_stacktrace_vars() {
        let frame_with_secret = |secret: &str| sentry::protocol::Frame {
            function: Some("transponder::push::send".into()),
            vars: sentry::protocol::Map::from_iter([(
                "token".to_string(),
                sentry::protocol::Value::String(secret.into()),
            )]),
            ..Default::default()
        };

        let event = sentry::protocol::Event {
            culprit: Some("relay wss://culprit23456789.onion".into()),
            user: Some(sentry::protocol::User {
                id: Some("user-42".into()),
                email: Some("alice@example.com".into()),
                username: Some("alice".into()),
                ..Default::default()
            }),
            exception: sentry::protocol::Values {
                values: vec![sentry::protocol::Exception {
                    ty: "Panic(nsec1exceptiontypesecret)".into(),
                    value: Some("failed".into()),
                    stacktrace: Some(sentry::protocol::Stacktrace {
                        frames: vec![frame_with_secret(
                            "https://api.push.apple.com/3/device/0a1b2c3d4e5f60718293a4b5c6d7e8f9",
                        )],
                        ..Default::default()
                    }),
                    raw_stacktrace: Some(sentry::protocol::Stacktrace {
                        frames: vec![frame_with_secret("nsec1rawexcsecret")],
                        ..Default::default()
                    }),
                    ..Default::default()
                }],
            },
            stacktrace: Some(sentry::protocol::Stacktrace {
                frames: vec![frame_with_secret("wss://topstack23456789.onion")],
                ..Default::default()
            }),
            threads: sentry::protocol::Values {
                values: vec![sentry::protocol::Thread {
                    name: Some("worker wss://threadname23456789.onion".into()),
                    stacktrace: Some(sentry::protocol::Stacktrace {
                        frames: vec![frame_with_secret("cZx1AbC-dEf:APA91bThreadLocalSecret")],
                        ..Default::default()
                    }),
                    raw_stacktrace: Some(sentry::protocol::Stacktrace {
                        frames: vec![frame_with_secret("nsec1rawthreadsecret")],
                        ..Default::default()
                    }),
                    ..Default::default()
                }],
            },
            ..Default::default()
        };

        let scrubbed = scrub_event(event).expect("the scrubber keeps the event");

        assert!(scrubbed.user.is_none());
        assert_eq!(
            scrubbed.culprit.as_deref(),
            Some("relay [REDACTED-RELAY-URL]")
        );

        let exc = &scrubbed.exception.values[0];
        assert_eq!(exc.ty, "Panic([REDACTED-NSEC])");
        assert_eq!(
            exc.stacktrace.as_ref().unwrap().frames[0].vars.get("token"),
            Some(&sentry::protocol::Value::String(
                "https://api.push.apple.com/3/device/[REDACTED]".into()
            ))
        );
        assert_eq!(
            exc.raw_stacktrace.as_ref().unwrap().frames[0]
                .vars
                .get("token"),
            Some(&sentry::protocol::Value::String("[REDACTED-NSEC]".into()))
        );
        assert_eq!(
            scrubbed.stacktrace.as_ref().unwrap().frames[0]
                .vars
                .get("token"),
            Some(&sentry::protocol::Value::String(
                "[REDACTED-RELAY-URL]".into()
            ))
        );

        let thread = &scrubbed.threads.values[0];
        assert_eq!(thread.name.as_deref(), Some("worker [REDACTED-RELAY-URL]"));
        assert_eq!(
            thread.stacktrace.as_ref().unwrap().frames[0]
                .vars
                .get("token"),
            Some(&sentry::protocol::Value::String("[REDACTED-FCM]".into()))
        );
        assert_eq!(
            thread.raw_stacktrace.as_ref().unwrap().frames[0]
                .vars
                .get("token"),
            Some(&sentry::protocol::Value::String("[REDACTED-NSEC]".into()))
        );
    }

    #[test]
    fn scrub_contexts_drops_host_and_unallowlisted_contexts_and_scrubs_trace() {
        let mut contexts = sentry::protocol::Map::new();
        contexts.insert(
            "os".to_string(),
            sentry::protocol::OsContext {
                name: Some("Linux".into()),
                version: Some("6.8.0-45-generic".into()),
                kernel_version: Some("#45-Ubuntu SMP".into()),
                ..Default::default()
            }
            .into(),
        );
        contexts.insert(
            "device".to_string(),
            sentry::protocol::DeviceContext {
                name: Some("prod-host-01".into()),
                model: Some("Mac15,6".into()),
                arch: Some("aarch64".into()),
                ..Default::default()
            }
            .into(),
        );
        contexts.insert(
            "rust".to_string(),
            sentry::protocol::RuntimeContext {
                name: Some("rustc".into()),
                version: Some("1.95.0".into()),
                ..Default::default()
            }
            .into(),
        );
        contexts.insert(
            "response".to_string(),
            sentry::protocol::ResponseContext {
                cookies: Some("session=nsec1cookiesecret".into()),
                headers: sentry::protocol::Map::from_iter([(
                    "authorization".to_string(),
                    "Bearer ya29.secret_header_value_1234567890".to_string(),
                )]),
                ..Default::default()
            }
            .into(),
        );
        contexts.insert(
            "app".to_string(),
            sentry::protocol::AppContext {
                device_app_hash: Some("secret-host-hash".into()),
                ..Default::default()
            }
            .into(),
        );
        contexts.insert(
            "gpu".to_string(),
            sentry::protocol::GpuContext {
                name: "Apple M3".into(),
                ..Default::default()
            }
            .into(),
        );
        contexts.insert(
            "browser".to_string(),
            sentry::protocol::BrowserContext {
                name: Some("Chrome".into()),
                ..Default::default()
            }
            .into(),
        );
        contexts.insert(
            "otel".to_string(),
            sentry::protocol::OtelContext {
                resource: sentry::protocol::Map::from_iter([(
                    "host.name".to_string(),
                    sentry::protocol::Value::String("internal-node-01".into()),
                )]),
                ..Default::default()
            }
            .into(),
        );
        contexts.insert(
            "trace".to_string(),
            sentry::protocol::TraceContext {
                op: Some("relay wss://trace-op23456789.onion".into()),
                description: Some(
                    "dsn https://a1b2c3d4e5f60718293a4b5c6d7e8f90@gt.example/1".into(),
                ),
                origin: Some("nsec1traceorigin".into()),
                data: sentry::protocol::Map::from_iter([(
                    "token".to_string(),
                    sentry::protocol::Value::String("cZx1AbC-dEf:APA91bTraceDataSecret".into()),
                )]),
                ..Default::default()
            }
            .into(),
        );

        let event = sentry::protocol::Event {
            contexts,
            ..Default::default()
        };

        let scrubbed = scrub_event(event).expect("the scrubber keeps the event");

        for dropped in [
            "os", "device", "rust", "response", "app", "gpu", "browser", "otel",
        ] {
            assert!(
                !scrubbed.contexts.contains_key(dropped),
                "context `{dropped}` should be dropped"
            );
        }

        let sentry::protocol::Context::Trace(trace) = scrubbed
            .contexts
            .get("trace")
            .expect("the trace context is retained")
        else {
            panic!("trace context should stay a Trace variant");
        };
        assert_eq!(trace.op.as_deref(), Some("relay [REDACTED-RELAY-URL]"));
        assert_eq!(
            trace.description.as_deref(),
            Some("dsn https://[REDACTED]@gt.example/1")
        );
        assert_eq!(trace.origin.as_deref(), Some("[REDACTED-NSEC]"));
        assert_eq!(
            trace.data.get("token"),
            Some(&sentry::protocol::Value::String("[REDACTED-FCM]".into()))
        );
    }

    fn test_logging_config(level: &str) -> crate::config::LoggingConfig {
        crate::config::LoggingConfig {
            level: level.to_string(),
            format: crate::config::LogFormat::Json,
        }
    }

    #[test]
    fn logging_filter_uses_configured_filter_without_env_filter() {
        assert!(
            logging_filter_from_env(
                &test_logging_config("info"),
                Err(std::env::VarError::NotPresent)
            )
            .is_ok()
        );
    }

    #[test]
    fn logging_filter_rejects_invalid_configured_filter_without_panic() {
        let config = test_logging_config("target=lvl");
        let result = std::panic::catch_unwind(|| {
            logging_filter_from_env(&config, Err(std::env::VarError::NotPresent))
        });
        let error = match result.expect("invalid logging.level should not panic") {
            Ok(_) => panic!("invalid logging.level should return an error"),
            Err(error) => error,
        };

        assert!(
            error
                .to_string()
                .contains("invalid logging.level filter: target=lvl")
        );
    }

    #[test]
    fn logging_filter_prefers_env_filter_over_invalid_configured_filter() {
        assert!(
            logging_filter_from_env(&test_logging_config("target=lvl"), Ok("warn".to_string()))
                .is_ok()
        );
    }

    #[test]
    fn logging_filter_rejects_invalid_env_filter_without_using_config() {
        let error =
            logging_filter_from_env(&test_logging_config("info"), Ok("target=lvl".to_string()))
                .expect_err("invalid RUST_LOG should return an error");

        assert!(
            error
                .to_string()
                .contains("invalid RUST_LOG filter: target=lvl")
        );
    }

    #[test]
    fn init_logging_builds_layer_for_each_format() {
        // `init_logging` installs a global subscriber (a process-wide, one-shot
        // side effect), so exercise the format-selection logic through
        // `logging_filter` + the format match instead of calling `init`. Both
        // enum variants must yield a filter without error.
        for format in [
            crate::config::LogFormat::Json,
            crate::config::LogFormat::Pretty,
        ] {
            let config = crate::config::LoggingConfig {
                level: "info".to_string(),
                format,
            };
            assert!(logging_filter(&config).is_ok());
        }
    }

    #[test]
    fn configured_onion_hosts_extracts_dedups_and_sorts_longest_first() {
        let configured = [
            "ws://secret.onion:8080/relay",
            "WSS://SUB.SECRET.ONION.:443/v1",
            "wss://SECRET.ONION",
            "not a url",
            "wss://relay.example.com",
            "ws://127.0.0.1:8080",
            "ws://.onion",
            "ws://onion",
            "ws://foo..onion",
        ]
        .map(String::from);

        let hosts = ConfiguredOnionHosts::from_relays(&configured);
        assert_eq!(hosts.0.as_ref(), ["sub.secret.onion", "secret.onion"]);

        // Subdomain matches before shorter configured parent suffix; uppercase,
        // arbitrary surrounding punctuation, and Unicode neighbors all redact
        // safely without panicking.
        for (input, expected) in [
            (
                "Connected to 'wss://SUB.SECRET.ONION:443/v1'",
                "Connected to 'wss://[REDACTED-ONION]:443/v1'",
            ),
            (
                "Connected to 'ws://SECRET.ONION:8080/relay'",
                "Connected to 'ws://[REDACTED-ONION]:8080/relay'",
            ),
            (
                "dialing `ws://secret.onion` ws://secret.onion! ws://secret.onion|next",
                "dialing `ws://[REDACTED-ONION]` ws://[REDACTED-ONION]! ws://[REDACTED-ONION]|next",
            ),
            (
                "_secret.onion_ and ws://secret.onion|ops@clear.example and \"secret.onion\" 'secret.onion'",
                "_[REDACTED-ONION]_ and ws://[REDACTED-ONION]|ops@clear.example and \"[REDACTED-ONION]\" '[REDACTED-ONION]'",
            ),
            (
                "\u{212A}secret.onion\u{212A}xxxx",
                "\u{212A}[REDACTED-ONION]\u{212A}xxxx",
            ),
        ] {
            assert_eq!(hosts.redact(input), expected, "{input}");
        }

        // ClearNet URLs (even with `.onion` in the path) and the TOML config key
        // stay untouched and borrowed.
        for clean in [
            "Connected to 'wss://relay.example.com'",
            "Connected to 'wss://relay.example/path.onion'",
            "Entry 1 of relays.onion must have a .onion host",
        ] {
            let output = hosts.redact(clean);
            assert!(matches!(output, Cow::Borrowed(_)), "{clean} -> {output}");
            assert_eq!(output, clean);
        }

        // Empty host list is a pure borrowed pass-through.
        let empty = ConfiguredOnionHosts::from_relays(&[]);
        assert!(empty.is_empty());
        let raw = "Connected to 'ws://secret.onion'";
        assert!(matches!(empty.redact(raw), Cow::Borrowed(s) if s == raw));
    }

    #[test]
    fn configured_onion_hosts_redacts_399kb_pathological_input_without_stack_overflow() {
        let hosts = ConfiguredOnionHosts::from_relays(&["ws://secret.onion".to_string()]);
        let mut input = "a://|".repeat(80_000);
        input.push_str("secret.onion");
        assert!(input.len() > crate::nostr::client::MAX_RELAY_MESSAGE_LEN);

        let handle = std::thread::Builder::new()
            .stack_size(2 * 1024 * 1024)
            .spawn(move || hosts.redact(&input).into_owned())
            .expect("spawn 2 MiB stack worker thread");
        let output = handle
            .join()
            .expect("pathological 399 KB input must not overflow a 2 MiB stack");

        assert!(output.ends_with("a://|[REDACTED-ONION]"));
        assert!(!output.contains("secret.onion"));
    }

    #[test]
    fn console_layer_redacts_dependency_onion_logs_and_keeps_clearnet_visible() {
        let onion_relays = [
            "ws://secretdep123456.onion:8080/relay",
            "wss://secretdep789012.onion:443/v1",
            "ws://secretclose123456.onion",
            "ws://sub.secretclose123456.onion",
            "ws://secretbt123456.onion",
            "ws://secretbang123456.onion",
            "ws://secretpipe123456.onion",
        ]
        .map(String::from);

        for format in [
            crate::config::LogFormat::Json,
            crate::config::LogFormat::Pretty,
        ] {
            let file = tempfile::NamedTempFile::new().unwrap();
            let writer = Arc::new(file.reopen().unwrap());
            let filter = configured_logging_filter("info").unwrap();
            let subscriber = tracing_subscriber::registry().with(console_layer(
                format,
                filter,
                writer,
                &onion_relays,
            ));
            let _guard = tracing::subscriber::set_default(subscriber);

            tracing::info!(
                target: "nostr_sdk::relay::inner",
                "Connected to 'ws://secretdep123456.onion:8080/relay'"
            );
            tracing::error!(
                target: "nostr_sdk::relay::inner",
                url = "wss://SECRETDEP789012.ONION:443/v1",
                error = "timeout",
                "Connection failed."
            );
            tracing::info!(
                target: "nostr_sdk::relay::inner",
                "Connected to 'wss://relay.example.com'"
            );
            tracing::info!(
                target: "nostr_sdk::relay::inner",
                "Connected to 'wss://relay.example/path.onion'"
            );
            tracing::info!(
                target: "nostr_sdk::relay::inner",
                code = 1000u16,
                reason = "sub.secretclose123456.onion\u{212A}\nsecretclose123456.onion_ `ws://secretbt123456.onion` ws://secretbang123456.onion! ws://secretpipe123456.onion|ops@clear.example",
                "Connection closed by peer."
            );

            drop(_guard);
            let output = std::fs::read_to_string(file.path()).unwrap();
            for leaked in [
                "secretdep123456",
                "secretdep789012",
                "secretclose123456",
                "sub.[REDACTED-ONION]",
                "secretbt123456",
                "secretbang123456",
                "secretpipe123456",
            ] {
                assert!(!output.contains(leaked), "{format:?}:\n{output}");
            }
            assert!(
                output.contains("ws://[REDACTED-ONION]"),
                "{format:?}:\n{output}"
            );
            assert!(
                output.contains("wss://[REDACTED-ONION]"),
                "{format:?}:\n{output}"
            );
            assert!(
                output.contains("wss://relay.example.com"),
                "{format:?}:\n{output}"
            );
            assert!(
                output.contains("wss://relay.example/path.onion"),
                "{format:?}:\n{output}"
            );
            if format == crate::config::LogFormat::Json {
                let lines: Vec<&str> = output.lines().collect();
                assert_eq!(lines.len(), 5, "{output}");
                for line in lines {
                    serde_json::from_str::<serde_json::Value>(line)
                        .unwrap_or_else(|e| panic!("invalid JSON line ({e}): {line}"));
                }
            }
        }
    }

    #[test]
    fn onion_redacting_writer_buffers_split_writes_and_passes_through_when_empty() {
        use std::io::Write;

        let hosts = ConfiguredOnionHosts::from_relays(&[
            "ws://split123456.onion:8080/ws".to_string(),
            "wss://drop.onion/v1".to_string(),
        ]);

        let mut flushed = Vec::new();
        {
            let mut writer = OnionRedactingWriter {
                inner: &mut flushed,
                hosts: hosts.clone(),
                buf: Vec::new(),
            };
            writer.write_all(b"Connected to 'ws://split").unwrap();
            writer.write_all(b"123456.onion:8080/ws'\n").unwrap();
            writer.flush().unwrap();
        }
        assert_eq!(
            String::from_utf8(flushed).unwrap(),
            "Connected to 'ws://[REDACTED-ONION]:8080/ws'\n"
        );

        let mut dropped = Vec::new();
        {
            let mut writer = OnionRedactingWriter {
                inner: &mut dropped,
                hosts,
                buf: Vec::new(),
            };
            writer.write_all(b"url=wss://drop.oni").unwrap();
            writer.write_all(b"on/v1\n").unwrap();
        }
        assert_eq!(
            String::from_utf8(dropped).unwrap(),
            "url=wss://[REDACTED-ONION]/v1\n"
        );

        // When no onion relays are configured, writes pass straight through
        // without buffering or allocating.
        let mut passthrough = Vec::new();
        {
            let mut writer = OnionRedactingWriter {
                inner: &mut passthrough,
                hosts: ConfiguredOnionHosts::default(),
                buf: Vec::new(),
            };
            writer
                .write_all(b"Connected to 'wss://relay.example.com'\n")
                .unwrap();
            assert!(writer.buf.is_empty());
            assert_eq!(writer.buf.capacity(), 0);
            writer.flush().unwrap();
        }
        assert_eq!(
            String::from_utf8(passthrough).unwrap(),
            "Connected to 'wss://relay.example.com'\n"
        );
    }
}
