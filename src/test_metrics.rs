use crate::metrics::Metrics;
use prometheus::proto::{Metric, MetricFamily};

fn metric_matches_labels(metric: &Metric, labels: &[(&str, &str)]) -> bool {
    labels.iter().all(|(name, value)| {
        metric
            .get_label()
            .iter()
            .any(|label| label.name() == *name && label.value() == *value)
    })
}

fn family(metrics: &Metrics, name: &str) -> MetricFamily {
    metrics
        .gather()
        .into_iter()
        .find(|family| family.name() == name)
        .unwrap_or_else(|| panic!("metric family {name} not found"))
}

/// Whether the registry currently exports a family with this name.
///
/// Labeled families appear only once a sample has been recorded, so a test
/// asserting "nothing happened" checks this before reading a value. The other
/// helpers keep panicking on a missing family to catch misspelled names.
pub(crate) fn has_family(metrics: &Metrics, name: &str) -> bool {
    metrics.gather().iter().any(|family| family.name() == name)
}

fn metric<'a>(family: &'a MetricFamily, labels: &[(&str, &str)]) -> Option<&'a Metric> {
    family
        .get_metric()
        .iter()
        .find(|metric| metric_matches_labels(metric, labels))
}

/// Return the counter value for a metric family selected by name and labels.
///
/// `metrics` is the registry wrapper to inspect, `name` is the Prometheus
/// metric family name, and `labels` selects the labeled sample within that
/// family. Returns the counter value, or `0.0` when no matching sample exists.
pub(crate) fn counter_value(metrics: &Metrics, name: &str, labels: &[(&str, &str)]) -> f64 {
    metric(&family(metrics, name), labels)
        .and_then(|metric| metric.get_counter().value)
        .unwrap_or_default()
}

/// Return the gauge value for a metric family selected by name and labels.
///
/// `metrics` is the registry wrapper to inspect, `name` is the Prometheus
/// metric family name, and `labels` selects the labeled sample within that
/// family. Returns the gauge value, or `0.0` when no matching sample exists.
pub(crate) fn gauge_value(metrics: &Metrics, name: &str, labels: &[(&str, &str)]) -> f64 {
    metric(&family(metrics, name), labels)
        .and_then(|metric| metric.get_gauge().value)
        .unwrap_or_default()
}

/// Return the histogram sample count for a metric family selected by name and
/// labels.
///
/// `metrics` is the registry wrapper to inspect, `name` is the Prometheus
/// metric family name, and `labels` selects the labeled sample within that
/// family. Returns the histogram sample count, or `0` when no match exists.
pub(crate) fn histogram_sample_count(
    metrics: &Metrics,
    name: &str,
    labels: &[(&str, &str)],
) -> u64 {
    metric(&family(metrics, name), labels)
        .and_then(|metric| metric.get_histogram().sample_count)
        .unwrap_or_default()
}

/// Return the histogram sample sum for a metric family selected by name and
/// labels.
///
/// `metrics` is the registry wrapper to inspect, `name` is the Prometheus
/// metric family name, and `labels` selects the labeled sample within that
/// family. Returns the histogram sample sum, or `0.0` when no match exists.
pub(crate) fn histogram_sample_sum(metrics: &Metrics, name: &str, labels: &[(&str, &str)]) -> f64 {
    metric(&family(metrics, name), labels)
        .and_then(|metric| metric.get_histogram().sample_sum)
        .unwrap_or_default()
}
