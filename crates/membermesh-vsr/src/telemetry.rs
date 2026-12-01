//! OpenTelemetry metric descriptors and internal instrumentation helpers for `membermesh-vsr`.

#[cfg(feature = "otel")]
use std::sync::{Arc, OnceLock};
use std::time::Duration;

/// OpenTelemetry meter name shared across `membermesh` crates.
pub const METER_NAME: &str = "membermesh";

/// Gauge tracking the local VSR reconfiguration epoch.
pub const METRIC_VSR_EPOCH: &str = "membermesh.vsr.epoch";
/// Gauge tracking the local VSR view number.
pub const METRIC_VSR_VIEW: &str = "membermesh.vsr.view";
/// Gauge tracking the local VSR highest committed operation index.
pub const METRIC_VSR_COMMIT_OP: &str = "membermesh.vsr.commit_op";
/// Gauge tracking the local VSR compacted snapshot operation index.
pub const METRIC_VSR_SNAPSHOT_OP: &str = "membermesh.vsr.snapshot_op";
/// Gauge set to `1` when the local replica is the `Normal` VSR primary, else `0`.
pub const METRIC_VSR_IS_PRIMARY: &str = "membermesh.vsr.is_primary";
/// Gauge tracking the size of the current VSR voting committee.
pub const METRIC_VSR_VOTERS: &str = "membermesh.vsr.voters";
/// Monotonic counter tracking locally committed VSR operations.
pub const METRIC_VSR_COMMITS_TOTAL: &str = "membermesh.vsr.commits.total";
/// Monotonic counter tracking VSR view changes / primary transitions.
pub const METRIC_VSR_VIEW_CHANGES_TOTAL: &str = "membermesh.vsr.view_changes.total";
/// Monotonic counter tracking completed VSR replica recoveries.
pub const METRIC_VSR_RECOVERIES_TOTAL: &str = "membermesh.vsr.recoveries.total";
/// Monotonic counter tracking VSR snapshot compactions.
pub const METRIC_VSR_COMPACTIONS_TOTAL: &str = "membermesh.vsr.compactions.total";
/// Monotonic counter tracking outbound `/membermesh/vsr/1` RPC frames.
pub const METRIC_VSR_RPC_SENT_TOTAL: &str = "membermesh.vsr.rpc.sent.total";
/// Monotonic counter tracking inbound `/membermesh/vsr/1` RPC frames.
pub const METRIC_VSR_RPC_RECEIVED_TOTAL: &str = "membermesh.vsr.rpc.received.total";
/// Histogram tracking client commit latency in seconds on the VSR primary.
pub const METRIC_VSR_COMMIT_DURATION_SECS: &str = "membermesh.vsr.commit.duration";
/// Histogram tracking durable WAL/snapshot persistence duration in seconds.
pub const METRIC_VSR_PERSIST_DURATION_SECS: &str = "membermesh.vsr.persist.duration";

#[cfg(feature = "otel")]
fn format_group_short(group_id: crate::GroupId) -> String {
    let [b0, b1, b2, b3, ..] = *group_id.as_bytes();
    format!("{b0:02x}{b1:02x}{b2:02x}{b3:02x}")
}

#[cfg_attr(not(feature = "iroh"), allow(dead_code))]
#[derive(Clone, Debug, Default)]
pub(crate) struct VsrMetrics {
    #[cfg(feature = "otel")]
    cell: Arc<OnceLock<Option<VsrOtelInstruments>>>,
}

#[cfg(feature = "otel")]
#[derive(Clone, Debug)]
struct VsrOtelInstruments {
    group_label: String,
    epoch: opentelemetry::metrics::Gauge<u64>,
    view: opentelemetry::metrics::Gauge<u64>,
    commit_op: opentelemetry::metrics::Gauge<u64>,
    snapshot_op: opentelemetry::metrics::Gauge<u64>,
    is_primary: opentelemetry::metrics::Gauge<u64>,
    voters: opentelemetry::metrics::Gauge<u64>,
    commits_total: opentelemetry::metrics::Counter<u64>,
    view_changes_total: opentelemetry::metrics::Counter<u64>,
    recoveries_total: opentelemetry::metrics::Counter<u64>,
    compactions_total: opentelemetry::metrics::Counter<u64>,
    rpc_sent_total: opentelemetry::metrics::Counter<u64>,
    rpc_received_total: opentelemetry::metrics::Counter<u64>,
    commit_duration_secs: opentelemetry::metrics::Histogram<f64>,
    persist_duration_secs: opentelemetry::metrics::Histogram<f64>,
}

#[cfg(feature = "otel")]
impl VsrOtelInstruments {
    fn new(meter: &opentelemetry::metrics::Meter, group_label: String) -> Self {
        Self {
            group_label,
            epoch: meter
                .u64_gauge(METRIC_VSR_EPOCH)
                .with_description("Current VSR epoch number")
                .build(),
            view: meter
                .u64_gauge(METRIC_VSR_VIEW)
                .with_description("Current VSR view number")
                .build(),
            commit_op: meter
                .u64_gauge(METRIC_VSR_COMMIT_OP)
                .with_description("Highest committed VSR operation index")
                .build(),
            snapshot_op: meter
                .u64_gauge(METRIC_VSR_SNAPSHOT_OP)
                .with_description("Highest compacted VSR snapshot operation index")
                .build(),
            is_primary: meter
                .u64_gauge(METRIC_VSR_IS_PRIMARY)
                .with_description("1 if this replica is the Normal VSR primary, else 0")
                .build(),
            voters: meter
                .u64_gauge(METRIC_VSR_VOTERS)
                .with_description("Number of voters in the active VSR committee")
                .build(),
            commits_total: meter
                .u64_counter(METRIC_VSR_COMMITS_TOTAL)
                .with_description("Total VSR operations committed locally")
                .build(),
            view_changes_total: meter
                .u64_counter(METRIC_VSR_VIEW_CHANGES_TOTAL)
                .with_description("Total VSR leader/view transitions observed")
                .build(),
            recoveries_total: meter
                .u64_counter(METRIC_VSR_RECOVERIES_TOTAL)
                .with_description("Total completed VSR recovery transitions")
                .build(),
            compactions_total: meter
                .u64_counter(METRIC_VSR_COMPACTIONS_TOTAL)
                .with_description("Total completed VSR snapshot compactions")
                .build(),
            rpc_sent_total: meter
                .u64_counter(METRIC_VSR_RPC_SENT_TOTAL)
                .with_description("Total outbound /membermesh/vsr/1 QUIC frames")
                .build(),
            rpc_received_total: meter
                .u64_counter(METRIC_VSR_RPC_RECEIVED_TOTAL)
                .with_description("Total inbound /membermesh/vsr/1 QUIC frames")
                .build(),
            commit_duration_secs: meter
                .f64_histogram(METRIC_VSR_COMMIT_DURATION_SECS)
                .with_description("Client write commit latency in seconds on the VSR primary")
                .with_unit("s")
                .build(),
            persist_duration_secs: meter
                .f64_histogram(METRIC_VSR_PERSIST_DURATION_SECS)
                .with_description("Durable WAL/snapshot persist duration in seconds")
                .with_unit("s")
                .build(),
        }
    }
}

#[cfg_attr(not(feature = "iroh"), allow(dead_code))]
impl VsrMetrics {
    pub(crate) fn lazy() -> Self {
        Self::default()
    }

    #[cfg(feature = "otel")]
    pub(crate) fn init_with_optional_meter(
        &self,
        meter: Option<&opentelemetry::metrics::Meter>,
        group_id: crate::GroupId,
    ) {
        let fallback;
        let active_meter = if let Some(m) = meter {
            m
        } else {
            fallback = opentelemetry::global::meter(METER_NAME);
            &fallback
        };
        let _ = self.cell.set(Some(VsrOtelInstruments::new(
            active_meter,
            format_group_short(group_id),
        )));
    }

    #[cfg(feature = "otel")]
    fn instruments(&self) -> Option<&VsrOtelInstruments> {
        self.cell.get().and_then(Option::as_ref)
    }

    pub(crate) fn record_state(
        &self,
        epoch: u64,
        view: u64,
        commit_op: u64,
        snapshot_op: u64,
        is_primary: bool,
        voters: usize,
    ) {
        #[cfg(feature = "otel")]
        if let Some(inst) = self.instruments() {
            use opentelemetry::KeyValue;

            let attrs = [KeyValue::new("group", inst.group_label.clone())];
            inst.epoch.record(epoch, &attrs);
            inst.view.record(view, &attrs);
            inst.commit_op.record(commit_op, &attrs);
            inst.snapshot_op.record(snapshot_op, &attrs);
            inst.is_primary.record(u64::from(is_primary), &attrs);
            inst.voters
                .record(u64::try_from(voters).unwrap_or(u64::MAX), &attrs);
        }
        #[cfg(not(feature = "otel"))]
        {
            let _ = (epoch, view, commit_op, snapshot_op, is_primary, voters);
        }
    }

    pub(crate) fn record_commit(&self, dur: Option<Duration>) {
        #[cfg(feature = "otel")]
        if let Some(inst) = self.instruments() {
            use opentelemetry::KeyValue;

            let attrs = [KeyValue::new("group", inst.group_label.clone())];
            inst.commits_total.add(1, &attrs);
            if let Some(d) = dur {
                inst.commit_duration_secs.record(d.as_secs_f64(), &attrs);
            }
        }
        #[cfg(not(feature = "otel"))]
        {
            let _ = dur;
        }
    }

    pub(crate) fn record_view_change(&self) {
        #[cfg(feature = "otel")]
        if let Some(inst) = self.instruments() {
            use opentelemetry::KeyValue;

            inst.view_changes_total
                .add(1, &[KeyValue::new("group", inst.group_label.clone())]);
        }
    }

    pub(crate) fn record_recovery(&self) {
        #[cfg(feature = "otel")]
        if let Some(inst) = self.instruments() {
            use opentelemetry::KeyValue;

            inst.recoveries_total
                .add(1, &[KeyValue::new("group", inst.group_label.clone())]);
        }
    }

    pub(crate) fn record_compaction(&self) {
        #[cfg(feature = "otel")]
        if let Some(inst) = self.instruments() {
            use opentelemetry::KeyValue;

            inst.compactions_total
                .add(1, &[KeyValue::new("group", inst.group_label.clone())]);
        }
    }

    pub(crate) fn record_persist(&self, dur: Duration) {
        #[cfg(feature = "otel")]
        if let Some(inst) = self.instruments() {
            use opentelemetry::KeyValue;

            inst.persist_duration_secs.record(
                dur.as_secs_f64(),
                &[KeyValue::new("group", inst.group_label.clone())],
            );
        }
        #[cfg(not(feature = "otel"))]
        {
            let _ = dur;
        }
    }

    pub(crate) fn record_rpc_sent(&self, kind: &'static str, outcome: &'static str) {
        #[cfg(feature = "otel")]
        if let Some(inst) = self.instruments() {
            use opentelemetry::KeyValue;

            inst.rpc_sent_total.add(
                1,
                &[
                    KeyValue::new("group", inst.group_label.clone()),
                    KeyValue::new("kind", kind),
                    KeyValue::new("outcome", outcome),
                ],
            );
        }
        #[cfg(not(feature = "otel"))]
        {
            let _ = (kind, outcome);
        }
    }

    pub(crate) fn record_rpc_received(&self, kind: &'static str) {
        #[cfg(feature = "otel")]
        if let Some(inst) = self.instruments() {
            use opentelemetry::KeyValue;

            inst.rpc_received_total.add(
                1,
                &[
                    KeyValue::new("group", inst.group_label.clone()),
                    KeyValue::new("kind", kind),
                ],
            );
        }
        #[cfg(not(feature = "otel"))]
        {
            let _ = kind;
        }
    }
}
