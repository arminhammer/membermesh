//! OpenTelemetry metric descriptors and internal instrumentation helpers for `membermesh`.

#[cfg(feature = "otel")]
use std::sync::{Arc, OnceLock};
use std::time::Duration;

#[cfg(feature = "otel")]
use iroh_gossip::TopicId;
use membermesh_core::{ControlMessage, MemberStatus, MembershipEvent};

/// OpenTelemetry meter name used by `membermesh`.
pub const METER_NAME: &str = "membermesh";

/// Gauge tracking active (`Alive` or `Suspect`) cluster members.
pub const METRIC_MEMBERS_ACTIVE: &str = "membermesh.members.active";
/// Gauge tracking currently `Alive` cluster members.
pub const METRIC_MEMBERS_ALIVE: &str = "membermesh.members.alive";
/// Gauge tracking currently `Suspect` cluster members.
pub const METRIC_MEMBERS_SUSPECT: &str = "membermesh.members.suspect";
/// Gauge tracking the local cluster leader-change epoch.
pub const METRIC_CLUSTER_EPOCH: &str = "membermesh.cluster.epoch";
/// Gauge tracking the local Lifeguard LHA health score (`0..=8`).
pub const METRIC_LHA_SCORE: &str = "membermesh.lha.score";
/// Gauge set to `1` when the local node is the current advisory leader, else `0`.
pub const METRIC_IS_LEADER: &str = "membermesh.is_leader";
/// Monotonic counter tracking emitted [`MembershipEvent`] notifications.
pub const METRIC_EVENTS_TOTAL: &str = "membermesh.events.total";
/// Monotonic counter tracking outbound `iroh-gossip` broadcasts.
pub const METRIC_GOSSIP_BROADCAST_TOTAL: &str = "membermesh.gossip.broadcast.total";
/// Histogram tracking encoded `iroh-gossip` broadcast payload sizes in bytes.
pub const METRIC_GOSSIP_BROADCAST_BYTES: &str = "membermesh.gossip.broadcast.bytes";
/// Monotonic counter tracking inbound `iroh-gossip` events.
pub const METRIC_GOSSIP_RECEIVED_TOTAL: &str = "membermesh.gossip.received.total";
/// Monotonic counter tracking outbound `/membermesh/1` QUIC control/sync RPCs.
pub const METRIC_RPC_SENT_TOTAL: &str = "membermesh.rpc.sent.total";
/// Monotonic counter tracking inbound `/membermesh/1` QUIC control/sync RPCs.
pub const METRIC_RPC_RECEIVED_TOTAL: &str = "membermesh.rpc.received.total";
/// Histogram tracking `/membermesh/1` RPC round-trip durations in seconds.
pub const METRIC_RPC_DURATION_SECS: &str = "membermesh.rpc.duration";
/// Monotonic counter tracking cluster admission policy evaluations (`allowed` vs `denied`).
pub const METRIC_ADMISSION_CHECKS_TOTAL: &str = "membermesh.admission.checks.total";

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

#[derive(Clone, Debug, Default)]
pub(crate) struct MeshMetrics {
    #[cfg(feature = "otel")]
    cell: Arc<OnceLock<Option<OtelInstruments>>>,
}

#[cfg(feature = "otel")]
#[derive(Clone, Debug)]
struct OtelInstruments {
    topic_label: String,
    members_active: opentelemetry::metrics::Gauge<u64>,
    members_alive: opentelemetry::metrics::Gauge<u64>,
    members_suspect: opentelemetry::metrics::Gauge<u64>,
    cluster_epoch: opentelemetry::metrics::Gauge<u64>,
    lha_score: opentelemetry::metrics::Gauge<u64>,
    is_leader: opentelemetry::metrics::Gauge<u64>,
    events_total: opentelemetry::metrics::Counter<u64>,
    gossip_broadcast_total: opentelemetry::metrics::Counter<u64>,
    gossip_broadcast_bytes: opentelemetry::metrics::Histogram<u64>,
    gossip_received_total: opentelemetry::metrics::Counter<u64>,
    rpc_sent_total: opentelemetry::metrics::Counter<u64>,
    rpc_received_total: opentelemetry::metrics::Counter<u64>,
    rpc_duration_secs: opentelemetry::metrics::Histogram<f64>,
    admission_checks_total: opentelemetry::metrics::Counter<u64>,
}

#[cfg(feature = "otel")]
impl OtelInstruments {
    fn new(meter: &opentelemetry::metrics::Meter, topic_label: String) -> Self {
        Self {
            topic_label,
            members_active: meter
                .u64_gauge(METRIC_MEMBERS_ACTIVE)
                .with_description("Number of active (Alive or Suspect) cluster members")
                .build(),
            members_alive: meter
                .u64_gauge(METRIC_MEMBERS_ALIVE)
                .with_description("Number of Alive cluster members")
                .build(),
            members_suspect: meter
                .u64_gauge(METRIC_MEMBERS_SUSPECT)
                .with_description("Number of Suspect cluster members")
                .build(),
            cluster_epoch: meter
                .u64_gauge(METRIC_CLUSTER_EPOCH)
                .with_description("Monotonic local leader-change epoch")
                .build(),
            lha_score: meter
                .u64_gauge(METRIC_LHA_SCORE)
                .with_description("Lifeguard Local Health Awareness score (0..=8)")
                .build(),
            is_leader: meter
                .u64_gauge(METRIC_IS_LEADER)
                .with_description("1 if this node is the current advisory leader, else 0")
                .build(),
            events_total: meter
                .u64_counter(METRIC_EVENTS_TOTAL)
                .with_description("Total membership events emitted by the engine")
                .build(),
            gossip_broadcast_total: meter
                .u64_counter(METRIC_GOSSIP_BROADCAST_TOTAL)
                .with_description("Total outbound iroh-gossip broadcasts")
                .build(),
            gossip_broadcast_bytes: meter
                .u64_histogram(METRIC_GOSSIP_BROADCAST_BYTES)
                .with_description("Encoded payload size of outbound iroh-gossip broadcasts")
                .with_unit("By")
                .build(),
            gossip_received_total: meter
                .u64_counter(METRIC_GOSSIP_RECEIVED_TOTAL)
                .with_description("Total inbound iroh-gossip bridge events")
                .build(),
            rpc_sent_total: meter
                .u64_counter(METRIC_RPC_SENT_TOTAL)
                .with_description("Total outbound /membermesh/1 QUIC control/sync RPCs")
                .build(),
            rpc_received_total: meter
                .u64_counter(METRIC_RPC_RECEIVED_TOTAL)
                .with_description("Total inbound /membermesh/1 QUIC control/sync RPCs")
                .build(),
            rpc_duration_secs: meter
                .f64_histogram(METRIC_RPC_DURATION_SECS)
                .with_description("Outbound /membermesh/1 QUIC RPC duration in seconds")
                .with_unit("s")
                .build(),
            admission_checks_total: meter
                .u64_counter(METRIC_ADMISSION_CHECKS_TOTAL)
                .with_description("Total cluster admission policy evaluations")
                .build(),
        }
    }
}

#[cfg(feature = "otel")]
pub(crate) fn format_topic_short(topic_id: TopicId) -> String {
    let [b0, b1, b2, b3, ..] = *topic_id.as_bytes();
    format!("{b0:02x}{b1:02x}{b2:02x}{b3:02x}")
}

impl MeshMetrics {
    pub(crate) fn noop() -> Self {
        #[cfg(feature = "otel")]
        {
            let cell = Arc::new(OnceLock::new());
            let _ = cell.set(None);
            Self { cell }
        }
        #[cfg(not(feature = "otel"))]
        {
            Self {}
        }
    }

    pub(crate) fn lazy() -> Self {
        Self::default()
    }

    #[cfg(feature = "otel")]
    pub(crate) fn init_with_optional_meter(
        &self,
        meter: Option<&opentelemetry::metrics::Meter>,
        topic_id: TopicId,
    ) {
        let fallback;
        let active_meter = if let Some(m) = meter {
            m
        } else {
            fallback = opentelemetry::global::meter(METER_NAME);
            &fallback
        };
        let _ = self.cell.set(Some(OtelInstruments::new(
            active_meter,
            format_topic_short(topic_id),
        )));
    }

    #[cfg(feature = "otel")]
    fn instruments(&self) -> Option<&OtelInstruments> {
        self.cell.get().and_then(Option::as_ref)
    }

    pub(crate) fn record_cluster_state(
        &self,
        statuses: impl Iterator<Item = MemberStatus>,
        cluster_epoch: u64,
        lha_score: u8,
        is_leader: bool,
    ) {
        #[cfg(feature = "otel")]
        if let Some(inst) = self.instruments() {
            use opentelemetry::KeyValue;

            let mut active = 0_u64;
            let mut alive = 0_u64;
            let mut suspect = 0_u64;
            for status in statuses {
                match status {
                    MemberStatus::Alive => {
                        active = active.saturating_add(1);
                        alive = alive.saturating_add(1);
                    }
                    MemberStatus::Suspect => {
                        active = active.saturating_add(1);
                        suspect = suspect.saturating_add(1);
                    }
                    MemberStatus::Dead | MemberStatus::Left | _ => {}
                }
            }
            let attrs = [KeyValue::new("topic", inst.topic_label.clone())];
            inst.members_active.record(active, &attrs);
            inst.members_alive.record(alive, &attrs);
            inst.members_suspect.record(suspect, &attrs);
            inst.cluster_epoch.record(cluster_epoch, &attrs);
            inst.lha_score.record(u64::from(lha_score), &attrs);
            inst.is_leader.record(u64::from(is_leader), &attrs);
        }
        #[cfg(not(feature = "otel"))]
        {
            let _ = (statuses, cluster_epoch, lha_score, is_leader);
        }
    }

    pub(crate) fn record_event(&self, event: &MembershipEvent) {
        #[cfg(feature = "otel")]
        if let Some(inst) = self.instruments() {
            use opentelemetry::KeyValue;

            inst.events_total.add(
                1,
                &[
                    KeyValue::new("topic", inst.topic_label.clone()),
                    KeyValue::new("event", event_kind_label(event)),
                ],
            );
        }
        #[cfg(not(feature = "otel"))]
        {
            let _ = event;
        }
    }

    pub(crate) fn record_gossip_broadcast(&self, bytes: usize, succeeded: bool) {
        #[cfg(feature = "otel")]
        if let Some(inst) = self.instruments() {
            use opentelemetry::KeyValue;

            let outcome = if succeeded { "ok" } else { "err" };
            let attrs = [
                KeyValue::new("topic", inst.topic_label.clone()),
                KeyValue::new("outcome", outcome),
            ];
            inst.gossip_broadcast_total.add(1, &attrs);
            if succeeded {
                let len_u64 = u64::try_from(bytes).unwrap_or(u64::MAX);
                inst.gossip_broadcast_bytes.record(len_u64, &attrs);
            }
        }
        #[cfg(not(feature = "otel"))]
        {
            let _ = (bytes, succeeded);
        }
    }

    pub(crate) fn record_gossip_received(&self, kind: &'static str) {
        #[cfg(feature = "otel")]
        if let Some(inst) = self.instruments() {
            use opentelemetry::KeyValue;

            inst.gossip_received_total.add(
                1,
                &[
                    KeyValue::new("topic", inst.topic_label.clone()),
                    KeyValue::new("kind", kind),
                ],
            );
        }
        #[cfg(not(feature = "otel"))]
        {
            let _ = kind;
        }
    }

    pub(crate) fn record_rpc_sent(
        &self,
        method: &'static str,
        outcome: &'static str,
        dur: Duration,
    ) {
        #[cfg(feature = "otel")]
        if let Some(inst) = self.instruments() {
            use opentelemetry::KeyValue;

            let attrs = [
                KeyValue::new("method", method),
                KeyValue::new("outcome", outcome),
            ];
            inst.rpc_sent_total.add(1, &attrs);
            inst.rpc_duration_secs.record(dur.as_secs_f64(), &attrs);
        }
        #[cfg(not(feature = "otel"))]
        {
            let _ = (method, outcome, dur);
        }
    }

    pub(crate) fn record_rpc_received(&self, method: &'static str) {
        #[cfg(feature = "otel")]
        if let Some(inst) = self.instruments() {
            use opentelemetry::KeyValue;

            inst.rpc_received_total
                .add(1, &[KeyValue::new("method", method)]);
        }
        #[cfg(not(feature = "otel"))]
        {
            let _ = method;
        }
    }

    pub(crate) fn record_admission(&self, allowed: bool) {
        #[cfg(feature = "otel")]
        if let Some(inst) = self.instruments() {
            use opentelemetry::KeyValue;

            let outcome = if allowed { "allowed" } else { "denied" };
            inst.admission_checks_total.add(
                1,
                &[
                    KeyValue::new("topic", inst.topic_label.clone()),
                    KeyValue::new("outcome", outcome),
                ],
            );
        }
        #[cfg(not(feature = "otel"))]
        {
            let _ = allowed;
        }
    }
}

pub(crate) const fn control_method_label(msg: &ControlMessage) -> &'static str {
    match msg {
        ControlMessage::Ping { .. } => "ping",
        ControlMessage::Ack { .. } => "ack",
        ControlMessage::Nack { .. } => "nack",
        ControlMessage::PingReq { .. } => "ping_req",
        ControlMessage::PushPullSync(_) => "push_pull_sync",
        _ => "other",
    }
}

#[cfg(feature = "otel")]
const fn event_kind_label(event: &MembershipEvent) -> &'static str {
    match event {
        MembershipEvent::Joined(_) => "joined",
        MembershipEvent::Updated(_) => "updated",
        MembershipEvent::Suspected { .. } => "suspected",
        MembershipEvent::Failed(_) => "failed",
        MembershipEvent::Left(_) => "left",
        MembershipEvent::LeaderChanged { .. } => "leader_changed",
        _ => "other",
    }
}

#[cfg(feature = "otel")]
pub(crate) fn format_group_short(group_id: membermesh_vsr::GroupId) -> String {
    let [b0, b1, b2, b3, ..] = *group_id.as_bytes();
    format!("{b0:02x}{b1:02x}{b2:02x}{b3:02x}")
}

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

impl VsrMetrics {
    pub(crate) fn lazy() -> Self {
        Self::default()
    }

    #[cfg(feature = "otel")]
    pub(crate) fn init_with_optional_meter(
        &self,
        meter: Option<&opentelemetry::metrics::Meter>,
        group_id: membermesh_vsr::GroupId,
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
