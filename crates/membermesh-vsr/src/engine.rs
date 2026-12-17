use crate::{
    ConfigError, EngineError, ProposeError, ReadError, ReconfigureError, StateMachineError,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

use membermesh::core::{ClaimSigner, ClaimVerifier, PeerId, SimInstant};
use tracing::{debug, info, warn};

use crate::{
    ClientId, DoViewChangeMsg, EpochNumber, EpochTransitionMsg, FencingToken, GetSnapshotChunkMsg,
    GroupId, LeaderAnnouncement, LogEntry, LogOperation, NewStateMsg, OpNumber, PersistId,
    PersistedState, PrepareMsg, RecoveryPrimaryState, RecoveryResponseMsg, ReplicaConfig,
    ReplicaStatus, RequestId, SignedLeaderAnnouncement, SignedVsrEnvelope, SnapshotChunkMsg,
    SnapshotDescriptor, SnapshotRecord, StartViewMsg, StateMachine, ViewNumber, VsrConfig,
    VsrMessage,
    snapshot::{SnapshotAssembler, SnapshotCache},
};

const SNAPSHOT_PIPELINE_WINDOW: usize = 4;

/// Durable state write requested by [`VsrEngine`] before emitting corresponding protocol effects.
#[derive(Clone, PartialEq, Eq, Debug)]
#[expect(
    clippy::exhaustive_structs,
    reason = "storage implementations are tested by building requests directly"
)]
pub struct PersistRequest {
    /// Correlation identifier echoed back via [`VsrInput::Persisted`].
    pub id: PersistId,
    /// Configuration epoch to persist durably.
    pub epoch: EpochNumber,
    /// Active view number to persist durably.
    pub view: ViewNumber,
    /// Highest view in which the replica operated in [`ReplicaStatus::Normal`].
    pub last_normal_view: ViewNumber,
    /// Highest committed operation sequence to persist durably.
    pub commit_op: OpNumber,
    /// Active validated voter committee for `epoch`.
    pub config: ReplicaConfig,
    /// Log entries appended or replaced since the previous persisted frontier.
    pub entries: Vec<LogEntry>,
    /// When `true`, uncommitted entries at or above `commit_op + 1` in prior WAL records are replaced.
    pub replace_uncommitted: bool,
    /// Optional compacted snapshot horizon carried alongside `snapshot`.
    pub snapshot_op: Option<OpNumber>,
    /// Optional serialized state-machine snapshot (set on epoch/snapshot catch-up or recovery).
    pub snapshot: Option<Vec<u8>>,
}

/// Inputs fed into the Sans-I/O [`VsrEngine`].
#[derive(Clone, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum VsrInput {
    /// Virtual or monotonic clock tick advancing timers, heartbeats, retransmits, and view changes.
    Tick,
    /// Inbound verified or unverified signed protocol envelope from a remote replica.
    Envelope(Box<SignedVsrEnvelope>),
    /// Notification that a requested [`PersistRequest`] is durably flushed to storage.
    Persisted {
        /// Matching [`PersistRequest::id`].
        id: PersistId,
    },
    /// Client write proposal submitted to the cluster.
    Propose {
        /// Originating client identifier.
        client_id: ClientId,
        /// Per-client monotonic request sequence number.
        request_id: RequestId,
        /// Opaque command bytes passed to [`StateMachine::apply`].
        payload: Vec<u8>,
    },
    /// Administrative proposal to change the voting committee in a single VSR epoch step.
    ProposeReconfiguration {
        /// Validated target voter committee for `epoch + 1`.
        new_config: ReplicaConfig,
    },
    /// Clock-independent linearizable read using a quorum heartbeat round (`ReadIndex`).
    RequestLinearizableRead {
        /// Caller-supplied read correlation identifier.
        read_id: u64,
    },
    /// Zero-RTT primary read gated by an active quorum-backed leader lease.
    RequestLeasedRead {
        /// Caller-supplied read correlation identifier.
        read_id: u64,
    },
    /// Completed out-of-band/streaming snapshot transfer matching a prior [`VsrAction::SnapshotNeeded`].
    SnapshotReceived {
        /// Descriptor of the transferred snapshot.
        descriptor: SnapshotDescriptor,
        /// Full serialized state-machine snapshot payload verified against `descriptor`.
        bytes: Vec<u8>,
    },
}

impl VsrInput {
    /// Convenience constructor wrapping `envelope` into [`VsrInput::Envelope`].
    #[must_use]
    pub fn envelope(envelope: SignedVsrEnvelope) -> Self {
        Self::Envelope(Box::new(envelope))
    }
}

/// Side effects emitted by [`VsrEngine::handle_input`] for the runtime or simulator to execute.
#[derive(Clone, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum VsrAction<O> {
    /// Send a signed VSR protocol envelope to `to`.
    Send {
        /// Target replica identity.
        to: PeerId,
        /// Signed envelope payload.
        envelope: Box<SignedVsrEnvelope>,
    },
    /// Persist state mutations before dependent outbound messages are released.
    Persist(Box<PersistRequest>),
    /// Notify caller that `op` committed and executed on [`StateMachine`].
    Committed {
        /// Committed 1-based log index.
        op: OpNumber,
        /// Monotonic consensus fencing token at commit time.
        token: FencingToken,
        /// Originating client ID, if `op` came from [`VsrInput::Propose`].
        client_id: Option<ClientId>,
        /// Originating request ID, if `op` came from [`VsrInput::Propose`].
        request_id: Option<RequestId>,
        /// Deterministic [`StateMachine::Output`].
        output: O,
    },
    /// Linearizable `ReadIndex` round confirmed quorum primaryship at `token`.
    LinearizableReadReady {
        /// Caller-supplied read identifier.
        read_id: u64,
        /// Fencing token guaranteed to be >= any previously linearized write.
        token: FencingToken,
    },
    /// Read request failed because leadership was lost or the lease expired.
    ReadFailed {
        /// Caller-supplied read identifier.
        read_id: u64,
        /// Reason the read could not be safely served.
        error: ReadError,
    },
    /// Client write proposal was rejected locally.
    ProposalRejected {
        /// Originating client identifier.
        client_id: ClientId,
        /// Originating request identifier.
        request_id: RequestId,
        /// Rejection reason.
        error: ProposeError,
    },
    /// Reconfiguration proposal was rejected locally.
    ReconfigurationRejected {
        /// Rejection reason.
        error: ReconfigureError,
    },
    /// Local replica observed an updated primary or epoch/view leader transition.
    LeaderChanged {
        /// New fencing token for the active leader.
        token: FencingToken,
        /// Current deterministic primary replica.
        primary: PeerId,
    },
    /// Cluster committed an epoch transition to `new_config`.
    Reconfigured {
        /// Newly activated epoch.
        epoch: EpochNumber,
        /// Newly activated voter set.
        config: ReplicaConfig,
    },
    /// Signed leader announcement for distribution to non-voter mesh peers.
    AnnounceLeader(Box<SignedLeaderAnnouncement>),
    /// Compact WAL up to `snapshot_op` by atomically storing a snapshot record.
    Compact(Box<SnapshotRecord>),
    /// Requests the async runtime to pull an out-of-band streaming snapshot from `from`.
    SnapshotNeeded {
        /// Preferred replica hosting the content-addressed snapshot.
        from: PeerId,
        /// Content-addressed metadata describing size, chunking, and BLAKE3 digest.
        descriptor: SnapshotDescriptor,
    },
    /// Replica completed diskless/wiped VSR recovery against a quorum.
    Recovered {
        /// Active fencing token at the recovered point.
        token: FencingToken,
        /// Current deterministic primary replica.
        primary: PeerId,
    },
    /// Schedule the next [`VsrInput::Tick`] at or before the returned virtual timestamp.
    ScheduleWakeup(SimInstant),
}

#[derive(Clone, Debug)]
struct ClientRecord<O> {
    request_id: RequestId,
    op: OpNumber,
    result: Option<O>,
}

#[derive(Clone, Debug)]
struct PendingRead {
    read_id: u64,
    started_at: SimInstant,
    min_commit_op: OpNumber,
    acks: BTreeSet<PeerId>,
}

#[derive(Clone, Debug)]
struct LeaseProbeRound {
    started_at: SimInstant,
    acks: BTreeSet<PeerId>,
}

#[derive(Clone, Debug)]
struct DeferredSend {
    to: PeerId,
    message: VsrMessage,
    require_same_epoch_view: Option<(EpochNumber, ViewNumber)>,
}

#[derive(Clone, Debug)]
enum DeferredEvent<O> {
    Committed {
        op: OpNumber,
        token: FencingToken,
        client_id: Option<ClientId>,
        request_id: Option<RequestId>,
        output: O,
    },
    LeaderChanged {
        token: FencingToken,
        primary: PeerId,
    },
    Reconfigured {
        epoch: EpochNumber,
        config: ReplicaConfig,
    },
    AnnounceLeader(Box<SignedLeaderAnnouncement>),
    Recovered {
        token: FencingToken,
        primary: PeerId,
    },
}

struct PersistSpec<O> {
    entries: Vec<LogEntry>,
    replace_uncommitted: bool,
    snapshot_op: Option<OpNumber>,
    snapshot: Option<Vec<u8>>,
    local_prepared_op: Option<OpNumber>,
    sends: Vec<DeferredSend>,
    events: Vec<DeferredEvent<O>>,
}

impl<O> Default for PersistSpec<O> {
    fn default() -> Self {
        Self {
            entries: Vec::new(),
            replace_uncommitted: false,
            snapshot_op: None,
            snapshot: None,
            local_prepared_op: None,
            sends: Vec::new(),
            events: Vec::new(),
        }
    }
}

#[derive(Clone, Debug)]
struct PendingPersist<O> {
    epoch: EpochNumber,
    view: ViewNumber,
    local_prepared_op: Option<OpNumber>,
    sends: Vec<DeferredSend>,
    events: Vec<DeferredEvent<O>>,
}

#[derive(Clone, Debug)]
enum PendingSnapshotInstall {
    NewState {
        epoch: EpochNumber,
        view: ViewNumber,
        commit_op: OpNumber,
        entries: Vec<LogEntry>,
    },
    StartView(StartViewMsg),
    DoViewChange {
        view: ViewNumber,
        max_commit: OpNumber,
        best_dvc: DoViewChangeMsg,
    },
    Recovery {
        epoch: EpochNumber,
        view: ViewNumber,
        ps: RecoveryPrimaryState,
    },
    EpochTransition {
        msg: EpochTransitionMsg,
    },
}

struct IncomingSnapshot {
    source: PeerId,
    assembler: SnapshotAssembler,
    fallback_after: Option<SimInstant>,
    pending: PendingSnapshotInstall,
}

/// Pure Sans-I/O Viewstamped Replication Revisited (VSR) consensus state machine.
///
/// Replicas advance through deterministic `Tick`, inbound `SignedVsrEnvelope`, `Persisted`,
/// `Propose`, reconfiguration, and read inputs without performing any direct I/O.
pub struct VsrEngine<S: StateMachine> {
    group_id: GroupId,
    local_id: PeerId,
    vsr_config: VsrConfig,
    config: ReplicaConfig,
    epoch: EpochNumber,
    view: ViewNumber,
    last_normal_view: ViewNumber,
    status: ReplicaStatus,
    op_number: OpNumber,
    commit_op: OpNumber,
    applied_op: OpNumber,
    snapshot_op: OpNumber,
    snapshot_bytes: Arc<[u8]>,
    snapshot_descriptor: Option<SnapshotDescriptor>,
    snapshot_cache: SnapshotCache,
    incoming_snapshot: Option<IncomingSnapshot>,
    streaming_transport: bool,
    log: BTreeMap<OpNumber, LogEntry>,
    state_machine: S,
    client_table: BTreeMap<ClientId, ClientRecord<S::Output>>,
    next_persist_id: PersistId,
    pending_persists: BTreeMap<PersistId, PendingPersist<S::Output>>,
    prepare_oks: BTreeMap<OpNumber, BTreeSet<PeerId>>,
    prepare_last_sent: BTreeMap<OpNumber, SimInstant>,
    start_view_change_votes: BTreeMap<ViewNumber, BTreeSet<PeerId>>,
    do_view_change_msgs: BTreeMap<ViewNumber, BTreeMap<PeerId, DoViewChangeMsg>>,
    pending_reconfig: Option<OpNumber>,
    /// The last epoch transition built here, resent as-is so that a snapshot download it started
    /// can carry on.
    transition: Option<EpochTransitionMsg>,
    /// The newest epoch each peer has sent a message in.
    peer_epochs: BTreeMap<PeerId, EpochNumber>,
    next_read_seq: u64,
    pending_reads: BTreeMap<u64, PendingRead>,
    lease_probes: BTreeMap<u64, LeaseProbeRound>,
    lease_valid_until: Option<SimInstant>,
    last_primary_activity: SimInstant,
    last_heartbeat_sent: SimInstant,
    last_view_change_sent: SimInstant,
    view_change_started_at: SimInstant,
    recovery_nonce: Option<u64>,
    last_recovery_sent: Option<SimInstant>,
    recovery_responses: BTreeMap<(EpochNumber, ViewNumber), BTreeMap<PeerId, RecoveryResponseMsg>>,
}

impl<S: StateMachine> std::fmt::Debug for VsrEngine<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VsrEngine").finish_non_exhaustive()
    }
}

impl<S: StateMachine> VsrEngine<S> {
    /// Creates a new VSR replica starting in epoch 0, view 0 with `ReplicaStatus::Normal`.
    ///
    /// # Errors
    ///
    /// Returns [`EngineError`] if `vsr_config` is invalid or `local_id` is
    /// not a member of `config`.
    pub fn new(
        group_id: GroupId,
        local_id: PeerId,
        config: ReplicaConfig,
        vsr_config: VsrConfig,
        state_machine: S,
        now: SimInstant,
    ) -> Result<Self, EngineError> {
        vsr_config.validate()?;
        if !config.contains(local_id) {
            return Err(ConfigError::invalid(format!(
                "peer {} is not a voter in the active configuration",
                local_id.fmt_short()
            ))
            .into());
        }
        Ok(Self {
            group_id,
            local_id,
            vsr_config,
            config,
            epoch: EpochNumber(0),
            view: ViewNumber(0),
            last_normal_view: ViewNumber(0),
            status: ReplicaStatus::Normal,
            op_number: OpNumber(0),
            commit_op: OpNumber(0),
            applied_op: OpNumber(0),
            snapshot_op: OpNumber(0),
            snapshot_bytes: Arc::from([]),
            snapshot_descriptor: None,
            snapshot_cache: SnapshotCache::default(),
            incoming_snapshot: None,
            streaming_transport: false,
            log: BTreeMap::new(),
            state_machine,
            client_table: BTreeMap::new(),
            next_persist_id: PersistId(1),
            pending_persists: BTreeMap::new(),
            prepare_oks: BTreeMap::new(),
            prepare_last_sent: BTreeMap::new(),
            start_view_change_votes: BTreeMap::new(),
            do_view_change_msgs: BTreeMap::new(),
            pending_reconfig: None,
            transition: None,
            peer_epochs: BTreeMap::new(),
            next_read_seq: 0,
            pending_reads: BTreeMap::new(),
            lease_probes: BTreeMap::new(),
            lease_valid_until: None,
            last_primary_activity: now,
            last_heartbeat_sent: now,
            last_view_change_sent: now,
            view_change_started_at: now,
            recovery_nonce: None,
            last_recovery_sent: None,
            recovery_responses: BTreeMap::new(),
        })
    }

    /// Creates a spare / incoming replica initialized for an active or upcoming group epoch.
    ///
    /// Unlike [`Self::new`], this permits `local_id` to start outside `config` so it can catch up
    /// via [`VsrMessage::EpochTransition`] once a single-step reconfiguration adds it.
    ///
    /// # Errors
    ///
    /// Returns [`EngineError`] if `vsr_config` is invalid.
    pub fn new_joining(
        group_id: GroupId,
        local_id: PeerId,
        known_config: ReplicaConfig,
        vsr_config: VsrConfig,
        state_machine: S,
        now: SimInstant,
    ) -> Result<Self, EngineError> {
        vsr_config.validate()?;
        Ok(Self {
            group_id,
            local_id,
            vsr_config,
            config: known_config,
            epoch: EpochNumber(0),
            view: ViewNumber(0),
            last_normal_view: ViewNumber(0),
            status: ReplicaStatus::Recovering,
            op_number: OpNumber(0),
            commit_op: OpNumber(0),
            applied_op: OpNumber(0),
            snapshot_op: OpNumber(0),
            snapshot_bytes: Arc::from([]),
            snapshot_descriptor: None,
            snapshot_cache: SnapshotCache::default(),
            incoming_snapshot: None,
            streaming_transport: false,
            log: BTreeMap::new(),
            state_machine,
            client_table: BTreeMap::new(),
            next_persist_id: PersistId(1),
            pending_persists: BTreeMap::new(),
            prepare_oks: BTreeMap::new(),
            prepare_last_sent: BTreeMap::new(),
            start_view_change_votes: BTreeMap::new(),
            do_view_change_msgs: BTreeMap::new(),
            pending_reconfig: None,
            transition: None,
            peer_epochs: BTreeMap::new(),
            next_read_seq: 0,
            pending_reads: BTreeMap::new(),
            lease_probes: BTreeMap::new(),
            lease_valid_until: None,
            last_primary_activity: now,
            last_heartbeat_sent: now,
            last_view_change_sent: now,
            view_change_started_at: now,
            recovery_nonce: None,
            last_recovery_sent: None,
            recovery_responses: BTreeMap::new(),
        })
    }

    /// Creates a replica restarting with wiped/empty durable storage using the VSR `Recovery` protocol.
    ///
    /// Until a quorum of `Normal` peers (including the active primary) responds with [`RecoveryResponseMsg`],
    /// the replica refuses normal replication and view-change voting so it cannot double-vote.
    ///
    /// # Errors
    ///
    /// Returns [`EngineError`] if `vsr_config` is invalid.
    pub fn new_recovering(
        group_id: GroupId,
        local_id: PeerId,
        known_config: ReplicaConfig,
        vsr_config: VsrConfig,
        state_machine: S,
        nonce: u64,
        now: SimInstant,
    ) -> Result<Self, EngineError> {
        let mut engine = Self::new_joining(
            group_id,
            local_id,
            known_config,
            vsr_config,
            state_machine,
            now,
        )?;
        engine.recovery_nonce = Some(nonce);
        Ok(engine)
    }

    /// Restores a [`VsrEngine`] deterministically from [`PersistedState`] (snapshot + WAL tail).
    ///
    /// Restores the state-machine snapshot at `persisted.snapshot_op` and replays all committed
    /// WAL entries in `(snapshot_op + 1 ..= commit_op)`.
    ///
    /// # Errors
    ///
    /// Returns [`EngineError`] if `vsr_config` is invalid, or
    /// [`EngineError`] if restoring `persisted.snapshot` fails.
    pub fn from_persisted(
        group_id: GroupId,
        local_id: PeerId,
        vsr_config: VsrConfig,
        mut state_machine: S,
        persisted: PersistedState,
        now: SimInstant,
    ) -> Result<Self, EngineError> {
        vsr_config.validate()?;
        if persisted.snapshot_op.0 > 0 || !persisted.snapshot.is_empty() {
            state_machine.restore(&persisted.snapshot)?;
        }

        let mut applied_op = persisted.snapshot_op;
        let mut log = BTreeMap::new();
        let mut client_table = BTreeMap::new();
        let mut pending_reconfig = None;

        for entry in persisted.entries {
            if entry.op <= persisted.snapshot_op {
                continue;
            }
            if entry.op <= persisted.commit_op {
                let token = FencingToken {
                    epoch: entry.epoch,
                    view: entry.view,
                    commit_op: entry.op,
                };
                if let LogOperation::Command {
                    client_id,
                    request_id,
                    payload,
                } = &entry.operation
                {
                    let output = state_machine.apply(token, payload);
                    client_table.insert(
                        *client_id,
                        ClientRecord {
                            request_id: *request_id,
                            op: entry.op,
                            result: Some(output),
                        },
                    );
                }
                applied_op = entry.op;
            } else if matches!(entry.operation, LogOperation::Reconfiguration { .. }) {
                pending_reconfig = Some(entry.op);
            }
            log.insert(entry.op, entry);
        }

        let op_number = log
            .keys()
            .next_back()
            .copied()
            .unwrap_or(persisted.snapshot_op)
            .max(persisted.commit_op);
        let status = if persisted.config.contains(local_id) {
            ReplicaStatus::Normal
        } else {
            ReplicaStatus::Recovering
        };

        let mut snapshot_cache = SnapshotCache::default();
        let chunk_size = u32::try_from(vsr_config.snapshot_chunk_bytes).unwrap_or(u32::MAX);
        let snapshot_bytes: Arc<[u8]> = Arc::from(persisted.snapshot);
        let snapshot_descriptor = if persisted.snapshot_op.0 > 0 {
            let desc = SnapshotDescriptor::from_bytes(
                persisted.snapshot_op,
                persisted.epoch,
                &snapshot_bytes,
                chunk_size,
            );
            snapshot_cache.insert(desc.clone(), Arc::clone(&snapshot_bytes));
            Some(desc)
        } else {
            None
        };

        Ok(Self {
            group_id,
            local_id,
            vsr_config,
            config: persisted.config,
            epoch: persisted.epoch,
            view: persisted.view,
            last_normal_view: persisted.last_normal_view,
            status,
            op_number,
            commit_op: persisted.commit_op,
            applied_op,
            snapshot_op: persisted.snapshot_op,
            snapshot_bytes,
            snapshot_descriptor,
            snapshot_cache,
            incoming_snapshot: None,
            streaming_transport: false,
            log,
            state_machine,
            client_table,
            next_persist_id: PersistId(1),
            pending_persists: BTreeMap::new(),
            prepare_oks: BTreeMap::new(),
            prepare_last_sent: BTreeMap::new(),
            start_view_change_votes: BTreeMap::new(),
            do_view_change_msgs: BTreeMap::new(),
            pending_reconfig,
            transition: None,
            peer_epochs: BTreeMap::new(),
            next_read_seq: 0,
            pending_reads: BTreeMap::new(),
            lease_probes: BTreeMap::new(),
            lease_valid_until: None,
            last_primary_activity: now,
            last_heartbeat_sent: now,
            last_view_change_sent: now,
            view_change_started_at: now,
            recovery_nonce: None,
            last_recovery_sent: None,
            recovery_responses: BTreeMap::new(),
        })
    }

    /// Enables or disables external QUIC streaming transport priority over chunk-envelope pulling.
    ///
    /// When `true` (default in [`crate::VsrRuntime`]), the engine emits [`VsrAction::SnapshotNeeded`]
    /// and delays `GetSnapshotChunk` fallback until stream timeout. When `false` (default in [`crate::VsrSimCluster`]),
    /// it immediately pipelines indexed `GetSnapshotChunk` requests over protocol envelopes.
    pub const fn set_streaming_transport(&mut self, enabled: bool) {
        self.streaming_transport = enabled;
    }

    /// Returns a cached content-addressed `(SnapshotDescriptor, Arc<[u8]>)` pair for `blake3_hash`, if present.
    #[must_use]
    pub fn cached_snapshot(
        &self,
        blake3_hash: &[u8; 32],
    ) -> Option<(SnapshotDescriptor, Arc<[u8]>)> {
        self.snapshot_cache
            .get(blake3_hash)
            .map(|(desc, bytes)| (desc.clone(), Arc::clone(bytes)))
    }

    /// Compacts all applied log entries up through `applied_op` into a [`SnapshotRecord`].
    ///
    /// Returns `Ok(None)` if no new operations have been applied since `snapshot_op`.
    ///
    /// # Errors
    ///
    /// Returns [`StateMachineError`] if the state machine cannot produce a snapshot. The log and
    /// the previous snapshot are left unchanged.
    pub fn compact_now(&mut self) -> Result<Option<SnapshotRecord>, StateMachineError> {
        if self.applied_op <= self.snapshot_op {
            return Ok(None);
        }
        // Take the snapshot before changing anything, so a failure leaves the log intact.
        let raw = self.state_machine.snapshot()?;
        self.snapshot_op = self.applied_op;
        let chunk_size = u32::try_from(self.vsr_config.snapshot_chunk_bytes).unwrap_or(u32::MAX);
        let desc = SnapshotDescriptor::from_bytes(self.snapshot_op, self.epoch, &raw, chunk_size);
        let arc_bytes: Arc<[u8]> = Arc::from(raw.clone());
        self.snapshot_cache
            .insert(desc.clone(), Arc::clone(&arc_bytes));
        self.snapshot_bytes = arc_bytes;
        self.snapshot_descriptor = Some(desc);
        self.log.retain(|&op, _| op > self.snapshot_op);
        Ok(Some(SnapshotRecord {
            epoch: self.epoch,
            view: self.view,
            last_normal_view: self.last_normal_view,
            commit_op: self.commit_op,
            config: self.config.clone(),
            snapshot_op: self.snapshot_op,
            snapshot: raw,
        }))
    }

    fn snapshot_wire_payload(&self) -> (Option<Vec<u8>>, Option<SnapshotDescriptor>) {
        if self.snapshot_op.0 == 0 {
            return (None, None);
        }
        let desc = self.snapshot_descriptor.clone().unwrap_or_else(|| {
            let chunk_size =
                u32::try_from(self.vsr_config.snapshot_chunk_bytes).unwrap_or(u32::MAX);
            SnapshotDescriptor::from_bytes(
                self.snapshot_op,
                self.epoch,
                &self.snapshot_bytes,
                chunk_size,
            )
        });
        if self.snapshot_bytes.is_empty()
            || self.snapshot_bytes.len() <= self.vsr_config.inline_snapshot_threshold_bytes
        {
            (Some(self.snapshot_bytes.to_vec()), Some(desc))
        } else {
            (None, Some(desc))
        }
    }

    /// Returns `None` if the state machine cannot produce a snapshot. Nothing is sent then: an
    /// empty payload would replace the receiver's state. The primary tries again with its next
    /// heartbeat.
    fn build_epoch_transition_msg(&mut self) -> Option<EpochTransitionMsg> {
        let raw = match self.state_machine.snapshot() {
            Ok(raw) => raw,
            Err(err) => {
                warn!("vsr epoch transition withheld: {err}");
                return None;
            }
        };
        let chunk_size = u32::try_from(self.vsr_config.snapshot_chunk_bytes).unwrap_or(u32::MAX);
        let desc = SnapshotDescriptor::from_bytes(self.commit_op, self.epoch, &raw, chunk_size);
        let arc_bytes: Arc<[u8]> = Arc::from(raw.clone());
        self.snapshot_cache
            .insert(desc.clone(), Arc::clone(&arc_bytes));

        let inline_ok =
            raw.is_empty() || raw.len() <= self.vsr_config.inline_snapshot_threshold_bytes;
        let snapshot = if inline_ok { raw } else { Vec::new() };
        let entries =
            cap_entries_to_budget(self.log_entries(), self.vsr_config.max_frame_bytes / 2);

        let msg = EpochTransitionMsg {
            new_epoch: self.epoch,
            new_config: self.config.clone(),
            commit_op: self.commit_op,
            snapshot,
            snapshot_descriptor: Some(desc),
            entries,
        };
        self.transition = Some(msg.clone());
        Some(msg)
    }

    /// Resends the current epoch transition to voters not yet heard from in this epoch. A joining
    /// replica cannot ask for it, so one lost message would otherwise strand it.
    fn resend_epoch_transition(
        &mut self,
        actions: &mut Vec<VsrAction<S::Output>>,
        signer: &impl ClaimSigner,
    ) {
        if self.epoch.0 == 0 {
            return;
        }
        let missing: Vec<PeerId> = self
            .config
            .voters()
            .iter()
            .copied()
            .filter(|&peer| {
                peer != self.local_id && self.peer_epochs.get(&peer) != Some(&self.epoch)
            })
            .collect();
        if missing.is_empty() {
            return;
        }
        let reusable = self.transition.as_ref().filter(|msg| {
            msg.new_epoch == self.epoch
                && (!msg.snapshot.is_empty()
                    || msg.snapshot_descriptor.as_ref().is_none_or(|desc| {
                        desc.total_bytes == 0
                            || self.snapshot_cache.get(&desc.blake3_hash).is_some()
                    }))
        });
        let msg = match reusable {
            Some(msg) => msg.clone(),
            None => match self.build_epoch_transition_msg() {
                Some(msg) => msg,
                None => return,
            },
        };
        let msg = VsrMessage::EpochTransition(Box::new(msg));
        for peer in missing {
            self.push_send(peer, msg.clone(), actions, signer);
        }
    }

    fn install_snapshot_if_newer(
        &mut self,
        msg_snapshot_op: OpNumber,
        snap_bytes: &[u8],
    ) -> Option<bool> {
        if msg_snapshot_op <= self.snapshot_op {
            return Some(false);
        }
        if self.applied_op < msg_snapshot_op {
            if self.state_machine.restore(snap_bytes).is_err() {
                return None;
            }
            self.applied_op = msg_snapshot_op;
            self.commit_op = self.commit_op.max(msg_snapshot_op);
            self.op_number = self.op_number.max(msg_snapshot_op);
        }
        self.snapshot_op = msg_snapshot_op;
        let chunk_size = u32::try_from(self.vsr_config.snapshot_chunk_bytes).unwrap_or(u32::MAX);
        let desc =
            SnapshotDescriptor::from_bytes(msg_snapshot_op, self.epoch, snap_bytes, chunk_size);
        let arc_bytes: Arc<[u8]> = Arc::from(snap_bytes.to_vec());
        self.snapshot_cache
            .insert(desc.clone(), Arc::clone(&arc_bytes));
        self.snapshot_bytes = arc_bytes;
        self.snapshot_descriptor = Some(desc);
        self.log.retain(|&op, _| op > self.snapshot_op);
        Some(true)
    }

    /// Returns the highest operation index compacted into the local snapshot (`0` if never compacted).
    #[must_use]
    pub const fn snapshot_op(&self) -> OpNumber {
        self.snapshot_op
    }

    /// Returns the consensus [`GroupId`].
    #[must_use]
    pub const fn group_id(&self) -> GroupId {
        self.group_id
    }

    /// Returns this replica's [`PeerId`].
    #[must_use]
    pub const fn local_id(&self) -> PeerId {
        self.local_id
    }

    /// Returns the current configuration [`EpochNumber`].
    #[must_use]
    pub const fn epoch(&self) -> EpochNumber {
        self.epoch
    }

    /// Returns the current [`ViewNumber`].
    #[must_use]
    pub const fn view(&self) -> ViewNumber {
        self.view
    }

    /// Returns the latest normal-mode [`ViewNumber`].
    #[must_use]
    pub const fn last_normal_view(&self) -> ViewNumber {
        self.last_normal_view
    }

    /// Returns the active [`ReplicaStatus`].
    #[must_use]
    pub const fn status(&self) -> ReplicaStatus {
        self.status
    }

    /// Returns the active [`ReplicaConfig`].
    #[must_use]
    pub const fn config(&self) -> &ReplicaConfig {
        &self.config
    }

    /// Returns the VSR timing configuration.
    #[must_use]
    pub const fn vsr_config(&self) -> &VsrConfig {
        &self.vsr_config
    }

    /// Returns the deterministic primary for the current view.
    #[must_use]
    pub fn primary(&self) -> Option<PeerId> {
        self.config.primary_for_view(self.view)
    }

    /// Returns `true` if this replica is currently the [`ReplicaStatus::Normal`] primary.
    #[must_use]
    pub fn is_primary(&self) -> bool {
        self.status == ReplicaStatus::Normal && self.primary() == Some(self.local_id)
    }

    /// Returns the highest operation number in the local log.
    #[must_use]
    pub const fn op_number(&self) -> OpNumber {
        self.op_number
    }

    /// Returns the highest committed operation number known locally.
    #[must_use]
    pub const fn commit_op(&self) -> OpNumber {
        self.commit_op
    }

    /// Returns the highest applied operation number on the local state machine.
    #[must_use]
    pub const fn applied_op(&self) -> OpNumber {
        self.applied_op
    }

    /// Returns the current [`FencingToken`].
    #[must_use]
    pub const fn fencing_token(&self) -> FencingToken {
        FencingToken {
            epoch: self.epoch,
            view: self.view,
            commit_op: self.commit_op,
        }
    }

    /// Returns `true` if this replica holds an active quorum-backed primary lease at `now`.
    #[must_use]
    pub fn is_lease_valid(&self, now: SimInstant) -> bool {
        // A single voter is its own quorum: no other primary can exist, however late its timer.
        self.is_primary()
            && (self.config.len() == 1
                || self.lease_valid_until.is_some_and(|until| now.0 < until.0))
    }

    /// Returns a reference to the deterministic state machine.
    #[must_use]
    pub const fn state_machine(&self) -> &S {
        &self.state_machine
    }

    /// Returns the log entry at `op`, if present.
    #[must_use]
    pub fn log_entry(&self, op: OpNumber) -> Option<&LogEntry> {
        self.log.get(&op)
    }

    /// Returns all log entries ordered by [`OpNumber`].
    #[must_use]
    pub fn log_entries(&self) -> Vec<LogEntry> {
        self.log.values().cloned().collect()
    }

    /// Processes a single [`VsrInput`] at virtual timestamp `now`, returning deterministic [`VsrAction`]s.
    pub fn handle_input(
        &mut self,
        now: SimInstant,
        input: VsrInput,
        signer: &impl ClaimSigner,
        verifier: &impl ClaimVerifier,
    ) -> Vec<VsrAction<S::Output>> {
        let mut actions = Vec::new();
        match input {
            VsrInput::Tick => self.handle_tick(now, &mut actions, signer),
            VsrInput::Envelope(envelope) => {
                self.handle_envelope(now, *envelope, &mut actions, signer, verifier);
            }
            VsrInput::Persisted { id } => self.handle_persisted(id, &mut actions, signer),
            VsrInput::Propose {
                client_id,
                request_id,
                payload,
            } => {
                self.handle_propose(now, client_id, request_id, payload, &mut actions);
            }
            VsrInput::ProposeReconfiguration { new_config } => {
                self.handle_propose_reconfiguration(now, new_config, &mut actions);
            }
            VsrInput::RequestLinearizableRead { read_id } => {
                self.handle_linearizable_read(now, read_id, &mut actions, signer);
            }
            VsrInput::RequestLeasedRead { read_id } => {
                self.handle_leased_read(now, read_id, &mut actions);
            }
            VsrInput::SnapshotReceived { descriptor, bytes } => {
                self.handle_snapshot_received(now, &descriptor, bytes, &mut actions, signer);
            }
        }
        actions.push(VsrAction::ScheduleWakeup(self.compute_next_wakeup(now)));
        actions
    }

    fn compute_next_wakeup(&self, now: SimInstant) -> SimInstant {
        let base = match self.status {
            ReplicaStatus::Normal => {
                if self.is_primary() {
                    SimInstant(
                        self.last_heartbeat_sent
                            .0
                            .saturating_add(self.vsr_config.heartbeat_interval_ms)
                            .max(now.0.saturating_add(1)),
                    )
                } else {
                    SimInstant(
                        self.last_primary_activity
                            .0
                            .saturating_add(self.vsr_config.view_change_timeout_ms)
                            .max(now.0.saturating_add(1)),
                    )
                }
            }
            ReplicaStatus::ViewChange => SimInstant(
                self.last_view_change_sent
                    .0
                    .saturating_add(self.vsr_config.prepare_retransmit_ms)
                    .min(
                        self.view_change_started_at
                            .0
                            .saturating_add(self.vsr_config.view_change_timeout_ms),
                    )
                    .max(now.0.saturating_add(1)),
            ),
            ReplicaStatus::Recovering => {
                if self.recovery_nonce.is_some() {
                    let soonest = now.0.saturating_add(1);
                    SimInstant(self.last_recovery_sent.map_or(soonest, |last| {
                        last.0
                            .saturating_add(self.vsr_config.prepare_retransmit_ms)
                            .max(soonest)
                    }))
                } else {
                    SimInstant(now.0.saturating_add(self.vsr_config.heartbeat_interval_ms))
                }
            }
        };
        self.incoming_snapshot.as_ref().map_or(base, |inc| {
            let snap_due = inc.fallback_after.map_or_else(
                || now.0.saturating_add(self.vsr_config.prepare_retransmit_ms),
                |at| at.0.max(now.0.saturating_add(1)),
            );
            SimInstant(base.0.min(snap_due))
        })
    }

    fn handle_tick(
        &mut self,
        now: SimInstant,
        actions: &mut Vec<VsrAction<S::Output>>,
        signer: &impl ClaimSigner,
    ) {
        if self.incoming_snapshot.is_some() {
            self.pump_snapshot_requests(now, actions, signer);
        }

        if self.status == ReplicaStatus::Recovering {
            if self.incoming_snapshot.is_none()
                && let Some(nonce) = self.recovery_nonce
            {
                let due = self.last_recovery_sent.is_none_or(|last| {
                    now.0.saturating_sub(last.0) >= self.vsr_config.prepare_retransmit_ms
                });
                if due {
                    self.last_recovery_sent = Some(now);
                    let msg = VsrMessage::Recovery {
                        nonce,
                        replica: self.local_id,
                    };
                    self.broadcast_to_backups_and_primary(&msg, actions, signer);
                }
            }
            return;
        }

        if !self.config.contains(self.local_id) {
            return;
        }

        match self.status {
            ReplicaStatus::Normal => {
                if self.is_primary() {
                    self.tick_primary(now, actions, signer);
                } else if now.0.saturating_sub(self.last_primary_activity.0)
                    >= self.vsr_config.view_change_timeout_ms
                {
                    let next_view = self.view.next();
                    self.enter_view_change(now, next_view, actions, signer);
                }
            }
            ReplicaStatus::ViewChange => {
                if now.0.saturating_sub(self.view_change_started_at.0)
                    >= self.vsr_config.view_change_timeout_ms
                {
                    let next_view = self.view.next();
                    self.enter_view_change(now, next_view, actions, signer);
                } else if now.0.saturating_sub(self.last_view_change_sent.0)
                    >= self.vsr_config.prepare_retransmit_ms
                {
                    self.retransmit_view_change(now, actions, signer);
                }
            }
            ReplicaStatus::Recovering => {}
        }
    }

    fn tick_primary(
        &mut self,
        now: SimInstant,
        actions: &mut Vec<VsrAction<S::Output>>,
        signer: &impl ClaimSigner,
    ) {
        // Expire any pending linearizable reads whose heartbeat rounds stalled beyond timeout.
        let timeout_ms = self.vsr_config.view_change_timeout_ms;
        let expired: Vec<u64> = self
            .pending_reads
            .iter()
            .filter_map(|(&seq, pr)| {
                (now.0.saturating_sub(pr.started_at.0) >= timeout_ms).then_some(seq)
            })
            .collect();
        for seq in expired {
            if let Some(pr) = self.pending_reads.remove(&seq) {
                actions.push(VsrAction::ReadFailed {
                    read_id: pr.read_id,
                    error: ReadError::lease_expired(),
                });
            }
        }

        // Retransmit unacknowledged Prepare messages if needed.
        let retransmit_ms = self.vsr_config.prepare_retransmit_ms;
        let unacked: Vec<OpNumber> = self
            .log
            .range(self.commit_op.next()..)
            .filter_map(|(&op, _)| {
                let last = self
                    .prepare_last_sent
                    .get(&op)
                    .copied()
                    .unwrap_or(SimInstant(0));
                (now.0.saturating_sub(last.0) >= retransmit_ms).then_some(op)
            })
            .collect();
        for op in unacked {
            if let Some(entry) = self.log.get(&op).cloned() {
                self.prepare_last_sent.insert(op, now);
                let acks = self.prepare_oks.get(&op);
                let msg = VsrMessage::Prepare(Box::new(PrepareMsg {
                    epoch: self.epoch,
                    view: self.view,
                    op,
                    entry,
                    commit_op: self.commit_op,
                }));
                for &peer in self.config.voters() {
                    if peer != self.local_id && !acks.is_some_and(|set| set.contains(&peer)) {
                        self.push_send(peer, msg.clone(), actions, signer);
                    }
                }
            }
        }

        // Periodic heartbeat + lease renewal probe.
        if now.0.saturating_sub(self.last_heartbeat_sent.0) >= self.vsr_config.heartbeat_interval_ms
        {
            self.last_heartbeat_sent = now;
            self.last_primary_activity = now;
            self.next_read_seq = self.next_read_seq.saturating_add(1);
            let seq = self.next_read_seq;
            self.lease_probes.insert(
                seq,
                LeaseProbeRound {
                    started_at: now,
                    acks: BTreeSet::from([self.local_id]),
                },
            );
            // Retain only recent probe rounds.
            while self.lease_probes.len() > 16 {
                if let Some(&oldest) = self.lease_probes.keys().next() {
                    self.lease_probes.remove(&oldest);
                }
            }
            if self.config.len() == 1 {
                self.lease_valid_until = Some(SimInstant(
                    now.0.saturating_add(self.vsr_config.lease_duration_ms),
                ));
            }
            let hb = VsrMessage::Heartbeat {
                epoch: self.epoch,
                view: self.view,
                commit_op: self.commit_op,
                read_seq: seq,
            };
            self.broadcast_to_backups(&hb, actions, signer);
            self.resend_epoch_transition(actions, signer);
        }
    }

    fn handle_propose(
        &mut self,
        now: SimInstant,
        client_id: ClientId,
        request_id: RequestId,
        payload: Vec<u8>,
        actions: &mut Vec<VsrAction<S::Output>>,
    ) {
        if self.status != ReplicaStatus::Normal {
            actions.push(VsrAction::ProposalRejected {
                client_id,
                request_id,
                error: ProposeError::not_normal(self.status),
            });
            return;
        }
        if !self.is_primary() {
            actions.push(VsrAction::ProposalRejected {
                client_id,
                request_id,
                error: ProposeError::not_primary(self.view, self.primary()),
            });
            return;
        }
        if self.pending_reconfig.is_some() {
            actions.push(VsrAction::ProposalRejected {
                client_id,
                request_id,
                error: ProposeError::reconfiguration_in_progress(),
            });
            return;
        }

        if let Some(prev) = self.client_table.get(&client_id) {
            if request_id == prev.request_id {
                if let Some(output) = prev.result.clone() {
                    actions.push(VsrAction::Committed {
                        op: prev.op,
                        token: self.fencing_token(),
                        client_id: Some(client_id),
                        request_id: Some(request_id),
                        output,
                    });
                }
                return;
            }
            if request_id < prev.request_id {
                return;
            }
        }

        let inflight = usize::try_from(self.op_number.0.saturating_sub(self.commit_op.0))
            .unwrap_or(usize::MAX);
        if inflight >= self.vsr_config.max_inflight_prepares {
            actions.push(VsrAction::ProposalRejected {
                client_id,
                request_id,
                error: ProposeError::overloaded(),
            });
            return;
        }

        let op = self.op_number.next();
        self.op_number = op;
        let entry = LogEntry {
            epoch: self.epoch,
            view: self.view,
            op,
            operation: LogOperation::Command {
                client_id,
                request_id,
                payload,
            },
        };
        self.log.insert(op, entry.clone());
        self.client_table.insert(
            client_id,
            ClientRecord {
                request_id,
                op,
                result: None,
            },
        );
        self.prepare_last_sent.insert(op, now);
        self.last_primary_activity = now;

        let msg = VsrMessage::Prepare(Box::new(PrepareMsg {
            epoch: self.epoch,
            view: self.view,
            op,
            entry: entry.clone(),
            commit_op: self.commit_op,
        }));
        let sends: Vec<DeferredSend> = self
            .config
            .voters()
            .iter()
            .copied()
            .filter(|&peer| peer != self.local_id)
            .map(|peer| DeferredSend {
                to: peer,
                message: msg.clone(),
                require_same_epoch_view: Some((self.epoch, self.view)),
            })
            .collect();

        self.schedule_persist(
            PersistSpec {
                entries: vec![entry],
                local_prepared_op: Some(op),
                sends,
                ..PersistSpec::default()
            },
            actions,
        );
    }

    fn handle_propose_reconfiguration(
        &mut self,
        now: SimInstant,
        new_config: ReplicaConfig,
        actions: &mut Vec<VsrAction<S::Output>>,
    ) {
        if self.status != ReplicaStatus::Normal {
            actions.push(VsrAction::ReconfigurationRejected {
                error: ReconfigureError::not_normal(self.status),
            });
            return;
        }
        if !self.is_primary() {
            actions.push(VsrAction::ReconfigurationRejected {
                error: ReconfigureError::not_primary(self.view, self.primary()),
            });
            return;
        }
        if self.pending_reconfig.is_some() {
            actions.push(VsrAction::ReconfigurationRejected {
                error: ReconfigureError::in_progress(),
            });
            return;
        }
        if new_config == self.config {
            actions.push(VsrAction::ReconfigurationRejected {
                error: ReconfigureError::invalid(
                    "new_config is identical to active config".to_owned(),
                ),
            });
            return;
        }

        let op = self.op_number.next();
        self.op_number = op;
        self.pending_reconfig = Some(op);
        let new_epoch = self.epoch.next();
        let entry = LogEntry {
            epoch: self.epoch,
            view: self.view,
            op,
            operation: LogOperation::Reconfiguration {
                new_epoch,
                new_config,
            },
        };
        self.log.insert(op, entry.clone());
        self.prepare_last_sent.insert(op, now);
        self.last_primary_activity = now;

        let msg = VsrMessage::Prepare(Box::new(PrepareMsg {
            epoch: self.epoch,
            view: self.view,
            op,
            entry: entry.clone(),
            commit_op: self.commit_op,
        }));
        let sends: Vec<DeferredSend> = self
            .config
            .voters()
            .iter()
            .copied()
            .filter(|&peer| peer != self.local_id)
            .map(|peer| DeferredSend {
                to: peer,
                message: msg.clone(),
                require_same_epoch_view: Some((self.epoch, self.view)),
            })
            .collect();

        self.schedule_persist(
            PersistSpec {
                entries: vec![entry],
                local_prepared_op: Some(op),
                sends,
                ..PersistSpec::default()
            },
            actions,
        );
    }

    fn handle_linearizable_read(
        &mut self,
        now: SimInstant,
        read_id: u64,
        actions: &mut Vec<VsrAction<S::Output>>,
        signer: &impl ClaimSigner,
    ) {
        if self.status != ReplicaStatus::Normal {
            actions.push(VsrAction::ReadFailed {
                read_id,
                error: ReadError::not_normal(self.status),
            });
            return;
        }
        if !self.is_primary() {
            actions.push(VsrAction::ReadFailed {
                read_id,
                error: ReadError::not_primary(self.view, self.primary()),
            });
            return;
        }

        if self.config.len() == 1 {
            actions.push(VsrAction::LinearizableReadReady {
                read_id,
                token: self.fencing_token(),
            });
            return;
        }

        self.next_read_seq = self.next_read_seq.saturating_add(1);
        let seq = self.next_read_seq;
        self.pending_reads.insert(
            seq,
            PendingRead {
                read_id,
                started_at: now,
                min_commit_op: self.commit_op,
                acks: BTreeSet::from([self.local_id]),
            },
        );
        self.lease_probes.insert(
            seq,
            LeaseProbeRound {
                started_at: now,
                acks: BTreeSet::from([self.local_id]),
            },
        );
        self.last_heartbeat_sent = now;
        let hb = VsrMessage::Heartbeat {
            epoch: self.epoch,
            view: self.view,
            commit_op: self.commit_op,
            read_seq: seq,
        };
        self.broadcast_to_backups(&hb, actions, signer);
    }

    fn handle_leased_read(
        &self,
        now: SimInstant,
        read_id: u64,
        actions: &mut Vec<VsrAction<S::Output>>,
    ) {
        if self.status != ReplicaStatus::Normal {
            actions.push(VsrAction::ReadFailed {
                read_id,
                error: ReadError::not_normal(self.status),
            });
            return;
        }
        if !self.is_primary() {
            actions.push(VsrAction::ReadFailed {
                read_id,
                error: ReadError::not_primary(self.view, self.primary()),
            });
            return;
        }
        if self.is_lease_valid(now) {
            actions.push(VsrAction::LinearizableReadReady {
                read_id,
                token: self.fencing_token(),
            });
        } else {
            actions.push(VsrAction::ReadFailed {
                read_id,
                error: ReadError::lease_expired(),
            });
        }
    }

    fn handle_envelope(
        &mut self,
        now: SimInstant,
        envelope: SignedVsrEnvelope,
        actions: &mut Vec<VsrAction<S::Output>>,
        signer: &impl ClaimSigner,
        verifier: &impl ClaimVerifier,
    ) {
        if envelope.group_id != self.group_id {
            return;
        }
        if let Err(err) = envelope.verify(verifier) {
            warn!(sender = %envelope.sender.fmt_short(), "rejected unsigned/invalid VSR envelope: {err}");
            return;
        }
        let sender = envelope.sender;
        if sender == self.local_id {
            return;
        }

        // Allow EpochTransition, Recovery, and snapshot chunk transfers before the voter & epoch checks.
        if let VsrMessage::EpochTransition(trans) = envelope.message {
            self.on_epoch_transition(now, sender, *trans, actions, signer);
            return;
        }
        if let VsrMessage::RecoveryResponse(resp) = envelope.message {
            self.on_recovery_response(now, sender, *resp, actions, signer);
            return;
        }
        if let VsrMessage::Recovery { nonce, replica } = envelope.message {
            self.on_recovery(sender, nonce, replica, actions, signer);
            return;
        }
        if let VsrMessage::GetSnapshotChunk(msg) = envelope.message {
            self.on_get_snapshot_chunk(sender, &msg, actions, signer);
            return;
        }
        if let VsrMessage::SnapshotChunk(msg) = envelope.message {
            self.on_snapshot_chunk(now, sender, *msg, actions, signer);
            return;
        }

        if !self.config.contains(self.local_id) || !self.config.contains(sender) {
            return;
        }

        if let Some(epoch) = msg_epoch(&envelope.message) {
            self.peer_epochs.insert(sender, epoch);
        }

        // If sender is lagging in an older epoch, help it catch up cleanly.
        if msg_epoch(&envelope.message).is_some_and(|e| e < self.epoch) {
            if let Some(msg) = self.build_epoch_transition_msg() {
                let sync_msg = VsrMessage::EpochTransition(Box::new(msg));
                self.push_send(sender, sync_msg, actions, signer);
            }
            return;
        }

        match envelope.message {
            VsrMessage::Prepare(msg) => self.on_prepare(now, sender, *msg, actions, signer),
            VsrMessage::PrepareOk {
                epoch,
                view,
                op,
                replica,
            } => self.on_prepare_ok(now, sender, epoch, view, op, replica, actions, signer),
            VsrMessage::Commit {
                epoch,
                view,
                commit_op,
            } => self.on_commit(now, sender, epoch, view, commit_op, actions, signer),
            VsrMessage::StartViewChange {
                epoch,
                view,
                replica,
            } => self.on_start_view_change(now, sender, epoch, view, replica, actions, signer),
            VsrMessage::DoViewChange(msg) => {
                self.on_do_view_change(now, sender, *msg, actions, signer);
            }
            VsrMessage::StartView(msg) => self.on_start_view(now, sender, &msg, actions, signer),
            VsrMessage::Heartbeat {
                epoch,
                view,
                commit_op,
                read_seq,
            } => self.on_heartbeat(
                now, sender, epoch, view, commit_op, read_seq, actions, signer,
            ),
            VsrMessage::HeartbeatAck {
                epoch,
                view,
                read_seq,
                replica,
                ..
            } => self.on_heartbeat_ack(now, sender, epoch, view, read_seq, replica, actions),
            VsrMessage::GetState {
                epoch,
                view,
                from_op,
            } => self.on_get_state(sender, epoch, view, from_op, actions, signer),
            VsrMessage::NewState(msg) => self.on_new_state(now, sender, *msg, actions, signer),
            VsrMessage::EpochTransition(_)
            | VsrMessage::Recovery { .. }
            | VsrMessage::RecoveryResponse(_)
            | VsrMessage::GetSnapshotChunk(_)
            | VsrMessage::SnapshotChunk(_) => {}
        }
    }

    fn on_prepare(
        &mut self,
        now: SimInstant,
        sender: PeerId,
        msg: PrepareMsg,
        actions: &mut Vec<VsrAction<S::Output>>,
        signer: &impl ClaimSigner,
    ) {
        if msg.epoch != self.epoch {
            return;
        }
        if msg.view < self.view || (msg.view == self.view && self.status != ReplicaStatus::Normal) {
            return;
        }
        if self.config.primary_for_view(msg.view) != Some(sender) {
            return;
        }
        if msg.view > self.view {
            // Lagging backup fell behind; ask primary for missing state / view transition.
            let get_state = VsrMessage::GetState {
                epoch: self.epoch,
                view: msg.view,
                from_op: self.op_number,
            };
            self.push_send(sender, get_state, actions, signer);
            return;
        }
        if self.is_primary() {
            return;
        }

        self.last_primary_activity = now;
        let expected_next = self.op_number.next();
        if msg.op > expected_next {
            let get_state = VsrMessage::GetState {
                epoch: self.epoch,
                view: self.view,
                from_op: self.op_number,
            };
            self.push_send(sender, get_state, actions, signer);
            return;
        }
        if msg.op <= self.op_number {
            // Re-acknowledge if we already hold an identical entry at `msg.op`.
            if self.log.get(&msg.op).is_some_and(|e| e == &msg.entry) {
                let ok = VsrMessage::PrepareOk {
                    epoch: self.epoch,
                    view: self.view,
                    op: msg.op,
                    replica: self.local_id,
                };
                self.push_send(sender, ok, actions, signer);
            }
            self.advance_commit_and_schedule(msg.commit_op, actions, signer);
            return;
        }

        self.op_number = msg.op;
        self.log.insert(msg.op, msg.entry.clone());
        let mut events = Vec::new();
        self.commit_up_to(msg.commit_op.min(self.op_number), &mut events);
        let sends = vec![DeferredSend {
            to: sender,
            message: VsrMessage::PrepareOk {
                epoch: self.epoch,
                view: self.view,
                op: msg.op,
                replica: self.local_id,
            },
            require_same_epoch_view: Some((self.epoch, self.view)),
        }];
        self.schedule_persist(
            PersistSpec {
                entries: vec![msg.entry],
                sends,
                events,
                ..PersistSpec::default()
            },
            actions,
        );
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "VSR PrepareOk handler unpacks verified envelope metadata and replica state"
    )]
    fn on_prepare_ok(
        &mut self,
        now: SimInstant,
        sender: PeerId,
        epoch: EpochNumber,
        view: ViewNumber,
        op: OpNumber,
        replica: PeerId,
        actions: &mut Vec<VsrAction<S::Output>>,
        signer: &impl ClaimSigner,
    ) {
        if replica != sender || epoch != self.epoch || view != self.view || !self.is_primary() {
            return;
        }
        if op <= self.commit_op || !self.log.contains_key(&op) {
            return;
        }

        self.last_primary_activity = now;
        let acks = self.prepare_oks.entry(op).or_default();
        acks.insert(replica);
        self.try_commit_primary_prefix(actions, signer);
    }

    fn try_commit_primary_prefix(
        &mut self,
        actions: &mut Vec<VsrAction<S::Output>>,
        signer: &impl ClaimSigner,
    ) {
        let quorum = self.config.quorum();
        let mut next_target = self.commit_op.next();
        let mut new_commit = self.commit_op;

        while next_target <= self.op_number {
            let count = self.prepare_oks.get(&next_target).map_or(0, BTreeSet::len);
            if count >= quorum {
                new_commit = next_target;
                next_target = next_target.next();
            } else {
                break;
            }
        }

        if new_commit > self.commit_op {
            self.advance_commit_and_schedule(new_commit, actions, signer);
        }
    }

    fn advance_commit_and_schedule(
        &mut self,
        target_commit: OpNumber,
        actions: &mut Vec<VsrAction<S::Output>>,
        signer: &impl ClaimSigner,
    ) {
        let capped = target_commit.min(self.op_number);
        if capped <= self.commit_op {
            return;
        }
        let prev_epoch = self.epoch;
        let prev_view = self.view;
        let prev_voters = self.config.voters().to_vec();
        let was_primary = self.is_primary();

        let mut events = Vec::new();
        let epoch_changed = self.commit_up_to(capped, &mut events);

        let mut sends = Vec::new();
        if was_primary {
            let commit_msg = VsrMessage::Commit {
                epoch: prev_epoch,
                view: prev_view,
                commit_op: self.commit_op,
            };
            for peer in prev_voters {
                if peer != self.local_id {
                    sends.push(DeferredSend {
                        to: peer,
                        message: commit_msg.clone(),
                        require_same_epoch_view: None,
                    });
                }
            }
            if epoch_changed {
                if let Some(msg) = self.build_epoch_transition_msg() {
                    let trans_msg = VsrMessage::EpochTransition(Box::new(msg));
                    for &peer in self.config.voters() {
                        if peer != self.local_id {
                            sends.push(DeferredSend {
                                to: peer,
                                message: trans_msg.clone(),
                                require_same_epoch_view: None,
                            });
                        }
                    }
                }
                if let Ok(ann) = SignedLeaderAnnouncement::sign(
                    LeaderAnnouncement {
                        group_id: self.group_id,
                        epoch: self.epoch,
                        view: self.view,
                        primary: self
                            .config
                            .primary_for_view(self.view)
                            .unwrap_or(self.local_id),
                        commit_op: self.commit_op,
                        config_hash: self.config.config_hash(self.group_id),
                    },
                    signer,
                ) {
                    events.push(DeferredEvent::AnnounceLeader(Box::new(ann)));
                }
            }
        }

        self.schedule_persist(
            PersistSpec {
                sends,
                events,
                ..PersistSpec::default()
            },
            actions,
        );
    }

    fn commit_up_to(
        &mut self,
        target_commit: OpNumber,
        events: &mut Vec<DeferredEvent<S::Output>>,
    ) -> bool {
        let capped = target_commit.min(self.op_number);
        if capped <= self.commit_op {
            return false;
        }
        let mut op = self.commit_op.next();
        let mut reconfigured = false;

        while op <= capped {
            self.commit_op = op;
            self.prepare_oks.remove(&op);
            self.prepare_last_sent.remove(&op);

            if let Some(entry) = self.log.get(&op).cloned() {
                let token = FencingToken {
                    epoch: entry.epoch,
                    view: entry.view,
                    commit_op: op,
                };
                match entry.operation {
                    LogOperation::Command {
                        client_id,
                        request_id,
                        payload,
                    } => {
                        let output = self.state_machine.apply(token, &payload);
                        self.applied_op = op;
                        self.client_table.insert(
                            client_id,
                            ClientRecord {
                                request_id,
                                op,
                                result: Some(output.clone()),
                            },
                        );
                        events.push(DeferredEvent::Committed {
                            op,
                            token,
                            client_id: Some(client_id),
                            request_id: Some(request_id),
                            output,
                        });
                    }
                    LogOperation::NoOp => {
                        self.applied_op = op;
                    }
                    LogOperation::Reconfiguration {
                        new_epoch,
                        new_config,
                    } => {
                        self.applied_op = op;
                        if new_epoch > self.epoch {
                            self.epoch = new_epoch;
                            self.view = ViewNumber(0);
                            self.last_normal_view = ViewNumber(0);
                            self.config = new_config.clone();
                            self.status = if self.config.contains(self.local_id) {
                                ReplicaStatus::Normal
                            } else {
                                ReplicaStatus::Recovering
                            };
                            self.pending_reconfig = None;
                            self.prepare_oks.clear();
                            self.prepare_last_sent.clear();
                            self.start_view_change_votes.clear();
                            self.do_view_change_msgs.clear();
                            self.lease_valid_until = None;
                            self.lease_probes.clear();
                            reconfigured = true;

                            let new_token = self.fencing_token();
                            events.push(DeferredEvent::Reconfigured {
                                epoch: self.epoch,
                                config: new_config,
                            });
                            if let Some(primary) = self.config.primary_for_view(self.view) {
                                events.push(DeferredEvent::LeaderChanged {
                                    token: new_token,
                                    primary,
                                });
                            }
                        }
                    }
                }
            }
            op = op.next();
        }

        reconfigured
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "VSR Commit handler unpacks verified envelope metadata and replica state"
    )]
    fn on_commit(
        &mut self,
        now: SimInstant,
        sender: PeerId,
        epoch: EpochNumber,
        view: ViewNumber,
        commit_op: OpNumber,
        actions: &mut Vec<VsrAction<S::Output>>,
        signer: &impl ClaimSigner,
    ) {
        if epoch != self.epoch || view != self.view || self.status != ReplicaStatus::Normal {
            return;
        }
        if self.config.primary_for_view(view) != Some(sender) {
            return;
        }
        self.last_primary_activity = now;
        if commit_op > self.op_number {
            let get_state = VsrMessage::GetState {
                epoch: self.epoch,
                view: self.view,
                from_op: self.op_number,
            };
            self.push_send(sender, get_state, actions, signer);
            return;
        }
        self.advance_commit_and_schedule(commit_op, actions, signer);
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "VSR Heartbeat handler unpacks verified envelope metadata and replica state"
    )]
    fn on_heartbeat(
        &mut self,
        now: SimInstant,
        sender: PeerId,
        epoch: EpochNumber,
        view: ViewNumber,
        commit_op: OpNumber,
        read_seq: u64,
        actions: &mut Vec<VsrAction<S::Output>>,
        signer: &impl ClaimSigner,
    ) {
        if epoch != self.epoch {
            return;
        }
        if self.config.primary_for_view(view) != Some(sender) {
            return;
        }
        if view < self.view {
            return;
        }
        if (view > self.view || (view == self.view && self.status == ReplicaStatus::ViewChange))
            && self.status != ReplicaStatus::Recovering
        {
            if self.status == ReplicaStatus::ViewChange {
                self.view_change_started_at = now;
            }
            let get_state = VsrMessage::GetState {
                epoch: self.epoch,
                view,
                from_op: self.op_number,
            };
            self.push_send(sender, get_state, actions, signer);
            return;
        }
        if self.status != ReplicaStatus::Normal || self.is_primary() {
            return;
        }

        self.last_primary_activity = now;
        if commit_op > self.op_number {
            let get_state = VsrMessage::GetState {
                epoch: self.epoch,
                view: self.view,
                from_op: self.op_number,
            };
            self.push_send(sender, get_state, actions, signer);
            return;
        }
        self.advance_commit_and_schedule(commit_op, actions, signer);

        let ack = VsrMessage::HeartbeatAck {
            epoch: self.epoch,
            view: self.view,
            commit_op: self.commit_op,
            read_seq,
            replica: self.local_id,
        };
        self.push_send(sender, ack, actions, signer);
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "VSR HeartbeatAck handler tracks both linearizable read rounds and leader leases"
    )]
    fn on_heartbeat_ack(
        &mut self,
        now: SimInstant,
        sender: PeerId,
        epoch: EpochNumber,
        view: ViewNumber,
        read_seq: u64,
        replica: PeerId,
        actions: &mut Vec<VsrAction<S::Output>>,
    ) {
        if replica != sender || epoch != self.epoch || view != self.view || !self.is_primary() {
            return;
        }
        self.last_primary_activity = now;
        let quorum = self.config.quorum();

        if let Some(probe) = self.lease_probes.get_mut(&read_seq) {
            probe.acks.insert(replica);
            if probe.acks.len() >= quorum {
                let candidate_until = SimInstant(
                    probe
                        .started_at
                        .0
                        .saturating_add(self.vsr_config.lease_duration_ms),
                );
                let replace = self
                    .lease_valid_until
                    .is_none_or(|cur| candidate_until.0 > cur.0);
                if replace {
                    self.lease_valid_until = Some(candidate_until);
                }
            }
        }

        let ready = if let Some(pending) = self.pending_reads.get_mut(&read_seq) {
            pending.acks.insert(replica);
            pending.acks.len() >= quorum
        } else {
            false
        };
        if ready && let Some(done) = self.pending_reads.remove(&read_seq) {
            let token = FencingToken {
                epoch: self.epoch,
                view: self.view,
                commit_op: self.commit_op.max(done.min_commit_op),
            };
            actions.push(VsrAction::LinearizableReadReady {
                read_id: done.read_id,
                token,
            });
        }
    }

    fn enter_view_change(
        &mut self,
        now: SimInstant,
        target_view: ViewNumber,
        actions: &mut Vec<VsrAction<S::Output>>,
        signer: &impl ClaimSigner,
    ) {
        if target_view <= self.view && self.status == ReplicaStatus::ViewChange {
            return;
        }
        info!(
            group = %self.group_id.fmt_short(),
            replica = %self.local_id.fmt_short(),
            from_view = self.view.0,
            to_view = target_view.0,
            "entering VSR view change"
        );
        self.status = ReplicaStatus::ViewChange;
        self.view = target_view;
        self.lease_valid_until = None;
        self.lease_probes.clear();
        self.last_view_change_sent = now;
        self.view_change_started_at = now;
        self.fail_pending_reads(actions);

        let votes = self.start_view_change_votes.entry(target_view).or_default();
        votes.insert(self.local_id);

        let msg = VsrMessage::StartViewChange {
            epoch: self.epoch,
            view: target_view,
            replica: self.local_id,
        };
        let mut sends: Vec<DeferredSend> = self
            .config
            .voters()
            .iter()
            .copied()
            .filter(|&peer| peer != self.local_id)
            .map(|peer| DeferredSend {
                to: peer,
                message: msg.clone(),
                require_same_epoch_view: Some((self.epoch, target_view)),
            })
            .collect();

        // Single-node edge case or pre-collected StartViewChange votes.
        self.maybe_emit_do_view_change(now, target_view, &mut sends, actions, signer);

        self.schedule_persist(
            PersistSpec {
                sends,
                ..PersistSpec::default()
            },
            actions,
        );
    }

    fn retransmit_view_change(
        &mut self,
        now: SimInstant,
        actions: &mut Vec<VsrAction<S::Output>>,
        signer: &impl ClaimSigner,
    ) {
        self.last_view_change_sent = now;
        let view = self.view;
        let quorum = self.config.quorum();
        let have_svc_quorum = self
            .start_view_change_votes
            .get(&view)
            .is_some_and(|set| set.len() >= quorum);

        if have_svc_quorum {
            if let Some(target_primary) = self.config.primary_for_view(view)
                && target_primary != self.local_id
            {
                let dvc = VsrMessage::DoViewChange(Box::new(self.build_do_view_change(view)));
                self.push_send(target_primary, dvc, actions, signer);
            }
        } else {
            let svc = VsrMessage::StartViewChange {
                epoch: self.epoch,
                view,
                replica: self.local_id,
            };
            self.broadcast_to_backups_and_primary(&svc, actions, signer);
        }
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "VSR StartViewChange handler unpacks verified envelope metadata and replica state"
    )]
    fn on_start_view_change(
        &mut self,
        now: SimInstant,
        sender: PeerId,
        epoch: EpochNumber,
        view: ViewNumber,
        replica: PeerId,
        actions: &mut Vec<VsrAction<S::Output>>,
        signer: &impl ClaimSigner,
    ) {
        if replica != sender || epoch != self.epoch {
            return;
        }
        if view < self.view {
            return;
        }
        if view > self.view {
            self.enter_view_change(now, view, actions, signer);
        }
        if self.status != ReplicaStatus::ViewChange {
            return;
        }

        let votes = self.start_view_change_votes.entry(view).or_default();
        votes.insert(replica);

        let mut sends = Vec::new();
        self.maybe_emit_do_view_change(now, view, &mut sends, actions, signer);
        if !sends.is_empty() {
            self.schedule_persist(
                PersistSpec {
                    sends,
                    ..PersistSpec::default()
                },
                actions,
            );
        }
    }

    fn maybe_emit_do_view_change(
        &mut self,
        now: SimInstant,
        view: ViewNumber,
        sends: &mut Vec<DeferredSend>,
        actions: &mut Vec<VsrAction<S::Output>>,
        signer: &impl ClaimSigner,
    ) {
        let quorum = self.config.quorum();
        let svc_count = self
            .start_view_change_votes
            .get(&view)
            .map_or(0, BTreeSet::len);
        if svc_count < quorum {
            return;
        }

        let Some(target_primary) = self.config.primary_for_view(view) else {
            return;
        };
        let dvc = self.build_do_view_change(view);
        if target_primary == self.local_id {
            let map = self.do_view_change_msgs.entry(view).or_default();
            map.insert(self.local_id, dvc);
            self.try_complete_view_change_as_primary(now, view, actions, signer);
        } else {
            sends.push(DeferredSend {
                to: target_primary,
                message: VsrMessage::DoViewChange(Box::new(dvc)),
                require_same_epoch_view: Some((self.epoch, view)),
            });
        }
    }

    fn on_do_view_change(
        &mut self,
        now: SimInstant,
        sender: PeerId,
        msg: DoViewChangeMsg,
        actions: &mut Vec<VsrAction<S::Output>>,
        signer: &impl ClaimSigner,
    ) {
        if msg.replica != sender || msg.epoch != self.epoch {
            return;
        }
        if self.config.primary_for_view(msg.view) != Some(self.local_id) {
            return;
        }
        if msg.view < self.view {
            return;
        }
        if msg.view > self.view {
            self.enter_view_change(now, msg.view, actions, signer);
        }
        if self.status != ReplicaStatus::ViewChange || msg.view != self.view {
            return;
        }

        let svc_votes = self.start_view_change_votes.entry(msg.view).or_default();
        svc_votes.insert(msg.replica);
        let view = msg.view;
        let replica = msg.replica;
        let local_dvc = self.build_do_view_change(view);
        let dvc_map = self.do_view_change_msgs.entry(view).or_default();
        dvc_map.insert(replica, msg);

        // Ensure our own state is always included in the DoViewChange set.
        dvc_map.entry(self.local_id).or_insert(local_dvc);

        self.try_complete_view_change_as_primary(now, view, actions, signer);
    }

    fn try_complete_view_change_as_primary(
        &mut self,
        now: SimInstant,
        view: ViewNumber,
        actions: &mut Vec<VsrAction<S::Output>>,
        signer: &impl ClaimSigner,
    ) {
        if self.status != ReplicaStatus::ViewChange
            || self.view != view
            || self.config.primary_for_view(view) != Some(self.local_id)
        {
            return;
        }
        let quorum = self.config.quorum();
        let Some(msgs) = self.do_view_change_msgs.get(&view) else {
            return;
        };
        if msgs.len() < quorum {
            return;
        }

        // Choose the DoViewChange log with max `(last_normal_view, op_number)` and highest commit_op.
        let mut best: Option<&DoViewChangeMsg> = None;
        let mut max_commit = self.commit_op;
        for dvc in msgs.values() {
            if dvc.commit_op > max_commit {
                max_commit = dvc.commit_op;
            }
            let replace = best.is_none_or(|cur| {
                (dvc.last_normal_view, dvc.op_number, dvc.snapshot_op)
                    > (cur.last_normal_view, cur.op_number, cur.snapshot_op)
            });
            if replace {
                best = Some(dvc);
            }
        }

        let Some(best_dvc) = best.cloned() else {
            return;
        };

        let mut restored_snap = false;
        if best_dvc.snapshot_op > self.snapshot_op {
            if let Some(ref snap_bytes) = best_dvc.snapshot {
                if let Some(ref desc) = best_dvc.snapshot_descriptor
                    && !desc.verify_bytes(snap_bytes)
                {
                    return;
                }
                let Some(changed) =
                    self.install_snapshot_if_newer(best_dvc.snapshot_op, snap_bytes)
                else {
                    return;
                };
                restored_snap = changed;
            } else if let Some(desc) = best_dvc.snapshot_descriptor.clone()
                && desc.total_bytes > 0
            {
                let source = best_dvc.replica;
                self.begin_snapshot_download(
                    now,
                    source,
                    desc,
                    PendingSnapshotInstall::DoViewChange {
                        view,
                        max_commit,
                        best_dvc,
                    },
                    actions,
                    signer,
                );
                return;
            } else {
                return;
            }
        }

        self.finish_do_view_change(now, view, max_commit, &best_dvc, restored_snap, actions);
    }

    fn finish_do_view_change(
        &mut self,
        now: SimInstant,
        view: ViewNumber,
        max_commit: OpNumber,
        best_dvc: &DoViewChangeMsg,
        restored_snap: bool,
        actions: &mut Vec<VsrAction<S::Output>>,
    ) {
        self.install_log_entries(&best_dvc.entries, best_dvc.op_number);
        self.last_normal_view = view;
        self.status = ReplicaStatus::Normal;
        self.prepare_oks.clear();
        self.prepare_last_sent.clear();
        self.pending_reconfig = self.find_uncommitted_reconfig(max_commit);
        self.lease_valid_until = None;
        self.lease_probes.clear();

        self.last_primary_activity = now;
        self.last_heartbeat_sent = now;

        // Track our own PrepareOk for any uncommitted operations carried into the new view.
        let mut op_iter = max_commit.next();
        while op_iter <= self.op_number {
            self.prepare_oks
                .entry(op_iter)
                .or_default()
                .insert(self.local_id);
            op_iter = op_iter.next();
        }

        let (start_view_snap, start_view_desc) = self.snapshot_wire_payload();
        let start_view_msg = VsrMessage::StartView(Box::new(StartViewMsg {
            epoch: self.epoch,
            view,
            op_number: self.op_number,
            commit_op: max_commit.min(self.op_number),
            snapshot_op: self.snapshot_op,
            snapshot: start_view_snap,
            snapshot_descriptor: start_view_desc,
            entries: self.log_entries(),
        }));

        let mut events = Vec::new();
        let prev_epoch = self.epoch;
        let epoch_changed = self.commit_up_to(max_commit.min(self.op_number), &mut events);
        if !epoch_changed {
            events.push(DeferredEvent::LeaderChanged {
                token: self.fencing_token(),
                primary: self.local_id,
            });
        }

        let mut sends: Vec<DeferredSend> = self
            .config
            .voters()
            .iter()
            .copied()
            .filter(|&peer| peer != self.local_id)
            .map(|peer| DeferredSend {
                to: peer,
                message: start_view_msg.clone(),
                require_same_epoch_view: None,
            })
            .collect();

        if epoch_changed {
            if let Some(msg) = self.build_epoch_transition_msg() {
                let trans = VsrMessage::EpochTransition(Box::new(msg));
                for &peer in self.config.voters() {
                    if peer != self.local_id {
                        sends.push(DeferredSend {
                            to: peer,
                            message: trans.clone(),
                            require_same_epoch_view: None,
                        });
                    }
                }
            }
        } else if prev_epoch == self.epoch && self.config.len() == 1 {
            self.lease_valid_until = Some(SimInstant(
                now.0.saturating_add(self.vsr_config.lease_duration_ms),
            ));
        }

        let persisted_entries = self.log_entries();
        let persist_snap = restored_snap.then(|| self.snapshot_bytes.to_vec());
        let persist_snap_op = restored_snap.then_some(self.snapshot_op);
        self.schedule_persist(
            PersistSpec {
                entries: persisted_entries,
                replace_uncommitted: true,
                snapshot_op: persist_snap_op,
                snapshot: persist_snap,
                sends,
                events,
                ..PersistSpec::default()
            },
            actions,
        );
    }

    fn on_start_view(
        &mut self,
        now: SimInstant,
        sender: PeerId,
        msg: &StartViewMsg,
        actions: &mut Vec<VsrAction<S::Output>>,
        signer: &impl ClaimSigner,
    ) {
        if msg.epoch != self.epoch {
            return;
        }
        if self.config.primary_for_view(msg.view) != Some(sender) {
            return;
        }
        if msg.view < self.view
            || (msg.view == self.view
                && self.status == ReplicaStatus::Normal
                && self.op_number >= msg.op_number)
        {
            return;
        }
        if sender == self.local_id {
            return;
        }

        let mut restored_snap = false;
        if msg.snapshot_op > self.snapshot_op {
            if let Some(ref snap_bytes) = msg.snapshot {
                if let Some(ref desc) = msg.snapshot_descriptor
                    && !desc.verify_bytes(snap_bytes)
                {
                    return;
                }
                let Some(changed) = self.install_snapshot_if_newer(msg.snapshot_op, snap_bytes)
                else {
                    return;
                };
                restored_snap = changed;
            } else if let Some(desc) = msg.snapshot_descriptor.clone()
                && desc.total_bytes > 0
            {
                self.last_primary_activity = now;
                self.begin_snapshot_download(
                    now,
                    sender,
                    desc,
                    PendingSnapshotInstall::StartView(msg.clone()),
                    actions,
                    signer,
                );
                return;
            } else {
                return;
            }
        }

        self.finish_start_view(now, sender, msg, restored_snap, actions);
    }

    fn finish_start_view(
        &mut self,
        now: SimInstant,
        sender: PeerId,
        msg: &StartViewMsg,
        restored_snap: bool,
        actions: &mut Vec<VsrAction<S::Output>>,
    ) {
        self.view = msg.view;
        self.last_normal_view = msg.view;
        self.status = ReplicaStatus::Normal;
        self.last_primary_activity = now;
        self.lease_valid_until = None;
        self.lease_probes.clear();
        self.fail_pending_reads(actions);

        self.install_log_entries(&msg.entries, msg.op_number);
        self.pending_reconfig = self.find_uncommitted_reconfig(msg.commit_op);

        let mut sends = Vec::new();
        let uncommitted_start = msg.commit_op.min(self.op_number).next();
        let mut op = uncommitted_start;
        while op <= self.op_number {
            sends.push(DeferredSend {
                to: sender,
                message: VsrMessage::PrepareOk {
                    epoch: self.epoch,
                    view: self.view,
                    op,
                    replica: self.local_id,
                },
                require_same_epoch_view: Some((self.epoch, self.view)),
            });
            op = op.next();
        }

        let mut events = Vec::new();
        let epoch_changed = self.commit_up_to(msg.commit_op.min(self.op_number), &mut events);
        if !epoch_changed {
            events.push(DeferredEvent::LeaderChanged {
                token: self.fencing_token(),
                primary: sender,
            });
        }

        let persisted_entries = self.log_entries();
        let persist_snap = restored_snap.then(|| self.snapshot_bytes.to_vec());
        let persist_snap_op = restored_snap.then_some(self.snapshot_op);
        self.schedule_persist(
            PersistSpec {
                entries: persisted_entries,
                replace_uncommitted: true,
                snapshot_op: persist_snap_op,
                snapshot: persist_snap,
                sends,
                events,
                ..PersistSpec::default()
            },
            actions,
        );
    }

    fn on_get_state(
        &self,
        sender: PeerId,
        epoch: EpochNumber,
        view: ViewNumber,
        from_op: OpNumber,
        actions: &mut Vec<VsrAction<S::Output>>,
        signer: &impl ClaimSigner,
    ) {
        if epoch != self.epoch || view > self.view || self.status != ReplicaStatus::Normal {
            return;
        }
        if view < self.view && self.config.primary_for_view(self.view) == Some(self.local_id) {
            let (snapshot, snapshot_descriptor) = self.snapshot_wire_payload();
            let sv = VsrMessage::StartView(Box::new(StartViewMsg {
                epoch: self.epoch,
                view: self.view,
                op_number: self.op_number,
                commit_op: self.commit_op,
                snapshot_op: self.snapshot_op,
                snapshot,
                snapshot_descriptor,
                entries: self.log_entries(),
            }));
            self.push_send(sender, sv, actions, signer);
            return;
        }
        if !self.is_primary() {
            return;
        }

        let (snapshot_op, snapshot, snapshot_descriptor, tail_from) = if from_op < self.snapshot_op
        {
            let (snap, desc) = self.snapshot_wire_payload();
            (self.snapshot_op, snap, desc, self.snapshot_op)
        } else {
            (OpNumber(0), None, None, from_op)
        };
        let raw_entries: Vec<LogEntry> = self
            .log
            .range(tail_from.next()..)
            .map(|(_, entry)| entry.clone())
            .collect();
        let entries = cap_entries_to_budget(raw_entries, self.vsr_config.max_frame_bytes / 2);
        let ns = VsrMessage::NewState(Box::new(NewStateMsg {
            epoch: self.epoch,
            view: self.view,
            commit_op: self.commit_op,
            snapshot_op,
            snapshot,
            snapshot_descriptor,
            entries,
        }));
        self.push_send(sender, ns, actions, signer);
    }

    fn on_new_state(
        &mut self,
        now: SimInstant,
        sender: PeerId,
        msg: NewStateMsg,
        actions: &mut Vec<VsrAction<S::Output>>,
        signer: &impl ClaimSigner,
    ) {
        if msg.epoch != self.epoch || msg.view < self.view {
            return;
        }
        if self.config.primary_for_view(msg.view) != Some(sender) {
            return;
        }
        self.last_primary_activity = now;

        if msg.snapshot_op > self.snapshot_op {
            if let Some(ref snap_bytes) = msg.snapshot {
                if msg.view > self.view
                    || (msg.view == self.view && self.status == ReplicaStatus::ViewChange)
                {
                    self.view = msg.view;
                    self.last_normal_view = msg.view;
                    self.status = ReplicaStatus::Normal;
                }
                if self.status != ReplicaStatus::Normal {
                    return;
                }
                if let Some(ref desc) = msg.snapshot_descriptor
                    && !desc.verify_bytes(snap_bytes)
                {
                    return;
                }
                let Some(changed) = self.install_snapshot_if_newer(msg.snapshot_op, snap_bytes)
                else {
                    return;
                };
                self.finish_new_state(sender, msg.commit_op, msg.entries, changed, actions, signer);
                return;
            }
            if let Some(desc) = msg.snapshot_descriptor
                && desc.total_bytes > 0
            {
                self.begin_snapshot_download(
                    now,
                    sender,
                    desc,
                    PendingSnapshotInstall::NewState {
                        epoch: msg.epoch,
                        view: msg.view,
                        commit_op: msg.commit_op,
                        entries: msg.entries,
                    },
                    actions,
                    signer,
                );
            }
            return;
        }

        if msg.view > self.view
            || (msg.view == self.view && self.status == ReplicaStatus::ViewChange)
        {
            self.view = msg.view;
            self.last_normal_view = msg.view;
            self.status = ReplicaStatus::Normal;
        }
        if self.status != ReplicaStatus::Normal {
            return;
        }
        self.finish_new_state(sender, msg.commit_op, msg.entries, false, actions, signer);
    }

    fn finish_new_state(
        &mut self,
        sender: PeerId,
        commit_op: OpNumber,
        entries: Vec<LogEntry>,
        restored_snap: bool,
        actions: &mut Vec<VsrAction<S::Output>>,
        signer: &impl ClaimSigner,
    ) {
        let mut appended = Vec::new();
        let mut sends = Vec::new();
        for entry in entries {
            if entry.op == self.op_number.next() {
                self.op_number = entry.op;
                self.log.insert(entry.op, entry.clone());
                appended.push(entry.clone());
                sends.push(DeferredSend {
                    to: sender,
                    message: VsrMessage::PrepareOk {
                        epoch: self.epoch,
                        view: self.view,
                        op: entry.op,
                        replica: self.local_id,
                    },
                    require_same_epoch_view: Some((self.epoch, self.view)),
                });
            }
        }
        let mut events = Vec::new();
        let prev_commit = self.commit_op;
        let epoch_changed = self.commit_up_to(commit_op.min(self.op_number), &mut events);
        // A commit must reach disk even when nothing was appended; its events ride on the write.
        if restored_snap || !appended.is_empty() || self.commit_op > prev_commit {
            let persist_snap = restored_snap.then(|| self.snapshot_bytes.to_vec());
            let persist_snap_op = restored_snap.then_some(self.snapshot_op);
            self.schedule_persist(
                PersistSpec {
                    entries: appended,
                    replace_uncommitted: restored_snap,
                    snapshot_op: persist_snap_op,
                    snapshot: persist_snap,
                    sends,
                    events,
                    ..PersistSpec::default()
                },
                actions,
            );
        }
        if !epoch_changed && self.op_number < commit_op {
            let get_state = VsrMessage::GetState {
                epoch: self.epoch,
                view: self.view,
                from_op: self.op_number,
            };
            self.push_send(sender, get_state, actions, signer);
        }
    }

    fn on_recovery(
        &self,
        sender: PeerId,
        nonce: u64,
        replica: PeerId,
        actions: &mut Vec<VsrAction<S::Output>>,
        signer: &impl ClaimSigner,
    ) {
        if replica != sender || self.status != ReplicaStatus::Normal {
            return;
        }
        if !self.config.contains(self.local_id) || !self.config.contains(sender) {
            return;
        }
        let primary_state = self.is_primary().then(|| {
            let (snap, desc) = self.snapshot_wire_payload();
            RecoveryPrimaryState {
                config: self.config.clone(),
                op_number: self.op_number,
                commit_op: self.commit_op,
                snapshot_op: self.snapshot_op,
                snapshot: snap.unwrap_or_default(),
                snapshot_descriptor: desc,
                entries: self.log_entries(),
            }
        });
        let resp = VsrMessage::RecoveryResponse(Box::new(RecoveryResponseMsg {
            epoch: self.epoch,
            view: self.view,
            nonce,
            replica: self.local_id,
            primary_state,
        }));
        self.push_send(sender, resp, actions, signer);
    }

    fn on_recovery_response(
        &mut self,
        now: SimInstant,
        sender: PeerId,
        msg: RecoveryResponseMsg,
        actions: &mut Vec<VsrAction<S::Output>>,
        signer: &impl ClaimSigner,
    ) {
        if self.status != ReplicaStatus::Recovering || msg.replica != sender {
            return;
        }
        let Some(expected_nonce) = self.recovery_nonce else {
            return;
        };
        if msg.nonce != expected_nonce {
            return;
        }

        let key = (msg.epoch, msg.view);
        self.recovery_responses
            .entry(key)
            .or_default()
            .insert(sender, msg);

        let mut selected: Option<(EpochNumber, ViewNumber, PeerId, RecoveryPrimaryState)> = None;
        for (&(epoch, view), resps) in self.recovery_responses.iter().rev() {
            let primary_opt = resps.values().find_map(|r| {
                r.primary_state
                    .as_ref()
                    .filter(|ps| ps.config.primary_for_view(view) == Some(r.replica))
                    .map(|ps| (r.replica, ps.clone()))
            });
            if let Some((primary_peer, ps)) = primary_opt {
                let quorum_ok = resps
                    .keys()
                    .filter(|peer| ps.config.contains(**peer))
                    .count()
                    >= ps.config.quorum();
                if quorum_ok {
                    selected = Some((epoch, view, primary_peer, ps));
                    break;
                }
            }
        }

        let Some((epoch, view, primary_source, ps)) = selected else {
            return;
        };

        if ps.snapshot_op.0 > 0 && ps.snapshot.is_empty() {
            if let Some(desc) = ps.snapshot_descriptor.clone()
                && desc.total_bytes > 0
            {
                self.begin_snapshot_download(
                    now,
                    primary_source,
                    desc,
                    PendingSnapshotInstall::Recovery { epoch, view, ps },
                    actions,
                    signer,
                );
                return;
            }
        } else if ps.snapshot_op.0 > 0
            && let Some(ref desc) = ps.snapshot_descriptor
            && !desc.verify_bytes(&ps.snapshot)
        {
            return;
        }

        self.finish_recovery(now, epoch, view, ps, None, actions);
    }

    fn finish_recovery(
        &mut self,
        now: SimInstant,
        epoch: EpochNumber,
        view: ViewNumber,
        ps: RecoveryPrimaryState,
        override_snapshot: Option<Vec<u8>>,
        actions: &mut Vec<VsrAction<S::Output>>,
    ) {
        let snap_bytes = override_snapshot.unwrap_or(ps.snapshot);
        if ps.snapshot_op.0 > 0 && self.state_machine.restore(&snap_bytes).is_err() {
            return;
        }

        self.epoch = epoch;
        self.view = view;
        self.last_normal_view = view;
        self.config = ps.config;
        self.status = if self.config.contains(self.local_id) {
            ReplicaStatus::Normal
        } else {
            ReplicaStatus::Recovering
        };
        self.snapshot_op = ps.snapshot_op;
        if ps.snapshot_op.0 > 0 {
            let chunk_size =
                u32::try_from(self.vsr_config.snapshot_chunk_bytes).unwrap_or(u32::MAX);
            let desc =
                SnapshotDescriptor::from_bytes(ps.snapshot_op, self.epoch, &snap_bytes, chunk_size);
            let arc_bytes: Arc<[u8]> = Arc::from(snap_bytes);
            self.snapshot_cache
                .insert(desc.clone(), Arc::clone(&arc_bytes));
            self.snapshot_bytes = arc_bytes;
            self.snapshot_descriptor = Some(desc);
        } else {
            self.snapshot_bytes = Arc::from([]);
            self.snapshot_descriptor = None;
        }
        self.commit_op = ps.commit_op;
        self.applied_op = ps.snapshot_op;
        self.log.clear();
        self.client_table.clear();
        self.prepare_oks.clear();
        self.prepare_last_sent.clear();
        self.start_view_change_votes.clear();
        self.do_view_change_msgs.clear();
        self.pending_reconfig = None;
        self.lease_valid_until = None;
        self.lease_probes.clear();
        self.last_primary_activity = now;
        self.recovery_nonce = None;
        self.last_recovery_sent = None;
        self.recovery_responses.clear();

        for entry in ps.entries {
            if entry.op <= self.snapshot_op {
                continue;
            }
            if entry.op <= self.commit_op {
                let token = FencingToken {
                    epoch: entry.epoch,
                    view: entry.view,
                    commit_op: entry.op,
                };
                if let LogOperation::Command {
                    client_id,
                    request_id,
                    payload,
                } = &entry.operation
                {
                    let output = self.state_machine.apply(token, payload);
                    self.client_table.insert(
                        *client_id,
                        ClientRecord {
                            request_id: *request_id,
                            op: entry.op,
                            result: Some(output),
                        },
                    );
                }
                self.applied_op = entry.op;
            } else if matches!(entry.operation, LogOperation::Reconfiguration { .. }) {
                self.pending_reconfig = Some(entry.op);
            }
            self.log.insert(entry.op, entry);
        }
        self.op_number = self
            .log
            .keys()
            .next_back()
            .copied()
            .unwrap_or(self.snapshot_op)
            .max(ps.op_number)
            .max(self.commit_op);

        let Some(primary) = self.config.primary_for_view(self.view) else {
            return;
        };
        let mut sends = Vec::new();
        let mut op = self.commit_op.next();
        while op <= self.op_number {
            if primary != self.local_id {
                sends.push(DeferredSend {
                    to: primary,
                    message: VsrMessage::PrepareOk {
                        epoch: self.epoch,
                        view: self.view,
                        op,
                        replica: self.local_id,
                    },
                    require_same_epoch_view: Some((self.epoch, self.view)),
                });
            }
            op = op.next();
        }

        let token = self.fencing_token();
        let events = vec![
            DeferredEvent::Recovered { token, primary },
            DeferredEvent::LeaderChanged { token, primary },
        ];
        let persisted_entries = self.log_entries();
        self.schedule_persist(
            PersistSpec {
                entries: persisted_entries,
                replace_uncommitted: true,
                snapshot_op: (self.snapshot_op.0 > 0).then_some(self.snapshot_op),
                snapshot: (self.snapshot_op.0 > 0).then(|| self.snapshot_bytes.to_vec()),
                sends,
                events,
                ..PersistSpec::default()
            },
            actions,
        );
    }

    fn on_epoch_transition(
        &mut self,
        now: SimInstant,
        sender: PeerId,
        msg: EpochTransitionMsg,
        actions: &mut Vec<VsrAction<S::Output>>,
        signer: &impl ClaimSigner,
    ) {
        if msg.new_epoch <= self.epoch {
            return;
        }
        // A replica that lost its state has to finish the recovery protocol first. A joining
        // replica is also `Recovering`, but has no recovery nonce.
        if self.status == ReplicaStatus::Recovering && self.recovery_nonce.is_some() {
            return;
        }
        let sender_authorized = self.config.contains(sender) || msg.new_config.contains(sender);
        if !sender_authorized || !msg.new_config.contains(self.local_id) {
            return;
        }
        if msg.snapshot.is_empty()
            && let Some(desc) = msg.snapshot_descriptor.clone()
            && desc.total_bytes > 0
        {
            self.begin_snapshot_download(
                now,
                sender,
                desc,
                PendingSnapshotInstall::EpochTransition { msg },
                actions,
                signer,
            );
            return;
        }
        if !msg.snapshot.is_empty()
            && let Some(ref desc) = msg.snapshot_descriptor
            && !desc.verify_bytes(&msg.snapshot)
        {
            return;
        }

        self.finish_epoch_transition(now, msg, None, actions);
    }

    fn finish_epoch_transition(
        &mut self,
        now: SimInstant,
        msg: EpochTransitionMsg,
        override_snapshot: Option<Vec<u8>>,
        actions: &mut Vec<VsrAction<S::Output>>,
    ) {
        let snap_bytes = override_snapshot.unwrap_or(msg.snapshot);
        if self.state_machine.restore(&snap_bytes).is_err() {
            return;
        }

        self.epoch = msg.new_epoch;
        self.view = ViewNumber(0);
        self.last_normal_view = ViewNumber(0);
        self.config = msg.new_config.clone();
        self.status = ReplicaStatus::Normal;
        self.op_number = msg.commit_op;
        self.commit_op = msg.commit_op;
        self.applied_op = msg.commit_op;
        self.snapshot_op = msg.commit_op;
        let chunk_size = u32::try_from(self.vsr_config.snapshot_chunk_bytes).unwrap_or(u32::MAX);
        let desc =
            SnapshotDescriptor::from_bytes(self.snapshot_op, self.epoch, &snap_bytes, chunk_size);
        let arc_bytes: Arc<[u8]> = Arc::from(snap_bytes.clone());
        self.snapshot_cache
            .insert(desc.clone(), Arc::clone(&arc_bytes));
        self.snapshot_bytes = arc_bytes;
        self.snapshot_descriptor = Some(desc);
        self.log.clear();
        for entry in msg.entries {
            if entry.op <= msg.commit_op {
                self.log.insert(entry.op, entry);
            }
        }
        self.prepare_oks.clear();
        self.prepare_last_sent.clear();
        self.start_view_change_votes.clear();
        self.do_view_change_msgs.clear();
        self.pending_reconfig = None;
        self.lease_valid_until = None;
        self.lease_probes.clear();
        self.last_primary_activity = now;
        self.fail_pending_reads(actions);

        let mut events = vec![DeferredEvent::Reconfigured {
            epoch: self.epoch,
            config: msg.new_config,
        }];
        if let Some(primary) = self.config.primary_for_view(self.view) {
            events.push(DeferredEvent::LeaderChanged {
                token: self.fencing_token(),
                primary,
            });
        }
        let persisted_entries = self.log_entries();
        self.schedule_persist(
            PersistSpec {
                entries: persisted_entries,
                replace_uncommitted: true,
                snapshot_op: Some(self.snapshot_op),
                snapshot: Some(snap_bytes),
                events,
                ..PersistSpec::default()
            },
            actions,
        );
    }

    fn handle_snapshot_received(
        &mut self,
        now: SimInstant,
        descriptor: &SnapshotDescriptor,
        bytes: Vec<u8>,
        actions: &mut Vec<VsrAction<S::Output>>,
        signer: &impl ClaimSigner,
    ) {
        if descriptor.total_bytes > self.vsr_config.max_snapshot_bytes
            || !descriptor.verify_bytes(&bytes)
        {
            return;
        }
        self.snapshot_cache
            .insert(descriptor.clone(), Arc::from(bytes.as_slice()));
        let Some(ref incoming) = self.incoming_snapshot else {
            return;
        };
        if incoming.assembler.descriptor() != descriptor {
            return;
        }
        let Some(incoming) = self.incoming_snapshot.take() else {
            return;
        };
        self.complete_pending_snapshot_install(
            now,
            incoming.source,
            incoming.pending,
            descriptor,
            bytes,
            actions,
            signer,
        );
    }

    fn begin_snapshot_download(
        &mut self,
        now: SimInstant,
        source: PeerId,
        descriptor: SnapshotDescriptor,
        pending: PendingSnapshotInstall,
        actions: &mut Vec<VsrAction<S::Output>>,
        signer: &impl ClaimSigner,
    ) {
        if self.status == ReplicaStatus::Normal || self.primary() == Some(source) {
            self.last_primary_activity = now;
        }
        if self.status == ReplicaStatus::ViewChange {
            self.view_change_started_at = now;
        }

        if let Some((_, cached)) = self.snapshot_cache.get(&descriptor.blake3_hash) {
            let bytes = cached.to_vec();
            self.complete_pending_snapshot_install(
                now,
                source,
                pending,
                &descriptor,
                bytes,
                actions,
                signer,
            );
            return;
        }

        if let Some(ref mut existing) = self.incoming_snapshot
            && existing.assembler.descriptor().blake3_hash == descriptor.blake3_hash
        {
            existing.source = source;
            existing.pending = pending;
            actions.push(VsrAction::SnapshotNeeded {
                from: source,
                descriptor,
            });
            if !self.streaming_transport {
                self.pump_snapshot_requests(now, actions, signer);
            }
            return;
        }

        let assembler = match SnapshotAssembler::new(
            descriptor.clone(),
            self.vsr_config.max_snapshot_bytes,
            self.vsr_config.snapshot_chunk_bytes,
        ) {
            Ok(asm) => asm,
            Err(err) => {
                warn!(from = %source.fmt_short(), "rejected snapshot descriptor: {err}");
                return;
            }
        };

        let fallback_after = self.streaming_transport.then(|| {
            SimInstant(
                now.0
                    .saturating_add(self.vsr_config.view_change_timeout_ms.saturating_mul(2)),
            )
        });
        self.incoming_snapshot = Some(IncomingSnapshot {
            source,
            assembler,
            fallback_after,
            pending,
        });
        actions.push(VsrAction::SnapshotNeeded {
            from: source,
            descriptor,
        });
        if !self.streaming_transport {
            self.pump_snapshot_requests(now, actions, signer);
        }
    }

    fn pump_snapshot_requests(
        &mut self,
        now: SimInstant,
        actions: &mut Vec<VsrAction<S::Output>>,
        signer: &impl ClaimSigner,
    ) {
        let (source, snap_op, hash, chunk_indices) = {
            let Some(ref mut incoming) = self.incoming_snapshot else {
                return;
            };
            if let Some(at) = incoming.fallback_after
                && now.0 < at.0
            {
                return;
            }
            incoming.fallback_after = None;
            let indices = incoming.assembler.next_chunks_to_request(
                now,
                SNAPSHOT_PIPELINE_WINDOW,
                self.vsr_config.prepare_retransmit_ms,
            );
            let desc = incoming.assembler.descriptor();
            (incoming.source, desc.snapshot_op, desc.blake3_hash, indices)
        };

        for chunk_index in chunk_indices {
            let req = VsrMessage::GetSnapshotChunk(GetSnapshotChunkMsg {
                epoch: self.epoch,
                view: self.view,
                snapshot_op: snap_op,
                blake3_hash: hash,
                chunk_index,
            });
            self.push_send(source, req, actions, signer);
        }
    }

    fn on_get_snapshot_chunk(
        &self,
        sender: PeerId,
        msg: &GetSnapshotChunkMsg,
        actions: &mut Vec<VsrAction<S::Output>>,
        signer: &impl ClaimSigner,
    ) {
        if !self.config.contains(self.local_id) || !self.config.contains(sender) {
            return;
        }
        let Some((descriptor, chunk_blake3, data)) = self
            .snapshot_cache
            .slice_chunk(&msg.blake3_hash, msg.chunk_index)
        else {
            return;
        };
        let resp = VsrMessage::SnapshotChunk(Box::new(SnapshotChunkMsg {
            epoch: self.epoch,
            view: self.view,
            descriptor,
            chunk_index: msg.chunk_index,
            chunk_blake3,
            data,
        }));
        self.push_send(sender, resp, actions, signer);
    }

    fn on_snapshot_chunk(
        &mut self,
        now: SimInstant,
        sender: PeerId,
        msg: SnapshotChunkMsg,
        actions: &mut Vec<VsrAction<S::Output>>,
        signer: &impl ClaimSigner,
    ) {
        let authorized = {
            let Some(ref incoming) = self.incoming_snapshot else {
                return;
            };
            (sender == incoming.source || self.config.contains(sender))
                && msg.descriptor.blake3_hash == incoming.assembler.descriptor().blake3_hash
        };
        if !authorized {
            return;
        }

        if self.status == ReplicaStatus::Normal || self.primary() == Some(sender) {
            self.last_primary_activity = now;
        }
        if self.status == ReplicaStatus::ViewChange {
            self.view_change_started_at = now;
        }

        let complete = {
            let Some(ref mut incoming) = self.incoming_snapshot else {
                return;
            };
            if let Err(err) =
                incoming
                    .assembler
                    .insert_chunk(msg.chunk_index, msg.chunk_blake3, msg.data)
            {
                warn!(
                    sender = %sender.fmt_short(),
                    chunk = msg.chunk_index,
                    "discarded invalid snapshot chunk: {err}"
                );
                return;
            }
            incoming.assembler.is_complete()
        };

        if complete {
            let Some(incoming) = self.incoming_snapshot.take() else {
                return;
            };
            let source = incoming.source;
            let pending = incoming.pending;
            let descriptor = incoming.assembler.descriptor().clone();
            let Ok(bytes) = incoming.assembler.finish() else {
                return;
            };
            self.complete_pending_snapshot_install(
                now,
                source,
                pending,
                &descriptor,
                bytes,
                actions,
                signer,
            );
        } else if !self.streaming_transport {
            self.pump_snapshot_requests(now, actions, signer);
        }
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "completes deferred consensus state transitions once out-of-band snapshot assembly finishes"
    )]
    fn complete_pending_snapshot_install(
        &mut self,
        now: SimInstant,
        source: PeerId,
        pending: PendingSnapshotInstall,
        descriptor: &SnapshotDescriptor,
        bytes: Vec<u8>,
        actions: &mut Vec<VsrAction<S::Output>>,
        signer: &impl ClaimSigner,
    ) {
        match pending {
            PendingSnapshotInstall::NewState {
                epoch,
                view,
                commit_op,
                entries,
            } => {
                if epoch != self.epoch
                    || view < self.view
                    || self.status == ReplicaStatus::Recovering
                {
                    return;
                }
                if self.config.primary_for_view(view) != Some(source) {
                    return;
                }
                if view > self.view
                    || (view == self.view && self.status == ReplicaStatus::ViewChange)
                {
                    self.view = view;
                    self.last_normal_view = view;
                    self.status = ReplicaStatus::Normal;
                }
                if self.status != ReplicaStatus::Normal {
                    return;
                }
                let Some(restored) = self.install_snapshot_if_newer(descriptor.snapshot_op, &bytes)
                else {
                    return;
                };
                self.finish_new_state(source, commit_op, entries, restored, actions, signer);
            }
            PendingSnapshotInstall::StartView(msg) => {
                if msg.epoch != self.epoch
                    || msg.view < self.view
                    || (msg.view == self.view
                        && self.status == ReplicaStatus::Normal
                        && self.op_number >= msg.op_number)
                {
                    return;
                }
                let Some(primary) = self.config.primary_for_view(msg.view) else {
                    return;
                };
                let Some(restored) = self.install_snapshot_if_newer(msg.snapshot_op, &bytes) else {
                    return;
                };
                self.finish_start_view(now, primary, &msg, restored, actions);
            }
            PendingSnapshotInstall::DoViewChange {
                view,
                max_commit,
                best_dvc,
            } => {
                if self.status != ReplicaStatus::ViewChange
                    || self.view != view
                    || self.config.primary_for_view(view) != Some(self.local_id)
                {
                    return;
                }
                let Some(restored) = self.install_snapshot_if_newer(best_dvc.snapshot_op, &bytes)
                else {
                    return;
                };
                self.finish_do_view_change(now, view, max_commit, &best_dvc, restored, actions);
            }
            PendingSnapshotInstall::Recovery { epoch, view, ps } => {
                if self.status != ReplicaStatus::Recovering {
                    return;
                }
                self.finish_recovery(now, epoch, view, ps, Some(bytes), actions);
            }
            PendingSnapshotInstall::EpochTransition { msg } => {
                if msg.new_epoch <= self.epoch || !msg.new_config.contains(self.local_id) {
                    return;
                }
                self.finish_epoch_transition(now, msg, Some(bytes), actions);
            }
        }
    }

    fn handle_persisted(
        &mut self,
        id: PersistId,
        actions: &mut Vec<VsrAction<S::Output>>,
        signer: &impl ClaimSigner,
    ) {
        let Some(pending) = self.pending_persists.remove(&id) else {
            return;
        };
        let same_epoch_view = pending.epoch == self.epoch && pending.view == self.view;
        let has_start_view = pending.sends_contain_start_view();

        for event in pending.events {
            match event {
                DeferredEvent::Committed {
                    op,
                    token,
                    client_id,
                    request_id,
                    output,
                } => {
                    actions.push(VsrAction::Committed {
                        op,
                        token,
                        client_id,
                        request_id,
                        output,
                    });
                }
                DeferredEvent::LeaderChanged { token, primary } => {
                    actions.push(VsrAction::LeaderChanged { token, primary });
                }
                DeferredEvent::Reconfigured { epoch, config } => {
                    actions.push(VsrAction::Reconfigured { epoch, config });
                }
                DeferredEvent::AnnounceLeader(ann) => {
                    actions.push(VsrAction::AnnounceLeader(ann));
                }
                DeferredEvent::Recovered { token, primary } => {
                    actions.push(VsrAction::Recovered { token, primary });
                }
            }
        }

        for send in pending.sends {
            let allowed = match send.require_same_epoch_view {
                Some((e, v)) => e == self.epoch && v == self.view,
                None => true,
            };
            if allowed {
                self.push_send(send.to, send.message, actions, signer);
            }
        }

        if let Some(prepared_op) = pending.local_prepared_op
            && same_epoch_view
            && self.is_primary()
            && self.log.contains_key(&prepared_op)
            && prepared_op > self.commit_op
        {
            self.prepare_oks
                .entry(prepared_op)
                .or_default()
                .insert(self.local_id);
            self.try_commit_primary_prefix(actions, signer);
        }

        if self.status == ReplicaStatus::Normal
            && same_epoch_view
            && self.is_primary()
            && let Ok(ann) = SignedLeaderAnnouncement::sign(
                LeaderAnnouncement {
                    group_id: self.group_id,
                    epoch: self.epoch,
                    view: self.view,
                    primary: self.local_id,
                    commit_op: self.commit_op,
                    config_hash: self.config.config_hash(self.group_id),
                },
                signer,
            )
            && pending.epoch == self.epoch
            && pending.local_prepared_op.is_none()
            && has_start_view
        {
            actions.push(VsrAction::AnnounceLeader(Box::new(ann)));
        }

        if self.vsr_config.snapshot_interval_ops > 0
            && self.applied_op.0.saturating_sub(self.snapshot_op.0)
                >= self.vsr_config.snapshot_interval_ops
        {
            match self.compact_now() {
                Ok(Some(snap)) => actions.push(VsrAction::Compact(Box::new(snap))),
                Ok(None) => {}
                Err(err) => warn!("vsr compaction skipped: {err}"),
            }
        }
    }

    fn build_do_view_change(&self, view: ViewNumber) -> DoViewChangeMsg {
        let (snapshot, snapshot_descriptor) = self.snapshot_wire_payload();
        DoViewChangeMsg {
            epoch: self.epoch,
            view,
            last_normal_view: self.last_normal_view,
            op_number: self.op_number,
            commit_op: self.commit_op,
            snapshot_op: self.snapshot_op,
            snapshot,
            snapshot_descriptor,
            entries: self.log_entries(),
            replica: self.local_id,
        }
    }

    fn install_log_entries(&mut self, entries: &[LogEntry], target_op: OpNumber) {
        let floor = self.commit_op.max(self.snapshot_op);
        self.log.retain(|&op, _| op <= floor);
        for entry in entries {
            if entry.op > self.snapshot_op
                && (entry.op > self.commit_op || !self.log.contains_key(&entry.op))
                && entry.op <= target_op
            {
                self.log.insert(entry.op, entry.clone());
            }
        }
        self.op_number = self
            .log
            .keys()
            .next_back()
            .copied()
            .unwrap_or(floor)
            .max(self.snapshot_op);
    }

    fn find_uncommitted_reconfig(&self, commit_op: OpNumber) -> Option<OpNumber> {
        self.log.range(commit_op.next()..).find_map(|(&op, entry)| {
            matches!(entry.operation, LogOperation::Reconfiguration { .. }).then_some(op)
        })
    }

    fn schedule_persist(
        &mut self,
        spec: PersistSpec<S::Output>,
        actions: &mut Vec<VsrAction<S::Output>>,
    ) {
        let id = self.next_persist_id;
        self.next_persist_id = self.next_persist_id.next();
        self.pending_persists.insert(
            id,
            PendingPersist {
                epoch: self.epoch,
                view: self.view,
                local_prepared_op: spec.local_prepared_op,
                sends: spec.sends,
                events: spec.events,
            },
        );
        actions.push(VsrAction::Persist(Box::new(PersistRequest {
            id,
            epoch: self.epoch,
            view: self.view,
            last_normal_view: self.last_normal_view,
            commit_op: self.commit_op,
            config: self.config.clone(),
            entries: spec.entries,
            replace_uncommitted: spec.replace_uncommitted,
            snapshot_op: spec.snapshot_op,
            snapshot: spec.snapshot,
        })));
    }

    fn fail_pending_reads(&mut self, actions: &mut Vec<VsrAction<S::Output>>) {
        let reads = std::mem::take(&mut self.pending_reads);
        for (_, pr) in reads {
            actions.push(VsrAction::ReadFailed {
                read_id: pr.read_id,
                error: ReadError::not_primary(self.view, self.primary()),
            });
        }
    }

    fn broadcast_to_backups(
        &self,
        msg: &VsrMessage,
        actions: &mut Vec<VsrAction<S::Output>>,
        signer: &impl ClaimSigner,
    ) {
        self.broadcast_to_backups_and_primary(msg, actions, signer);
    }

    fn broadcast_to_backups_and_primary(
        &self,
        msg: &VsrMessage,
        actions: &mut Vec<VsrAction<S::Output>>,
        signer: &impl ClaimSigner,
    ) {
        for &peer in self.config.voters() {
            if peer != self.local_id {
                self.push_send(peer, msg.clone(), actions, signer);
            }
        }
    }

    fn push_send(
        &self,
        to: PeerId,
        message: VsrMessage,
        actions: &mut Vec<VsrAction<S::Output>>,
        signer: &impl ClaimSigner,
    ) {
        match SignedVsrEnvelope::sign(self.group_id, message, signer) {
            Ok(envelope) => actions.push(VsrAction::Send {
                to,
                envelope: Box::new(envelope),
            }),
            Err(err) => {
                debug!(to = %to.fmt_short(), "failed to sign outbound VSR envelope: {err}");
            }
        }
    }
}

impl<O> PendingPersist<O> {
    fn sends_contain_start_view(&self) -> bool {
        self.sends
            .iter()
            .any(|s| matches!(s.message, VsrMessage::StartView(_)))
    }
}

fn cap_entries_to_budget(entries: Vec<LogEntry>, max_bytes: usize) -> Vec<LogEntry> {
    let mut out = Vec::new();
    let mut used = 0usize;
    for entry in entries {
        let est = postcard::to_allocvec(&entry).map_or(256, |b| b.len());
        if !out.is_empty() && used.saturating_add(est) > max_bytes {
            break;
        }
        used = used.saturating_add(est);
        out.push(entry);
    }
    out
}

const fn msg_epoch(msg: &VsrMessage) -> Option<EpochNumber> {
    match msg {
        VsrMessage::Prepare(m) => Some(m.epoch),
        VsrMessage::PrepareOk { epoch, .. }
        | VsrMessage::Commit { epoch, .. }
        | VsrMessage::StartViewChange { epoch, .. }
        | VsrMessage::Heartbeat { epoch, .. }
        | VsrMessage::HeartbeatAck { epoch, .. }
        | VsrMessage::GetState { epoch, .. } => Some(*epoch),
        VsrMessage::DoViewChange(m) => Some(m.epoch),
        VsrMessage::StartView(m) => Some(m.epoch),
        VsrMessage::NewState(m) => Some(m.epoch),
        VsrMessage::EpochTransition(m) => Some(m.new_epoch),
        VsrMessage::Recovery { .. }
        | VsrMessage::RecoveryResponse(_)
        | VsrMessage::GetSnapshotChunk(_)
        | VsrMessage::SnapshotChunk(_) => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Ed25519Signer, Ed25519Verifier, LeaderOnlyStateMachine};

    fn make_replicas() -> ([Ed25519Signer; 3], ReplicaConfig) {
        let signers = [
            Ed25519Signer::from_seed([1u8; 32]),
            Ed25519Signer::from_seed([2u8; 32]),
            Ed25519Signer::from_seed([3u8; 32]),
        ];
        let cfg = ReplicaConfig::new(signers.iter().map(ClaimSigner::peer_id).collect())
            .expect("valid config");
        (signers, cfg)
    }

    #[test]
    fn a_single_voter_keeps_its_lease_when_its_timer_runs_late() {
        let signer = Ed25519Signer::from_seed([1u8; 32]);
        let config = ReplicaConfig::new(vec![signer.peer_id()]).expect("one voter");
        let mut only = VsrEngine::new(
            GroupId::from_label(b"unit-group"),
            signer.peer_id(),
            config,
            VsrConfig::lan(),
            LeaderOnlyStateMachine,
            SimInstant(0),
        )
        .expect("init");

        let actions = only.handle_input(
            SimInstant(60_000),
            VsrInput::RequestLeasedRead { read_id: 7 },
            &signer,
            &Ed25519Verifier,
        );
        assert!(
            actions
                .iter()
                .any(|a| matches!(a, VsrAction::LinearizableReadReady { read_id: 7, .. })),
            "{actions:?}"
        );
    }

    #[test]
    fn a_state_transfer_that_only_advances_the_commit_is_persisted() {
        let (signers, cfg) = make_replicas();
        let group = GroupId::from_label(b"unit-group");
        let verifier = Ed25519Verifier;
        let [mut primary, mut backup] = [&signers[0], &signers[1]].map(|signer| {
            VsrEngine::new(
                group,
                signer.peer_id(),
                cfg.clone(),
                VsrConfig::lan(),
                LeaderOnlyStateMachine,
                SimInstant(0),
            )
            .expect("init")
        });
        let proposed = primary.handle_input(
            SimInstant(1),
            VsrInput::Propose {
                client_id: ClientId(1),
                request_id: RequestId(1),
                payload: b"a".to_vec(),
            },
            &signers[0],
            &verifier,
        );
        let persist = proposed.iter().find_map(|a| {
            let VsrAction::Persist(req) = a else {
                return None;
            };
            Some(req.id)
        });
        let sent = primary.handle_input(
            SimInstant(2),
            VsrInput::Persisted {
                id: persist.expect("primary persists"),
            },
            &signers[0],
            &verifier,
        );
        let prepare = sent
            .iter()
            .find_map(|a| {
                let VsrAction::Send { to, envelope } = a else {
                    return None;
                };
                (*to == signers[1].peer_id()).then(|| envelope.clone())
            })
            .expect("prepare for the backup");
        backup.handle_input(
            SimInstant(3),
            VsrInput::Envelope(prepare),
            &signers[1],
            &verifier,
        );
        assert_eq!(backup.commit_op(), OpNumber(0));

        let new_state = SignedVsrEnvelope::sign(
            group,
            VsrMessage::NewState(Box::new(NewStateMsg {
                epoch: EpochNumber(0),
                view: ViewNumber(0),
                commit_op: OpNumber(1),
                snapshot_op: OpNumber(0),
                snapshot: None,
                snapshot_descriptor: None,
                entries: Vec::new(),
            })),
            &signers[0],
        )
        .expect("sign");
        let actions = backup.handle_input(
            SimInstant(4),
            VsrInput::envelope(new_state),
            &signers[1],
            &verifier,
        );

        assert_eq!(backup.commit_op(), OpNumber(1));
        assert!(
            actions
                .iter()
                .any(|a| matches!(a, VsrAction::Persist(req) if req.commit_op == OpNumber(1))),
            "{actions:?}"
        );
    }

    #[test]
    fn non_primary_rejects_propose_and_reads() {
        let (signers, cfg) = make_replicas();
        let group = GroupId::from_label(b"unit-group");
        let verifier = Ed25519Verifier;
        let mut r1 = VsrEngine::new(
            group,
            signers[1].peer_id(),
            cfg,
            VsrConfig::lan(),
            LeaderOnlyStateMachine,
            SimInstant(0),
        )
        .expect("init");

        let acts = r1.handle_input(
            SimInstant(10),
            VsrInput::Propose {
                client_id: ClientId(1),
                request_id: RequestId(1),
                payload: b"hello".to_vec(),
            },
            &signers[1],
            &verifier,
        );
        assert!(acts.iter().any(|a| matches!(
            a,
            VsrAction::ProposalRejected {
                error,
                ..
            } if error.is_not_primary()
        )));

        let read_acts = r1.handle_input(
            SimInstant(11),
            VsrInput::RequestLinearizableRead { read_id: 99 },
            &signers[1],
            &verifier,
        );
        assert!(read_acts.iter().any(|a| matches!(
            a,
            VsrAction::ReadFailed {
                read_id: 99,
                error
            } if error.is_not_primary()
        )));
    }
}
