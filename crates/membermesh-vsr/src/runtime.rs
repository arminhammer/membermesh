use crate::{
    CompactError, ConfigError, ProposeError, ReadError, ReconfigureError, RuntimeClosedError,
    StateMachineError, StorageError, TransportError,
};
use std::{
    collections::{BTreeMap, HashMap},
    sync::{Arc, Mutex, OnceLock},
    time::{Duration, Instant},
};

use iroh::Endpoint;
use membermesh::core::{MemberStatus, MemberView, PeerAge, PeerId, SimInstant};
use membermesh::{
    IrohSigner, IrohVerifier, MemberMesh, endpoint_id_from_peer, peer_id_from_endpoint,
};
use tokio::sync::{broadcast, mpsc, oneshot};
use tracing::{Instrument as _, debug, debug_span, error, info_span};

use crate::{
    AutopilotConfig, ClientId, DEFAULT_MAX_VSR_FRAME_BYTES, EpochNumber, FencingToken, GroupId,
    LeaderAnnouncement, OpNumber, PersistId, PersistRequest, ReplicaConfig, ReplicaStatus,
    RequestId, SignedLeaderAnnouncement, SignedVsrEnvelope, SnapshotDescriptor, SnapshotRecord,
    StateMachine, ViewNumber, VsrAction, VsrEngine, VsrInput, VsrStorage, compute_autopilot_step,
    discover_vsr_leader, encode_leader_announcement_metadata,
    snapshot::SnapshotAssembler,
    telemetry::VsrMetrics,
    transport::{
        ForwardProposeFuture, ForwardProposeReply, ForwardReadFuture, ForwardReadReply,
        StreamSnapshotFuture, VsrProtocol, VsrRpcHandler, VsrTransportClient,
    },
};

const DEFAULT_VSR_RPC_TIMEOUT: Duration = Duration::from_secs(5);
const DEFAULT_MAX_FORWARD_HOPS: usize = 4;

/// Configuration for an async [`VsrRuntime`] instance driving a [`VsrEngine`].
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct VsrRuntimeConfig {
    /// Consensus group identifier shared across all replicas in this cluster.
    pub group_id: GroupId,
    /// Timeout for individual `/membermesh/vsr/1` QUIC sends and forwards.
    pub rpc_timeout: Duration,
    /// Maximum frame size in bytes accepted by `/membermesh/vsr/1`.
    pub max_frame_bytes: usize,
    /// Maximum number of client forwarding hops on [`VsrRuntime::propose_or_forward`].
    pub max_forward_hops: usize,
    /// Optional SWIM Autopilot configuration for automated voter promotion and demotion.
    pub autopilot: Option<AutopilotConfig>,
}

impl VsrRuntimeConfig {
    /// Creates default runtime configuration for `group_id`.
    #[must_use]
    pub const fn new(group_id: GroupId) -> Self {
        Self {
            group_id,
            rpc_timeout: DEFAULT_VSR_RPC_TIMEOUT,
            max_frame_bytes: DEFAULT_MAX_VSR_FRAME_BYTES,
            max_forward_hops: DEFAULT_MAX_FORWARD_HOPS,
            autopilot: None,
        }
    }

    /// Overrides `/membermesh/vsr/1` RPC timeout.
    #[must_use]
    pub const fn with_rpc_timeout(mut self, timeout: Duration) -> Self {
        self.rpc_timeout = timeout;
        self
    }

    /// Overrides the maximum frame size in bytes accepted on `/membermesh/vsr/1`.
    #[must_use]
    pub const fn with_max_frame_bytes(mut self, max_frame_bytes: usize) -> Self {
        self.max_frame_bytes = max_frame_bytes;
        self
    }

    /// Overrides maximum forwarding hops for backup/non-voter write & read forwarding.
    #[must_use]
    pub const fn with_max_forward_hops(mut self, max_hops: usize) -> Self {
        self.max_forward_hops = max_hops;
        self
    }

    /// Enables SWIM-driven voter committee Autopilot using `autopilot`.
    #[must_use]
    pub const fn with_autopilot(mut self, autopilot: AutopilotConfig) -> Self {
        self.autopilot = Some(autopilot);
        self
    }
}

/// Output produced when a locally proposed write commits on the primary.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct VsrCommitResult<O> {
    /// Committed 1-based log operation number.
    pub op: OpNumber,
    /// Monotonic VSR fencing token `(epoch, view, commit_op)`.
    pub token: FencingToken,
    /// Deterministic state-machine output returned by [`StateMachine::apply`].
    pub output: O,
}

/// Result of a write submitted via [`VsrRuntime::propose_or_forward`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct VsrForwardedCommit {
    /// Committed 1-based log operation number.
    pub op: OpNumber,
    /// Monotonic VSR fencing token `(epoch, view, commit_op)`.
    pub token: FencingToken,
}

/// Point-in-time status snapshot of a running [`VsrRuntime`].
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct VsrStatusSnapshot {
    /// Consensus group identifier.
    pub group_id: GroupId,
    /// Local replica [`PeerId`].
    pub local_id: PeerId,
    /// Current reconfiguration epoch.
    pub epoch: EpochNumber,
    /// Current VSR view number.
    pub view: ViewNumber,
    /// Current VSR replica status.
    pub status: ReplicaStatus,
    /// Deterministic primary [`PeerId`] for the active view, if present in config.
    pub primary: Option<PeerId>,
    /// True when this replica is the active `Normal` primary.
    pub is_primary: bool,
    /// Highest committed operation index.
    pub commit_op: OpNumber,
    /// Highest applied operation index.
    pub applied_op: OpNumber,
    /// Highest compacted snapshot operation index.
    pub snapshot_op: OpNumber,
    /// Active voter configuration.
    pub config: ReplicaConfig,
}

/// Lifecycle and consensus notifications emitted by [`VsrRuntime::subscribe`].
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum VsrEvent {
    /// Primary or view transitioned with a monotonic [`FencingToken`].
    LeaderChanged {
        /// New view's fencing token.
        token: FencingToken,
        /// Primary for the view.
        primary: PeerId,
    },
    /// Voter committee transitioned via single-step reconfiguration.
    Reconfigured {
        /// New epoch number.
        epoch: EpochNumber,
        /// New active voter configuration.
        config: ReplicaConfig,
    },
    /// Replica completed VSR `Recovery` from a quorum.
    Recovered {
        /// Recovered state fencing token.
        token: FencingToken,
        /// Active primary discovered during recovery.
        primary: PeerId,
    },
    /// Local snapshot compaction finished through `snapshot_op`.
    Compacted {
        /// Compacted snapshot operation index.
        snapshot_op: OpNumber,
    },
    /// Signed leader announcement was published to attached SWIM metadata.
    AnnouncementPublished(SignedLeaderAnnouncement),
}

enum RuntimeCmd<O> {
    ProposeLocal {
        client_id: ClientId,
        request_id: RequestId,
        payload: Vec<u8>,
        reply: oneshot::Sender<Result<VsrCommitResult<O>, ProposeError>>,
    },
    ProposeOrRedirect {
        client_id: ClientId,
        request_id: RequestId,
        payload: Vec<u8>,
        reply: oneshot::Sender<ForwardProposeReply>,
    },
    ReadLocal {
        linearizable: bool,
        reply: oneshot::Sender<Result<FencingToken, ReadError>>,
    },
    ReadOrRedirect {
        linearizable: bool,
        reply: oneshot::Sender<ForwardReadReply>,
    },
    Reconfigure {
        new_config: ReplicaConfig,
        reply: oneshot::Sender<Result<(EpochNumber, ReplicaConfig), ReconfigureError>>,
    },
    Compact {
        reply: oneshot::Sender<Result<Option<OpNumber>, CompactError>>,
    },
    Status {
        reply: oneshot::Sender<VsrStatusSnapshot>,
    },
    SnapshotBytes {
        reply: oneshot::Sender<Result<Vec<u8>, StateMachineError>>,
    },
}

enum InternalVsrMsg<O> {
    Command(RuntimeCmd<O>),
    InboundEnvelope(Box<SignedVsrEnvelope>),
    PersistDone {
        id: PersistId,
        err: Option<StorageError>,
    },
    AutopilotSample {
        members: Vec<MemberView>,
        ages: BTreeMap<PeerId, PeerAge>,
    },
    ServeSnapshot {
        from: PeerId,
        group_id: GroupId,
        blake3_hash: [u8; 32],
        reply: oneshot::Sender<Option<(SnapshotDescriptor, Arc<[u8]>)>>,
    },
    SnapshotDownloaded {
        descriptor: SnapshotDescriptor,
        result: Result<Vec<u8>, TransportError>,
    },
}

enum StorageOp {
    Persist(Box<PersistRequest>),
    Compact {
        snap: Box<SnapshotRecord>,
        done: Option<oneshot::Sender<Result<Option<OpNumber>, CompactError>>>,
    },
}

#[derive(Debug)]
struct ActorVsrHandler<O> {
    tx: mpsc::UnboundedSender<InternalVsrMsg<O>>,
}

impl<O: Send + Sync + std::fmt::Debug + 'static> VsrRpcHandler for ActorVsrHandler<O> {
    fn on_envelope(&self, _from: PeerId, envelope: SignedVsrEnvelope) {
        post(
            &self.tx,
            InternalVsrMsg::InboundEnvelope(Box::new(envelope)),
        );
    }

    fn on_forward_propose(
        &self,
        _from: PeerId,
        client_id: ClientId,
        request_id: RequestId,
        payload: Vec<u8>,
    ) -> ForwardProposeFuture {
        let tx = self.tx.clone();
        Box::pin(async move {
            let (reply_tx, reply_rx) = oneshot::channel();
            if tx
                .send(InternalVsrMsg::Command(RuntimeCmd::ProposeOrRedirect {
                    client_id,
                    request_id,
                    payload,
                    reply: reply_tx,
                }))
                .is_err()
            {
                return ForwardProposeReply::Rejected("vsr runtime closed".to_owned());
            }
            reply_rx
                .await
                .unwrap_or_else(|_| ForwardProposeReply::Rejected("vsr runtime closed".to_owned()))
        })
    }

    fn on_forward_read(&self, _from: PeerId, linearizable: bool) -> ForwardReadFuture {
        let tx = self.tx.clone();
        Box::pin(async move {
            let (reply_tx, reply_rx) = oneshot::channel();
            if tx
                .send(InternalVsrMsg::Command(RuntimeCmd::ReadOrRedirect {
                    linearizable,
                    reply: reply_tx,
                }))
                .is_err()
            {
                return ForwardReadReply::Failed("vsr runtime closed".to_owned());
            }
            reply_rx
                .await
                .unwrap_or_else(|_| ForwardReadReply::Failed("vsr runtime closed".to_owned()))
        })
    }

    fn on_stream_snapshot(
        &self,
        from: PeerId,
        group_id: GroupId,
        _snapshot_op: OpNumber,
        blake3_hash: [u8; 32],
    ) -> StreamSnapshotFuture {
        let tx = self.tx.clone();
        Box::pin(async move {
            let (reply_tx, reply_rx) = oneshot::channel();
            if tx
                .send(InternalVsrMsg::ServeSnapshot {
                    from,
                    group_id,
                    blake3_hash,
                    reply: reply_tx,
                })
                .is_err()
            {
                return None;
            }
            reply_rx.await.ok().flatten()
        })
    }
}

/// Prepared [`VsrRuntime`] awaiting optional [`MemberMesh`] or OpenTelemetry attachment before starting.
pub struct PreparedVsrRuntime<S: StateMachine> {
    endpoint: Endpoint,
    engine: VsrEngine<S>,
    storage: Box<dyn VsrStorage>,
    config: VsrRuntimeConfig,
    handler_slot: Arc<OnceLock<Arc<dyn VsrRpcHandler>>>,
    metrics: VsrMetrics,
    mesh: Option<MemberMesh>,
    meter: Option<opentelemetry::metrics::Meter>,
}

impl<S: StateMachine> std::fmt::Debug for PreparedVsrRuntime<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PreparedVsrRuntime")
            .field("endpoint_id", &self.endpoint.id())
            .field("group_id", &self.config.group_id)
            .finish_non_exhaustive()
    }
}

impl<S: StateMachine> PreparedVsrRuntime<S> {
    /// Attaches a [`MemberMesh`] handle for SWIM leader announcement gossip and Autopilot membership.
    #[must_use]
    pub fn with_mesh(mut self, mesh: MemberMesh) -> Self {
        self.mesh = Some(mesh);
        self
    }

    /// Attaches a custom OpenTelemetry [`opentelemetry::metrics::Meter`] to this VSR runtime.
    #[must_use]
    pub fn with_meter(mut self, meter: opentelemetry::metrics::Meter) -> Self {
        self.meter = Some(meter);
        self
    }

    /// Spawns the sequential WAL worker and VSR consensus actor task, returning a live [`VsrRuntime`].
    pub fn start(self) -> VsrRuntime<S> {
        self.metrics
            .init_with_optional_meter(self.meter.as_ref(), self.config.group_id);

        let local_id = peer_id_from_endpoint(self.endpoint.id());
        let signer = IrohSigner::new(self.endpoint.secret_key().clone());
        let transport = VsrTransportClient::new(
            self.endpoint,
            self.config.max_frame_bytes,
            self.config.rpc_timeout,
        )
        .with_metrics(self.metrics.clone());

        let (tx, rx) = mpsc::unbounded_channel();
        let (storage_tx, storage_rx) = mpsc::unbounded_channel();
        let (events_tx, _) = broadcast::channel(256);

        let handler: Arc<dyn VsrRpcHandler> = Arc::new(ActorVsrHandler { tx: tx.clone() });
        if self.handler_slot.set(handler).is_err() {
            debug!("vsr protocol handler was already installed");
        }

        let storage_arc = Arc::new(Mutex::new(self.storage));
        let storage_metrics = self.metrics.clone();
        let storage_events = events_tx.clone();
        let storage_actor_tx = tx.clone();
        let storage_handle = tokio::spawn(run_storage_worker(
            storage_arc,
            storage_rx,
            storage_actor_tx,
            storage_metrics,
            storage_events,
        ));

        let mut engine = self.engine;
        engine.set_streaming_transport(true);

        let actor_handle = tokio::spawn(run_vsr_actor(VsrActorInit {
            engine,
            signer,
            local_id,
            config: self.config.clone(),
            transport: transport.clone(),
            mesh: self.mesh.clone(),
            metrics: self.metrics,
            rx,
            storage_tx,
            events_tx: events_tx.clone(),
            actor_tx: tx.clone(),
        }));

        VsrRuntime {
            local_id,
            config: self.config,
            tx,
            transport,
            mesh: self.mesh,
            events_tx,
            tasks: Arc::new(Mutex::new(RuntimeTasks {
                actor: Some(actor_handle),
                storage: Some(storage_handle),
            })),
        }
    }
}

struct RuntimeTasks {
    actor: Option<tokio::task::JoinHandle<()>>,
    storage: Option<tokio::task::JoinHandle<()>>,
}

/// Live async runtime handle driving a [`VsrEngine`] over `/membermesh/vsr/1` QUIC streams.
pub struct VsrRuntime<S: StateMachine> {
    local_id: PeerId,
    config: VsrRuntimeConfig,
    tx: mpsc::UnboundedSender<InternalVsrMsg<S::Output>>,
    transport: VsrTransportClient,
    mesh: Option<MemberMesh>,
    events_tx: broadcast::Sender<VsrEvent>,
    tasks: Arc<Mutex<RuntimeTasks>>,
}

impl<S: StateMachine> Clone for VsrRuntime<S> {
    fn clone(&self) -> Self {
        Self {
            local_id: self.local_id,
            config: self.config.clone(),
            tx: self.tx.clone(),
            transport: self.transport.clone(),
            mesh: self.mesh.clone(),
            events_tx: self.events_tx.clone(),
            tasks: Arc::clone(&self.tasks),
        }
    }
}

impl<S: StateMachine> std::fmt::Debug for VsrRuntime<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VsrRuntime")
            .field("local_id", &self.local_id)
            .field("group_id", &self.config.group_id)
            .finish_non_exhaustive()
    }
}

impl<S: StateMachine> VsrRuntime<S> {
    /// Prepares a [`VsrRuntime`] and its matching [`VsrProtocol`] handler for mounting on an `iroh` [`iroh::protocol::Router`].
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError`] if `config.autopilot` configuration validation fails.
    pub fn prepare(
        endpoint: Endpoint,
        engine: VsrEngine<S>,
        storage: Box<dyn VsrStorage>,
        config: VsrRuntimeConfig,
    ) -> Result<(PreparedVsrRuntime<S>, VsrProtocol), ConfigError> {
        if let Some(ref autopilot) = config.autopilot {
            autopilot.validate()?;
        }
        let metrics = VsrMetrics::lazy();
        let (proto, handler_slot) =
            VsrProtocol::deferred_with_metrics(config.max_frame_bytes, metrics.clone());
        let prepared = PreparedVsrRuntime {
            endpoint,
            engine,
            storage,
            config,
            handler_slot,
            metrics,
            mesh: None,
            meter: None,
        };
        Ok((prepared, proto))
    }

    /// Submits a client write proposal directly to this replica (must be the active `Normal` primary).
    ///
    /// # Errors
    ///
    /// Returns [`ProposeError`] if not primary or quorum does not commit in time.
    pub async fn propose(
        &self,
        client_id: ClientId,
        request_id: RequestId,
        payload: Vec<u8>,
    ) -> Result<VsrCommitResult<S::Output>, ProposeError> {
        let span = info_span!(
            "membermesh.vsr.propose",
            client_id = client_id.0,
            request_id = request_id.0
        );
        async move {
            let (reply_tx, reply_rx) = oneshot::channel();
            self.tx
                .send(InternalVsrMsg::Command(RuntimeCmd::ProposeLocal {
                    client_id,
                    request_id,
                    payload,
                    reply: reply_tx,
                }))
                .map_err(|err| ProposeError::closed().because(err))?;
            tokio::time::timeout(self.config.rpc_timeout, reply_rx)
                .await
                .map_err(|err| ProposeError::timeout().because(err))?
                .map_err(|err| ProposeError::closed().because(err))?
        }
        .instrument(span)
        .await
    }

    /// Submits a client write to this node, automatically forwarding over `/membermesh/vsr/1` if not primary.
    ///
    /// # Errors
    ///
    /// Returns [`ProposeError`] if no primary is reachable within `max_forward_hops` or timeout expires.
    pub async fn propose_or_forward(
        &self,
        client_id: ClientId,
        request_id: RequestId,
        payload: Vec<u8>,
    ) -> Result<VsrForwardedCommit, ProposeError> {
        let mut target_hint: Option<PeerId> = None;

        for hop in 0..self.config.max_forward_hops.max(1) {
            if target_hint.is_none() || target_hint == Some(self.local_id) {
                let (reply_tx, reply_rx) = oneshot::channel();
                self.tx
                    .send(InternalVsrMsg::Command(RuntimeCmd::ProposeOrRedirect {
                        client_id,
                        request_id,
                        payload: payload.clone(),
                        reply: reply_tx,
                    }))
                    .map_err(|err| ProposeError::closed().because(err))?;
                match reply_rx
                    .await
                    .map_err(|err| ProposeError::closed().because(err))?
                {
                    ForwardProposeReply::Committed { op, token } => {
                        return Ok(VsrForwardedCommit { op, token });
                    }
                    ForwardProposeReply::Redirect { primary } => {
                        target_hint = primary.filter(|&p| p != self.local_id);
                    }
                    ForwardProposeReply::Rejected(reason) => {
                        return Err(ProposeError::rejected(reason));
                    }
                }
            }

            if target_hint.is_none()
                && let Some(ref mesh) = self.mesh
                && let Ok(Some(ann)) = discover_vsr_leader(mesh, self.config.group_id).await
                && ann.payload.primary != self.local_id
            {
                target_hint = Some(ann.payload.primary);
            }

            if let Some(peer) = target_hint.take() {
                match self
                    .transport
                    .forward_propose(peer, client_id, request_id, payload.clone())
                    .await
                {
                    Ok(ForwardProposeReply::Committed { op, token }) => {
                        return Ok(VsrForwardedCommit { op, token });
                    }
                    Ok(ForwardProposeReply::Redirect { primary }) => {
                        target_hint = primary.filter(|&p| p != self.local_id);
                    }
                    Ok(ForwardProposeReply::Rejected(reason)) => {
                        return Err(ProposeError::rejected(reason));
                    }
                    Err(_) if hop.saturating_add(1) < self.config.max_forward_hops.max(1) => {}
                    Err(err) => return Err(err.into()),
                }
            }

            tokio::time::sleep(Duration::from_millis(50)).await;
        }

        Err(ProposeError::timeout())
    }

    /// Executes a quorum-backed linearizable `ReadIndex` read directly on this replica (must be primary).
    ///
    /// # Errors
    ///
    /// Returns [`ReadError`] if not primary or quorum read times out.
    pub async fn linearizable_read(&self) -> Result<FencingToken, ReadError> {
        self.local_read(true).await
    }

    /// Executes a zero-RTT lease-backed read on this replica (must be primary with valid quorum lease).
    ///
    /// # Errors
    ///
    /// Returns [`ReadError`] if not primary or the lease has expired.
    pub async fn leased_read(&self) -> Result<FencingToken, ReadError> {
        self.local_read(false).await
    }

    async fn local_read(&self, linearizable: bool) -> Result<FencingToken, ReadError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.tx
            .send(InternalVsrMsg::Command(RuntimeCmd::ReadLocal {
                linearizable,
                reply: reply_tx,
            }))
            .map_err(|err| ReadError::closed().because(err))?;
        tokio::time::timeout(self.config.rpc_timeout, reply_rx)
            .await
            .map_err(|err| ReadError::timeout().because(err))?
            .map_err(|err| ReadError::closed().because(err))?
    }

    /// Executes a linearizable or leased read locally or forwards over `/membermesh/vsr/1` to the primary.
    ///
    /// # Errors
    ///
    /// Returns [`ReadError`] if no primary is reachable or the read fails.
    pub async fn read_or_forward(&self, linearizable: bool) -> Result<FencingToken, ReadError> {
        let mut target_hint: Option<PeerId> = None;

        for hop in 0..self.config.max_forward_hops.max(1) {
            if target_hint.is_none() || target_hint == Some(self.local_id) {
                let (reply_tx, reply_rx) = oneshot::channel();
                self.tx
                    .send(InternalVsrMsg::Command(RuntimeCmd::ReadOrRedirect {
                        linearizable,
                        reply: reply_tx,
                    }))
                    .map_err(|err| ReadError::closed().because(err))?;
                match reply_rx
                    .await
                    .map_err(|err| ReadError::closed().because(err))?
                {
                    ForwardReadReply::Ready(tok) => return Ok(tok),
                    ForwardReadReply::Redirect { primary } => {
                        target_hint = primary.filter(|&p| p != self.local_id);
                    }
                    ForwardReadReply::Failed(msg) => {
                        return Err(ReadError::rejected(msg));
                    }
                }
            }

            if target_hint.is_none()
                && let Some(ref mesh) = self.mesh
                && let Ok(Some(ann)) = discover_vsr_leader(mesh, self.config.group_id).await
                && ann.payload.primary != self.local_id
            {
                target_hint = Some(ann.payload.primary);
            }

            if let Some(peer) = target_hint.take() {
                match self.transport.forward_read(peer, linearizable).await {
                    Ok(ForwardReadReply::Ready(tok)) => return Ok(tok),
                    Ok(ForwardReadReply::Redirect { primary }) => {
                        target_hint = primary.filter(|&p| p != self.local_id);
                    }
                    Ok(ForwardReadReply::Failed(msg)) => {
                        return Err(ReadError::rejected(msg));
                    }
                    Err(_) if hop.saturating_add(1) < self.config.max_forward_hops.max(1) => {}
                    Err(err) => return Err(err.into()),
                }
            }

            tokio::time::sleep(Duration::from_millis(50)).await;
        }

        Err(ReadError::timeout())
    }

    /// Proposes a single-step voter committee reconfiguration on the active VSR primary.
    ///
    /// # Errors
    ///
    /// Returns [`ReconfigureError`] if rejected or timed out.
    pub async fn propose_reconfiguration(
        &self,
        new_config: ReplicaConfig,
    ) -> Result<(EpochNumber, ReplicaConfig), ReconfigureError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.tx
            .send(InternalVsrMsg::Command(RuntimeCmd::Reconfigure {
                new_config,
                reply: reply_tx,
            }))
            .map_err(|err| ReconfigureError::closed().because(err))?;
        tokio::time::timeout(self.config.rpc_timeout, reply_rx)
            .await
            .map_err(|err| ReconfigureError::timeout().because(err))?
            .map_err(|err| ReconfigureError::closed().because(err))?
    }

    /// Triggers an immediate snapshot compaction through `applied_op`.
    ///
    /// # Errors
    ///
    /// Returns [`CompactError`] if the runtime has stopped.
    pub async fn compact_now(&self) -> Result<Option<OpNumber>, CompactError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.tx
            .send(InternalVsrMsg::Command(RuntimeCmd::Compact {
                reply: reply_tx,
            }))
            .map_err(|err| CompactError::closed().because(err))?;
        reply_rx
            .await
            .map_err(|err| CompactError::closed().because(err))?
    }

    /// Returns a point-in-time [`VsrStatusSnapshot`] of this replica.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeClosedError`] if the runtime has stopped.
    pub async fn status(&self) -> Result<VsrStatusSnapshot, RuntimeClosedError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.tx
            .send(InternalVsrMsg::Command(RuntimeCmd::Status {
                reply: reply_tx,
            }))
            .map_err(|err| RuntimeClosedError::closed().because(err))?;
        reply_rx
            .await
            .map_err(|err| RuntimeClosedError::closed().because(err))
    }

    /// Returns a serialized snapshot of the local [`StateMachine`].
    ///
    /// # Errors
    ///
    /// Returns [`ReadError`] if the runtime has stopped or the state machine cannot be read.
    pub async fn state_machine_snapshot(&self) -> Result<Vec<u8>, ReadError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.tx
            .send(InternalVsrMsg::Command(RuntimeCmd::SnapshotBytes {
                reply: reply_tx,
            }))
            .map_err(|err| ReadError::closed().because(err))?;
        Ok(reply_rx
            .await
            .map_err(|err| ReadError::closed().because(err))??)
    }

    /// Subscribes to [`VsrEvent`] notifications emitted by this runtime.
    #[must_use]
    pub fn subscribe(&self) -> broadcast::Receiver<VsrEvent> {
        self.events_tx.subscribe()
    }

    /// Shuts down the VSR actor and waits for queued durable storage operations to drain.
    pub async fn shutdown(&self) {
        let (actor, storage) = self.tasks.lock().map_or((None, None), |mut guard| {
            (guard.actor.take(), guard.storage.take())
        });
        // Abort actor first so it drops `storage_tx`, letting `run_storage_worker` flush queued WAL/snapshots cleanly.
        if let Some(actor) = actor {
            actor.abort();
            report_task_end(actor.await);
        }
        if let Some(storage) = storage {
            report_task_end(storage.await);
        }
    }
}

/// Sends a result back to the caller, who may have stopped waiting for it.
fn answer<T>(reply: oneshot::Sender<T>, value: T) {
    if reply.send(value).is_err() {
        debug!("vsr caller stopped waiting for a reply");
    }
}

/// Queues work for an actor or worker that may already have shut down.
fn post<T>(tx: &mpsc::UnboundedSender<T>, message: T) {
    if tx.send(message).is_err() {
        debug!("vsr task has stopped; dropping a message for it");
    }
}

/// Publishes an event, which nobody may be subscribed to.
fn emit(events: &broadcast::Sender<VsrEvent>, event: VsrEvent) {
    if events.send(event).is_err() {
        debug!("no subscriber for vsr events");
    }
}

/// Reports a task that ended abnormally. Cancellation is how shutdown stops it.
fn report_task_end(ended: Result<(), tokio::task::JoinError>) {
    if let Err(err) = ended
        && !err.is_cancelled()
    {
        error!("vsr task failed: {err}");
    }
}

async fn run_storage_worker<O: Send + 'static>(
    storage: Arc<Mutex<Box<dyn VsrStorage>>>,
    mut rx: mpsc::UnboundedReceiver<StorageOp>,
    actor_tx: mpsc::UnboundedSender<InternalVsrMsg<O>>,
    metrics: VsrMetrics,
    events_tx: broadcast::Sender<VsrEvent>,
) {
    while let Some(op) = rx.recv().await {
        match op {
            StorageOp::Persist(req) => {
                let id = req.id;
                let span = debug_span!("membermesh.vsr.persist", persist_id = id.0);
                let storage_ref = Arc::clone(&storage);
                let started = Instant::now();
                let res = tokio::task::spawn_blocking(move || {
                    let Ok(mut guard) = storage_ref.lock() else {
                        return Err(StorageError::failed("vsr storage mutex poisoned"));
                    };
                    guard.persist(&req)
                })
                .instrument(span)
                .await;
                let elapsed = started.elapsed();
                metrics.record_persist(elapsed);
                let err = match res {
                    Ok(Ok(())) => None,
                    Ok(Err(msg)) => Some(msg),
                    Err(join_err) => {
                        Some(StorageError::with_cause("persist task failed", join_err))
                    }
                };
                post(&actor_tx, InternalVsrMsg::PersistDone { id, err });
            }
            StorageOp::Compact { snap, done } => {
                let snapshot_op = snap.snapshot_op;
                let span = debug_span!("membermesh.vsr.persist", compact_op = snapshot_op.0);
                let storage_ref = Arc::clone(&storage);
                let res = tokio::task::spawn_blocking(move || {
                    let Ok(mut guard) = storage_ref.lock() else {
                        return Err(StorageError::failed("vsr storage mutex poisoned"));
                    };
                    guard.save_snapshot(&snap)
                })
                .instrument(span)
                .await;
                let outcome = match res {
                    Ok(Ok(())) => {
                        metrics.record_compaction();
                        emit(&events_tx, VsrEvent::Compacted { snapshot_op });
                        Ok(Some(snapshot_op))
                    }
                    Ok(Err(err)) => {
                        debug!("vsr compaction save failed: {err}");
                        Err(CompactError::from(err))
                    }
                    Err(err) => {
                        debug!("vsr compaction task panicked: {err}");
                        Err(CompactError::from(StorageError::with_cause(
                            "compaction task failed",
                            err,
                        )))
                    }
                };
                if let Some(tx) = done {
                    answer(tx, outcome);
                }
            }
        }
    }
}

struct VsrActorInit<S: StateMachine> {
    engine: VsrEngine<S>,
    signer: IrohSigner,
    local_id: PeerId,
    config: VsrRuntimeConfig,
    transport: VsrTransportClient,
    mesh: Option<MemberMesh>,
    metrics: VsrMetrics,
    rx: mpsc::UnboundedReceiver<InternalVsrMsg<S::Output>>,
    storage_tx: mpsc::UnboundedSender<StorageOp>,
    events_tx: broadcast::Sender<VsrEvent>,
    actor_tx: mpsc::UnboundedSender<InternalVsrMsg<S::Output>>,
}

type PendingProposal<O> = (
    Instant,
    oneshot::Sender<Result<VsrCommitResult<O>, ProposeError>>,
);
type PendingReconfig = (
    ReplicaConfig,
    oneshot::Sender<Result<(EpochNumber, ReplicaConfig), ReconfigureError>>,
);

struct ActorCtx<S: StateMachine> {
    engine: VsrEngine<S>,
    signer: IrohSigner,
    verifier: IrohVerifier,
    local_id: PeerId,
    config: VsrRuntimeConfig,
    transport: VsrTransportClient,
    mesh: Option<MemberMesh>,
    metrics: VsrMetrics,
    storage_tx: mpsc::UnboundedSender<StorageOp>,
    events_tx: broadcast::Sender<VsrEvent>,
    actor_tx: mpsc::UnboundedSender<InternalVsrMsg<S::Output>>,
    started_at: tokio::time::Instant,
    next_wakeup: Option<tokio::time::Instant>,
    pending_proposals: HashMap<(ClientId, RequestId), PendingProposal<S::Output>>,
    pending_reads: HashMap<u64, oneshot::Sender<Result<FencingToken, ReadError>>>,
    next_read_seq: u64,
    pending_reconfig: Option<PendingReconfig>,
    missing_since: BTreeMap<PeerId, Instant>,
    autopilot_inflight: bool,
    autopilot_reconfig_inflight: bool,
    published_initial_leader: bool,
    active_snapshot_pull: Option<[u8; 32]>,
    /// Set by the first failed WAL write; the replica takes no further part in consensus.
    storage_failure: Option<StorageError>,
}

impl<S: StateMachine> ActorCtx<S> {
    fn sim_now(&self) -> SimInstant {
        SimInstant(u64::try_from(self.started_at.elapsed().as_millis()).unwrap_or(u64::MAX))
    }

    fn record_metrics(&self) {
        self.metrics.record_state(
            self.engine.epoch().0,
            self.engine.view().0,
            self.engine.commit_op().0,
            self.engine.snapshot_op().0,
            self.engine.is_primary(),
            self.engine.config().len(),
        );
    }

    fn publish_announcement(&self, ann: SignedLeaderAnnouncement) {
        if let Some(ref mesh) = self.mesh
            && let Ok(meta) = encode_leader_announcement_metadata(&ann)
        {
            let mesh_cloned = mesh.clone();
            tokio::spawn(async move {
                if let Err(err) = mesh_cloned.set_metadata(meta).await {
                    debug!("could not publish the leader announcement: {err}");
                }
            });
        }
        emit(&self.events_tx, VsrEvent::AnnouncementPublished(ann));
    }

    fn maybe_publish_initial_leader(&mut self) {
        if self.storage_failure.is_some()
            || self.published_initial_leader
            || !self.engine.is_primary()
            || self.mesh.is_none()
        {
            return;
        }
        if let Ok(ann) = SignedLeaderAnnouncement::sign(
            LeaderAnnouncement {
                group_id: self.config.group_id,
                epoch: self.engine.epoch(),
                view: self.engine.view(),
                primary: self.local_id,
                commit_op: self.engine.commit_op(),
                config_hash: self.engine.config().config_hash(self.config.group_id),
            },
            &self.signer,
        ) {
            self.published_initial_leader = true;
            self.publish_announcement(ann);
        }
    }

    fn fail_orphaned_proposals(&mut self) {
        if self.engine.is_primary() {
            return;
        }
        let view = self.engine.view();
        let primary = self.engine.primary();
        for (_, (_, reply)) in self.pending_proposals.drain() {
            answer(reply, Err(ProposeError::not_primary(view, primary)));
        }
    }

    /// Stops the replica after a failed WAL write and fails everything waiting on it.
    ///
    /// Carrying on would let later writes be acknowledged on top of a gap in the log.
    fn halt(&mut self, failure: StorageError) {
        error!("vsr replica halted, WAL write failed: {failure}");
        for (_, (_, reply)) in self.pending_proposals.drain() {
            answer(reply, Err(failure.clone().into()));
        }
        for (_, reply) in self.pending_reads.drain() {
            answer(reply, Err(failure.clone().into()));
        }
        if let Some((_, reply)) = self.pending_reconfig.take() {
            answer(reply, Err(failure.clone().into()));
        }
        self.storage_failure = Some(failure);
    }

    /// Answers a command on a halted replica. Status queries are still served.
    fn refuse(cmd: RuntimeCmd<S::Output>, failure: &StorageError) -> Option<RuntimeCmd<S::Output>> {
        let failure = failure.clone();
        match cmd {
            RuntimeCmd::ProposeLocal { reply, .. } => {
                answer(reply, Err(failure.into()));
            }
            RuntimeCmd::ProposeOrRedirect { reply, .. } => {
                answer(reply, ForwardProposeReply::Rejected(failure.to_string()));
            }
            RuntimeCmd::ReadLocal { reply, .. } => {
                answer(reply, Err(failure.into()));
            }
            RuntimeCmd::ReadOrRedirect { reply, .. } => {
                answer(reply, ForwardReadReply::Failed(failure.to_string()));
            }
            RuntimeCmd::Reconfigure { reply, .. } => {
                answer(reply, Err(failure.into()));
            }
            RuntimeCmd::Compact { reply } => {
                answer(reply, Err(failure.into()));
            }
            cmd @ (RuntimeCmd::Status { .. } | RuntimeCmd::SnapshotBytes { .. }) => {
                return Some(cmd);
            }
        }
        None
    }

    fn drive(&mut self, input: VsrInput) {
        if self.storage_failure.is_some() {
            return;
        }
        let actions = self
            .engine
            .handle_input(self.sim_now(), input, &self.signer, &self.verifier);
        for action in actions {
            match action {
                VsrAction::Send { to, envelope } => {
                    let transport = self.transport.clone();
                    tokio::spawn(async move {
                        if let Err(err) = transport.send_envelope(to, &envelope).await {
                            debug!("vsr send failed: {err}");
                        }
                    });
                }
                VsrAction::Persist(req) => {
                    post(&self.storage_tx, StorageOp::Persist(req));
                }
                VsrAction::Compact(snap) => {
                    post(&self.storage_tx, StorageOp::Compact { snap, done: None });
                }
                VsrAction::SnapshotNeeded { from, descriptor } => {
                    self.spawn_snapshot_pull(from, descriptor);
                }
                VsrAction::Committed {
                    op,
                    token,
                    client_id,
                    request_id,
                    output,
                } => {
                    let _span = info_span!(
                        "membermesh.vsr.commit",
                        op = op.0,
                        epoch = token.epoch.0,
                        view = token.view.0
                    )
                    .entered();
                    if let (Some(cid), Some(rid)) = (client_id, request_id)
                        && let Some((started, reply)) = self.pending_proposals.remove(&(cid, rid))
                    {
                        self.metrics.record_commit(Some(started.elapsed()));
                        answer(reply, Ok(VsrCommitResult { op, token, output }));
                    } else {
                        self.metrics.record_commit(None);
                    }
                }
                VsrAction::LinearizableReadReady { read_id, token } => {
                    if let Some(reply) = self.pending_reads.remove(&read_id) {
                        answer(reply, Ok(token));
                    }
                }
                VsrAction::ReadFailed { read_id, error } => {
                    if let Some(reply) = self.pending_reads.remove(&read_id) {
                        answer(reply, Err(error));
                    }
                }
                VsrAction::ProposalRejected {
                    client_id,
                    request_id,
                    error,
                } => {
                    if let Some((_, reply)) =
                        self.pending_proposals.remove(&(client_id, request_id))
                    {
                        answer(reply, Err(error));
                    }
                }
                VsrAction::LeaderChanged { token, primary } => {
                    let _span = info_span!(
                        "membermesh.vsr.view_change",
                        epoch = token.epoch.0,
                        view = token.view.0
                    )
                    .entered();
                    self.metrics.record_view_change();
                    if self.engine.is_primary() {
                        self.published_initial_leader = true;
                    } else {
                        self.autopilot_reconfig_inflight = false;
                        self.fail_orphaned_proposals();
                    }
                    emit(&self.events_tx, VsrEvent::LeaderChanged { token, primary });
                }
                VsrAction::Reconfigured { epoch, config } => {
                    self.autopilot_reconfig_inflight = false;
                    if let Some((_, reply)) = self.pending_reconfig.take() {
                        answer(reply, Ok((epoch, config.clone())));
                    }
                    emit(&self.events_tx, VsrEvent::Reconfigured { epoch, config });
                }
                VsrAction::ReconfigurationRejected { error } => {
                    self.autopilot_reconfig_inflight = false;
                    if let Some((_, reply)) = self.pending_reconfig.take() {
                        answer(reply, Err(error));
                    }
                }
                VsrAction::Recovered { token, primary } => {
                    self.metrics.record_recovery();
                    emit(&self.events_tx, VsrEvent::Recovered { token, primary });
                }
                VsrAction::AnnounceLeader(ann) => {
                    self.published_initial_leader = true;
                    self.publish_announcement(*ann);
                }
                VsrAction::ScheduleWakeup(at) => {
                    let start = self.started_at;
                    let target = start
                        .checked_add(Duration::from_millis(at.0))
                        .unwrap_or(start);
                    self.next_wakeup = Some(self.next_wakeup.map_or(target, |cur| cur.min(target)));
                }
            }
        }
        self.record_metrics();
    }

    fn handle_command(&mut self, cmd: RuntimeCmd<S::Output>) {
        let cmd = match self.storage_failure {
            Some(ref failure) => match Self::refuse(cmd, failure) {
                Some(cmd) => cmd,
                None => return,
            },
            None => cmd,
        };
        match cmd {
            RuntimeCmd::ProposeLocal {
                client_id,
                request_id,
                payload,
                reply,
            } => {
                self.pending_proposals
                    .insert((client_id, request_id), (Instant::now(), reply));
                self.drive(VsrInput::Propose {
                    client_id,
                    request_id,
                    payload,
                });
            }
            RuntimeCmd::ProposeOrRedirect {
                client_id,
                request_id,
                payload,
                reply,
            } => {
                if !self.engine.is_primary() || self.engine.status() != ReplicaStatus::Normal {
                    answer(
                        reply,
                        ForwardProposeReply::Redirect {
                            primary: self.engine.primary(),
                        },
                    );
                    return;
                }
                let (tx, rx) = oneshot::channel();
                self.pending_proposals
                    .insert((client_id, request_id), (Instant::now(), tx));
                self.drive(VsrInput::Propose {
                    client_id,
                    request_id,
                    payload,
                });
                tokio::spawn(async move {
                    let mapped = match rx.await {
                        Ok(Ok(res)) => ForwardProposeReply::Committed {
                            op: res.op,
                            token: res.token,
                        },
                        Ok(Err(err)) if err.is_not_primary() => ForwardProposeReply::Redirect {
                            primary: err.primary(),
                        },
                        Ok(Err(err)) => ForwardProposeReply::Rejected(err.to_string()),
                        Err(_) => ForwardProposeReply::Rejected("vsr actor closed".to_owned()),
                    };
                    answer(reply, mapped);
                });
            }
            RuntimeCmd::ReadLocal {
                linearizable,
                reply,
            } => {
                self.next_read_seq = self.next_read_seq.saturating_add(1);
                let read_id = self.next_read_seq;
                self.pending_reads.insert(read_id, reply);
                let input = if linearizable {
                    VsrInput::RequestLinearizableRead { read_id }
                } else {
                    VsrInput::RequestLeasedRead { read_id }
                };
                self.drive(input);
            }
            RuntimeCmd::ReadOrRedirect {
                linearizable,
                reply,
            } => {
                if !self.engine.is_primary() || self.engine.status() != ReplicaStatus::Normal {
                    answer(
                        reply,
                        ForwardReadReply::Redirect {
                            primary: self.engine.primary(),
                        },
                    );
                    return;
                }
                self.next_read_seq = self.next_read_seq.saturating_add(1);
                let read_id = self.next_read_seq;
                let (tx, rx) = oneshot::channel();
                self.pending_reads.insert(read_id, tx);
                let input = if linearizable {
                    VsrInput::RequestLinearizableRead { read_id }
                } else {
                    VsrInput::RequestLeasedRead { read_id }
                };
                self.drive(input);
                tokio::spawn(async move {
                    let mapped = match rx.await {
                        Ok(Ok(tok)) => ForwardReadReply::Ready(tok),
                        Ok(Err(err)) if err.is_not_primary() => ForwardReadReply::Redirect {
                            primary: err.primary(),
                        },
                        Ok(Err(err)) => ForwardReadReply::Failed(err.to_string()),
                        Err(_) => ForwardReadReply::Failed("vsr actor closed".to_owned()),
                    };
                    answer(reply, mapped);
                });
            }
            RuntimeCmd::Reconfigure { new_config, reply } => {
                if self.pending_reconfig.is_some() {
                    answer(reply, Err(ReconfigureError::in_progress()));
                    return;
                }
                self.pending_reconfig = Some((new_config.clone(), reply));
                self.drive(VsrInput::ProposeReconfiguration { new_config });
            }
            RuntimeCmd::Compact { reply } => {
                let compacted = match self.engine.compact_now() {
                    Ok(compacted) => compacted,
                    Err(err) => {
                        answer(reply, Err(CompactError::from(err)));
                        return;
                    }
                };
                if let Some(snap) = compacted {
                    self.record_metrics();
                    if let Err(mpsc::error::SendError(StorageOp::Compact {
                        done: Some(reply),
                        ..
                    })) = self.storage_tx.send(StorageOp::Compact {
                        snap: Box::new(snap),
                        done: Some(reply),
                    }) {
                        answer(reply, Err(CompactError::closed()));
                    }
                } else {
                    answer(reply, Ok(None));
                }
            }
            RuntimeCmd::Status { reply } => {
                answer(
                    reply,
                    VsrStatusSnapshot {
                        group_id: self.config.group_id,
                        local_id: self.local_id,
                        epoch: self.engine.epoch(),
                        view: self.engine.view(),
                        status: self.engine.status(),
                        primary: self.engine.primary(),
                        is_primary: self.engine.is_primary(),
                        commit_op: self.engine.commit_op(),
                        applied_op: self.engine.applied_op(),
                        snapshot_op: self.engine.snapshot_op(),
                        config: self.engine.config().clone(),
                    },
                );
            }
            RuntimeCmd::SnapshotBytes { reply } => {
                answer(reply, self.engine.state_machine().snapshot());
            }
        }
    }

    fn handle_autopilot_sample(
        &mut self,
        members: &[MemberView],
        ages: &BTreeMap<PeerId, PeerAge>,
    ) {
        self.autopilot_inflight = false;
        let Some(ref cfg) = self.config.autopilot else {
            return;
        };
        if !self.engine.is_primary()
            || self.engine.status() != ReplicaStatus::Normal
            || self.autopilot_reconfig_inflight
        {
            return;
        }
        let now = Instant::now();
        for m in members {
            if m.status == MemberStatus::Alive {
                self.missing_since.remove(&m.peer_id);
            }
        }
        for &voter in self.engine.config().voters() {
            let alive = members
                .iter()
                .any(|m| m.peer_id == voter && m.status == MemberStatus::Alive);
            if !alive {
                self.missing_since.entry(voter).or_insert(now);
            }
        }

        if let Some(next_config) = compute_autopilot_step(
            self.engine.config(),
            self.local_id,
            members,
            ages,
            &self.missing_since,
            now,
            cfg,
        ) {
            let _span = info_span!(
                "membermesh.vsr.autopilot",
                epoch = self.engine.epoch().0,
                voters = next_config.len()
            )
            .entered();
            self.autopilot_reconfig_inflight = true;
            self.drive(VsrInput::ProposeReconfiguration {
                new_config: next_config,
            });
        }
    }

    fn schedule_autopilot_probe(&mut self) {
        if self.autopilot_inflight
            || self.autopilot_reconfig_inflight
            || !self.engine.is_primary()
            || self.engine.status() != ReplicaStatus::Normal
        {
            return;
        }
        let Some(ref mesh) = self.mesh else {
            return;
        };
        self.autopilot_inflight = true;
        let mesh = mesh.clone();
        let tx = self.actor_tx.clone();
        tokio::spawn(async move {
            let Ok(members) = mesh.members().await else {
                post(
                    &tx,
                    InternalVsrMsg::AutopilotSample {
                        members: Vec::new(),
                        ages: BTreeMap::new(),
                    },
                );
                return;
            };
            let mut ages = BTreeMap::new();
            for m in &members {
                if let Ok(eid) = endpoint_id_from_peer(m.peer_id)
                    && let Ok(Some(age)) = mesh.peer_age(eid).await
                {
                    ages.insert(m.peer_id, age);
                }
            }
            post(&tx, InternalVsrMsg::AutopilotSample { members, ages });
        });
    }

    fn spawn_snapshot_pull(&mut self, from: PeerId, descriptor: SnapshotDescriptor) {
        if self.active_snapshot_pull == Some(descriptor.blake3_hash) {
            return;
        }
        let max_snapshot_bytes = self.engine.vsr_config().max_snapshot_bytes;
        let max_chunk_bytes = self.engine.vsr_config().snapshot_chunk_bytes;
        let Ok(mut assembler) =
            SnapshotAssembler::new(descriptor.clone(), max_snapshot_bytes, max_chunk_bytes)
        else {
            return;
        };

        self.active_snapshot_pull = Some(descriptor.blake3_hash);
        let transport = self.transport.clone();
        let group_id = self.config.group_id;
        let actor_tx = self.actor_tx.clone();
        tokio::spawn(async move {
            let mut last_err: Option<TransportError> = None;
            let mut completed = false;
            for _attempt in 0..3_u8 {
                match transport
                    .pull_snapshot_stream_into(from, group_id, &mut assembler)
                    .await
                {
                    Ok(()) => {
                        completed = true;
                        break;
                    }
                    Err(err) => {
                        last_err = Some(err);
                    }
                }
            }
            let result = if completed {
                assembler.finish().map_err(TransportError::from)
            } else {
                Err(last_err.unwrap_or_else(|| {
                    TransportError::unreachable_peer("snapshot stream failed without details")
                }))
            };
            post(
                &actor_tx,
                InternalVsrMsg::SnapshotDownloaded { descriptor, result },
            );
        });
    }
}

async fn run_vsr_actor<S: StateMachine>(mut init: VsrActorInit<S>) {
    let started_at = tokio::time::Instant::now();
    let autopilot_period = init
        .config
        .autopilot
        .as_ref()
        .map(|a| a.reconcile_interval.max(Duration::from_millis(50)));

    let mut ctx = ActorCtx {
        engine: init.engine,
        signer: init.signer,
        verifier: IrohVerifier,
        local_id: init.local_id,
        config: init.config,
        transport: init.transport,
        mesh: init.mesh,
        metrics: init.metrics,
        storage_tx: init.storage_tx,
        events_tx: init.events_tx,
        actor_tx: init.actor_tx,
        started_at,
        next_wakeup: started_at.checked_add(Duration::from_millis(20)),
        pending_proposals: HashMap::new(),
        pending_reads: HashMap::new(),
        next_read_seq: 0,
        pending_reconfig: None,
        missing_since: BTreeMap::new(),
        autopilot_inflight: false,
        autopilot_reconfig_inflight: false,
        published_initial_leader: false,
        active_snapshot_pull: None,
        storage_failure: None,
    };
    ctx.record_metrics();
    ctx.maybe_publish_initial_leader();

    let mut autopilot_tick = autopilot_period.map(tokio::time::interval);

    loop {
        ctx.maybe_publish_initial_leader();
        let wakeup_target = ctx.next_wakeup.unwrap_or_else(|| {
            let now = tokio::time::Instant::now();
            now.checked_add(Duration::from_secs(60)).unwrap_or(now)
        });

        tokio::select! {
            maybe_msg = init.rx.recv() => {
                let Some(msg) = maybe_msg else {
                    break;
                };
                match msg {
                    InternalVsrMsg::Command(cmd) => ctx.handle_command(cmd),
                    InternalVsrMsg::InboundEnvelope(env) => {
                        ctx.drive(VsrInput::Envelope(env));
                    }
                    InternalVsrMsg::PersistDone { id, err } => {
                        if let Some(msg) = err {
                            ctx.halt(msg);
                        } else {
                            ctx.drive(VsrInput::Persisted { id });
                        }
                    }
                    InternalVsrMsg::AutopilotSample { members, ages } => {
                        ctx.handle_autopilot_sample(&members, &ages);
                    }
                    InternalVsrMsg::ServeSnapshot {
                        from,
                        group_id,
                        blake3_hash,
                        reply,
                    } => {
                        let res = if group_id == ctx.config.group_id
                            && ctx.engine.config().contains(from)
                        {
                            ctx.engine.cached_snapshot(&blake3_hash)
                        } else {
                            None
                        };
                        answer(reply, res);
                    }
                    InternalVsrMsg::SnapshotDownloaded { descriptor, result } => {
                        if ctx.active_snapshot_pull == Some(descriptor.blake3_hash) {
                            ctx.active_snapshot_pull = None;
                        }
                        match result {
                            Ok(bytes) => {
                                ctx.drive(VsrInput::SnapshotReceived { descriptor, bytes });
                            }
                            Err(err) => {
                                debug!("streaming snapshot pull failed (chunk fallback active): {err}");
                            }
                        }
                    }
                }
            }
            () = tokio::time::sleep_until(wakeup_target) => {
                ctx.next_wakeup = None;
                ctx.drive(VsrInput::Tick);
            }
            () = async {
                if let Some(ref mut interval) = autopilot_tick {
                    interval.tick().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {
                ctx.schedule_autopilot_probe();
            }
        }
    }
}
