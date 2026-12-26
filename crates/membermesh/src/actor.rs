use std::{
    collections::HashMap,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use crate::core::{
    ControlMessage, Engine, EngineAction, EngineInput, LocalNodeInit, MemberMetadata, MemberStatus,
    MemberView, MembershipEvent, PeerAge, PeerId, ProtocolConfig, SessionId, SimInstant,
    SyncSnapshot,
};
use iroh::{Endpoint, EndpointAddr, EndpointId, address_lookup::memory::MemoryLookup};
use iroh_gossip::{Gossip, TopicId};
use tokio::sync::{Semaphore, mpsc, oneshot};
use tracing::{Instrument as _, debug, debug_span, error, info_span, warn};

use crate::{
    AdmissionPolicy, ClosedError, DiscoveryConfig, EventStream, InvalidEndpointIdError, IrohSigner,
    IrohVerifier, StartError, UpdateError,
    admission::CorePolicyAdapter,
    discovery::spawn_discovery_task,
    gossip::{GossipBridge, GossipBridgeEvent, encode_addr_hint, register_addr_hint},
    signer::{endpoint_id_from_peer, peer_id_from_endpoint},
    sync::{ControlClient, ControlFuture, ControlHandler, ControlProtocol},
    telemetry::MeshMetrics,
};

const MAX_INFLIGHT_RPCS: usize = 16;
const TRANSPORT_REFRESH_AFTER: Duration = Duration::from_secs(30);
const TRANSPORT_ABORT_AFTER: Duration = Duration::from_secs(60);

#[derive(Debug)]
pub(crate) enum ActorCommand {
    Members(oneshot::Sender<Vec<MemberView>>),
    Leader(oneshot::Sender<Option<MemberView>>),
    LeaderWithQuorum {
        min_alive: usize,
        reply: oneshot::Sender<Option<MemberView>>,
    },
    PeerAge {
        peer_id: PeerId,
        reply: oneshot::Sender<Option<PeerAge>>,
    },
    UpdateMetadata {
        metadata: MemberMetadata,
        reply: oneshot::Sender<Result<(), UpdateError>>,
    },
    JoinAdditional {
        peers: Vec<EndpointAddr>,
        reply: oneshot::Sender<Result<(), UpdateError>>,
    },
    Leave(oneshot::Sender<Result<(), UpdateError>>),
}

#[derive(Debug)]
pub(crate) enum InternalMsg {
    Gossip(GossipBridgeEvent),
    DiscoveredPeer(EndpointAddr),
    ControlInbound {
        from: PeerId,
        msg: ControlMessage,
        reply_tx: Option<oneshot::Sender<Option<ControlMessage>>>,
    },
    ControlAsyncInput {
        from: PeerId,
        msg: ControlMessage,
    },
}

#[derive(Clone, Debug)]
pub(crate) struct ActorControlHandler {
    local_id: PeerId,
    tx: mpsc::UnboundedSender<InternalMsg>,
    client: ControlClient,
}

impl ControlHandler for ActorControlHandler {
    fn handle(&self, from: PeerId, msg: ControlMessage) -> ControlFuture {
        let local_id = self.local_id;
        let tx = self.tx.clone();
        let client = self.client.clone();

        Box::pin(async move {
            match msg {
                ControlMessage::Ping { seq, .. } => Some(ControlMessage::Ack {
                    seq,
                    from: local_id,
                }),
                ControlMessage::PingReq { seq, target, .. } => {
                    let probe = ControlMessage::Ping {
                        seq,
                        from: local_id,
                    };
                    match client.request(target, &probe).await {
                        Ok(ControlMessage::Ack { .. }) => Some(ControlMessage::Ack {
                            seq,
                            from: local_id,
                        }),
                        _ => Some(ControlMessage::Nack {
                            seq,
                            from: local_id,
                        }),
                    }
                }
                ControlMessage::PushPullSync(snap) => {
                    let (reply_tx, reply_rx) = oneshot::channel();
                    if tx
                        .send(InternalMsg::ControlInbound {
                            from,
                            msg: ControlMessage::PushPullSync(snap),
                            reply_tx: Some(reply_tx),
                        })
                        .is_err()
                    {
                        return None;
                    }
                    reply_rx.await.ok().flatten()
                }
                ControlMessage::Ack { .. } | ControlMessage::Nack { .. } => None,
            }
        })
    }
}

#[derive(Clone, Debug)]
pub(crate) struct MeshActorHandle {
    cmd_tx: mpsc::Sender<ActorCommand>,
    events_tx: tokio::sync::broadcast::Sender<MembershipEvent>,
}

impl MeshActorHandle {
    pub(crate) fn subscribe(&self) -> EventStream {
        EventStream::new(self.events_tx.subscribe())
    }

    pub(crate) async fn members(&self) -> Result<Vec<MemberView>, ClosedError> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(ActorCommand::Members(tx))
            .await
            .map_err(ClosedError::caused_by)?;
        rx.await.map_err(ClosedError::caused_by)
    }

    pub(crate) async fn leader(&self) -> Result<Option<MemberView>, ClosedError> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(ActorCommand::Leader(tx))
            .await
            .map_err(ClosedError::caused_by)?;
        rx.await.map_err(ClosedError::caused_by)
    }

    pub(crate) async fn leader_with_quorum(
        &self,
        min_alive: usize,
    ) -> Result<Option<MemberView>, ClosedError> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(ActorCommand::LeaderWithQuorum {
                min_alive,
                reply: tx,
            })
            .await
            .map_err(ClosedError::caused_by)?;
        rx.await.map_err(ClosedError::caused_by)
    }

    pub(crate) async fn peer_age(&self, peer_id: PeerId) -> Result<Option<PeerAge>, ClosedError> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(ActorCommand::PeerAge { peer_id, reply: tx })
            .await
            .map_err(ClosedError::caused_by)?;
        rx.await.map_err(ClosedError::caused_by)
    }

    pub(crate) async fn update_metadata(
        &self,
        metadata: MemberMetadata,
    ) -> Result<(), UpdateError> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(ActorCommand::UpdateMetadata {
                metadata,
                reply: tx,
            })
            .await
            .map_err(UpdateError::closed_by)?;
        rx.await.map_err(UpdateError::closed_by)?
    }

    pub(crate) async fn join_peers(&self, peers: Vec<EndpointAddr>) -> Result<(), UpdateError> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(ActorCommand::JoinAdditional { peers, reply: tx })
            .await
            .map_err(UpdateError::closed_by)?;
        rx.await.map_err(UpdateError::closed_by)?
    }

    pub(crate) async fn leave(&self) -> Result<(), UpdateError> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(ActorCommand::Leave(tx))
            .await
            .map_err(UpdateError::closed_by)?;
        rx.await.map_err(UpdateError::closed_by)?
    }
}

pub(crate) struct SpawnedActor {
    pub(crate) handle: MeshActorHandle,
    pub(crate) lookup: MemoryLookup,
    pub(crate) task: tokio::task::JoinHandle<()>,
}

pub(crate) fn build_control_wiring(
    endpoint: &Endpoint,
    config: &ProtocolConfig,
    metrics: &MeshMetrics,
) -> (
    ControlProtocol,
    ControlClient,
    mpsc::UnboundedSender<InternalMsg>,
    mpsc::UnboundedReceiver<InternalMsg>,
) {
    let rpc_timeout = Duration::from_millis(config.probe_timeout_ms.saturating_mul(2).max(1_000));
    let client = ControlClient::new(endpoint.clone(), rpc_timeout).with_metrics(metrics.clone());
    let (internal_tx, internal_rx) = mpsc::unbounded_channel();
    let (control_protocol, slot) = ControlProtocol::deferred_with_metrics(metrics.clone());
    let handler: Arc<dyn ControlHandler> = Arc::new(ActorControlHandler {
        local_id: peer_id_from_endpoint(endpoint.id()),
        tx: internal_tx.clone(),
        client: client.clone(),
    });
    if slot.set(handler).is_err() {
        debug!("control handler was already installed");
    }
    (control_protocol, client, internal_tx, internal_rx)
}

#[expect(
    clippy::too_many_arguments,
    reason = "internal actor constructor wiring endpoint, gossip, signer, discovery, telemetry, and control channels"
)]
pub(crate) async fn spawn_actor(
    endpoint: Endpoint,
    gossip: &Gossip,
    topic_id: TopicId,
    config: ProtocolConfig,
    metadata: MemberMetadata,
    admission: Arc<dyn AdmissionPolicy>,
    bootstrap: Vec<EndpointAddr>,
    discovery: Option<DiscoveryConfig>,
    client: ControlClient,
    internal_tx: mpsc::UnboundedSender<InternalMsg>,
    internal_rx: mpsc::UnboundedReceiver<InternalMsg>,
    metrics: MeshMetrics,
    meter: Option<opentelemetry::metrics::Meter>,
) -> Result<SpawnedActor, StartError> {
    let local_peer = peer_id_from_endpoint(endpoint.id());
    let start_span = info_span!("membermesh.actor.start", local = %local_peer.fmt_short());
    async move {
        metrics.init_with_optional_meter(meter.as_ref(), topic_id);

        let lookup = init_lookup(&endpoint, &bootstrap);

        let bootstrap_ids: Vec<iroh::EndpointId> = bootstrap.iter().map(|a| a.id).collect();
        let signer = IrohSigner::new(endpoint.secret_key().clone());
        let session_id = random_session_id();
        let admission_token = admission.local_token(topic_id, endpoint.id(), session_id);
        let init = LocalNodeInit {
            session_id,
            joined_at_unix_ms: current_unix_ms(),
            metadata,
            addr_hint: encode_addr_hint(&endpoint.addr()),
            admission_token,
        };

        let core_policy = Box::new(CorePolicyAdapter::new(topic_id, admission, metrics.clone()));
        let initial_snapshot = fetch_bootstrap_snapshot(&client, &bootstrap, local_peer).await;
        let start_instant = tokio::time::Instant::now();
        let (engine, init_actions) = match initial_snapshot.as_ref() {
            None => Engine::found_with_policy(
                signer,
                IrohVerifier,
                core_policy,
                init,
                config,
                SimInstant(0),
            )?,
            Some(snap) => Engine::join_after_sync_with_policy(
                signer,
                IrohVerifier,
                core_policy,
                init,
                Some(snap),
                config,
                SimInstant(0),
            )?,
        };

        for view in engine.table().all_members_ordered() {
            register_addr_hint(&lookup, view.addr_hint.as_ref());
        }

        let (gossip_tx, mut gossip_rx) = mpsc::unbounded_channel();
        let (bridge, join_waiter) =
            GossipBridge::subscribe(gossip, topic_id, bootstrap_ids.clone(), gossip_tx).await?;

        let fwd_tx = internal_tx.clone();
        let gossip_forwarder = tokio::spawn(async move {
            while let Some(ev) = gossip_rx.recv().await {
                if fwd_tx.send(InternalMsg::Gossip(ev)).is_err() {
                    break;
                }
            }
        });

        if !bootstrap_ids.is_empty() {
            join_waiter.wait_bounded(Duration::from_millis(1_500)).await;
        }

        let (cmd_tx, cmd_rx) = mpsc::channel(128);
        let (events_tx, _) = tokio::sync::broadcast::channel(256);

        let discovery_cooldown = discovery.as_ref().map_or(Duration::from_secs(2), |cfg| {
            cfg.beacon_interval()
                .clamp(Duration::from_millis(200), Duration::from_secs(2))
        });
        let discovery_task = discovery.and_then(|cfg| {
            spawn_discovery_task(endpoint.clone(), topic_id, &cfg, internal_tx.clone())
        });

        let ctx = ActorLoopCtx {
            endpoint,
            local_peer,
            start_instant,
            engine,
            init_actions,
            bridge,
            client,
            events_tx: events_tx.clone(),
            lookup: lookup.clone(),
            internal_tx,
            internal_rx,
            cmd_rx,
            rpc_sem: Arc::new(Semaphore::new(MAX_INFLIGHT_RPCS)),
            metrics,
            discovery_attempts: HashMap::new(),
            discovery_cooldown,
            health: TransportHealth::default(),
        };
        let task = tokio::spawn(run_actor_loop(ctx, gossip_forwarder, discovery_task));

        Ok(SpawnedActor {
            handle: MeshActorHandle { cmd_tx, events_tx },
            lookup,
            task,
        })
    }
    .instrument(start_span)
    .await
}

fn init_lookup(endpoint: &Endpoint, bootstrap: &[EndpointAddr]) -> MemoryLookup {
    let lookup = MemoryLookup::new();
    if let Ok(addr_lookup) = endpoint.address_lookup() {
        addr_lookup.add(lookup.clone());
    }
    lookup.set_endpoint_info(endpoint.addr());
    for addr in bootstrap {
        lookup.add_endpoint_info(addr.clone());
    }
    lookup
}

#[derive(Default)]
struct TransportHealth {
    stalled_since: Option<tokio::time::Instant>,
    network_refreshed: bool,
}

impl TransportHealth {
    const fn mark_healthy(&mut self) {
        self.stalled_since = None;
        self.network_refreshed = false;
    }
}

struct ActorLoopCtx {
    endpoint: Endpoint,
    local_peer: PeerId,
    start_instant: tokio::time::Instant,
    engine: Engine<IrohSigner, IrohVerifier>,
    init_actions: Vec<EngineAction>,
    bridge: GossipBridge,
    client: ControlClient,
    events_tx: tokio::sync::broadcast::Sender<MembershipEvent>,
    lookup: MemoryLookup,
    internal_tx: mpsc::UnboundedSender<InternalMsg>,
    internal_rx: mpsc::UnboundedReceiver<InternalMsg>,
    cmd_rx: mpsc::Receiver<ActorCommand>,
    rpc_sem: Arc<Semaphore>,
    metrics: MeshMetrics,
    discovery_attempts: HashMap<EndpointId, (EndpointAddr, tokio::time::Instant)>,
    discovery_cooldown: Duration,
    health: TransportHealth,
}

async fn run_actor_loop(
    mut ctx: ActorLoopCtx,
    gossip_forwarder: tokio::task::JoinHandle<()>,
    discovery_task: Option<tokio::task::JoinHandle<()>>,
) {
    let _forwarder_guard = AbortHandleGuard(gossip_forwarder);
    let _discovery_guard = discovery_task.map(AbortHandleGuard);
    let mut next_wakeup = ctx.engine.next_wakeup();

    let init_actions = std::mem::take(&mut ctx.init_actions);
    dispatch_actions(
        init_actions,
        &ctx.bridge,
        &ctx.client,
        &ctx.events_tx,
        &ctx.internal_tx,
        &ctx.rpc_sem,
        &ctx.metrics,
        &mut next_wakeup,
    )
    .await;
    record_cluster_metrics(&ctx);

    loop {
        let sleep_fut = async {
            match next_wakeup {
                Some(target) => {
                    let start = ctx.start_instant;
                    // A wakeup too far ahead to represent is as good as now: it is re-planned.
                    let deadline = start
                        .checked_add(Duration::from_millis(target.0))
                        .unwrap_or(start);
                    tokio::time::sleep_until(deadline).await;
                }
                None => std::future::pending::<()>().await,
            }
        };

        tokio::select! {
            () = sleep_fut => {
                if ctx.endpoint.is_closed() {
                    error!("iroh endpoint is closed; stopping mesh actor");
                    break;
                }
                let now = sim_now(ctx.start_instant);
                let actions = ctx.engine.handle_input(now, EngineInput::Tick);
                dispatch_actions(
                    actions,
                    &ctx.bridge,
                    &ctx.client,
                    &ctx.events_tx,
                    &ctx.internal_tx,
                    &ctx.rpc_sem,
                    &ctx.metrics,
                    &mut next_wakeup,
                ).await;
                record_cluster_metrics(&ctx);
            }
            maybe_internal = ctx.internal_rx.recv() => {
                let Some(msg) = maybe_internal else {
                    break;
                };
                if !handle_internal_msg(&mut ctx, msg, &mut next_wakeup).await {
                    break;
                }
            }
            maybe_cmd = ctx.cmd_rx.recv() => {
                let Some(cmd) = maybe_cmd else {
                    break;
                };
                if !handle_actor_cmd(&mut ctx, cmd, &mut next_wakeup).await {
                    break;
                }
            }
        }
    }
}

/// Carries out the engine's actions and records the resulting cluster state.
async fn perform(
    ctx: &ActorLoopCtx,
    actions: Vec<EngineAction>,
    next_wakeup: &mut Option<SimInstant>,
) {
    dispatch_actions(
        actions,
        &ctx.bridge,
        &ctx.client,
        &ctx.events_tx,
        &ctx.internal_tx,
        &ctx.rpc_sem,
        &ctx.metrics,
        next_wakeup,
    )
    .await;
    record_cluster_metrics(ctx);
}

fn receive_control(
    ctx: &mut ActorLoopCtx,
    now: SimInstant,
    from: PeerId,
    msg: ControlMessage,
) -> Vec<EngineAction> {
    let _span = debug_span!(
        "membermesh.actor.control_rx",
        local = %ctx.local_peer.fmt_short(),
        from = %from.fmt_short()
    )
    .entered();
    let actions = ctx
        .engine
        .handle_input(now, EngineInput::ControlReceived { from, msg });
    register_all_hints(&ctx.engine, &ctx.lookup);
    actions
}

/// Joins and syncs with an auto-discovered peer. Returns `false` if the local
/// `iroh` transport appears permanently wedged and the actor should exit.
async fn contact_discovered_peer(ctx: &mut ActorLoopCtx, addr: EndpointAddr) -> bool {
    let discovered_peer = peer_id_from_endpoint(addr.id);
    if discovered_peer == ctx.local_peer {
        return true;
    }
    ctx.lookup.set_endpoint_info(addr.clone());
    let already_alive = ctx
        .engine
        .members_ordered()
        .iter()
        .any(|m| m.peer_id == discovered_peer && m.status == MemberStatus::Alive);
    if already_alive {
        ctx.health.mark_healthy();
    }
    if let Some((prev_addr, prev_at)) = ctx.discovery_attempts.get(&addr.id)
        && *prev_addr == addr
        && (already_alive || prev_at.elapsed() < ctx.discovery_cooldown)
    {
        return true;
    }
    if !already_alive {
        if ctx.endpoint.is_closed() {
            error!("iroh endpoint is closed while peers are discovered; stopping mesh actor");
            return false;
        }
        let stalled_since = *ctx
            .health
            .stalled_since
            .get_or_insert_with(tokio::time::Instant::now);
        let elapsed = stalled_since.elapsed();
        if elapsed >= TRANSPORT_ABORT_AFTER {
            error!(
                elapsed_secs = elapsed.as_secs(),
                "iroh transport wedged: discovered peers unreachable after refresh; stopping mesh actor"
            );
            return false;
        }
        if elapsed >= TRANSPORT_REFRESH_AFTER && !ctx.health.network_refreshed {
            warn!(
                elapsed_secs = elapsed.as_secs(),
                "discovered peers unreachable over iroh; triggering network_change rebind"
            );
            ctx.health.network_refreshed = true;
            ctx.endpoint.network_change().await;
        }
    }
    ctx.discovery_attempts
        .insert(addr.id, (addr.clone(), tokio::time::Instant::now()));
    if let Err(err) = ctx.bridge.join_peers(vec![addr.id]).await {
        debug!(
            "auto-discovery gossip join skipped for {}: {err}",
            addr.id.fmt_short()
        );
    }
    let snap = ctx.engine.table().snapshot();
    spawn_sync_rpc(
        discovered_peer,
        snap,
        ctx.client.clone(),
        ctx.internal_tx.clone(),
        Arc::clone(&ctx.rpc_sem),
    );
    true
}

async fn handle_internal_msg(
    ctx: &mut ActorLoopCtx,
    msg: InternalMsg,
    next_wakeup: &mut Option<SimInstant>,
) -> bool {
    let now = sim_now(ctx.start_instant);
    let actions = match msg {
        InternalMsg::Gossip(GossipBridgeEvent::Received(bytes)) => {
            ctx.health.mark_healthy();
            let _span = debug_span!(
                "membermesh.actor.gossip_rx",
                local = %ctx.local_peer.fmt_short(),
                bytes = bytes.len()
            )
            .entered();
            ctx.metrics.record_gossip_received("received");
            let acts = ctx
                .engine
                .handle_input(now, EngineInput::GossipReceived(bytes));
            register_all_hints(&ctx.engine, &ctx.lookup);
            acts
        }
        InternalMsg::Gossip(GossipBridgeEvent::NeighborUp(peer)) => {
            ctx.metrics.record_gossip_received("neighbor_up");
            ctx.engine
                .handle_input(now, EngineInput::NeighborHint(peer))
        }
        InternalMsg::Gossip(GossipBridgeEvent::Lagged) => {
            ctx.metrics.record_gossip_received("lagged");
            ctx.engine.handle_input(now, EngineInput::GossipLagged)
        }
        InternalMsg::DiscoveredPeer(addr) => {
            // Discovery only starts I/O. Its reply drives the engine and refreshes metrics.
            return contact_discovered_peer(ctx, addr).await;
        }
        InternalMsg::ControlInbound {
            from,
            msg,
            reply_tx,
        } => {
            ctx.health.mark_healthy();
            let acts = receive_control(ctx, now, from, msg);
            if let Some(rtx) = reply_tx {
                let reply = ControlMessage::PushPullSync(Box::new(ctx.engine.table().snapshot()));
                answer(rtx, Some(reply));
            }
            acts
        }
        InternalMsg::ControlAsyncInput { from, msg } => {
            ctx.health.mark_healthy();
            receive_control(ctx, now, from, msg)
        }
    };
    perform(ctx, actions, next_wakeup).await;
    true
}

async fn handle_actor_cmd(
    ctx: &mut ActorLoopCtx,
    cmd: ActorCommand,
    next_wakeup: &mut Option<SimInstant>,
) -> bool {
    let now = sim_now(ctx.start_instant);
    match cmd {
        ActorCommand::Members(reply) => {
            answer(reply, ctx.engine.members_ordered());
        }
        ActorCommand::Leader(reply) => {
            answer(reply, ctx.engine.leader());
        }
        ActorCommand::LeaderWithQuorum { min_alive, reply } => {
            answer(reply, ctx.engine.leader_with_quorum(min_alive));
        }
        ActorCommand::PeerAge { peer_id, reply } => {
            answer(reply, ctx.engine.peer_age(peer_id, now));
        }
        ActorCommand::UpdateMetadata { metadata, reply } => {
            let span = debug_span!(
                "membermesh.actor.update_metadata",
                local = %ctx.local_peer.fmt_short(),
                bytes = metadata.as_bytes().len()
            );
            async {
                let actions = ctx
                    .engine
                    .handle_input(now, EngineInput::UpdateMetadata(metadata));
                perform(ctx, actions, next_wakeup).await;
                answer(reply, Ok(()));
            }
            .instrument(span)
            .await;
        }
        ActorCommand::JoinAdditional { peers, reply } => {
            let mut ids = Vec::with_capacity(peers.len());
            for addr in peers {
                ids.push(addr.id);
                ctx.lookup.add_endpoint_info(addr);
            }
            let res = ctx.bridge.join_peers(ids.clone()).await;
            if let Some(&first) = ids.first() {
                let snap = ctx.engine.table().snapshot();
                spawn_sync_rpc(
                    peer_id_from_endpoint(first),
                    snap,
                    ctx.client.clone(),
                    ctx.internal_tx.clone(),
                    Arc::clone(&ctx.rpc_sem),
                );
            }
            answer(reply, res);
        }
        ActorCommand::Leave(reply) => {
            let span = info_span!("membermesh.actor.leave", local = %ctx.local_peer.fmt_short());
            async {
                let actions = ctx.engine.handle_input(now, EngineInput::LocalLeave);
                perform(ctx, actions, next_wakeup).await;
                let snap = ctx.engine.table().snapshot();
                let peers: Vec<PeerId> = ctx
                    .engine
                    .table()
                    .members_ordered()
                    .into_iter()
                    .map(|m| m.peer_id)
                    .filter(|&id| id != ctx.local_peer)
                    .take(3)
                    .collect();
                for p in peers {
                    let c = ctx.client.clone();
                    let s = snap.clone();
                    tokio::spawn(async move {
                        // Keep the QUIC connection alive until the peer answers or the RPC times out.
                        if let Err(err) = c
                            .request(p, &ControlMessage::PushPullSync(Box::new(s)))
                            .await
                        {
                            debug!("farewell sync to a peer failed: {err}");
                        }
                    });
                }
                tokio::time::sleep(Duration::from_millis(120)).await;
                answer(reply, Ok(()));
            }
            .instrument(span)
            .await;
            return false;
        }
    }
    true
}

fn record_cluster_metrics(ctx: &ActorLoopCtx) {
    let active = ctx.engine.members_ordered();
    let is_leader = active
        .first()
        .is_some_and(|leader| leader.peer_id == ctx.local_peer);
    ctx.metrics.record_cluster_state(
        active.iter().map(|view| view.status),
        ctx.engine.table().cluster_epoch(),
        ctx.engine.lha_score(),
        is_leader,
    );
}

fn register_all_hints(engine: &Engine<IrohSigner, IrohVerifier>, lookup: &MemoryLookup) {
    for view in engine.table().all_members_ordered() {
        register_addr_hint(lookup, view.addr_hint.as_ref());
    }
}

async fn fetch_bootstrap_snapshot(
    client: &ControlClient,
    bootstrap: &[EndpointAddr],
    local_peer: PeerId,
) -> Option<SyncSnapshot> {
    let empty_snap = SyncSnapshot {
        sender: local_peer,
        lamport_clock: 0,
        claims: Vec::new(),
        indirect_alerts: Vec::new(),
    };
    for addr in bootstrap {
        let req = ControlMessage::PushPullSync(Box::new(empty_snap.clone()));
        if let Ok(ControlMessage::PushPullSync(remote_snap)) =
            client.request_addr(addr.clone(), &req).await
        {
            return Some(*remote_snap);
        }
    }
    None
}

#[expect(
    clippy::too_many_arguments,
    reason = "internal action dispatcher forwarding bridge, RPC client, events, and telemetry"
)]
async fn dispatch_actions(
    actions: Vec<EngineAction>,
    bridge: &GossipBridge,
    client: &ControlClient,
    events_tx: &tokio::sync::broadcast::Sender<MembershipEvent>,
    internal_tx: &mpsc::UnboundedSender<InternalMsg>,
    rpc_sem: &Arc<Semaphore>,
    metrics: &MeshMetrics,
    next_wakeup: &mut Option<SimInstant>,
) {
    for action in actions {
        match action {
            EngineAction::BroadcastGossip(bytes) => {
                let payload_len = bytes.len();
                match bridge.broadcast(bytes).await {
                    Ok(()) => metrics.record_gossip_broadcast(payload_len, true),
                    Err(err) => {
                        metrics.record_gossip_broadcast(payload_len, false);
                        debug!("gossip broadcast skipped: {err}");
                    }
                }
            }
            EngineAction::SendControl { to, msg } => {
                let Ok(permit) = Arc::clone(rpc_sem).try_acquire_owned() else {
                    continue;
                };
                let client = client.clone();
                let internal_tx = internal_tx.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    match &msg {
                        ControlMessage::Ping { .. } | ControlMessage::PingReq { .. } => {
                            if let Ok(reply) = client.request(to, &msg).await {
                                deliver_reply(&internal_tx, to, reply);
                            }
                        }
                        ControlMessage::Ack { .. }
                        | ControlMessage::Nack { .. }
                        | ControlMessage::PushPullSync(_) => {
                            if let Err(err) = client.send_one_way(to, &msg).await {
                                debug!("one-way control send failed: {err}");
                            }
                        }
                    }
                });
            }
            EngineAction::InitiateSync { to, local_snapshot } => {
                spawn_sync_rpc(
                    to,
                    local_snapshot,
                    client.clone(),
                    internal_tx.clone(),
                    Arc::clone(rpc_sem),
                );
            }
            EngineAction::EmitEvent(ev) => {
                metrics.record_event(&ev);
                if events_tx.send(ev).is_err() {
                    debug!("no subscriber for membership events");
                }
            }
            EngineAction::ScheduleWakeup(at) => {
                *next_wakeup = Some(at);
            }
        }
    }
}

fn spawn_sync_rpc(
    to: PeerId,
    local_snapshot: SyncSnapshot,
    client: ControlClient,
    internal_tx: mpsc::UnboundedSender<InternalMsg>,
    rpc_sem: Arc<Semaphore>,
) {
    let Ok(permit) = rpc_sem.try_acquire_owned() else {
        return;
    };
    tokio::spawn(async move {
        let _permit = permit;
        let msg = ControlMessage::PushPullSync(Box::new(local_snapshot));
        if let Ok(reply) = client.request(to, &msg).await {
            deliver_reply(&internal_tx, to, reply);
        }
    });
}

/// Sends a query result back to the caller, who may have stopped waiting for it.
fn answer<T>(reply: tokio::sync::oneshot::Sender<T>, value: T) {
    if reply.send(value).is_err() {
        debug!("caller stopped waiting for a reply");
    }
}

/// Feeds a peer's reply back into the actor, which may be shutting down.
fn deliver_reply(tx: &mpsc::UnboundedSender<InternalMsg>, from: PeerId, msg: ControlMessage) {
    if tx
        .send(InternalMsg::ControlAsyncInput { from, msg })
        .is_err()
    {
        debug!("actor stopped before a control reply arrived");
    }
}

fn sim_now(start: tokio::time::Instant) -> SimInstant {
    let ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
    SimInstant(ms)
}

fn current_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

fn random_session_id() -> SessionId {
    static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    let seq = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    SessionId(current_unix_ms() ^ seq.rotate_left(32))
}

struct AbortHandleGuard(tokio::task::JoinHandle<()>);

impl Drop for AbortHandleGuard {
    fn drop(&mut self) {
        self.0.abort();
    }
}

const _: fn(PeerId) -> Result<iroh::EndpointId, InvalidEndpointIdError> = endpoint_id_from_peer;

#[cfg(test)]
mod tests;
