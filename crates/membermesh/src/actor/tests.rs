use super::*;
use crate::core::MembershipTable;
use membermesh_testkit::cluster::LocalIrohCluster;
use opentelemetry::metrics::MeterProvider as _;
use opentelemetry_sdk::metrics::{
    InMemoryMetricExporter, SdkMeterProvider,
    data::{AggregatedMetrics, MetricData, ResourceMetrics, ScopeMetrics},
};

fn identity(endpoint: &Endpoint) -> LocalNodeInit {
    LocalNodeInit {
        session_id: SessionId(1),
        joined_at_unix_ms: 0,
        metadata: MemberMetadata::default(),
        addr_hint: encode_addr_hint(&endpoint.addr()),
        admission_token: None,
    }
}

async fn actor(endpoint: &Endpoint) -> ActorLoopCtx {
    let config = ProtocolConfig::lan();
    let (engine, init_actions) = Engine::found(
        IrohSigner::new(endpoint.secret_key().clone()),
        IrohVerifier,
        identity(endpoint),
        config,
        SimInstant(0),
    )
    .unwrap();
    let gossip = Gossip::builder().spawn(endpoint.clone());
    let (gossip_tx, _rx) = mpsc::unbounded_channel();
    let (bridge, _) =
        GossipBridge::subscribe(&gossip, TopicId::from_bytes([5; 32]), vec![], gossip_tx)
            .await
            .unwrap();
    let (internal_tx, internal_rx) = mpsc::unbounded_channel();
    ActorLoopCtx {
        endpoint: endpoint.clone(),
        local_peer: peer_id_from_endpoint(endpoint.id()),
        start_instant: tokio::time::Instant::now(),
        engine,
        init_actions,
        bridge,
        client: ControlClient::new(endpoint.clone(), Duration::from_secs(2)),
        events_tx: tokio::sync::broadcast::channel(16).0,
        lookup: MemoryLookup::new(),
        internal_tx,
        internal_rx,
        cmd_rx: mpsc::channel(1).1,
        rpc_sem: Arc::new(Semaphore::new(MAX_INFLIGHT_RPCS)),
        metrics: MeshMetrics::lazy(),
        discovery_attempts: HashMap::new(),
        discovery_cooldown: Duration::from_secs(30),
        health: TransportHealth::default(),
    }
}

async fn sync_peer(ctx: &mut ActorLoopCtx, peer: &Endpoint) {
    let table = MembershipTable::found(
        &IrohSigner::new(peer.secret_key().clone()),
        identity(peer),
        SimInstant(0),
    )
    .unwrap();
    let (reply_tx, mut reply) = oneshot::channel();
    let msg = InternalMsg::ControlInbound {
        from: peer_id_from_endpoint(peer.id()),
        msg: ControlMessage::PushPullSync(Box::new(table.snapshot())),
        reply_tx: Some(reply_tx),
    };
    tokio::time::timeout(
        Duration::from_secs(3),
        handle_internal_msg(ctx, msg, &mut None),
    )
    .await
    .expect("sync stalled");
    assert!(
        matches!(reply.try_recv(), Ok(Some(ControlMessage::PushPullSync(snapshot))) if snapshot.claims.len() == 2)
    );
}

#[tokio::test]
async fn inbound_sync_registers_the_signed_hint_and_dispatches_the_join() {
    let cluster = LocalIrohCluster::new();
    let (_, local) = cluster.bind_endpoint("local").await.unwrap();
    let (_, peer) = cluster.bind_endpoint("peer").await.unwrap();
    let mut ctx = actor(&local).await;
    let mut events = ctx.events_tx.subscribe();
    sync_peer(&mut ctx, &peer).await;
    assert!(ctx.lookup.get_endpoint_info(peer.id()).is_some());
    let expected = peer_id_from_endpoint(peer.id());
    let mut received = std::iter::from_fn(|| events.try_recv().ok());
    assert!(
        received.any(
            |event| matches!(event, MembershipEvent::Joined(view) if view.peer_id == expected)
        )
    );
}

#[tokio::test]
async fn discovery_skips_self_and_deduplicates_repeated_beacons() {
    let cluster = LocalIrohCluster::new();
    let (_, local) = cluster.bind_endpoint("local").await.unwrap();
    let (_, peer) = cluster.bind_endpoint("peer").await.unwrap();
    let mut ctx = actor(&local).await;
    for addr in [local.addr(), peer.addr(), peer.addr()] {
        let previous = ctx.discovery_attempts.get(&peer.id()).cloned();
        tokio::time::timeout(
            Duration::from_secs(3),
            handle_internal_msg(&mut ctx, InternalMsg::DiscoveredPeer(addr), &mut None),
        )
        .await
        .expect("discovery stalled");
        assert!(!ctx.discovery_attempts.contains_key(&local.id()));
        if let Some(attempt) = previous {
            assert_eq!(ctx.discovery_attempts.get(&peer.id()), Some(&attempt));
        }
    }
    assert!(ctx.discovery_attempts.contains_key(&peer.id()));
    assert!(ctx.lookup.get_endpoint_info(peer.id()).is_some());
}

#[tokio::test]
async fn leader_gauge_reports_one_for_the_founder() {
    let cluster = LocalIrohCluster::new();
    let (_, local) = cluster.bind_endpoint("local").await.unwrap();
    let ctx = actor(&local).await;
    let exporter = InMemoryMetricExporter::default();
    let provider = SdkMeterProvider::builder()
        .with_periodic_exporter(exporter.clone())
        .build();
    ctx.metrics.init_with_optional_meter(
        Some(&provider.meter("actor-test")),
        TopicId::from_bytes([5; 32]),
    );
    record_cluster_metrics(&ctx);
    provider.force_flush().unwrap();
    let metrics = exporter.get_finished_metrics().unwrap();
    let gauge = metrics
        .iter()
        .flat_map(ResourceMetrics::scope_metrics)
        .flat_map(ScopeMetrics::metrics)
        .find(|m| m.name() == crate::telemetry::METRIC_IS_LEADER)
        .expect("leader metric");
    assert!(
        matches!(gauge.data(), AggregatedMetrics::U64(MetricData::Gauge(values)) if values.data_points().any(|point|point.value() == 1))
    );
}

#[derive(Debug)]
struct FarewellReceiver(mpsc::UnboundedSender<PeerId>);

impl ControlHandler for FarewellReceiver {
    fn handle(&self, from: PeerId, msg: ControlMessage) -> ControlFuture {
        if let ControlMessage::PushPullSync(snapshot) = msg
            && snapshot.claims.iter().any(|signed| {
                signed.claim.subject == from && signed.claim.status == MemberStatus::Left
            })
        {
            self.0.send(from).unwrap();
            return Box::pin(async move { Some(ControlMessage::PushPullSync(snapshot)) });
        }
        Box::pin(async { None })
    }
}

#[tokio::test]
async fn leave_sends_the_departing_claim_to_an_active_peer() {
    let cluster = LocalIrohCluster::new();
    let (_, local) = cluster.bind_endpoint("local").await.unwrap();
    let (_, peer) = cluster.bind_endpoint("peer").await.unwrap();
    let (tx, mut farewell) = mpsc::unbounded_channel();
    let protocol = ControlProtocol::new(Arc::new(FarewellReceiver(tx)));
    let router = iroh::protocol::Router::builder(peer.clone())
        .accept(crate::SYNC_ALPN, protocol)
        .spawn();
    let mut ctx = actor(&local).await;
    sync_peer(&mut ctx, &peer).await;
    let (tx, rx) = oneshot::channel();
    tokio::time::timeout(Duration::from_secs(5), async {
        assert!(!handle_actor_cmd(&mut ctx, ActorCommand::Leave(tx), &mut None).await);
        rx.await.unwrap().unwrap();
        assert_eq!(farewell.recv().await, Some(ctx.local_peer));
    })
    .await
    .expect("missing farewell sync");
    router.shutdown().await.unwrap();
}
