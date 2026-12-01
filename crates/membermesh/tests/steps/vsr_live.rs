#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::needless_pass_by_value
)]

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, Instant},
};

use cucumber::{given, then, when};
use iroh_gossip::{Gossip, TopicId};
use membermesh::{
    AutopilotConfig, MemberMesh, SYNC_ALPN, VSR_ALPN, VsrRuntime, VsrRuntimeConfig,
    discover_vsr_leader, peer_id_from_endpoint, telemetry,
    vsr::{
        ClientId, EpochNumber, FileWalStorage, GroupId, LeaderOnlyStateMachine, OpNumber,
        ReplicaConfig, RequestId, ViewNumber, VsrConfig, VsrEngine, WalLoadMode,
    },
};
use membermesh_core::{MemberMetadata, ProtocolConfig, SimInstant};
use membermesh_testkit::cluster::{LocalIrohCluster, PartitionedHandler};
use opentelemetry::{metrics::MeterProvider as _, trace::TracerProvider as _};
use opentelemetry_sdk::{
    metrics::{InMemoryMetricExporter, SdkMeterProvider, data::ResourceMetrics},
    trace::{InMemorySpanExporter, SdkTracerProvider},
};
use tracing_subscriber::{Layer as _, layer::SubscriberExt as _};

use super::MeshWorld;

static LIVE_WAL_SEQ: AtomicU64 = AtomicU64::new(1);
const LIVE_TIMEOUT: Duration = Duration::from_secs(15);

pub struct LiveWalTempDir {
    path: PathBuf,
}

impl LiveWalTempDir {
    fn new(name: &str) -> Self {
        let seq = LIVE_WAL_SEQ.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("vsr-live-{name}-{}-{seq}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create live wal dir");
        Self { path }
    }
}

impl Drop for LiveWalTempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn autopilot_topic() -> TopicId {
    TopicId::from_bytes([0xD4; 32])
}

async fn teardown_world_vsr(world: &mut MeshWorld) {
    let runtimes = std::mem::take(&mut world.vsr_runtimes);
    for (_, rt) in runtimes {
        rt.shutdown().await;
    }
    let meshes = std::mem::take(&mut world.meshes);
    for (_, m) in meshes {
        m.shutdown().await;
    }
    if let Some(cluster) = world.cluster.take() {
        cluster.shutdown_all().await;
    }
    world.vsr_dirs.clear();
}

async fn spawn_vsr_only_cluster(
    names: &[String],
    group_id: GroupId,
    meter: Option<&opentelemetry::metrics::Meter>,
    observed_node: Option<&str>,
) -> (
    LocalIrohCluster,
    BTreeMap<String, VsrRuntime<LeaderOnlyStateMachine>>,
    Vec<LiveWalTempDir>,
    ReplicaConfig,
) {
    let mut cluster = LocalIrohCluster::new();
    let mut bound = Vec::with_capacity(names.len());
    for name in names {
        let (sk, ep) = cluster.bind_endpoint(name).await.expect("bind");
        bound.push((name.clone(), sk, ep));
    }

    let voters: Vec<_> = bound
        .iter()
        .map(|(_, _, ep)| peer_id_from_endpoint(ep.id()))
        .collect();
    let replica_cfg = ReplicaConfig::new(voters).expect("replica config");
    let matrix = cluster.matrix().clone();

    let mut runtimes = BTreeMap::new();
    let mut dirs = Vec::new();
    for (name, sk, ep) in bound {
        let dir = LiveWalTempDir::new(&name);
        let storage = FileWalStorage::open(&dir.path, WalLoadMode::Strict).expect("open wal");
        let peer_id = peer_id_from_endpoint(ep.id());
        let engine = VsrEngine::new(
            group_id,
            peer_id,
            replica_cfg.clone(),
            VsrConfig::wan(),
            LeaderOnlyStateMachine,
            SimInstant(0),
        )
        .expect("new vsr engine");
        let (mut prepared, proto) = VsrRuntime::prepare(
            ep.clone(),
            engine,
            Box::new(storage),
            VsrRuntimeConfig::new(group_id),
        )
        .expect("prepare vsr runtime");
        if observed_node == Some(name.as_str())
            && let Some(m) = meter
        {
            prepared = prepared.with_meter(m.clone());
        }

        let router = iroh::protocol::Router::builder(ep.clone())
            .accept(
                VSR_ALPN,
                PartitionedHandler::new(ep.id(), matrix.clone(), proto),
            )
            .spawn();
        cluster.insert_node(&name, sk, ep, Some(router));
        let runtime = prepared.start();
        runtimes.insert(name, runtime);
        dirs.push(dir);
    }

    (cluster, runtimes, dirs, replica_cfg)
}

#[given(regex = r#"^a live (\d+)-node iroh VSR cluster "([^"]+)" with FileWalStorage$"#)]
async fn given_live_vsr_cluster(world: &mut MeshWorld, count: usize, csv: String) {
    let names: Vec<String> = csv.split(',').map(|s| s.trim().to_owned()).collect();
    assert_eq!(names.len(), count);
    let group_id = GroupId::from_label(b"bdd-live-iroh-vsr");
    let (cluster, runtimes, dirs, cfg) = spawn_vsr_only_cluster(&names, group_id, None, None).await;

    world.cluster = Some(cluster);
    world.vsr_runtimes = runtimes;
    world.vsr_dirs = dirs;
    world.vsr_group_id = Some(group_id);
    world.vsr_initial_config = Some(cfg);
    world.node_order = names;
    world.vsr_tokens.clear();
}

#[when(
    regex = r#"^client (\d+) proposes "([^"]+)" directly on primary "([^"]+)" and "([^"]+)" forwarded via backup "([^"]+)"$"#
)]
async fn propose_direct_and_forwarded(
    world: &mut MeshWorld,
    client_id: u64,
    first_cmd: String,
    primary_name: String,
    second_cmd: String,
    backup_name: String,
) {
    let r0 = world.vsr_runtimes.get(&primary_name).expect("primary");
    let first = r0
        .propose(ClientId(client_id), RequestId(1), first_cmd.into_bytes())
        .await
        .expect("primary propose");
    assert_eq!(first.op, OpNumber(1));
    world.vsr_tokens.push(first.token);

    let r1 = world.vsr_runtimes.get(&backup_name).expect("backup");
    let second = r1
        .propose_or_forward(ClientId(client_id), RequestId(2), second_cmd.into_bytes())
        .await
        .expect("forwarded propose");
    assert_eq!(second.op, OpNumber(2));
    world.vsr_tokens.push(second.token);
}

#[when(regex = r#"^linearizable and leased reads are executed on live primary "([^"]+)"$"#)]
async fn execute_live_reads(world: &mut MeshWorld, primary_name: String) {
    let r0 = world.vsr_runtimes.get(&primary_name).expect("primary");
    let lin_tok = r0.linearizable_read().await.expect("linearizable_read");
    assert!(lin_tok.commit_op >= OpNumber(2));
    world.vsr_tokens.push(lin_tok);

    // Retry briefly for lease grant if heartbeat just settled.
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        match r0.leased_read().await {
            Ok(lease_tok) => {
                assert!(lease_tok.commit_op >= OpNumber(2));
                world.vsr_tokens.push(lease_tok);
                return;
            }
            Err(_) if Instant::now() < deadline => {
                tokio::time::sleep(Duration::from_millis(40)).await;
            }
            Err(err) => panic!("leased_read failed after retries: {err}"),
        }
    }
}

#[then(
    regex = r"^all (\d+) live VSR nodes converge at commit_op (\d+) with identical state and monotonic tokens$"
)]
async fn assert_live_convergence_and_tokens(
    world: &mut MeshWorld,
    count: usize,
    expected_commit: u64,
) {
    assert_eq!(world.node_order.len(), count);
    let target = OpNumber(expected_commit);
    let deadline = Instant::now() + LIVE_TIMEOUT;

    loop {
        let mut all_ready = true;
        for name in &world.node_order {
            let st = world.vsr_runtimes[name].status().await.expect("status");
            if st.commit_op < target || st.applied_op < target {
                all_ready = false;
            }
        }
        if all_ready {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for VSR convergence"
        );
        tokio::time::sleep(Duration::from_millis(40)).await;
    }

    assert!(world.vsr_tokens.len() >= 4);
    assert!(world.vsr_tokens[0] < world.vsr_tokens[1]);
    assert!(world.vsr_tokens[2] >= world.vsr_tokens[1]);
    assert!(world.vsr_tokens[3] >= world.vsr_tokens[1]);

    let mut ref_snap = None;
    for name in &world.node_order {
        let snap = world.vsr_runtimes[name]
            .state_machine_snapshot()
            .await
            .expect("snapshot");
        if let Some(ref expected) = ref_snap {
            assert_eq!(&snap, expected, "snapshot mismatch on {name}");
        } else {
            ref_snap = Some(snap);
        }
    }

    teardown_world_vsr(world).await;
}

#[when(regex = r#"^client (\d+) proposes "([^"]+)" directly on primary "([^"]+)"$"#)]
async fn propose_single_on_primary(
    world: &mut MeshWorld,
    client_id: u64,
    cmd: String,
    primary_name: String,
) {
    let r0 = world.vsr_runtimes.get(&primary_name).expect("primary");
    let res = r0
        .propose(ClientId(client_id), RequestId(1), cmd.into_bytes())
        .await
        .expect("propose before crash");
    world.vsr_tokens.push(res.token);

    // Ensure at least one backup persists op 1 before crashing primary.
    let deadline = Instant::now() + LIVE_TIMEOUT;
    loop {
        let mut persisted_backups = 0usize;
        for name in &world.node_order {
            if name == &primary_name {
                continue;
            }
            if world.vsr_runtimes[name]
                .status()
                .await
                .is_ok_and(|s| s.commit_op >= res.op)
            {
                persisted_backups += 1;
            }
        }
        if persisted_backups >= 1 {
            break;
        }
        assert!(Instant::now() < deadline, "backup failed to persist op 1");
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
}

#[when(regex = r#"^live VSR node "([^"]+)" abruptly crashes$"#)]
async fn crash_live_vsr_node(world: &mut MeshWorld, target: String) {
    if let Some(rt) = world.vsr_runtimes.remove(&target) {
        rt.shutdown().await;
    }
    if let Some(ref mut cluster) = world.cluster {
        cluster.remove_and_close(&target).await;
    }
    world.crashed.push(target);
}

#[then(
    regex = r#"^live VSR survivors elect "([^"]+)" in view (\d+) and commit "([^"]+)" preserving committed prefix$"#
)]
async fn assert_survivor_failover_and_commit(
    world: &mut MeshWorld,
    expected_primary: String,
    expected_view: u64,
    new_cmd: String,
) {
    let survivors: Vec<String> = world
        .node_order
        .iter()
        .filter(|n| !world.crashed.contains(n))
        .cloned()
        .collect();
    let deadline = Instant::now() + LIVE_TIMEOUT;

    loop {
        let st = world.vsr_runtimes[&expected_primary]
            .status()
            .await
            .expect("status");
        if st.is_primary && st.view == ViewNumber(expected_view) && st.commit_op >= OpNumber(1) {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for {expected_primary} to lead view {expected_view}, got {st:?}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    let post = world.vsr_runtimes[&expected_primary]
        .propose(ClientId(1), RequestId(2), new_cmd.into_bytes())
        .await
        .expect("commit after failover");
    assert_eq!(post.op, OpNumber(2));
    assert_eq!(post.token.view, ViewNumber(expected_view));
    assert!(post.token > world.vsr_tokens[0]);

    let commit_deadline = Instant::now() + LIVE_TIMEOUT;
    loop {
        let mut ok = true;
        for name in &survivors {
            if world.vsr_runtimes[name]
                .status()
                .await
                .is_ok_and(|s| s.commit_op < OpNumber(2))
            {
                ok = false;
            }
        }
        if ok {
            break;
        }
        assert!(
            Instant::now() < commit_deadline,
            "survivor commit sync timeout"
        );
        tokio::time::sleep(Duration::from_millis(40)).await;
    }

    teardown_world_vsr(world).await;
}

#[given(regex = r#"^a live (\d+)-node SWIM\+VSR cluster "([^"]+)" with Autopilot enabled$"#)]
async fn given_swim_vsr_autopilot_cluster(world: &mut MeshWorld, count: usize, csv: String) {
    let names: Vec<String> = csv.split(',').map(|s| s.trim().to_owned()).collect();
    assert_eq!(names.len(), count);
    let group_id = GroupId::from_label(b"bdd-swim-vsr-autopilot");

    let mut cluster = LocalIrohCluster::new();
    let mut bound = Vec::with_capacity(names.len());
    for name in &names {
        let (sk, ep) = cluster.bind_endpoint(name).await.expect("bind");
        bound.push((name.clone(), sk, ep));
    }

    let voters: Vec<_> = bound
        .iter()
        .map(|(_, _, ep)| peer_id_from_endpoint(ep.id()))
        .collect();
    let cfg = ReplicaConfig::new(voters).expect("initial 3 voters");
    let matrix = cluster.matrix().clone();
    let autopilot = AutopilotConfig {
        target_voters: 5,
        min_quorum: 2,
        min_peer_stability: Duration::from_millis(150),
        dead_peer_grace: Duration::from_secs(30),
        reconcile_interval: Duration::from_millis(120),
    };

    let mut prepared_meshes = Vec::new();
    let mut runtimes = BTreeMap::new();
    let mut dirs = Vec::new();

    for (name, sk, ep) in bound {
        let gossip = Gossip::builder().spawn(ep.clone());
        let (prep_mesh, ctrl_proto) = MemberMesh::prepare_attach(
            ep.clone(),
            gossip.clone(),
            autopilot_topic(),
            ProtocolConfig::lan(),
            MemberMetadata::default(),
        );
        let dir = LiveWalTempDir::new(&name);
        let storage = FileWalStorage::open(&dir.path, WalLoadMode::Strict).expect("open wal");
        let engine = VsrEngine::new(
            group_id,
            peer_id_from_endpoint(ep.id()),
            cfg.clone(),
            VsrConfig::wan(),
            LeaderOnlyStateMachine,
            SimInstant(0),
        )
        .expect("engine");
        let (prep_vsr, vsr_proto) = VsrRuntime::prepare(
            ep.clone(),
            engine,
            Box::new(storage),
            VsrRuntimeConfig::new(group_id).with_autopilot(autopilot.clone()),
        )
        .expect("prepare vsr");

        let router = iroh::protocol::Router::builder(ep.clone())
            .accept(
                iroh_gossip::ALPN,
                PartitionedHandler::new(ep.id(), matrix.clone(), gossip),
            )
            .accept(
                SYNC_ALPN,
                PartitionedHandler::new(ep.id(), matrix.clone(), ctrl_proto),
            )
            .accept(
                VSR_ALPN,
                PartitionedHandler::new(ep.id(), matrix.clone(), vsr_proto),
            )
            .spawn();
        let addr = ep.addr();
        cluster.insert_node(&name, sk, ep, Some(router));
        prepared_meshes.push((name, addr, prep_mesh, prep_vsr));
        dirs.push(dir);
    }

    let mut bootstrap = Vec::new();
    for (name, addr, prep_mesh, prep_vsr) in prepared_meshes {
        let mesh = prep_mesh
            .start(bootstrap.clone())
            .await
            .expect("start mesh");
        if bootstrap.is_empty() {
            bootstrap.push(addr);
        }
        let runtime = prep_vsr.with_mesh(mesh.clone()).start();
        world.meshes.insert(name.clone(), mesh);
        runtimes.insert(name, runtime);
    }

    let deadline = Instant::now() + LIVE_TIMEOUT;
    loop {
        let mut converged = true;
        for name in &names {
            if world.meshes[name].members().await.map_or(0, |m| m.len()) < count {
                converged = false;
            }
        }
        if converged {
            break;
        }
        assert!(Instant::now() < deadline, "SWIM convergence timeout");
        tokio::time::sleep(Duration::from_millis(60)).await;
    }

    world.cluster = Some(cluster);
    world.vsr_runtimes = runtimes;
    world.vsr_dirs = dirs;
    world.vsr_group_id = Some(group_id);
    world.vsr_initial_config = Some(cfg);
    world.node_order = names;
}

#[when(regex = r#"^a 4th live peer "([^"]+)" joins the SWIM mesh as a spare VSR node$"#)]
async fn join_fourth_spare_peer(world: &mut MeshWorld, new_name: String) {
    let cluster = world.cluster.as_mut().expect("cluster");
    let group_id = world.vsr_group_id.expect("group_id");
    let known_cfg = world.vsr_initial_config.clone().expect("initial config");
    let bootstrap_addr = world.meshes["r0"].addr();

    let (sk, ep) = cluster.bind_endpoint(&new_name).await.expect("bind new");
    let gossip = Gossip::builder().spawn(ep.clone());
    let (prep_mesh, ctrl_proto) = MemberMesh::prepare_attach(
        ep.clone(),
        gossip.clone(),
        autopilot_topic(),
        ProtocolConfig::lan(),
        MemberMetadata::default(),
    );
    let dir = LiveWalTempDir::new(&new_name);
    let storage = FileWalStorage::open(&dir.path, WalLoadMode::Strict).expect("open wal");
    let engine = VsrEngine::new_joining(
        group_id,
        peer_id_from_endpoint(ep.id()),
        known_cfg,
        VsrConfig::wan(),
        LeaderOnlyStateMachine,
        SimInstant(0),
    )
    .expect("new_joining");
    let (prep_vsr, vsr_proto) = VsrRuntime::prepare(
        ep.clone(),
        engine,
        Box::new(storage),
        VsrRuntimeConfig::new(group_id),
    )
    .expect("prepare joining vsr");

    let matrix = cluster.matrix().clone();
    let router = iroh::protocol::Router::builder(ep.clone())
        .accept(
            iroh_gossip::ALPN,
            PartitionedHandler::new(ep.id(), matrix.clone(), gossip),
        )
        .accept(
            SYNC_ALPN,
            PartitionedHandler::new(ep.id(), matrix.clone(), ctrl_proto),
        )
        .accept(
            VSR_ALPN,
            PartitionedHandler::new(ep.id(), matrix, vsr_proto),
        )
        .spawn();
    cluster.insert_node(&new_name, sk, ep, Some(router));

    let mesh = prep_mesh
        .start(vec![bootstrap_addr])
        .await
        .expect("start spare mesh");
    let runtime = prep_vsr.with_mesh(mesh.clone()).start();
    world.meshes.insert(new_name.clone(), mesh);
    world.vsr_runtimes.insert(new_name.clone(), runtime);
    world.vsr_dirs.push(dir);
    world.node_order.push(new_name);
}

#[then(
    regex = r#"^Autopilot promotes "([^"]+)" into epoch (\d+) with (\d+) voters and "([^"]+)" discovers the signed leader announcement$"#
)]
async fn assert_autopilot_promoted_and_leader_discovered(
    world: &mut MeshWorld,
    promoted_name: String,
    expected_epoch: u64,
    expected_voters: usize,
    observer_name: String,
) {
    let group_id = world.vsr_group_id.expect("group_id");
    let promoted_peer =
        peer_id_from_endpoint(world.cluster.as_ref().unwrap().id(&promoted_name).unwrap());
    let expected_primary = peer_id_from_endpoint(world.cluster.as_ref().unwrap().id("r0").unwrap());
    let deadline = Instant::now() + LIVE_TIMEOUT;

    loop {
        let mut ok = true;
        for name in &world.node_order {
            let st = world.vsr_runtimes[name].status().await.expect("status");
            if st.epoch != EpochNumber(expected_epoch)
                || st.config.len() != expected_voters
                || !st.config.contains(promoted_peer)
            {
                ok = false;
            }
        }
        let ann_ok = discover_vsr_leader(&world.meshes[&observer_name], group_id)
            .await
            .ok()
            .flatten()
            .is_some_and(|a| a.payload.primary == expected_primary);

        if ok && ann_ok {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for Autopilot promotion & leader announcement"
        );
        tokio::time::sleep(Duration::from_millis(80)).await;
    }

    teardown_world_vsr(world).await;
}

fn collect_metric_names(batches: &[ResourceMetrics]) -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    for resource in batches {
        for scope in resource.scope_metrics() {
            for metric in scope.metrics() {
                names.insert(metric.name().to_owned());
            }
        }
    }
    names
}

#[given(
    regex = r#"^an isolated (\d+)-node live iroh VSR cluster "([^"]+)" wired with an OpenTelemetry meter and tracer$"#
)]
fn given_isolated_otel_vsr_cluster(world: &mut MeshWorld, count: usize, csv: String) {
    let names: Vec<String> = csv.split(',').map(|s| s.trim().to_owned()).collect();
    assert_eq!(names.len(), count);
    world.node_order = names;
}

#[when("the live OpenTelemetry VSR cluster commits 3 writes and compacts a snapshot")]
async fn run_isolated_otel_vsr_cluster(world: &mut MeshWorld) {
    let names = world.node_order.clone();
    let (metric_names, span_names) = tokio::task::spawn_blocking(move || {
        let _multi_dispatch_anchor =
            tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default());
        let span_exporter = InMemorySpanExporter::default();
        let tracer_provider = SdkTracerProvider::builder()
            .with_simple_exporter(span_exporter.clone())
            .build();
        let tracer = tracer_provider.tracer(telemetry::METER_NAME);
        let membermesh_filter =
            tracing_subscriber::filter::filter_fn(|meta| meta.target().starts_with("membermesh"));
        let otel_layer = tracing_opentelemetry::layer()
            .with_tracer(tracer)
            .with_filter(membermesh_filter);
        let subscriber = tracing_subscriber::Registry::default().with(otel_layer);
        let otel_dispatch = tracing::Dispatch::new(subscriber);
        let _guard = tracing::dispatcher::set_default(&otel_dispatch);
        tracing::callsite::rebuild_interest_cache();

        let metric_exporter = InMemoryMetricExporter::default();
        let meter_provider = SdkMeterProvider::builder()
            .with_periodic_exporter(metric_exporter.clone())
            .build();
        let meter = meter_provider.meter(telemetry::METER_NAME);

        {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("current_thread runtime");

            rt.block_on(async {
                let group_id = GroupId::from_label(b"bdd-vsr-otel");
                let (cluster, runtimes, dirs, _) =
                    spawn_vsr_only_cluster(&names, group_id, Some(&meter), Some("r0")).await;

                for seq in 1..=3_u64 {
                    let res = match runtimes["r0"]
                        .propose(
                            ClientId(1),
                            RequestId(seq),
                            format!("otel-{seq}").into_bytes(),
                        )
                        .await
                    {
                        Ok(r) => r,
                        Err(err) => {
                            let s0 = runtimes["r0"].status().await;
                            let s1 = runtimes["r1"].status().await;
                            let s2 = runtimes["r2"].status().await;
                            panic!("otel propose failed ({err}): s0={s0:?} s1={s1:?} s2={s2:?}");
                        }
                    };
                    assert_eq!(res.op, OpNumber(seq));
                }

                let compacted = runtimes["r0"].compact_now().await.expect("compact_now");
                assert_eq!(compacted, Some(OpNumber(3)));
                tokio::time::sleep(Duration::from_millis(80)).await;

                for (_, r) in runtimes {
                    r.shutdown().await;
                }
                cluster.shutdown_all().await;
                drop(dirs);
            });
        }

        meter_provider.force_flush().expect("flush metrics");
        tracer_provider.force_flush().expect("flush spans");
        let metrics = collect_metric_names(
            &metric_exporter
                .get_finished_metrics()
                .expect("finished metrics"),
        );
        let spans = span_exporter
            .get_finished_spans()
            .expect("finished spans")
            .into_iter()
            .map(|s| s.name.into_owned())
            .collect::<BTreeSet<_>>();
        drop(meter_provider);
        drop(tracer_provider);
        (metrics, spans)
    })
    .await
    .expect("otel vsr blocking task");

    world.captured_vsr_metric_names = metric_names;
    world.captured_span_names = span_names;
}

#[then("the OpenTelemetry reader captures VSR metrics and tracing spans")]
fn assert_otel_vsr_metrics_and_spans(world: &mut MeshWorld) {
    for expected_metric in [
        telemetry::METRIC_VSR_EPOCH,
        telemetry::METRIC_VSR_VIEW,
        telemetry::METRIC_VSR_COMMIT_OP,
        telemetry::METRIC_VSR_SNAPSHOT_OP,
        telemetry::METRIC_VSR_IS_PRIMARY,
        telemetry::METRIC_VSR_VOTERS,
        telemetry::METRIC_VSR_COMMITS_TOTAL,
        telemetry::METRIC_VSR_COMPACTIONS_TOTAL,
        telemetry::METRIC_VSR_RPC_SENT_TOTAL,
        telemetry::METRIC_VSR_RPC_RECEIVED_TOTAL,
        telemetry::METRIC_VSR_COMMIT_DURATION_SECS,
        telemetry::METRIC_VSR_PERSIST_DURATION_SECS,
    ] {
        assert!(
            world.captured_vsr_metric_names.contains(expected_metric),
            "expected metric `{expected_metric}` in {:?}",
            world.captured_vsr_metric_names
        );
    }

    for expected_span in [
        "membermesh.vsr.propose",
        "membermesh.vsr.commit",
        "membermesh.vsr.persist",
        "membermesh.vsr.rpc.send",
        "membermesh.vsr.rpc.accept",
    ] {
        assert!(
            world.captured_span_names.contains(expected_span),
            "expected span `{expected_span}` in {:?}",
            world.captured_span_names
        );
    }
}
