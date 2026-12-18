use std::{
    collections::BTreeMap,
    fs,
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, Instant},
};

use cucumber::{given, then, when};
use membermesh::core::SimInstant;
use membermesh::peer_id_from_endpoint;
use membermesh_testkit::cluster::{LocalIrohCluster, PartitionedHandler};
use membermesh_vsr::{
    CasCondition, ClientId, DEFAULT_MAX_VSR_FRAME_BYTES, FileWalStorage, GroupId, KvMutation,
    KvResponse, OpNumber, RedbKvStateMachine, ReplicaConfig, StateMachine as _, VSR_ALPN,
    VsrEngine, VsrKvStore, VsrRuntime, VsrRuntimeConfig, WalLoadMode,
};

use super::VsrWorld;

static REDB_BDD_SEQ: AtomicU64 = AtomicU64::new(1);
const LIVE_KV_TIMEOUT: Duration = Duration::from_secs(25);

pub(crate) struct KvNodeTempDir {
    path: PathBuf,
}

impl KvNodeTempDir {
    fn new(name: &str) -> Self {
        let seq = REDB_BDD_SEQ.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("vsr-redb-bdd-{name}-{}-{seq}", std::process::id()));
        // Absent before the first run, so failing to remove it is fine.
        drop(fs::remove_dir_all(&path));
        fs::create_dir_all(&path).expect("create redb bdd dir");
        Self { path }
    }
}

impl Drop for KvNodeTempDir {
    fn drop(&mut self) {
        // Absent before the first run, so failing to remove it is fine.
        drop(fs::remove_dir_all(&self.path));
    }
}

async fn spawn_live_redb_cluster(
    names: &[String],
    group_id: GroupId,
) -> (
    LocalIrohCluster,
    BTreeMap<String, VsrRuntime<RedbKvStateMachine>>,
    BTreeMap<String, VsrKvStore>,
    BTreeMap<String, KvNodeTempDir>,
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
    let mut stores = BTreeMap::new();
    let mut dirs = BTreeMap::new();

    for (idx, (name, sk, ep)) in bound.into_iter().enumerate() {
        let dir = KvNodeTempDir::new(&name);
        let wal_dir = dir.path.join("wal");
        let db_path = dir.path.join("state.redb");

        let storage = FileWalStorage::open(&wal_dir, WalLoadMode::Strict).expect("open wal");
        let sm = RedbKvStateMachine::open(&db_path).expect("open disk redb");
        let reader = sm.reader();
        let engine = VsrEngine::new(
            group_id,
            peer_id_from_endpoint(ep.id()),
            replica_cfg.clone(),
            super::stable_primary_config(),
            sm,
            SimInstant(0),
        )
        .expect("engine");
        let (prepared, proto) = VsrRuntime::prepare(
            ep.clone(),
            engine,
            Box::new(storage),
            VsrRuntimeConfig::new(group_id).with_rpc_timeout(Duration::from_secs(10)),
        )
        .expect("prepare");
        let router = iroh::protocol::Router::builder(ep.clone())
            .accept(
                VSR_ALPN,
                PartitionedHandler::new(ep.id(), matrix.clone(), proto),
            )
            .spawn();
        cluster.insert_node(&name, sk, ep, Some(router));
        let runtime = prepared.start();
        let client_id = ClientId(u64::try_from(idx.saturating_add(1)).unwrap());
        let store = VsrKvStore::new(runtime.clone(), reader, client_id);
        runtimes.insert(name.clone(), runtime);
        stores.insert(name.clone(), store);
        dirs.insert(name, dir);
    }

    (cluster, runtimes, stores, dirs)
}

async fn shutdown_kv_cluster(world: &mut VsrWorld) {
    world.kv_stores.clear();
    let runtimes = std::mem::take(&mut world.kv_runtimes);
    for (_, rt) in runtimes {
        rt.shutdown().await;
    }
    if let Some(cluster) = world.live_cluster.take() {
        cluster.shutdown_all().await;
    }
}

#[given(regex = r#"^a live (\d+)-node iroh RedbKv cluster "([^"]+)" with FileWalStorage$"#)]
async fn given_live_redb_cluster(world: &mut VsrWorld, count: usize, csv: String) {
    let names: Vec<String> = csv.split(',').map(|s| s.trim().to_owned()).collect();
    assert_eq!(names.len(), count);
    let group_id = GroupId::from_label(b"bdd-live-redb-kv");
    let (cluster, runtimes, stores, dirs) = spawn_live_redb_cluster(&names, group_id).await;

    world.live_cluster = Some(cluster);
    world.kv_runtimes = runtimes;
    world.kv_stores = stores;
    world.kv_dirs = dirs;
    world.live_order = names;
}

/// Linearizable and leased reads, historical MVCC and both scans.
async fn assert_kv_reads(r0: &VsrKvStore) {
    // 4. Linearizable & leased reads + historical MVCC + prefix/range scans.
    let (_, alice_cur) = r0
        .get_linearizable(b"user/alice")
        .await
        .expect("linearizable get");
    assert_eq!(alice_cur.expect("alice").value, b"v3");

    let (_, alice_rev1) = r0
        .get_at_linearizable(b"user/alice", 1)
        .await
        .expect("get_at rev 1");
    assert_eq!(alice_rev1.expect("alice rev 1").value, b"v1");

    // Retry briefly for lease establishment after initial heartbeats.
    let lease_deadline = Instant::now()
        .checked_add(Duration::from_secs(3))
        .expect("deadline");
    loop {
        match r0.get_leased(b"user/bob").await {
            Ok((_, Some(entry))) => {
                assert_eq!(entry.value, b"b1");
                break;
            }
            Ok((_, None)) => panic!("expected user/bob entry"),
            Err(_) if Instant::now() < lease_deadline => {
                tokio::time::sleep(Duration::from_millis(40)).await;
            }
            Err(err) => panic!("get_leased failed: {err}"),
        }
    }

    let (_, users) = r0
        .scan_prefix_linearizable(b"user/")
        .await
        .expect("scan_prefix");
    let user_keys: Vec<_> = users.into_iter().map(|e| e.key).collect();
    assert_eq!(
        user_keys,
        vec![
            b"user/alice".to_vec(),
            b"user/bob".to_vec(),
            b"user/carol".to_vec(),
        ]
    );

    let (_, range_entries) = r0
        .scan_range_linearizable(b"user/bob", b"user/dave")
        .await
        .expect("scan_range");
    let range_keys: Vec<_> = range_entries.into_iter().map(|e| e.key).collect();
    assert_eq!(
        range_keys,
        vec![b"user/bob".to_vec(), b"user/carol".to_vec()]
    );
}

#[when(
    regex = r#"^VsrKvStore executes puts, CAS, batch, backup-forwarded writes, and MVCC queries across "([^"]+)"$"#
)]
async fn execute_live_kv_ops(world: &mut VsrWorld, csv: String) {
    assert_ne!(csv, "");
    let r0 = &world.kv_stores["r0"];
    let r1 = &world.kv_stores["r1"];

    // 1. Primary puts & overwrite (rev 1, rev 2).
    let (_, resp1) = r0
        .put(b"user/alice".to_vec(), b"v1".to_vec())
        .await
        .expect("put 1");
    assert!(matches!(resp1, KvResponse::Put { revision: 1, .. }));

    let (_, resp2) = r0
        .put(b"user/alice".to_vec(), b"v2".to_vec())
        .await
        .expect("put 2");
    assert!(matches!(resp2, KvResponse::Put { revision: 2, .. }));

    // 2. CAS succeeds on ModRevision(2), fails on stale ModRevision(2) afterward.
    let (_, cas_ok) = r0
        .compare_and_swap(
            b"user/alice".to_vec(),
            CasCondition::ModRevision(2),
            Some(b"v3".to_vec()),
        )
        .await
        .expect("cas ok");
    assert!(matches!(
        cas_ok,
        KvResponse::CompareAndSwap {
            swapped: true,
            revision: 3,
            ..
        }
    ));
    let (_, cas_fail) = r0
        .compare_and_swap(
            b"user/alice".to_vec(),
            CasCondition::ModRevision(2),
            Some(b"stale".to_vec()),
        )
        .await
        .expect("cas fail");
    assert!(matches!(
        cas_fail,
        KvResponse::CompareAndSwap {
            swapped: false,
            revision: 3,
            ..
        }
    ));

    // 3. Batch + forwarded write via backup r1.
    let (_, batch_ok) = r0
        .batch(vec![
            KvMutation::Put {
                key: b"user/bob".to_vec(),
                value: b"b1".to_vec(),
            },
            KvMutation::Put {
                key: b"meta/ver".to_vec(),
                value: b"1".to_vec(),
            },
        ])
        .await
        .expect("batch");
    assert!(matches!(
        batch_ok,
        KvResponse::Batch {
            revision: 4,
            applied: 2
        }
    ));

    let fwd_tok = r1
        .put_or_forward(b"user/carol".to_vec(), b"c1".to_vec())
        .await
        .expect("forwarded put via backup r1");
    assert!(fwd_tok.commit_op >= OpNumber(6));

    assert_kv_reads(r0).await;
}

#[then(
    "all 3 live RedbKv nodes converge with identical snapshots, MVCC history, and durable disk reopen"
)]
async fn assert_live_kv_converged_and_reopen(world: &mut VsrWorld) {
    let deadline = Instant::now()
        .checked_add(LIVE_KV_TIMEOUT)
        .expect("deadline");
    loop {
        let mut ready = true;
        for name in &world.live_order {
            let st = world.kv_runtimes[name].status().await.expect("status");
            if st.commit_op < OpNumber(6) || st.applied_op < OpNumber(6) {
                ready = false;
            }
        }
        if ready {
            break;
        }
        assert!(Instant::now() < deadline, "timed out waiting for kv sync");
        tokio::time::sleep(Duration::from_millis(40)).await;
    }

    let ref_snap = world.kv_runtimes["r0"]
        .state_machine_snapshot()
        .await
        .expect("r0 snap");
    for name in &world.live_order {
        let snap = world.kv_runtimes[name]
            .state_machine_snapshot()
            .await
            .expect("node snap");
        assert_eq!(snap, ref_snap, "snapshot mismatch on {name}");
        assert_eq!(
            world.kv_stores[name]
                .reader()
                .get_at(b"user/alice", 1)
                .unwrap()
                .unwrap()
                .value,
            b"v1"
        );
    }

    let db_paths: Vec<PathBuf> = world
        .live_order
        .iter()
        .map(|n| world.kv_dirs[n].path.join("state.redb"))
        .collect();
    shutdown_kv_cluster(world).await;

    // Reopen each node's on-disk redb database independently and verify durable state.
    for path in db_paths {
        let reopened = RedbKvStateMachine::open(&path).expect("reopen disk redb");
        assert_eq!(reopened.snapshot().expect("snapshot"), ref_snap);
        let reader = reopened.reader();
        assert_eq!(reader.get(b"user/alice").unwrap().unwrap().value, b"v3");
        assert_eq!(
            reader.get_at(b"user/alice", 1).unwrap().unwrap().value,
            b"v1"
        );
    }
    world.kv_dirs.clear();
}

#[when(
    "live RedbKv node \"r2\" is partitioned, \"r0\" commits 600 KiB of KV blobs, compacts, heals, and commits a CAS tail write"
)]
async fn live_kv_partition_600k_stream(world: &mut VsrWorld) {
    let cluster = world.live_cluster.as_ref().expect("cluster");
    let matrix = cluster.matrix().clone();
    let id_r0 = cluster.id("r0").expect("r0");
    let id_r1 = cluster.id("r1").expect("r1");
    let id_r2 = cluster.id("r2").expect("r2");

    matrix.sever(id_r2, id_r0);
    matrix.sever(id_r2, id_r1);

    let s0 = &world.kv_stores["r0"];
    for seq in 1..=4_u64 {
        let fill = u8::try_from(seq.saturating_mul(23)).unwrap();
        let (_, resp) = s0
            .put(
                format!("blob/{seq:02}").into_bytes(),
                vec![fill; 150 * 1024],
            )
            .await
            .expect("commit large kv blob");
        assert!(matches!(resp, KvResponse::Put { revision, .. } if revision == seq));
    }

    let r1_wait = Instant::now()
        .checked_add(LIVE_KV_TIMEOUT)
        .expect("deadline");
    loop {
        let st1 = world.kv_runtimes["r1"].status().await.expect("r1 status");
        if st1.commit_op >= OpNumber(4) && st1.applied_op >= OpNumber(4) {
            break;
        }
        assert!(Instant::now() < r1_wait, "r1 lagged on ops 1..=4");
        tokio::time::sleep(Duration::from_millis(30)).await;
    }

    assert_eq!(
        world.kv_runtimes["r0"]
            .compact_now()
            .await
            .expect("compact r0"),
        Some(OpNumber(4))
    );
    assert_eq!(
        world.kv_runtimes["r1"]
            .compact_now()
            .await
            .expect("compact r1"),
        Some(OpNumber(4))
    );
    let r0_snap = world.kv_runtimes["r0"]
        .state_machine_snapshot()
        .await
        .expect("r0 snap");
    assert!(
        r0_snap.len() > DEFAULT_MAX_VSR_FRAME_BYTES * 2,
        "expected > 512 KiB redb snapshot, got {} bytes",
        r0_snap.len()
    );

    // Heal r2 and commit CAS tail write cleanly even if r2 bumped the cluster view while partitioned.
    matrix.heal_all();
    let cas_deadline = Instant::now()
        .checked_add(LIVE_KV_TIMEOUT)
        .expect("deadline");
    loop {
        match s0
            .compare_and_swap_or_forward(
                b"tail/cas".to_vec(),
                CasCondition::MustNotExist,
                Some(b"committed".to_vec()),
            )
            .await
        {
            Ok(tok) if tok.commit_op >= OpNumber(5) => break,
            Ok(tok) => panic!("unexpected tail CAS token: {tok:?}"),
            Err(_) if Instant::now() < cas_deadline => {
                tokio::time::sleep(Duration::from_millis(80)).await;
            }
            Err(err) => panic!("tail CAS failed after retries: {err}"),
        }
    }
}

#[then(
    "live RedbKv node \"r2\" restores the streamed redb snapshot atomically and matches primary MVCC state on disk"
)]
async fn assert_live_kv_streamed_restore_on_disk(world: &mut VsrWorld) {
    let deadline = Instant::now()
        .checked_add(LIVE_KV_TIMEOUT)
        .expect("deadline");
    let expected_snap = loop {
        let st0 = world.kv_runtimes["r0"].status().await.expect("r0 status");
        let st1 = world.kv_runtimes["r1"].status().await.expect("r1 status");
        let st2 = world.kv_runtimes["r2"].status().await.expect("r2 status");
        if st0.commit_op >= OpNumber(5)
            && st0.applied_op >= OpNumber(5)
            && st1.commit_op >= OpNumber(5)
            && st1.applied_op >= OpNumber(5)
            && st2.snapshot_op >= OpNumber(4)
            && st2.commit_op >= OpNumber(5)
            && st2.applied_op >= OpNumber(5)
        {
            let snap0 = world.kv_runtimes["r0"]
                .state_machine_snapshot()
                .await
                .expect("snap0");
            let snap2 = world.kv_runtimes["r2"]
                .state_machine_snapshot()
                .await
                .expect("snap2");
            if snap2 == snap0 {
                break snap0;
            }
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for r2 streamed redb convergence: r0={st0:?} r1={st1:?} r2={st2:?}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    };

    let r2_db_path = world.kv_dirs["r2"].path.join("state.redb");
    let r2_wal_dir = world.kv_dirs["r2"].path.join("wal");
    shutdown_kv_cluster(world).await;

    let reopened = RedbKvStateMachine::open(&r2_db_path).expect("reopen r2 disk redb");
    assert_eq!(reopened.snapshot().expect("snapshot"), expected_snap);
    let reader = reopened.reader();
    assert_eq!(
        reader.get(b"tail/cas").unwrap().unwrap().value,
        b"committed"
    );
    assert_eq!(
        reader.get(b"blob/04").unwrap().unwrap().value.len(),
        150 * 1024
    );

    let r2_wal = FileWalStorage::open(&r2_wal_dir, WalLoadMode::Strict).expect("reopen r2 wal");
    let wal_state = membermesh_vsr::VsrStorage::load(&r2_wal)
        .expect("load wal")
        .expect("persisted wal");
    assert!(wal_state.snapshot_op >= OpNumber(4));
    // A retried tail write whose first attempt did commit takes another op.
    assert!(wal_state.commit_op >= OpNumber(5));
    world.kv_dirs.clear();
}
