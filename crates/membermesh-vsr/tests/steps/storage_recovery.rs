use std::{
    fs::{self, OpenOptions},
    io::{Seek as _, SeekFrom, Write as _},
    path::PathBuf,
    sync::Arc,
    sync::atomic::{AtomicBool, AtomicU64, Ordering},
};

use cucumber::{given, then, when};
use membermesh::core::{ClaimSigner as _, SimInstant};
use membermesh::peer_id_from_endpoint;
use membermesh_testkit::cluster::LocalIrohCluster;
use membermesh_vsr::{
    ClientId, Ed25519Signer, FileWalStorage, GroupId, LeaderOnlyStateMachine, LogEntry,
    LogOperation, MemoryStorage, OpNumber, PersistId, PersistRequest, PersistedState,
    ReplicaConfig, ReplicaStatus, RequestId, SnapshotRecord, StorageError, ViewNumber, VsrConfig,
    VsrEngine, VsrRuntime, VsrRuntimeConfig, VsrStorage, WalLoadMode,
};

use super::{VsrWorld, submit_csv};

static BDD_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

pub(crate) struct BddTempDir {
    path: PathBuf,
}

impl BddTempDir {
    fn new(prefix: &str) -> Self {
        let seq = BDD_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!("{prefix}-{}-{seq}", std::process::id()));
        // Absent before the first run, so failing to remove it is fine.
        drop(fs::remove_dir_all(&path));
        fs::create_dir_all(&path).expect("create bdd temp dir");
        Self { path }
    }
}

impl Drop for BddTempDir {
    fn drop(&mut self) {
        // Absent before the first run, so failing to remove it is fine.
        drop(fs::remove_dir_all(&self.path));
    }
}

fn test_config_and_group() -> (GroupId, ReplicaConfig) {
    let p0 = Ed25519Signer::from_seed([0x10; 32]).peer_id();
    let p1 = Ed25519Signer::from_seed([0x11; 32]).peer_id();
    let p2 = Ed25519Signer::from_seed([0x12; 32]).peer_id();
    let cfg = ReplicaConfig::new(vec![p0, p1, p2]).expect("3-peer config");
    (GroupId::from_label(b"bdd-storage-group"), cfg)
}

fn make_persist_req(
    id: u64,
    cfg: &ReplicaConfig,
    op: u64,
    commit_op: u64,
    payload: &[u8],
) -> PersistRequest {
    PersistRequest {
        id: PersistId(id),
        epoch: membermesh_vsr::EpochNumber(0),
        view: ViewNumber(0),
        last_normal_view: ViewNumber(0),
        commit_op: OpNumber(commit_op),
        config: cfg.clone(),
        entries: vec![LogEntry {
            epoch: membermesh_vsr::EpochNumber(0),
            view: ViewNumber(0),
            op: OpNumber(op),
            operation: LogOperation::Command {
                client_id: ClientId(1),
                request_id: RequestId(op),
                payload: payload.to_vec(),
            },
        }],
        replace_uncommitted: false,
        snapshot_op: None,
        snapshot: None,
    }
}

#[given("a temporary FileWalStorage directory in Strict mode")]
fn given_temp_wal_strict(world: &mut VsrWorld) {
    let dir = BddTempDir::new("vsr-bdd-strict");
    let storage = FileWalStorage::open(&dir.path, WalLoadMode::Strict).expect("open strict wal");
    world.wal_dir = Some(dir);
    world.wal_storage = Some(storage);
}

#[when("3 VSR persist records and a compacted snapshot at op 2 are written to FileWalStorage")]
fn write_3_persists_and_compact(world: &mut VsrWorld) {
    let (_gid, cfg) = test_config_and_group();
    let storage = world.wal_storage.as_mut().expect("wal_storage");

    storage
        .persist(&make_persist_req(1, &cfg, 1, 1, b"k1=v1"))
        .expect("persist 1");
    storage
        .persist(&make_persist_req(2, &cfg, 2, 2, b"k2=v2"))
        .expect("persist 2");
    storage
        .persist(&make_persist_req(3, &cfg, 3, 3, b"k3=v3"))
        .expect("persist 3");

    storage
        .save_snapshot(&SnapshotRecord {
            epoch: membermesh_vsr::EpochNumber(0),
            view: ViewNumber(0),
            last_normal_view: ViewNumber(0),
            commit_op: OpNumber(2),
            config: cfg,
            snapshot_op: OpNumber(2),
            snapshot: b"snap-at-2".to_vec(),
        })
        .expect("save snapshot at 2");
}

#[when("FileWalStorage is reopened cleanly from disk")]
fn reopen_wal_strict(world: &mut VsrWorld) {
    world.wal_storage = None;
    let dir = world.wal_dir.as_ref().expect("wal_dir");
    let storage = FileWalStorage::open(&dir.path, WalLoadMode::Strict).expect("reopen strict wal");
    let loaded = storage.load().expect("load state");
    world.reloaded_state = loaded;
    world.wal_storage = Some(storage);
}

#[then(
    regex = r"^the reloaded VSR state contains snapshot_op (\d+), commit_op (\d+), and log entries after op (\d+)$"
)]
fn assert_reloaded_state(
    world: &mut VsrWorld,
    expected_snap_op: u64,
    expected_commit_op: u64,
    expected_after_op: u64,
) {
    let state = world.reloaded_state.as_ref().expect("reloaded_state");
    assert_eq!(state.snapshot_op, OpNumber(expected_snap_op));
    assert_eq!(state.commit_op, OpNumber(expected_commit_op));
    assert_eq!(state.snapshot, b"snap-at-2");
    assert!(
        state
            .entries
            .iter()
            .all(|e| e.op > OpNumber(expected_after_op))
    );
    assert_eq!(state.entries.len(), 1);
    assert_eq!(state.entries[0].op, OpNumber(expected_commit_op));
}

#[given("a temporary FileWalStorage directory with 2 valid WAL records")]
fn given_wal_with_2_records(world: &mut VsrWorld) {
    let dir = BddTempDir::new("vsr-bdd-torn");
    let (_gid, cfg) = test_config_and_group();
    let mut storage =
        FileWalStorage::open(&dir.path, WalLoadMode::Strict).expect("open strict wal");
    storage
        .persist(&make_persist_req(1, &cfg, 1, 1, b"r1"))
        .expect("persist 1");
    storage
        .persist(&make_persist_req(2, &cfg, 2, 2, b"r2"))
        .expect("persist 2");
    drop(storage);
    world.wal_dir = Some(dir);
}

#[when("4 truncated trailing bytes are appended to wal.log")]
fn append_torn_tail(world: &mut VsrWorld) {
    let dir = world.wal_dir.as_ref().expect("wal_dir");
    let wal_path = dir.path.join("wal.log");
    let mut f = OpenOptions::new()
        .append(true)
        .open(&wal_path)
        .expect("open wal.log append");
    f.write_all(&[0xde, 0xad, 0xbe, 0xef])
        .expect("write torn tail");
    f.sync_all().expect("sync torn wal");
}

#[then("FileWalStorage Strict open rejects the torn tail as corrupt storage")]
fn assert_strict_rejects_torn_tail(world: &mut VsrWorld) {
    let dir = world.wal_dir.as_ref().expect("wal_dir");
    let res = FileWalStorage::open(&dir.path, WalLoadMode::Strict);
    assert!(
        res.as_ref()
            .is_err_and(membermesh_vsr::StorageError::is_corrupt),
        "expected CorruptStorage from Strict open, got {res:?}"
    );
}

#[then("FileWalStorage RecoverTornTail open recovers all 2 valid WAL records cleanly")]
fn assert_recover_torn_tail_recovers_2(world: &mut VsrWorld) {
    let dir = world.wal_dir.as_ref().expect("wal_dir");
    let storage =
        FileWalStorage::open(&dir.path, WalLoadMode::RecoverTornTail).expect("recover torn tail");
    let loaded = storage.load().expect("load").expect("state");
    assert_eq!(loaded.commit_op, OpNumber(2));
    assert_eq!(loaded.entries.len(), 2);
}

#[when("a byte inside an existing WAL record is flipped")]
fn flip_mid_wal_byte(world: &mut VsrWorld) {
    let dir = world.wal_dir.as_ref().expect("wal_dir");
    let wal_path = dir.path.join("wal.log");
    let mut bytes = fs::read(&wal_path).expect("read wal.log");
    assert!(bytes.len() > 20, "wal unexpectedly small");
    bytes[12] ^= 0x55;
    let mut f = OpenOptions::new()
        .write(true)
        .truncate(true)
        .open(&wal_path)
        .expect("truncate wal");
    f.seek(SeekFrom::Start(0)).expect("seek 0");
    f.write_all(&bytes).expect("write corrupted wal");
    f.sync_all().expect("sync corrupted wal");
}

#[then("FileWalStorage RecoverTornTail open rejects the corrupted record with CorruptStorage")]
fn assert_recover_rejects_bitflip(world: &mut VsrWorld) {
    let dir = world.wal_dir.as_ref().expect("wal_dir");
    let res = FileWalStorage::open(&dir.path, WalLoadMode::RecoverTornTail);
    assert!(
        res.as_ref()
            .is_err_and(membermesh_vsr::StorageError::is_corrupt),
        "expected CorruptStorage on bitflip, got {res:?}"
    );
}

#[when(
    regex = r#"^replica "([^"]+)" crashes and restarts with wiped storage and recovery nonce (\d+)$"#
)]
fn crash_and_restart_wiped(world: &mut VsrWorld, replica: String, nonce: u64) {
    let cluster = world.cluster.as_mut().expect("cluster");
    cluster.crash(&replica);
    cluster
        .restart_wiped(&replica, None, Some(nonce), LeaderOnlyStateMachine)
        .expect("restart wiped");
}

#[then(
    regex = r#"^replica "([^"]+)" reaches Normal status with commit_op (\d+) and matches all surviving commits$"#
)]
fn assert_recovered_normal_and_matches(
    world: &mut VsrWorld,
    replica: String,
    expected_commit: u64,
) {
    let cluster = world.cluster.as_ref().expect("cluster");
    let eng = cluster.engine(&replica).expect("engine");
    assert_eq!(eng.status(), ReplicaStatus::Normal);
    assert_eq!(eng.commit_op(), OpNumber(expected_commit));
    assert!(
        cluster.recovery_count(&replica) >= 1,
        "expected recovery_count >= 1 on {replica}"
    );
    cluster.check_invariants().expect("invariants hold");
}

#[then(regex = r#"^recovered replica "([^"]+)" leads view (\d+) and commits "([^"]+)" safely$"#)]
fn assert_recovered_leads_and_commits(
    world: &mut VsrWorld,
    replica: String,
    expected_view: u64,
    cmd: String,
) {
    {
        let cluster = world.cluster.as_ref().expect("cluster");
        let eng = cluster.engine(&replica).expect("engine");
        assert_eq!(cluster.primary_name().as_deref(), Some(replica.as_str()));
        assert_eq!(eng.view(), ViewNumber(expected_view));
    }
    submit_csv(world, 1, &replica, &cmd);
    let cluster = world.cluster.as_mut().expect("cluster");
    cluster.run_until_quiescent(1_000).expect("commit k4=v4");
    assert_eq!(
        cluster.engine(&replica).expect("eng").commit_op(),
        OpNumber(4)
    );
    cluster.check_invariants().expect("invariants hold");
}

#[when(regex = r#"^replica "([^"]+)" is isolated from the cluster$"#)]
fn isolate_named_replica(world: &mut VsrWorld, replica: String) {
    world.cluster.as_mut().expect("cluster").isolate(&replica);
}

#[when(regex = r"^the current VSR primary compacts a snapshot through op (\d+)$")]
fn compact_current_primary(world: &mut VsrWorld, expected_op: u64) {
    let cluster = world.cluster.as_mut().expect("cluster");
    let primary = cluster.primary_name().expect("active primary");
    let compacted = cluster.compact_replica(&primary).expect("compact primary");
    assert!(compacted, "expected primary compaction to succeed");
    assert_eq!(
        cluster.engine(&primary).expect("primary").snapshot_op(),
        OpNumber(expected_op)
    );
}

#[when("all VSR network partitions heal")]
fn heal_all_partitions(world: &mut VsrWorld) {
    world.cluster.as_mut().expect("cluster").heal_all();
}

#[then(regex = r#"^replica "([^"]+)" restores snapshot_op (\d+) and commits up to op (\d+)$"#)]
fn assert_replica_restored_snap_and_committed(
    world: &mut VsrWorld,
    replica: String,
    expected_snap_op: u64,
    expected_commit_op: u64,
) {
    let cluster = world.cluster.as_ref().expect("cluster");
    let eng = cluster.engine(&replica).expect("replica engine");
    assert_eq!(eng.snapshot_op(), OpNumber(expected_snap_op));
    assert_eq!(eng.commit_op(), OpNumber(expected_commit_op));
    cluster.check_invariants().expect("invariants hold");
}

/// In-memory storage whose WAL writes fail once `fail` is set.
struct FaultyStorage {
    inner: MemoryStorage,
    fail: Arc<AtomicBool>,
}

impl VsrStorage for FaultyStorage {
    fn load(&self) -> Result<Option<PersistedState>, StorageError> {
        self.inner.load()
    }

    fn persist(&mut self, req: &PersistRequest) -> Result<(), StorageError> {
        if self.fail.load(Ordering::SeqCst) {
            return Err(StorageError::failed("disk full"));
        }
        self.inner.persist(req)
    }

    fn save_snapshot(&mut self, snap: &SnapshotRecord) -> Result<(), StorageError> {
        self.inner.save_snapshot(snap)
    }
}

#[given("a live single-voter VSR replica whose WAL writes can be made to fail")]
async fn given_faulty_replica(world: &mut VsrWorld) {
    let cluster = LocalIrohCluster::new();
    let (_, endpoint) = cluster.bind_endpoint("solo").await.expect("bind");
    let peer = peer_id_from_endpoint(endpoint.id());
    let group = GroupId::from_label(b"bdd-faulty-wal");
    let engine = VsrEngine::new(
        group,
        peer,
        ReplicaConfig::new(vec![peer]).expect("replica config"),
        VsrConfig::wan(),
        LeaderOnlyStateMachine,
        SimInstant(0),
    )
    .expect("engine");
    let fail = Arc::new(AtomicBool::new(false));
    let storage = FaultyStorage {
        inner: MemoryStorage::default(),
        fail: Arc::clone(&fail),
    };
    let (prepared, _) = VsrRuntime::prepare(
        endpoint,
        engine,
        Box::new(storage),
        VsrRuntimeConfig::new(group),
    )
    .expect("prepare");

    world
        .vsr_runtimes
        .insert("solo".to_owned(), prepared.start());
    world.live_cluster = Some(cluster);
    world.wal_fault = Some(fail);
}

async fn propose_expecting_failure(world: &mut VsrWorld, request: u64, payload: &str) {
    let err = world.vsr_runtimes["solo"]
        .propose(ClientId(1), RequestId(request), payload.as_bytes().to_vec())
        .await
        .expect_err("proposal must fail");
    world.proposal_errors.push(err);
}

#[when(regex = r#"^the WAL starts failing and a client proposes "([^"]+)"$"#)]
async fn when_wal_fails(world: &mut VsrWorld, payload: String) {
    world
        .wal_fault
        .as_ref()
        .expect("fault switch")
        .store(true, Ordering::SeqCst);
    propose_expecting_failure(world, 1, &payload).await;
}

#[then("the proposal fails with a storage error instead of timing out")]
fn then_storage_error(world: &mut VsrWorld) {
    let err = world.proposal_errors.last().expect("an error");
    assert!(err.is_storage(), "got {err:?}");
}

#[then("a later proposal is also refused with a storage error")]
async fn then_later_refused(world: &mut VsrWorld) {
    propose_expecting_failure(world, 2, "later=2").await;
    then_storage_error(world);
}
