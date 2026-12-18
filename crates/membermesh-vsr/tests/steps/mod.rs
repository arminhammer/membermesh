mod redb_kv;
mod snapshot_failure;
mod storage_recovery;
mod vsr_live;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, atomic::AtomicBool};

use cucumber::{World, given, then, when};
use membermesh::core::{ClaimSigner as _, PeerId};
use membermesh_vsr::{
    ClientId, DEFAULT_MAX_VSR_FRAME_BYTES, Ed25519Signer, Ed25519Verifier, EpochNumber,
    FileWalStorage, GroupId, LeaderAnnouncement, LeaderOnlyStateMachine, LogOperation, OpNumber,
    PersistedState, ReplicaConfig, RequestId, SignedLeaderAnnouncement, SignedVsrEnvelope,
    ViewNumber, VsrConfig, VsrMessage, VsrSimCluster, WireError,
};

#[derive(Default, World)]
pub(crate) struct VsrWorld {
    pub cluster: Option<VsrSimCluster<LeaderOnlyStateMachine>>,
    pub replica_names: Vec<String>,
    pub prev_primary: Option<String>,
    pub raw_env_bytes: Vec<u8>,
    pub raw_ann_bytes: Vec<u8>,
    pub tampered_env_variants: Vec<Vec<u8>>,
    pub tampered_ann_variants: Vec<Vec<u8>>,
    pub linear_read_id: Option<u64>,
    pub leased_read_id: Option<u64>,
    pub next_client_req: u64,
    pub next_read_id: u64,
    pub wal_dir: Option<storage_recovery::BddTempDir>,
    pub wal_storage: Option<FileWalStorage>,
    pub reloaded_state: Option<PersistedState>,
    pub live_cluster: Option<membermesh_testkit::cluster::LocalIrohCluster>,
    pub meshes: BTreeMap<String, membermesh::MemberMesh>,
    pub vsr_runtimes: BTreeMap<String, membermesh_vsr::VsrRuntime<LeaderOnlyStateMachine>>,
    pub live_dirs: Vec<vsr_live::LiveWalTempDir>,
    pub live_group_id: Option<GroupId>,
    pub live_initial_config: Option<ReplicaConfig>,
    pub live_order: Vec<String>,
    pub live_crashed: Vec<String>,
    pub live_tokens: Vec<membermesh_vsr::FencingToken>,
    pub captured_vsr_metric_names: BTreeSet<String>,
    pub captured_span_names: BTreeSet<String>,
    pub kv_runtimes:
        BTreeMap<String, membermesh_vsr::VsrRuntime<membermesh_vsr::RedbKvStateMachine>>,
    pub kv_stores: BTreeMap<String, membermesh_vsr::VsrKvStore>,
    pub kv_dirs: BTreeMap<String, redb_kv::KvNodeTempDir>,
    pub wal_fault: Option<Arc<AtomicBool>>,
    pub proposal_errors: Vec<membermesh_vsr::ProposeError>,
    pub journal: Option<snapshot_failure::JournalCluster>,
}

impl std::fmt::Debug for VsrWorld {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VsrWorld")
            .field("replica_names", &self.replica_names)
            .field("prev_primary", &self.prev_primary)
            .finish_non_exhaustive()
    }
}

/// For scenarios that need one primary throughout: a loaded machine can stall a large write past
/// the WAN view-change timeout.
const fn stable_primary_config() -> VsrConfig {
    let mut config = VsrConfig::wan();
    config.view_change_timeout_ms = 10_000;
    config
}

fn split_csv(csv: &str) -> Vec<String> {
    csv.split(',').map(|s| s.trim().to_owned()).collect()
}

fn submit_csv(world: &mut VsrWorld, client_id: u64, target: &str, csv: &str) {
    let cluster = world.cluster.as_mut().expect("cluster");
    for item in split_csv(csv) {
        world.next_client_req = world.next_client_req.saturating_add(1);
        let req = RequestId(world.next_client_req);
        cluster.propose(target, ClientId(client_id), req, item.into_bytes());
    }
}

#[given(regex = r#"^a (\d+)-replica VSR cluster "([^"]+)" signed with Ed25519$"#)]
fn init_vsr_cluster(world: &mut VsrWorld, count: usize, csv: String) {
    let names = split_csv(&csv);
    assert_eq!(names.len(), count);
    let refs: Vec<&str> = names.iter().map(String::as_str).collect();
    let group_id = GroupId::from_label(b"bdd-vsr-group");
    let cluster = VsrSimCluster::new(
        &refs,
        group_id,
        VsrConfig::lan(),
        |_| LeaderOnlyStateMachine,
        2026,
    )
    .expect("create VsrSimCluster");
    world.replica_names = names;
    world.cluster = Some(cluster);
}

#[when(regex = r#"^client (\d+) submits commands "([^"]+)" to the VSR cluster$"#)]
fn submit_commands(world: &mut VsrWorld, client_id: u64, csv: String) {
    let primary = world
        .cluster
        .as_ref()
        .expect("cluster")
        .primary_name()
        .expect("active primary");
    submit_csv(world, client_id, &primary, &csv);
}

#[when("the VSR simulator runs until idle")]
fn run_until_idle(world: &mut VsrWorld) {
    let cluster = world.cluster.as_mut().expect("cluster");
    cluster
        .run_until_quiescent(2_000)
        .expect("run_until_quiescent");
}

#[then(
    regex = r"^all (\d+) VSR replicas commit up to op (\d+) in identical order with strictly increasing fencing tokens$"
)]
fn assert_all_committed_in_order(world: &mut VsrWorld, count: usize, expected_op: u64) {
    let cluster = world.cluster.as_ref().expect("cluster");
    assert_eq!(world.replica_names.len(), count);
    let target_op = OpNumber(expected_op);

    let mut reference_ops: Option<Vec<Vec<u8>>> = None;
    for name in &world.replica_names {
        let engine = cluster.engine(name).expect("engine");
        assert_eq!(
            engine.commit_op(),
            target_op,
            "replica {name} commit_op mismatch"
        );
        let ops: Vec<Vec<u8>> = (1..=expected_op)
            .map(
                |op| match &engine.log_entry(OpNumber(op)).expect("entry").operation {
                    LogOperation::Command { payload, .. } => payload.clone(),
                    other @ (LogOperation::NoOp | LogOperation::Reconfiguration { .. } | _) => {
                        panic!("expected command at op {op}, got {other:?}")
                    }
                },
            )
            .collect();
        if let Some(ref expected) = reference_ops {
            assert_eq!(&ops, expected, "log mismatch on {name}");
        } else {
            reference_ops = Some(ops);
        }

        let committed = cluster.committed(name).expect("committed map");
        assert_eq!(committed.len(), usize::try_from(expected_op).unwrap());
        let mut prev = None;
        for (tok, _) in committed.values() {
            if let Some(p) = prev {
                assert!(
                    *tok > p,
                    "fencing token did not increase strictly: {tok:?} <= {p:?}"
                );
            }
            prev = Some(*tok);
        }
    }
}

#[when("the current VSR primary crashes")]
fn crash_current_primary(world: &mut VsrWorld) {
    let cluster = world.cluster.as_mut().expect("cluster");
    let primary = cluster.primary_name().expect("active primary");
    world.prev_primary = Some(primary.clone());
    cluster.crash(&primary);
}

#[when("the VSR simulator advances past view-change timeout")]
fn advance_past_view_change(world: &mut VsrWorld) {
    let cluster = world.cluster.as_mut().expect("cluster");
    cluster.advance_by(600).expect("advance past view change");
    cluster
        .run_until_quiescent(1_000)
        .expect("settle view change");
}

#[then(regex = r"^the surviving VSR quorum elects the next deterministic primary in view (\d+)$")]
fn assert_new_primary_in_view(world: &mut VsrWorld, expected_view: u64) {
    let cluster = world.cluster.as_ref().expect("cluster");
    let crashed = world.prev_primary.as_deref().expect("crashed primary");
    let new_primary = cluster.primary_name().expect("new primary after failover");
    assert_ne!(new_primary, crashed);
    let eng = cluster.engine(&new_primary).expect("new primary engine");
    assert_eq!(eng.view(), ViewNumber(expected_view));

    for name in &world.replica_names {
        if name != crashed {
            let e = cluster.engine(name).expect("survivor engine");
            assert_eq!(e.view(), ViewNumber(expected_view));
            assert_eq!(e.primary(), Some(eng.local_id()));
        }
    }
}

#[then(
    regex = r#"^surviving VSR replicas preserve "([^"]+)" and commit "([^"]+)" with higher fencing tokens$"#
)]
fn assert_prefix_and_new_commits(world: &mut VsrWorld, prefix_csv: String, suffix_csv: String) {
    let cluster = world.cluster.as_ref().expect("cluster");
    let crashed = world.prev_primary.as_deref().expect("crashed primary");
    let mut expected: Vec<Vec<u8>> = split_csv(&prefix_csv)
        .into_iter()
        .map(String::into_bytes)
        .collect();
    let suffix_len = split_csv(&suffix_csv).len();
    expected.extend(split_csv(&suffix_csv).into_iter().map(String::into_bytes));
    let prefix_len = expected.len().saturating_sub(suffix_len);

    for name in &world.replica_names {
        if name == crashed {
            continue;
        }
        let engine = cluster.engine(name).expect("engine");
        assert_eq!(
            engine.commit_op(),
            OpNumber(u64::try_from(expected.len()).unwrap())
        );
        for (idx, exp_bytes) in expected.iter().enumerate() {
            let op = OpNumber(u64::try_from(idx.saturating_add(1)).unwrap());
            let got = match &engine.log_entry(op).expect("entry").operation {
                LogOperation::Command { payload, .. } => payload,
                other @ (LogOperation::NoOp | LogOperation::Reconfiguration { .. } | _) => {
                    panic!("unexpected log entry: {other:?}")
                }
            };
            assert_eq!(got, exp_bytes, "mismatch at op {op} on {name}");
        }
        let committed = cluster.committed(name).expect("committed");
        let max_prefix_tok = (1..=prefix_len)
            .map(|i| committed[&OpNumber(u64::try_from(i).unwrap())].0)
            .max()
            .expect("prefix token");
        for i in prefix_len.saturating_add(1)..=expected.len() {
            let tok = committed[&OpNumber(u64::try_from(i).unwrap())].0;
            assert!(tok.view >= ViewNumber(1));
            assert!(tok > max_prefix_tok);
        }
    }
}

#[when(regex = r"^the VSR primary is isolated from the remaining (\d+) replicas$")]
fn isolate_primary(world: &mut VsrWorld, remaining: usize) {
    assert_eq!(remaining, world.replica_names.len().saturating_sub(1));
    let cluster = world.cluster.as_mut().expect("cluster");
    let primary = cluster.primary_name().expect("active primary");
    world.prev_primary = Some(primary.clone());
    cluster.isolate(&primary);
}

#[when(regex = r#"^a client submits command "([^"]+)" directly to the isolated former primary$"#)]
fn submit_to_isolated_primary(world: &mut VsrWorld, cmd: String) {
    let target = world.prev_primary.clone().expect("isolated primary");
    submit_csv(world, 7, &target, &cmd);
    world
        .cluster
        .as_mut()
        .expect("cluster")
        .advance_by(100)
        .expect("advance");
}

#[when("a client requests a linearizable read and a leased read from the isolated former primary")]
fn read_from_isolated_primary(world: &mut VsrWorld) {
    let target = world.prev_primary.clone().expect("isolated primary");
    let cluster = world.cluster.as_mut().expect("cluster");
    world.next_read_id = world.next_read_id.saturating_add(1);
    let lin_id = world.next_read_id;
    world.next_read_id = world.next_read_id.saturating_add(1);
    let lease_id = world.next_read_id;
    world.linear_read_id = Some(lin_id);
    world.leased_read_id = Some(lease_id);

    cluster.request_linearizable_read(&target, lin_id);
    cluster.request_leased_read(&target, lease_id);
    cluster.advance_by(500).expect("advance past read timeout");
}

#[then(regex = r#"^the isolated former primary never commits "([^"]+)" and fails both reads$"#)]
fn assert_isolated_primary_blocked(world: &mut VsrWorld, stale_cmd: String) {
    let target = world.prev_primary.as_deref().expect("isolated primary");
    let cluster = world.cluster.as_ref().expect("cluster");
    let eng = cluster.engine(target).expect("isolated engine");
    for entry in eng.log_entries() {
        if entry.op <= eng.commit_op()
            && let LogOperation::Command { payload, .. } = entry.operation
        {
            assert_ne!(payload, stale_cmd.as_bytes());
        }
    }

    let lin_id = world.linear_read_id.expect("lin_id");
    let lease_id = world.leased_read_id.expect("lease_id");
    assert!(matches!(cluster.read_result(target, lin_id), Some(Err(_))));
    assert!(matches!(
        cluster.read_result(target, lease_id),
        Some(Err(_))
    ));
}

#[when(
    regex = r#"^replica "([^"]+)" is added to the VSR voter configuration in a single reconfiguration step$"#
)]
fn add_voter_reconfig(world: &mut VsrWorld, new_replica: String) {
    let cluster = world.cluster.as_mut().expect("cluster");
    let new_peer = cluster
        .add_joining_replica(&new_replica, LeaderOnlyStateMachine)
        .expect("add joining replica");
    world.replica_names.push(new_replica);
    let primary = cluster.primary_name().expect("primary");
    let mut voters: Vec<PeerId> = cluster
        .engine(&primary)
        .expect("primary engine")
        .config()
        .voters()
        .to_vec();
    voters.push(new_peer);
    let new_cfg = ReplicaConfig::new(voters).expect("new config");
    cluster.propose_reconfiguration(&primary, new_cfg);
}

#[then(regex = r#"^all (\d+) VSR replicas advance to epoch (\d+) with voter set "([^"]+)"$"#)]
fn assert_epoch_and_voters(world: &mut VsrWorld, count: usize, expected_epoch: u64, csv: String) {
    let cluster = world.cluster.as_ref().expect("cluster");
    let names = split_csv(&csv);
    assert_eq!(names.len(), count);
    let expected_peers: Vec<PeerId> = names
        .iter()
        .map(|n| cluster.peer_id(n).expect("peer id"))
        .collect();

    for name in &names {
        let eng = cluster.engine(name).expect("engine");
        assert_eq!(eng.epoch(), EpochNumber(expected_epoch));
        assert_eq!(eng.config().voters(), expected_peers.as_slice());
    }
}

#[then(regex = r#"^all (\d+) VSR replicas apply both "([^"]+)" and "([^"]+)"$"#)]
fn assert_both_cmds_applied(world: &mut VsrWorld, count: usize, first: String, second: String) {
    let cluster = world.cluster.as_ref().expect("cluster");
    assert_eq!(world.replica_names.len(), count);
    for name in &world.replica_names {
        let eng = cluster.engine(name).expect("engine");
        let cmds: Vec<Vec<u8>> = eng
            .log_entries()
            .into_iter()
            .filter(|e| e.op <= eng.commit_op())
            .filter_map(|e| match e.operation {
                LogOperation::Command { payload, .. } => Some(payload),
                LogOperation::NoOp | LogOperation::Reconfiguration { .. } | _ => None,
            })
            .collect();
        assert_eq!(
            cmds,
            vec![first.as_bytes().to_vec(), second.as_bytes().to_vec()]
        );
    }
}

#[given(
    regex = r#"^a valid Ed25519-signed VSR wire envelope and leader announcement from "([^"]+)"$"#
)]
fn build_signed_wire_artifacts(world: &mut VsrWorld, name: String) {
    let seed: [u8; 32] = *blake3::hash(name.as_bytes()).as_bytes();
    let signer = Ed25519Signer::from_seed(seed);
    let gid = GroupId::from_label(b"wire-bdd-group");
    let env = SignedVsrEnvelope::sign(
        gid,
        VsrMessage::Commit {
            epoch: EpochNumber(0),
            view: ViewNumber(1),
            commit_op: OpNumber(5),
        },
        &signer,
    )
    .expect("sign envelope");
    let ann = SignedLeaderAnnouncement::sign(
        LeaderAnnouncement {
            group_id: gid,
            epoch: EpochNumber(0),
            view: ViewNumber(1),
            primary: signer.peer_id(),
            commit_op: OpNumber(5),
            config_hash: [0x42; 32],
        },
        &signer,
    )
    .expect("sign announcement");

    world.raw_env_bytes = env.encode(DEFAULT_MAX_VSR_FRAME_BYTES).expect("encode env");
    world.raw_ann_bytes = ann.encode(DEFAULT_MAX_VSR_FRAME_BYTES).expect("encode ann");

    let verifier = Ed25519Verifier;
    SignedVsrEnvelope::decode_and_verify(
        &world.raw_env_bytes,
        DEFAULT_MAX_VSR_FRAME_BYTES,
        &verifier,
    )
    .expect("valid envelope");
    SignedLeaderAnnouncement::decode_and_verify(
        &world.raw_ann_bytes,
        DEFAULT_MAX_VSR_FRAME_BYTES,
        &verifier,
    )
    .expect("valid announcement");
}

#[when("the envelope payload or signature or sender identity is tampered")]
fn tamper_wire_artifacts(world: &mut VsrWorld) {
    let verifier = Ed25519Verifier;
    let env = SignedVsrEnvelope::decode_and_verify(
        &world.raw_env_bytes,
        DEFAULT_MAX_VSR_FRAME_BYTES,
        &verifier,
    )
    .expect("decode");
    let mallory = Ed25519Signer::from_seed([0x99; 32]);

    let mut wrong_sender = env.clone();
    wrong_sender.sender = mallory.peer_id();
    let mut bad_sig = env.clone();
    bad_sig.signature[0] ^= 0xff;
    let mut bad_msg = env;
    bad_msg.message = VsrMessage::Commit {
        epoch: EpochNumber(0),
        view: ViewNumber(1),
        commit_op: OpNumber(999),
    };

    world.tampered_env_variants = vec![
        wrong_sender.encode(DEFAULT_MAX_VSR_FRAME_BYTES).unwrap(),
        bad_sig.encode(DEFAULT_MAX_VSR_FRAME_BYTES).unwrap(),
        bad_msg.encode(DEFAULT_MAX_VSR_FRAME_BYTES).unwrap(),
    ];

    let ann = SignedLeaderAnnouncement::decode_and_verify(
        &world.raw_ann_bytes,
        DEFAULT_MAX_VSR_FRAME_BYTES,
        &verifier,
    )
    .expect("decode ann");
    let mut wrong_ann_sender = ann.clone();
    wrong_ann_sender.payload.primary = mallory.peer_id();
    let mut bad_ann_sig = ann;
    bad_ann_sig.signature[63] ^= 0xff;

    world.tampered_ann_variants = vec![
        wrong_ann_sender
            .encode(DEFAULT_MAX_VSR_FRAME_BYTES)
            .unwrap(),
        bad_ann_sig.encode(DEFAULT_MAX_VSR_FRAME_BYTES).unwrap(),
    ];
}

#[then("VSR wire decoding rejects the tampered frame and announcement with signature errors")]
fn assert_tampered_wire_rejected(world: &mut VsrWorld) {
    let verifier = Ed25519Verifier;
    for bytes in &world.tampered_env_variants {
        let res =
            SignedVsrEnvelope::decode_and_verify(bytes, DEFAULT_MAX_VSR_FRAME_BYTES, &verifier);
        assert!(
            res.as_ref().is_err_and(WireError::is_invalid_signature),
            "expected InvalidSignature for tampered envelope, got {res:?}"
        );
    }
    for bytes in &world.tampered_ann_variants {
        let res = SignedLeaderAnnouncement::decode_and_verify(
            bytes,
            DEFAULT_MAX_VSR_FRAME_BYTES,
            &verifier,
        );
        assert!(
            res.as_ref().is_err_and(WireError::is_invalid_signature),
            "expected InvalidSignature for tampered announcement, got {res:?}"
        );
    }
}
