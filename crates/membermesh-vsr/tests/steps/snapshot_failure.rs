#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::needless_pass_by_value
)]

use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

use cucumber::{given, then, when};
use membermesh_vsr::{
    ClientId, CompactError, FencingToken, GroupId, OpNumber, ReplicaConfig, RequestId,
    StateMachine, StateMachineError, VsrConfig, VsrSimCluster,
};

use super::{VsrWorld, split_csv};

/// An append-only journal whose snapshots fail while `fail` is set.
#[derive(Clone, Debug)]
pub struct JournalStateMachine {
    entries: Vec<String>,
    fail: Arc<AtomicBool>,
}

impl JournalStateMachine {
    fn new(fail: &Arc<AtomicBool>) -> Self {
        Self {
            entries: Vec::new(),
            fail: Arc::clone(fail),
        }
    }
}

impl StateMachine for JournalStateMachine {
    type Output = usize;

    fn apply(&mut self, _token: FencingToken, command: &[u8]) -> Self::Output {
        self.entries
            .push(String::from_utf8_lossy(command).into_owned());
        self.entries.len()
    }

    fn snapshot(&self) -> Result<Vec<u8>, StateMachineError> {
        if self.fail.load(Ordering::SeqCst) {
            return Err(StateMachineError::failed("read error"));
        }
        postcard::to_allocvec(&self.entries)
            .map_err(|err| StateMachineError::with_cause("failed to encode snapshot", err))
    }

    fn restore(&mut self, snapshot: &[u8]) -> Result<(), StateMachineError> {
        if snapshot.is_empty() {
            self.entries.clear();
            return Ok(());
        }
        self.entries = postcard::from_bytes(snapshot)
            .map_err(|err| StateMachineError::with_cause("invalid snapshot", err))?;
        Ok(())
    }
}

/// A simulated cluster of journals sharing one snapshot fault switch.
pub struct JournalCluster {
    sim: VsrSimCluster<JournalStateMachine>,
    fail: Arc<AtomicBool>,
    requests: u64,
    compaction: Option<Result<bool, CompactError>>,
}

fn journal_cluster(world: &mut VsrWorld) -> &mut JournalCluster {
    world.journal.as_mut().expect("journal cluster")
}

fn start(world: &mut VsrWorld, csv: &str, vsr_config: VsrConfig) {
    let names = split_csv(csv);
    let refs: Vec<&str> = names.iter().map(String::as_str).collect();
    let fail = Arc::new(AtomicBool::new(false));
    let sim = VsrSimCluster::new(
        &refs,
        GroupId::from_label(b"bdd-snapshot-failure"),
        vsr_config,
        |_| JournalStateMachine::new(&fail),
        7,
    )
    .expect("init cluster");
    world.journal = Some(JournalCluster {
        sim,
        fail,
        requests: 0,
        compaction: None,
    });
}

#[given(regex = r#"^a simulated VSR cluster "([^"]+)" whose state snapshots can be made to fail$"#)]
fn given_journal_cluster(world: &mut VsrWorld, csv: String) {
    start(world, &csv, VsrConfig::lan());
}

#[given(
    regex = r#"^a simulated VSR cluster "([^"]+)" compacting every (\d+) operations whose snapshots can be made to fail$"#
)]
fn given_compacting_journal_cluster(world: &mut VsrWorld, csv: String, ops: u64) {
    start(world, &csv, VsrConfig::lan().with_snapshot_interval(ops));
}

#[given(regex = r#"^the journal entries "([^"]+)" are committed$"#)]
#[when(regex = r#"^the journal entries "([^"]+)" are committed$"#)]
fn commit_entries(world: &mut VsrWorld, csv: String) {
    let cluster = journal_cluster(world);
    for entry in split_csv(&csv) {
        cluster.requests += 1;
        let primary = cluster.sim.primary_name().expect("primary");
        cluster.sim.propose(
            &primary,
            ClientId(1),
            RequestId(cluster.requests),
            entry.into_bytes(),
        );
        cluster.sim.run_until_quiescent(1_000).expect("commit");
    }
}

#[when("snapshots start failing")]
fn snapshots_fail(world: &mut VsrWorld) {
    journal_cluster(world).fail.store(true, Ordering::SeqCst);
}

#[when("snapshots recover")]
fn snapshots_recover(world: &mut VsrWorld) {
    journal_cluster(world).fail.store(false, Ordering::SeqCst);
}

#[when("snapshots start failing and the primary compacts its log")]
fn fail_and_compact(world: &mut VsrWorld) {
    snapshots_fail(world);
    let cluster = journal_cluster(world);
    let primary = cluster.sim.primary_name().expect("primary");
    cluster.compaction = Some(cluster.sim.compact_replica(&primary));
}

/// Adds journal replica `name` and proposes the configuration that makes it a voter.
fn propose_join(cluster: &mut JournalCluster, name: &str) {
    let primary = cluster.sim.primary_name().expect("primary");
    let journal = JournalStateMachine::new(&cluster.fail);
    let joining = cluster
        .sim
        .add_joining_replica(name, journal)
        .expect("join");
    let mut voters = cluster
        .sim
        .engine(&primary)
        .expect("primary")
        .config()
        .voters()
        .to_vec();
    voters.push(joining);
    cluster
        .sim
        .propose_reconfiguration(&primary, ReplicaConfig::new(voters).expect("config"));
}

#[when(regex = r#"^snapshots start failing and replica "([^"]+)" joins the cluster$"#)]
fn fail_and_join(world: &mut VsrWorld, name: String) {
    snapshots_fail(world);
    let cluster = journal_cluster(world);
    propose_join(cluster, &name);
    cluster.sim.run_until_quiescent(5_000).expect("reconfigure");
}

#[when(regex = r#"^replica "([^"]+)" joins while cut off from the cluster$"#)]
fn join_cut_off(world: &mut VsrWorld, name: String) {
    let cluster = journal_cluster(world);
    propose_join(cluster, &name);
    cluster.sim.isolate(&name);
    cluster.sim.run_until_quiescent(5_000).expect("reconfigure");
}

#[when("the journal cluster network heals")]
fn heal_journal_network(world: &mut VsrWorld) {
    let cluster = journal_cluster(world);
    cluster.sim.heal_all();
    // Long enough for many heartbeats and retransmissions.
    cluster.sim.advance_by(10_000).expect("advance after heal");
}

#[then(regex = r#"^replica "([^"]+)" is in epoch (\d+)$"#)]
fn then_epoch(world: &mut VsrWorld, name: String, epoch: u64) {
    let engine = journal_cluster(world).sim.engine(&name).expect("replica");
    assert_eq!(engine.epoch().0, epoch, "replica {name}");
}

#[then("the compaction fails with a state machine error")]
fn then_compaction_failed(world: &mut VsrWorld) {
    let outcome = journal_cluster(world).compaction.take().expect("compacted");
    let err = outcome.expect_err("compaction must fail");
    assert!(err.is_state_machine(), "got {err:?}");
}

#[then(regex = r"^the primary still holds (\d+) log entries and no snapshot$")]
fn then_log_kept(world: &mut VsrWorld, expected: usize) {
    let cluster = journal_cluster(world);
    let primary = cluster.sim.primary_name().expect("primary");
    let engine = cluster.sim.engine(&primary).expect("primary");
    assert_eq!(engine.snapshot_op(), OpNumber(0));
    assert_eq!(engine.log_entries().len(), expected);
}

#[then(regex = r#"^replica "([^"]+)" has not applied any operation without its entries$"#)]
fn then_no_empty_state(world: &mut VsrWorld, name: String) {
    let engine = journal_cluster(world).sim.engine(&name).expect("replica");
    let journal = &engine.state_machine().entries;
    assert!(
        engine.applied_op() == OpNumber(0) || !journal.is_empty(),
        "applied_op {} with an empty journal",
        engine.applied_op()
    );
}

#[then(regex = r#"^replica "([^"]+)" holds the journal "([^"]+)"$"#)]
fn then_journal(world: &mut VsrWorld, name: String, csv: String) {
    let engine = journal_cluster(world).sim.engine(&name).expect("replica");
    assert_eq!(engine.state_machine().entries, split_csv(&csv));
}
