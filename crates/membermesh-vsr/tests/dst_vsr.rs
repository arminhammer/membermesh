//! Deterministic simulation (DST) suite exercising fault injection, partitions, view
//! changes, leases, linearizable reads, and single-step epoch reconfiguration in `membermesh-vsr`.

#![expect(
    clippy::unwrap_used,
    reason = "test harness helpers: a failed expectation should fail the test"
)]

use std::collections::BTreeMap;

use membermesh::core::{ClaimSigner as _, SimInstant};
use membermesh_vsr::{
    CasCondition, ClientId, Ed25519Signer, Ed25519Verifier, EpochNumber, EpochTransitionMsg,
    FencingToken, GroupId, KvCommand, KvMutation, KvResponse, LeaderOnlyStateMachine, OpNumber,
    RedbKvStateMachine, ReplicaConfig, ReplicaStatus, RequestId, SignedVsrEnvelope, StateMachine,
    StateMachineError, ViewNumber, VsrConfig, VsrEngine, VsrFaultProfile, VsrInput, VsrMessage,
    VsrSimCluster,
};

#[derive(Clone, Default, Debug, PartialEq, Eq)]
struct KvStateMachine {
    map: BTreeMap<String, String>,
}

impl StateMachine for KvStateMachine {
    type Output = Option<String>;

    fn apply(&mut self, _token: FencingToken, command: &[u8]) -> Self::Output {
        let text = std::str::from_utf8(command).ok()?;
        let (k, v) = text.split_once('=')?;
        self.map.insert(k.to_owned(), v.to_owned());
        Some(v.to_owned())
    }

    fn snapshot(&self) -> Result<Vec<u8>, StateMachineError> {
        postcard::to_allocvec(&self.map)
            .map_err(|err| StateMachineError::with_cause("failed to encode snapshot", err))
    }

    fn restore(&mut self, snapshot: &[u8]) -> Result<(), StateMachineError> {
        if snapshot.is_empty() {
            self.map.clear();
            return Ok(());
        }
        self.map = postcard::from_bytes(snapshot)
            .map_err(|err| StateMachineError::with_cause("invalid snapshot", err))?;
        Ok(())
    }
}

#[test]
fn dst_survives_packet_loss_and_reordering_across_seeds() {
    for seed in 1..=8 {
        let mut cluster = VsrSimCluster::new(
            &["r0", "r1", "r2", "r3", "r4"],
            GroupId::from_label(b"dst-packet-loss"),
            VsrConfig::lan(),
            |_| LeaderOnlyStateMachine,
            seed,
        )
        .expect("init cluster");
        cluster.set_fault_profile(VsrFaultProfile {
            drop_pct: 20,
            net_min_ms: 1,
            net_max_ms: 35,
            persist_min_ms: 1,
            persist_max_ms: 8,
        });

        for seq in 1..=12 {
            let primary = cluster.primary_name().unwrap_or_else(|| "r0".to_owned());
            cluster.propose(
                &primary,
                ClientId(1),
                RequestId(seq),
                format!("op-{seq}").into_bytes(),
            );
            cluster.advance_by(80).expect("invariant hold mid-run");
        }
        cluster.run_until_quiescent(4_000).expect("settle");

        // All replicas must stay invariant-clean; verify strong progress on majority.
        let committed_max = ["r0", "r1", "r2", "r3", "r4"]
            .iter()
            .map(|n| cluster.engine(n).unwrap().commit_op())
            .max()
            .unwrap();
        assert!(
            committed_max >= OpNumber(10),
            "seed {seed}: expected >=10 commits despite 20% drop, got {committed_max}"
        );
    }
}

#[test]
fn dst_partition_view_change_lease_expiry_and_heal() {
    for seed in 10..=15 {
        let mut cluster = VsrSimCluster::new(
            &["r0", "r1", "r2"],
            GroupId::from_label(b"dst-partition-heal"),
            VsrConfig::lan(),
            |_| LeaderOnlyStateMachine,
            seed,
        )
        .expect("init cluster");

        // Establish initial lease & commit op 1.
        cluster.propose(
            "r0",
            ClientId(1),
            RequestId(1),
            b"before-partition".to_vec(),
        );
        cluster.advance_by(120).expect("initial commit & heartbeat");
        assert!(cluster.engine("r0").unwrap().is_lease_valid(cluster.now()));
        cluster.request_leased_read("r0", 1);
        assert!(matches!(cluster.read_result("r0", 1), Some(Ok(_))));

        // Isolate r0 and advance past view-change timeout.
        cluster.isolate("r0");
        cluster.advance_by(500).expect("view change in majority");

        // Majority elects r1 in view >= 1.
        let new_primary = cluster.primary_name().expect("new majority primary");
        assert_eq!(new_primary, "r1");
        assert!(cluster.engine("r1").unwrap().view() >= ViewNumber(1));

        // Former primary's lease must have expired and linearizable reads must fail.
        assert!(!cluster.engine("r0").unwrap().is_lease_valid(cluster.now()));
        cluster.request_leased_read("r0", 2);
        assert!(matches!(
            cluster.read_result("r0", 2),
            Some(Err(e)) if e.is_lease_expired()
        ));
        cluster.request_linearizable_read("r0", 3);
        cluster.advance_by(400).expect("read timeout");
        assert!(matches!(cluster.read_result("r0", 3), Some(Err(_))));

        // Majority keeps committing cleanly.
        cluster.propose(
            "r1",
            ClientId(1),
            RequestId(2),
            b"during-partition".to_vec(),
        );
        cluster.run_until_quiescent(1_000).expect("commit on r1");
        cluster.request_linearizable_read("r1", 4);
        cluster.run_until_quiescent(500).expect("read on r1");
        assert!(
            matches!(cluster.read_result("r1", 4), Some(Ok(tok)) if tok.commit_op >= OpNumber(2))
        );

        // Heal partition: invariants remain intact and r0 steps up to current view.
        cluster.heal_all();
        cluster.advance_by(300).expect("heal and sync");
        assert_eq!(cluster.engine("r0").unwrap().commit_op(), OpNumber(2));
        assert_eq!(
            cluster.engine("r0").unwrap().view(),
            cluster.engine("r1").unwrap().view()
        );
    }
}

#[test]
fn dst_epoch_reconfiguration_expand_and_shrink_voters() {
    let mut cluster = VsrSimCluster::new(
        &["r0", "r1", "r2"],
        GroupId::from_label(b"dst-reconfig"),
        VsrConfig::lan(),
        |_| LeaderOnlyStateMachine,
        99,
    )
    .expect("init");

    cluster.propose("r0", ClientId(1), RequestId(1), b"v1".to_vec());
    cluster.run_until_quiescent(500).expect("commit v1");

    // Expand 3 -> 4 voters.
    let r3_id = cluster
        .add_joining_replica("r3", LeaderOnlyStateMachine)
        .expect("join r3");
    let mut v4: Vec<_> = cluster.engine("r0").unwrap().config().voters().to_vec();
    v4.push(r3_id);
    cluster.propose_reconfiguration("r0", ReplicaConfig::new(v4).unwrap());
    cluster
        .run_until_quiescent(1_000)
        .expect("reconfig epoch 1");
    assert_eq!(cluster.engine("r3").unwrap().epoch().0, 1);

    // Shrink 4 -> 3 by removing r1.
    let v3: Vec<_> = ["r0", "r2", "r3"]
        .iter()
        .map(|n| cluster.peer_id(n).unwrap())
        .collect();
    cluster.propose_reconfiguration("r0", ReplicaConfig::new(v3.clone()).unwrap());
    cluster
        .run_until_quiescent(1_000)
        .expect("reconfig epoch 2");

    for n in ["r0", "r2", "r3"] {
        let eng = cluster.engine(n).unwrap();
        assert_eq!(eng.epoch().0, 2);
        assert_eq!(eng.config().voters(), v3.as_slice());
    }

    cluster.propose("r0", ClientId(1), RequestId(2), b"v2".to_vec());
    cluster
        .run_until_quiescent(1_000)
        .expect("commit v2 in epoch 2");
    for n in ["r0", "r2", "r3"] {
        assert_eq!(cluster.engine(n).unwrap().commit_op(), OpNumber(4));
    }
    // Check unused PeerId import cleanly.
    assert_eq!(cluster.peer_id("r3"), Some(r3_id));
}

#[test]
fn dst_durable_crash_and_restart_preserves_state_and_safety() {
    for seed in 20..=24 {
        let mut cluster = VsrSimCluster::new(
            &["r0", "r1", "r2", "r3", "r4"],
            GroupId::from_label(b"dst-durable-restart"),
            VsrConfig::lan().with_snapshot_interval(3),
            |_| KvStateMachine::default(),
            seed,
        )
        .expect("init cluster");
        cluster.set_fault_profile(VsrFaultProfile {
            drop_pct: 10,
            net_min_ms: 1,
            net_max_ms: 20,
            persist_min_ms: 1,
            persist_max_ms: 6,
        });

        let batch1 = ["k1=v1", "k2=v2", "k1=v1b", "k3=v3", "k4=v4"];
        for (idx, cmd) in batch1.iter().enumerate() {
            let primary = cluster.primary_name().unwrap_or_else(|| "r0".to_owned());
            cluster.propose(
                &primary,
                ClientId(1),
                RequestId(u64::try_from(idx + 1).unwrap()),
                cmd.as_bytes().to_vec(),
            );
            cluster.advance_by(70).expect("batch1 step");
        }
        cluster.run_until_quiescent(2_000).expect("settle batch1");

        // Crash backup r1 and primary, let quorum elect new view, then durably restart both.
        cluster.crash("r1");
        let old_primary = cluster.primary_name().expect("active primary");
        cluster.crash(&old_primary);
        cluster.advance_by(600).expect("failover view change");
        cluster.run_until_quiescent(1_500).expect("settle view");

        cluster
            .restart_durable("r1", KvStateMachine::default())
            .expect("durable restart r1");
        cluster
            .restart_durable(&old_primary, KvStateMachine::default())
            .expect("durable restart old_primary");

        let new_primary = cluster.primary_name().expect("new primary");
        cluster.propose(&new_primary, ClientId(1), RequestId(6), b"k5=v5".to_vec());
        cluster.propose(&new_primary, ClientId(1), RequestId(7), b"k6=v6".to_vec());
        cluster.advance_by(400).expect("heartbeat catch-up");
        cluster.run_until_quiescent(3_000).expect("settle batch2");

        let ref_snap = cluster
            .engine("r0")
            .unwrap()
            .state_machine()
            .snapshot()
            .expect("snapshot");
        for name in ["r0", "r1", "r2", "r3", "r4"] {
            let eng = cluster.engine(name).unwrap();
            assert_eq!(eng.status(), ReplicaStatus::Normal);
            assert_eq!(eng.commit_op(), OpNumber(7), "seed {seed} replica {name}");
            assert_eq!(
                eng.state_machine().snapshot().expect("snapshot"),
                ref_snap,
                "seed {seed} snapshot mismatch on {name}"
            );
        }
        let kv: BTreeMap<String, String> = postcard::from_bytes(&ref_snap).expect("decode kv");
        assert_eq!(kv.get("k1").map(String::as_str), Some("v1b"));
        assert_eq!(kv.get("k6").map(String::as_str), Some("v6"));
    }
}

#[test]
fn dst_wiped_replica_recovers_via_vsr_recovery_and_becomes_primary() {
    for seed in 30..=34 {
        let mut cluster = VsrSimCluster::new(
            &["r0", "r1", "r2"],
            GroupId::from_label(b"dst-wiped-recovery"),
            VsrConfig::lan(),
            |_| KvStateMachine::default(),
            seed,
        )
        .expect("init cluster");

        for (i, cmd) in ["k1=v1", "k2=v2", "k1=v1b"].iter().enumerate() {
            cluster.propose(
                "r0",
                ClientId(1),
                RequestId(u64::try_from(i + 1).unwrap()),
                cmd.as_bytes().to_vec(),
            );
        }
        cluster
            .run_until_quiescent(1_500)
            .expect("commit initial 3");

        cluster.crash("r1");
        cluster
            .restart_wiped("r1", None, None, KvStateMachine::default())
            .expect("restart wiped r1");
        cluster.run_until_quiescent(1_500).expect("recover r1");

        let r1 = cluster.engine("r1").unwrap();
        assert_eq!(r1.status(), ReplicaStatus::Normal);
        assert_eq!(r1.commit_op(), OpNumber(3));
        assert_eq!(cluster.recovery_count("r1"), 1);
        assert_eq!(
            r1.state_machine().snapshot().expect("snapshot"),
            cluster
                .engine("r0")
                .unwrap()
                .state_machine()
                .snapshot()
                .expect("snapshot")
        );

        // Crash r0; recovered r1 leads view 1 and commits k4=v4 safely.
        cluster.crash("r0");
        cluster.advance_by(600).expect("view change after r0 crash");
        cluster.run_until_quiescent(1_000).expect("settle view 1");
        assert_eq!(cluster.primary_name().as_deref(), Some("r1"));
        assert!(cluster.engine("r1").unwrap().view() >= ViewNumber(1));

        cluster.propose("r1", ClientId(1), RequestId(4), b"k4=v4".to_vec());
        cluster.run_until_quiescent(1_000).expect("commit k4=v4");
        for name in ["r1", "r2"] {
            let eng = cluster.engine(name).unwrap();
            assert_eq!(eng.commit_op(), OpNumber(4));
            let kv: BTreeMap<String, String> =
                postcard::from_bytes(&eng.state_machine().snapshot().expect("snapshot"))
                    .expect("kv");
            assert_eq!(kv.get("k1").map(String::as_str), Some("v1b"));
            assert_eq!(kv.get("k4").map(String::as_str), Some("v4"));
        }
    }
}

#[test]
fn dst_compacted_primary_catches_up_lagging_backup_via_snapshot() {
    for seed in 40..=44 {
        let mut cluster = VsrSimCluster::new(
            &["r0", "r1", "r2"],
            GroupId::from_label(b"dst-snapshot-catchup"),
            VsrConfig::lan(),
            |_| KvStateMachine::default(),
            seed,
        )
        .expect("init cluster");

        cluster.isolate("r2");
        for (i, cmd) in ["a=1", "b=2", "a=10", "c=3", "d=4"].iter().enumerate() {
            cluster.propose(
                "r0",
                ClientId(1),
                RequestId(u64::try_from(i + 1).unwrap()),
                cmd.as_bytes().to_vec(),
            );
        }
        cluster
            .run_until_quiescent(1_500)
            .expect("commit 5 ops on majority");
        assert!(cluster.compact_replica("r0").expect("compact r0"));
        assert_eq!(cluster.engine("r0").unwrap().snapshot_op(), OpNumber(5));

        cluster.heal_all();
        cluster.propose("r0", ClientId(1), RequestId(6), b"e=5".to_vec());
        cluster
            .run_until_quiescent(2_000)
            .expect("r2 catches up via snapshot");

        let r0_snap = cluster
            .engine("r0")
            .unwrap()
            .state_machine()
            .snapshot()
            .expect("snapshot");
        let r2 = cluster.engine("r2").unwrap();
        assert!(r2.snapshot_op() >= OpNumber(5));
        assert_eq!(r2.commit_op(), OpNumber(6));
        assert_eq!(r2.state_machine().snapshot().expect("snapshot"), r0_snap);
    }
}

fn large_kv_command(idx: usize, value_len: usize) -> Vec<u8> {
    let mut val = String::with_capacity(value_len);
    for pos in 0..value_len {
        let offset = u8::try_from(idx.saturating_add(pos) % 26).unwrap();
        let ch = char::from(b'a'.saturating_add(offset));
        val.push(ch);
    }
    format!("big-{idx:02}={val}").into_bytes()
}

#[test]
fn dst_chunked_snapshot_catchup_under_packet_loss_and_reordering() {
    let vsr_cfg = VsrConfig::lan()
        .with_snapshot_chunk_bytes(512)
        .with_inline_snapshot_threshold(256);

    for seed in 50..=53 {
        let mut cluster = VsrSimCluster::new(
            &["r0", "r1", "r2"],
            GroupId::from_label(b"dst-chunked-catchup"),
            vsr_cfg.clone(),
            |_| KvStateMachine::default(),
            seed,
        )
        .expect("init cluster");

        cluster.isolate("r2");
        for i in 1..=8_usize {
            cluster.propose(
                "r0",
                ClientId(1),
                RequestId(u64::try_from(i).unwrap()),
                large_kv_command(i, 2048),
            );
        }
        cluster
            .run_until_quiescent(2_500)
            .expect("commit 8 large ops on majority");
        assert!(cluster.compact_replica("r0").expect("compact r0"));
        assert!(cluster.compact_replica("r1").expect("compact r1"));
        assert!(
            cluster
                .engine("r0")
                .unwrap()
                .state_machine()
                .snapshot()
                .expect("snapshot")
                .len()
                > 16 * 1024
        );

        cluster.set_fault_profile(VsrFaultProfile {
            drop_pct: 20,
            net_min_ms: 1,
            net_max_ms: 25,
            persist_min_ms: 1,
            persist_max_ms: 5,
        });
        cluster.heal_all();
        cluster
            .advance_by(1_500)
            .expect("advance chunked catchup under packet loss");
        let primary = cluster.primary_name().expect("active primary");
        cluster.propose(&primary, ClientId(1), RequestId(9), b"tail=done".to_vec());
        cluster
            .advance_by(1_500)
            .expect("advance post-catchup tail commit under packet loss");
        cluster
            .run_until_quiescent(5_000)
            .expect("r2 finishes multi-chunk snapshot catchup");

        let primary = cluster.primary_name().expect("active primary");
        let p_eng = cluster.engine(&primary).unwrap();
        let ref_snap = p_eng.state_machine().snapshot().expect("snapshot");
        let r2 = cluster.engine("r2").unwrap();
        assert!(
            r2.snapshot_op() >= OpNumber(8),
            "seed {seed}: r2 snap={} primary={primary} p_commit={} p_view={}",
            r2.snapshot_op(),
            p_eng.commit_op(),
            p_eng.view()
        );
        assert_eq!(r2.commit_op(), p_eng.commit_op(), "seed {seed}");
        assert!(r2.commit_op() >= OpNumber(9), "seed {seed}");
        assert_eq!(
            r2.state_machine().snapshot().expect("snapshot"),
            ref_snap,
            "seed {seed}"
        );
    }
}

#[test]
fn dst_chunked_snapshot_wiped_recovery_and_epoch_reconfiguration() {
    let vsr_cfg = VsrConfig::lan()
        .with_snapshot_chunk_bytes(512)
        .with_inline_snapshot_threshold(256);

    let mut cluster = VsrSimCluster::new(
        &["r0", "r1", "r2"],
        GroupId::from_label(b"dst-chunked-rec-reconfig"),
        vsr_cfg,
        |_| KvStateMachine::default(),
        61,
    )
    .expect("init cluster");

    for i in 1..=6_usize {
        cluster.propose(
            "r0",
            ClientId(1),
            RequestId(u64::try_from(i).unwrap()),
            large_kv_command(i, 2048),
        );
    }
    cluster.run_until_quiescent(2_500).expect("commit initial");
    assert!(cluster.compact_replica("r0").expect("compact r0"));
    assert!(
        cluster
            .engine("r0")
            .unwrap()
            .state_machine()
            .snapshot()
            .expect("snapshot")
            .len()
            > 12 * 1024
    );

    // 1. Wiped replica recovery over multi-chunk transfer.
    cluster.crash("r1");
    cluster
        .restart_wiped("r1", None, Some(4242), KvStateMachine::default())
        .expect("restart wiped r1");
    cluster
        .run_until_quiescent(5_000)
        .expect("r1 multi-chunk recovery");

    let r0_snap = cluster
        .engine("r0")
        .unwrap()
        .state_machine()
        .snapshot()
        .expect("snapshot");
    let r1 = cluster.engine("r1").unwrap();
    assert_eq!(r1.status(), ReplicaStatus::Normal);
    assert_eq!(r1.snapshot_op(), OpNumber(6));
    assert_eq!(r1.commit_op(), OpNumber(6));
    assert_eq!(r1.state_machine().snapshot().expect("snapshot"), r0_snap);

    // 2. Epoch reconfiguration adding 4th voter over multi-chunk EpochTransition transfer.
    let r3_id = cluster
        .add_joining_replica("r3", KvStateMachine::default())
        .expect("join r3");
    let mut v4: Vec<_> = cluster.engine("r0").unwrap().config().voters().to_vec();
    v4.push(r3_id);
    cluster.propose_reconfiguration("r0", ReplicaConfig::new(v4).unwrap());
    cluster
        .run_until_quiescent(5_000)
        .expect("r3 multi-chunk epoch transition");

    let r3 = cluster.engine("r3").unwrap();
    assert_eq!(r3.epoch().0, 1);
    assert_eq!(r3.status(), ReplicaStatus::Normal);
    assert_eq!(r3.commit_op(), OpNumber(7));
    assert_eq!(r3.state_machine().snapshot().expect("snapshot"), r0_snap);
}

#[test]
fn dst_chunked_snapshot_view_change_start_view() {
    let vsr_cfg = VsrConfig::lan()
        .with_snapshot_chunk_bytes(512)
        .with_inline_snapshot_threshold(256);

    let mut cluster = VsrSimCluster::new(
        &["r0", "r1", "r2"],
        GroupId::from_label(b"dst-chunked-start-view"),
        vsr_cfg,
        |_| KvStateMachine::default(),
        72,
    )
    .expect("init cluster");

    cluster.isolate("r2");
    for i in 1..=6_usize {
        cluster.propose(
            "r0",
            ClientId(1),
            RequestId(u64::try_from(i).unwrap()),
            large_kv_command(i, 2048),
        );
    }
    cluster
        .run_until_quiescent(2_500)
        .expect("commit 6 on r0+r1");
    assert!(cluster.compact_replica("r0").expect("compact r0"));
    assert!(cluster.compact_replica("r1").expect("compact r1"));

    // Crash r0, heal r2, and let view change elect r1 in view 1 (StartView transfers chunked snapshot to r2).
    cluster.crash("r0");
    cluster.heal_all();
    cluster.advance_by(1_000).expect("view change to r1");
    cluster
        .run_until_quiescent(5_000)
        .expect("r2 catches up via chunked StartView");

    assert_eq!(cluster.primary_name().as_deref(), Some("r1"));
    cluster.propose("r1", ClientId(1), RequestId(7), b"after=vc".to_vec());
    cluster
        .run_until_quiescent(2_000)
        .expect("commit in view 1");

    let r1_snap = cluster
        .engine("r1")
        .unwrap()
        .state_machine()
        .snapshot()
        .expect("snapshot");
    let r2 = cluster.engine("r2").unwrap();
    assert!(r2.snapshot_op() >= OpNumber(6));
    assert_eq!(r2.commit_op(), OpNumber(7));
    assert_eq!(r2.state_machine().snapshot().expect("snapshot"), r1_snap);
}

/// Put, overwrite, CAS (hit and conflict) and a batch.
fn propose_initial_mvcc_writes(cluster: &mut VsrSimCluster<RedbKvStateMachine>) {
    // 1. Put, overwrite, CAS (hit + conflict), and Batch.
    cluster.propose(
        "r0",
        ClientId(1),
        RequestId(1),
        KvCommand::Put {
            key: b"cfg/timeout".to_vec(),
            value: b"10s".to_vec(),
        }
        .encode()
        .unwrap(),
    );
    cluster.propose(
        "r0",
        ClientId(1),
        RequestId(2),
        KvCommand::Put {
            key: b"cfg/timeout".to_vec(),
            value: b"30s".to_vec(),
        }
        .encode()
        .unwrap(),
    );
    cluster.propose(
        "r0",
        ClientId(1),
        RequestId(3),
        KvCommand::CompareAndSwap {
            key: b"cfg/timeout".to_vec(),
            expected: CasCondition::ModRevision(2),
            new_value: Some(b"60s".to_vec()),
        }
        .encode()
        .unwrap(),
    );
    cluster.propose(
        "r0",
        ClientId(1),
        RequestId(4),
        KvCommand::CompareAndSwap {
            key: b"cfg/timeout".to_vec(),
            expected: CasCondition::ModRevision(2),
            new_value: Some(b"stale".to_vec()),
        }
        .encode()
        .unwrap(),
    );
    cluster.propose(
        "r0",
        ClientId(1),
        RequestId(5),
        KvCommand::Batch {
            mutations: vec![
                KvMutation::Put {
                    key: b"svc/a".to_vec(),
                    value: b"alpha".to_vec(),
                },
                KvMutation::Put {
                    key: b"svc/b".to_vec(),
                    value: b"beta".to_vec(),
                },
            ],
        }
        .encode()
        .unwrap(),
    );
}

#[test]
fn dst_redb_mvcc_kv_replication_cas_failover_and_streaming_compaction() {
    let vsr_cfg = VsrConfig::lan()
        .with_snapshot_chunk_bytes(512)
        .with_inline_snapshot_threshold(256);

    let mut cluster = VsrSimCluster::new(
        &["r0", "r1", "r2"],
        GroupId::from_label(b"dst-redb-mvcc-failover"),
        vsr_cfg,
        |_| RedbKvStateMachine::in_memory().expect("in_memory redb"),
        88,
    )
    .expect("init redb cluster");

    propose_initial_mvcc_writes(&mut cluster);
    cluster
        .run_until_quiescent(2_500)
        .expect("commit initial MVCC ops");

    // Verify CAS miss returned swapped: false deterministically.
    let cas_miss_resp = &cluster
        .committed("r0")
        .unwrap()
        .get(&OpNumber(4))
        .unwrap()
        .1;
    assert!(matches!(
        cas_miss_resp,
        KvResponse::CompareAndSwap { swapped: false, .. }
    ));

    // 2. Isolate r2, write 6 large blobs + MVCC compact through rev 2, compact VSR on r0 & r1.
    cluster.isolate("r2");
    for i in 0..6_u64 {
        let val = vec![b'X'; 2048];
        cluster.propose(
            "r0",
            ClientId(1),
            RequestId(6 + i),
            KvCommand::Put {
                key: format!("bulk/{i:02}").into_bytes(),
                value: val,
            }
            .encode()
            .unwrap(),
        );
    }
    cluster.propose(
        "r0",
        ClientId(1),
        RequestId(12),
        KvCommand::Compact { up_to_revision: 2 }.encode().unwrap(),
    );
    cluster
        .run_until_quiescent(3_000)
        .expect("commit bulk + mvcc compact");
    assert!(cluster.compact_replica("r0").expect("compact r0"));
    assert!(cluster.compact_replica("r1").expect("compact r1"));

    // 3. Crash r0, heal r2, view change to r1, stream redb chunked snapshot to r2, commit tail op.
    cluster.crash("r0");
    cluster.heal_all();
    cluster.advance_by(1_000).expect("view change to r1");
    cluster
        .run_until_quiescent(5_000)
        .expect("r2 catches up redb snapshot via StartView");

    assert_eq!(cluster.primary_name().as_deref(), Some("r1"));
    cluster.propose(
        "r1",
        ClientId(1),
        RequestId(13),
        KvCommand::Put {
            key: b"post/vc".to_vec(),
            value: b"ok".to_vec(),
        }
        .encode()
        .unwrap(),
    );
    cluster
        .run_until_quiescent(2_000)
        .expect("commit post/vc on r1+r2");

    let r1_sm = cluster.engine("r1").unwrap().state_machine();
    let r2_sm = cluster.engine("r2").unwrap().state_machine();
    assert_eq!(
        r2_sm.snapshot().expect("snapshot"),
        r1_sm.snapshot().expect("snapshot")
    );

    let r2_reader = r2_sm.reader();
    assert_eq!(
        r2_reader.get(b"cfg/timeout").unwrap().unwrap().value,
        b"60s"
    );
    assert_eq!(
        r2_reader.get_at(b"cfg/timeout", 2).unwrap().unwrap().value,
        b"30s"
    );
    assert!(matches!(
        r2_reader.get_at(b"cfg/timeout", 1),
        Err(ref e) if e.is_compacted()
    ));
    let svc_keys: Vec<_> = r2_reader
        .scan_prefix(b"svc/")
        .unwrap()
        .into_iter()
        .map(|e| e.key)
        .collect();
    assert_eq!(svc_keys, vec![b"svc/a".to_vec(), b"svc/b".to_vec()]);
    assert_eq!(r2_reader.get(b"post/vc").unwrap().unwrap().value, b"ok");
}

#[test]
fn dst_redb_mvcc_kv_wiped_recovery_and_epoch_reconfiguration() {
    let vsr_cfg = VsrConfig::lan()
        .with_snapshot_chunk_bytes(512)
        .with_inline_snapshot_threshold(256);

    let mut cluster = VsrSimCluster::new(
        &["r0", "r1", "r2"],
        GroupId::from_label(b"dst-redb-recovery-reconfig"),
        vsr_cfg,
        |_| RedbKvStateMachine::in_memory().expect("in_memory redb"),
        91,
    )
    .expect("init redb cluster");

    for i in 1..=6_u64 {
        cluster.propose(
            "r0",
            ClientId(1),
            RequestId(i),
            KvCommand::Put {
                key: format!("rec/{i:02}").into_bytes(),
                value: vec![u8::try_from(i + 40).unwrap(); 2048],
            }
            .encode()
            .unwrap(),
        );
    }
    cluster.run_until_quiescent(2_500).expect("commit 6 blobs");
    assert!(cluster.compact_replica("r0").expect("compact r0"));

    // Wiped replica recovery of r1 into fresh in-memory redb instance.
    cluster.crash("r1");
    cluster
        .restart_wiped(
            "r1",
            None,
            Some(9991),
            RedbKvStateMachine::in_memory().expect("fresh r1 redb"),
        )
        .expect("restart wiped r1");
    cluster
        .run_until_quiescent(5_000)
        .expect("r1 multi-chunk redb recovery");

    let r0_snap = cluster
        .engine("r0")
        .unwrap()
        .state_machine()
        .snapshot()
        .expect("snapshot");
    assert_eq!(
        cluster
            .engine("r1")
            .unwrap()
            .state_machine()
            .snapshot()
            .expect("snapshot"),
        r0_snap
    );

    // Expand cluster to 4 voters adding r3 with fresh in-memory redb.
    let r3_id = cluster
        .add_joining_replica(
            "r3",
            RedbKvStateMachine::in_memory().expect("fresh r3 redb"),
        )
        .expect("join r3");
    let mut v4 = cluster.engine("r0").unwrap().config().voters().to_vec();
    v4.push(r3_id);
    cluster.propose_reconfiguration("r0", ReplicaConfig::new(v4).unwrap());
    cluster
        .run_until_quiescent(5_000)
        .expect("r3 epoch transition with chunked redb snapshot");

    let r3 = cluster.engine("r3").unwrap();
    assert_eq!(r3.epoch().0, 1);
    assert_eq!(r3.status(), ReplicaStatus::Normal);
    assert_eq!(r3.state_machine().snapshot().expect("snapshot"), r0_snap);
}

#[test]
fn dst_redb_mvcc_kv_cross_view_catchup_produces_identical_fencing_tokens_and_snapshots() {
    let mut cluster = VsrSimCluster::new(
        &["r0", "r1", "r2"],
        GroupId::from_label(b"dst-redb-cross-view-token"),
        VsrConfig::lan(),
        |_| RedbKvStateMachine::in_memory().expect("in_memory redb"),
        109,
    )
    .expect("init redb cluster");

    // Isolate r2 while r0 & r1 commit op 1 in view 0 and r2 times out into ViewChange(view 1).
    cluster.isolate("r2");
    cluster.propose(
        "r0",
        ClientId(1),
        RequestId(1),
        KvCommand::Put {
            key: b"k1".to_vec(),
            value: b"v1".to_vec(),
        }
        .encode()
        .unwrap(),
    );
    cluster
        .advance_by(500)
        .expect("commit op 1 on r0/r1 and advance r2 into view 1");
    assert_eq!(cluster.engine("r0").unwrap().commit_op(), OpNumber(1));
    assert!(cluster.engine("r2").unwrap().view() >= ViewNumber(1));

    // Heal partition and converge across view >= 1.
    cluster.heal_all();
    cluster
        .run_until_quiescent(3_000)
        .expect("cross-view catch-up converges");

    let e0 = cluster.engine("r0").unwrap();
    let e1 = cluster.engine("r1").unwrap();
    let e2 = cluster.engine("r2").unwrap();
    assert!(e0.view() >= ViewNumber(1));
    assert_eq!(e1.view(), e0.view());
    assert_eq!(e2.view(), e0.view());
    assert_eq!(e2.commit_op(), OpNumber(1));

    let expected_snap = e0.state_machine().snapshot().expect("snapshot");
    assert_eq!(
        e1.state_machine().snapshot().expect("snapshot"),
        expected_snap
    );
    assert_eq!(
        e2.state_machine().snapshot().expect("snapshot"),
        expected_snap
    );

    let expected_token = FencingToken {
        epoch: EpochNumber(0),
        view: ViewNumber(0),
        commit_op: OpNumber(1),
    };
    assert_eq!(
        e0.state_machine()
            .reader()
            .get(b"k1")
            .unwrap()
            .unwrap()
            .fencing_token,
        expected_token
    );
    assert_eq!(
        e2.state_machine()
            .reader()
            .get(b"k1")
            .unwrap()
            .unwrap()
            .fencing_token,
        expected_token
    );
}

#[test]
fn a_replica_that_lost_its_state_ignores_an_epoch_transition() {
    let primary = Ed25519Signer::from_seed([1; 32]);
    let wiped = Ed25519Signer::from_seed([2; 32]);
    let config = ReplicaConfig::new(vec![primary.peer_id(), wiped.peer_id()]).expect("config");
    let group = GroupId::from_label(b"dst-wiped-transition");
    let mut engine = VsrEngine::new_recovering(
        group,
        wiped.peer_id(),
        config.clone(),
        VsrConfig::lan(),
        LeaderOnlyStateMachine,
        1,
        SimInstant(0),
    )
    .expect("engine");
    let transition = VsrMessage::EpochTransition(Box::new(EpochTransitionMsg {
        new_epoch: EpochNumber(1),
        new_config: config,
        commit_op: OpNumber(0),
        snapshot: Vec::new(),
        snapshot_descriptor: None,
        entries: Vec::new(),
    }));
    let envelope = SignedVsrEnvelope::sign(group, transition, &primary).expect("sign");

    engine.handle_input(
        SimInstant(1),
        VsrInput::envelope(envelope),
        &wiped,
        &Ed25519Verifier,
    );

    assert_eq!(engine.status(), ReplicaStatus::Recovering);
    assert_eq!(engine.epoch(), EpochNumber(0));
}

#[test]
fn fault_retries_after_reconfiguration_and_durable_restart() {
    for seed in [7, 99, 1234] {
        let mut cluster = VsrSimCluster::new(
            &["r0", "r1", "r2"],
            GroupId::from_label(b"retry-after-restart"),
            VsrConfig::lan(),
            |_| LeaderOnlyStateMachine,
            seed,
        )
        .unwrap();
        let mut voters = cluster.engine("r0").unwrap().config().voters().to_vec();
        voters.push(
            cluster
                .add_joining_replica("r3", LeaderOnlyStateMachine)
                .unwrap(),
        );
        let primary = cluster.primary_name().unwrap();
        cluster.propose_reconfiguration(&primary, ReplicaConfig::new(voters).unwrap());
        cluster.run_until_quiescent(2000).unwrap();
        let leader = cluster.primary_name().unwrap();
        assert_eq!(cluster.engine(&leader).unwrap().epoch(), EpochNumber(1));
        assert!(cluster.compact_replica(&leader).unwrap());
        for _ in 0..2 {
            cluster.propose(&leader, ClientId(7), RequestId(1), vec![42]);
        }
        cluster.run_until_quiescent(2000).unwrap();
        let committed = cluster.engine(&leader).unwrap().commit_op();
        assert_eq!(committed, OpNumber(2));
        cluster.crash(&leader);
        cluster
            .restart_durable(&leader, LeaderOnlyStateMachine)
            .unwrap();
        cluster.propose(&leader, ClientId(7), RequestId(1), vec![42]);
        cluster.run_until_quiescent(2000).unwrap();
        let restored = cluster.engine(&leader).unwrap();
        assert_eq!(restored.epoch(), EpochNumber(1));
        assert_eq!(restored.commit_op(), committed);
        assert_eq!(restored.applied_op(), committed);
        cluster.check_invariants().unwrap();
    }
}
