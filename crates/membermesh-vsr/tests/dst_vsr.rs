//! Deterministic simulation (DST) suite exercising fault injection, partitions, view
//! changes, leases, linearizable reads, and single-step epoch reconfiguration in `membermesh-vsr`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use membermesh_vsr::{
    ClientId, GroupId, LeaderOnlyStateMachine, OpNumber, ReplicaConfig, RequestId, ViewNumber,
    VsrConfig, VsrError, VsrFaultProfile, VsrSimCluster,
};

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
            Some(Err(VsrError::LeaseExpired))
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
