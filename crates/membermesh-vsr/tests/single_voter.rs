//! Every operation of a live runtime and its KV store, against a cluster of one.

#![expect(
    clippy::expect_used,
    reason = "test harness helpers: a failed expectation should fail the test"
)]

use std::time::Duration;

use membermesh::core::{PeerId, SimInstant};
use membermesh::peer_id_from_endpoint;
use membermesh_testkit::cluster::LocalIrohCluster;
use membermesh_vsr::{
    CasCondition, ClientId, GroupId, KvMutation, KvResponse, MemoryStorage, RedbKvStateMachine,
    ReplicaConfig, RequestId, VSR_ALPN, VsrConfig, VsrEngine, VsrKvStore, VsrRuntime,
    VsrRuntimeConfig,
};

async fn write_every_way(store: &VsrKvStore) {
    let key = || b"a".to_vec();
    let (_, put) = store.put(key(), b"1".to_vec()).await.expect("put");
    assert!(matches!(put, KvResponse::Put { revision: 1, .. }));
    store
        .put_or_forward(key(), b"2".to_vec())
        .await
        .expect("put or forward");
    store
        .compare_and_swap(key(), CasCondition::Version(2), Some(b"3".to_vec()))
        .await
        .expect("swap");
    store
        .compare_and_swap_or_forward(key(), CasCondition::Version(3), Some(b"4".to_vec()))
        .await
        .expect("swap or forward");
    let mutation = || {
        vec![KvMutation::Put {
            key: b"b".to_vec(),
            value: b"x".to_vec(),
        }]
    };
    store.batch(mutation()).await.expect("batch");
    store
        .batch_or_forward(mutation())
        .await
        .expect("batch or forward");
}

async fn assert_every_operation_is_closed(runtime: &VsrRuntime<RedbKvStateMachine>, peer: PeerId) {
    runtime.shutdown().await;
    runtime.shutdown().await;
    let request = (ClientId(1), RequestId(1_000));
    let write = || b"late".to_vec();
    assert!(
        runtime
            .propose(request.0, request.1, write())
            .await
            .expect_err("closed")
            .is_closed()
    );
    assert!(
        runtime
            .propose_or_forward(request.0, request.1, write())
            .await
            .expect_err("closed")
            .is_closed()
    );
    assert!(
        runtime
            .linearizable_read()
            .await
            .expect_err("closed")
            .is_closed()
    );
    assert!(
        runtime
            .read_or_forward(true)
            .await
            .expect_err("closed")
            .is_closed()
    );
    let voters = ReplicaConfig::new(vec![peer]).expect("one voter");
    assert!(
        runtime
            .propose_reconfiguration(voters)
            .await
            .expect_err("closed")
            .is_closed()
    );
    assert!(runtime.compact_now().await.is_err());
    assert!(runtime.status().await.is_err());
    assert!(
        runtime
            .state_machine_snapshot()
            .await
            .expect_err("closed")
            .is_closed()
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_single_voter_serves_every_operation_until_it_shuts_down() {
    let group_id = GroupId::from_label(b"single-voter");
    let mut cluster = LocalIrohCluster::new();
    let (secret, endpoint) = cluster.bind_endpoint("r0").await.expect("bind");
    let peer = peer_id_from_endpoint(endpoint.id());
    let voters = ReplicaConfig::new(vec![peer]).expect("one voter");
    let machine = RedbKvStateMachine::in_memory().expect("in memory");
    let reader = machine.reader();
    let engine = VsrEngine::new(
        group_id,
        peer,
        voters,
        VsrConfig::lan(),
        machine,
        SimInstant(0),
    )
    .expect("engine");
    let (prepared, protocol) = VsrRuntime::prepare(
        endpoint.clone(),
        engine,
        Box::new(MemoryStorage::new()),
        VsrRuntimeConfig::new(group_id).with_rpc_timeout(Duration::from_secs(20)),
    )
    .expect("prepare");
    assert!(format!("{prepared:?}").contains("PreparedVsrRuntime"));
    let router = iroh::protocol::Router::builder(endpoint.clone())
        .accept(VSR_ALPN, protocol)
        .spawn();
    cluster.insert_node("r0", secret, endpoint, Some(router));
    let runtime = prepared.start();
    let mut events = runtime.subscribe();
    let store = VsrKvStore::new(runtime.clone(), reader, ClientId(1));
    assert!(format!("{:?}", store.runtime()).contains("VsrRuntime"));

    write_every_way(&store).await;

    let (_, entry) = store.get_linearizable(b"a").await.expect("get");
    assert_eq!(entry.map(|e| e.value), Some(b"4".to_vec()));
    let (_, entry) = store.get_leased(b"a").await.expect("leased get");
    assert!(entry.is_some());
    let (_, entry) = store.get_at_linearizable(b"a", 1).await.expect("get at");
    assert_eq!(entry.map(|e| e.value), Some(b"1".to_vec()));
    let (_, entries) = store.scan_prefix_linearizable(b"b").await.expect("prefix");
    assert_eq!(entries.len(), 1);
    let (_, entries) = store
        .scan_range_linearizable(b"a", b"c")
        .await
        .expect("range");
    assert_eq!(entries.len(), 2);

    let (_, deleted) = store.delete(b"a".to_vec()).await.expect("delete");
    assert!(matches!(deleted, KvResponse::Delete { .. }));
    store
        .delete_or_forward(b"b".to_vec())
        .await
        .expect("delete or forward");
    let (_, compacted) = store.compact_revisions(2).await.expect("compact");
    assert!(matches!(compacted, KvResponse::Compact { .. }));
    assert!(store.reader().is_empty().expect("reader"));

    runtime.read_or_forward(true).await.expect("read index");
    runtime.read_or_forward(false).await.expect("lease read");
    assert!(runtime.compact_now().await.expect("compact").is_some());
    let snapshot = runtime.state_machine_snapshot().await.expect("snapshot");
    assert_ne!(snapshot, Vec::<u8>::new());
    assert!(runtime.status().await.is_ok());
    assert!(events.try_recv().is_ok());

    runtime.shutdown().await;
    assert_every_operation_is_closed(&runtime, peer).await;
    cluster.shutdown_all().await;
}
