//! Public diagnostics and adding bootstrap peers after startup.

use std::time::Duration;

use iroh_gossip::{Gossip, TopicId};
use membermesh::{
    MemberMesh,
    core::{MemberMetadata, ProtocolConfig},
    peer_id_from_endpoint,
};
use membermesh_testkit::cluster::LocalIrohCluster;

#[tokio::test]
async fn prepared_debug_identifies_the_endpoint_and_topic() {
    let cluster = LocalIrohCluster::new();
    let (_, endpoint) = cluster.bind_endpoint("prepared").await.expect("bind");
    let gossip = Gossip::builder().spawn(endpoint.clone());
    let topic = TopicId::from_bytes([42; 32]);
    let (prepared, _control) = MemberMesh::prepare_attach(
        endpoint.clone(),
        gossip,
        topic,
        ProtocolConfig::lan(),
        MemberMetadata::default(),
    );

    let debug = format!("{prepared:?}");
    assert!(debug.starts_with("PreparedMemberMesh"));
    assert!(debug.contains(&format!("endpoint_id: {:?}", endpoint.id())));
    assert!(debug.contains(&format!("topic_id: {topic:?}")));
    endpoint.close().await;
}

#[tokio::test]
async fn join_connects_independent_nodes_and_reports_a_closed_actor() {
    let cluster = LocalIrohCluster::new();
    let topic = TopicId::from_bytes([43; 32]);
    let spawn = |endpoint| {
        MemberMesh::spawn_on_endpoint(
            endpoint,
            topic,
            ProtocolConfig::lan(),
            MemberMetadata::default(),
            Vec::new(),
        )
    };
    let (_, first) = cluster.bind_endpoint("first").await.expect("bind first");
    let (_, second) = cluster.bind_endpoint("second").await.expect("bind second");
    let seed = spawn(first).await.expect("start seed");
    let node = spawn(second).await.expect("start independent node");
    assert_eq!(node.members().await.expect("initial roster").len(), 1);
    assert!(node.address_lookup().get_endpoint_info(seed.id()).is_none());

    node.join([seed.addr()]).await.expect("join after startup");
    assert!(node.address_lookup().get_endpoint_info(seed.id()).is_some());
    tokio::time::timeout(Duration::from_secs(10), async {
        for (observer, peer) in [(&node, &seed), (&seed, &node)] {
            let expected = peer_id_from_endpoint(peer.id());
            while !observer
                .members()
                .await
                .expect("roster")
                .iter()
                .any(|m| m.peer_id == expected)
            {
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        }
    })
    .await
    .expect("both nodes discover one another");

    node.shutdown().await;
    assert!(
        node.join([seed.addr()])
            .await
            .expect_err("actor closed")
            .is_closed()
    );
    seed.shutdown().await;
}
