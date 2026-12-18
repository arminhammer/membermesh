//! Live 3-node SWIM + VSR Autopilot auto-promotion and signed leader discovery example.
//!
//! Run with:
//! ```bash
//! cargo run -p membermesh-vsr --example vsr_swim_autopilot --locked
//! ```

use std::{
    error::Error,
    time::{Duration, Instant},
};

use iroh::{Endpoint, RelayMode, endpoint::presets, protocol::Router};
use iroh_gossip::{Gossip, TopicId};
use membermesh::core::{MemberMetadata, ProtocolConfig, SimInstant};
use membermesh::{MemberMesh, SYNC_ALPN, peer_id_from_endpoint};
use membermesh_vsr::{
    AutopilotConfig, ClientId, EpochNumber, GroupId, LeaderOnlyStateMachine, MemoryStorage,
    ReplicaConfig, RequestId, VSR_ALPN, VsrConfig, VsrEngine, VsrRuntime, VsrRuntimeConfig,
    discover_vsr_leader,
};

struct Cluster {
    endpoints: Vec<Endpoint>,
    routers: Vec<Router>,
    meshes: Vec<MemberMesh>,
    runtimes: Vec<VsrRuntime<LeaderOnlyStateMachine>>,
}

async fn start_cluster(
    topic_id: TopicId,
    group_id: GroupId,
    autopilot: &AutopilotConfig,
) -> Result<Cluster, Box<dyn Error>> {
    let mut endpoints = Vec::with_capacity(3);
    let mut routers = Vec::with_capacity(3);
    let mut prepared_meshes = Vec::with_capacity(3);
    let mut prepared_runtimes = Vec::with_capacity(3);

    for idx in 0..3 {
        let ep = Endpoint::builder(presets::Minimal)
            .relay_mode(RelayMode::Disabled)
            .bind()
            .await?;
        let local_peer = peer_id_from_endpoint(ep.id());
        let gossip = Gossip::builder().spawn(ep.clone());

        let (prep_mesh, ctrl_proto) = MemberMesh::prepare_attach(
            ep.clone(),
            gossip.clone(),
            topic_id,
            ProtocolConfig::lan(),
            MemberMetadata::default(),
        );

        let engine = if idx == 0 {
            // Node 0 begins as a single-voter founding VSR group.
            VsrEngine::new(
                group_id,
                local_peer,
                ReplicaConfig::new(vec![local_peer])?,
                VsrConfig::lan(),
                LeaderOnlyStateMachine,
                SimInstant(0),
            )?
        } else {
            // Joining spares discover the primary and receive EpochTransition snapshots via Autopilot.
            VsrEngine::new_joining(
                group_id,
                local_peer,
                ReplicaConfig::new(vec![local_peer])?,
                VsrConfig::lan(),
                LeaderOnlyStateMachine,
                SimInstant(0),
            )?
        };

        let (prep_vsr, vsr_proto) = VsrRuntime::prepare(
            ep.clone(),
            engine,
            Box::new(MemoryStorage::default()),
            VsrRuntimeConfig::new(group_id)
                .with_autopilot(autopilot.clone())
                .with_rpc_timeout(Duration::from_secs(10)),
        )?;

        let router = Router::builder(ep.clone())
            .accept(iroh_gossip::ALPN, gossip)
            .accept(SYNC_ALPN, ctrl_proto)
            .accept(VSR_ALPN, vsr_proto)
            .spawn();

        endpoints.push(ep);
        routers.push(router);
        prepared_meshes.push(prep_mesh);
        prepared_runtimes.push(prep_vsr);
    }

    let founder_addr = endpoints.first().ok_or("missing founder endpoint")?.addr();

    let mut meshes = Vec::with_capacity(3);
    let mut runtimes = Vec::with_capacity(3);

    for (idx, (prep_mesh, prep_vsr)) in prepared_meshes
        .into_iter()
        .zip(prepared_runtimes)
        .enumerate()
    {
        let bootstrap = if idx == 0 {
            Vec::new()
        } else {
            vec![founder_addr.clone()]
        };
        let mesh = prep_mesh.start(bootstrap).await?;
        let runtime = prep_vsr.with_mesh(mesh.clone()).start();
        meshes.push(mesh);
        runtimes.push(runtime);
    }
    Ok(Cluster {
        endpoints,
        routers,
        meshes,
        runtimes,
    })
}

async fn wait_for_promotion(
    runtimes: &[VsrRuntime<LeaderOnlyStateMachine>],
) -> Result<(), Box<dyn Error>> {
    let deadline = Instant::now()
        .checked_add(Duration::from_secs(15))
        .ok_or("deadline out of range")?;
    loop {
        let mut all_promoted = true;
        for rt in runtimes {
            let status = rt.status().await?;
            if status.config.len() < 3 || status.epoch < EpochNumber(2) {
                all_promoted = false;
                break;
            }
        }
        if all_promoted {
            break;
        }
        if Instant::now() >= deadline {
            return Err("timed out waiting for Autopilot to promote 3 voters".into());
        }
        tokio::time::sleep(Duration::from_millis(80)).await;
    }
    Ok(())
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let topic_id = TopicId::from_bytes(*blake3::hash(b"example-vsr-autopilot").as_bytes());
    let group_id = GroupId::from_label(b"example-vsr-autopilot");
    let autopilot = AutopilotConfig {
        target_voters: 3,
        min_quorum: 1,
        min_peer_stability: Duration::from_millis(200),
        dead_peer_grace: Duration::from_secs(30),
        reconcile_interval: Duration::from_millis(150),
    };

    let Cluster {
        endpoints,
        routers,
        meshes,
        runtimes,
    } = start_cluster(topic_id, group_id, &autopilot).await?;

    println!("=== Founding 1-voter node + 2 SWIM joining spares started ===");

    wait_for_promotion(&runtimes).await?;

    for (idx, rt) in runtimes.iter().enumerate() {
        let st = rt.status().await?;
        println!(
            "Node {idx}: epoch={}, view={}, voters={}, is_primary={}, commit_op={}",
            st.epoch,
            st.view,
            st.config.len(),
            st.is_primary,
            st.commit_op
        );
    }

    let follower_mesh = meshes.get(2).ok_or("missing node 2 mesh")?;
    let follower_rt = runtimes.get(2).ok_or("missing node 2 runtime")?;

    let announcement_deadline = Instant::now()
        .checked_add(Duration::from_secs(10))
        .ok_or("deadline out of range")?;
    let announcement = loop {
        if let Some(ann) = discover_vsr_leader(follower_mesh, group_id).await? {
            break ann;
        }
        if Instant::now() >= announcement_deadline {
            return Err("timed out waiting for signed SWIM leader announcement".into());
        }
        tokio::time::sleep(Duration::from_millis(80)).await;
    };
    println!(
        "Signed VSR leader discovered via SWIM metadata: primary={} epoch={} view={}",
        announcement.payload.primary.fmt_short(),
        announcement.payload.epoch,
        announcement.payload.view
    );

    let forwarded = follower_rt
        .propose_or_forward(ClientId(99), RequestId(1), b"autopilot-write".to_vec())
        .await?;
    println!(
        "Forwarded write committed across promoted 3-voter quorum: op={}, token={:?}",
        forwarded.op, forwarded.token
    );

    for rt in runtimes {
        rt.shutdown().await;
    }
    for mesh in meshes {
        mesh.leave().await?;
        mesh.shutdown().await;
    }
    for router in routers {
        router.shutdown().await?;
    }
    for ep in endpoints {
        ep.close().await;
    }

    println!("=== SWIM + VSR Autopilot example finished ===");
    Ok(())
}
