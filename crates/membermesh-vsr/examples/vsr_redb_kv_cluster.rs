//! Live 3-node `iroh` VSR + on-disk `RedbKvStateMachine` MVCC cluster example.
//!
//! Run with:
//! ```bash
//! cargo run -p membermesh-vsr --example vsr_redb_kv_cluster --locked
//! ```

use std::{
    error::Error,
    fs,
    path::PathBuf,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use iroh::{
    Endpoint, RelayMode, address_lookup::memory::MemoryLookup, endpoint::presets, protocol::Router,
};
use membermesh::core::SimInstant;
use membermesh::peer_id_from_endpoint;
use membermesh_vsr::{
    CasCondition, ClientId, FileWalStorage, GroupId, KvMutation, RedbKvStateMachine, ReplicaConfig,
    VSR_ALPN, VsrConfig, VsrEngine, VsrKvStore, VsrRuntime, VsrRuntimeConfig, WalLoadMode,
};

struct TempClusterDir {
    path: PathBuf,
}

impl TempClusterDir {
    fn create() -> Result<Self, Box<dyn Error>> {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or(Duration::ZERO)
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "membermesh-vsr-redb-example-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&path)?;
        Ok(Self { path })
    }
}

impl Drop for TempClusterDir {
    fn drop(&mut self) {
        if let Err(err) = fs::remove_dir_all(&self.path) {
            eprintln!("could not remove {}: {err}", self.path.display());
        }
    }
}

async fn run_demo(primary: &VsrKvStore, backup: &VsrKvStore) -> Result<(), Box<dyn Error>> {
    println!("=== 3-node VSR + redb MVCC KV cluster started ===");

    let (tok1, resp1) = primary
        .put(b"service/db".to_vec(), b"10.0.0.1:5432".to_vec())
        .await?;
    println!("1. Put service/db (rev 1) -> token={tok1:?}, resp={resp1:?}");

    let (tok2, _) = primary
        .put(b"service/db".to_vec(), b"10.0.0.2:5432".to_vec())
        .await?;
    println!("2. Overwrite service/db (rev 2) -> token={tok2:?}");

    let (cas_tok, cas_resp) = primary
        .compare_and_swap(
            b"lock/leader".to_vec(),
            CasCondition::MustNotExist,
            Some(b"worker-alpha".to_vec()),
        )
        .await?;
    println!("3. CAS MustNotExist lock/leader -> token={cas_tok:?}, resp={cas_resp:?}");

    let (_, cas_entry) = primary.get_linearizable(b"lock/leader").await?;
    let lock_rev = cas_entry.ok_or("lock/leader missing")?.mod_revision;
    let (_, cas_update_resp) = primary
        .compare_and_swap(
            b"lock/leader".to_vec(),
            CasCondition::ModRevision(lock_rev),
            Some(b"worker-beta".to_vec()),
        )
        .await?;
    println!("   CAS ModRevision({lock_rev}) -> resp={cas_update_resp:?}");

    let (batch_tok, batch_resp) = primary
        .batch(vec![
            KvMutation::Put {
                key: b"config/a".to_vec(),
                value: b"alpha".to_vec(),
            },
            KvMutation::Put {
                key: b"config/b".to_vec(),
                value: b"beta".to_vec(),
            },
        ])
        .await?;
    println!("4. Batch put config/a + config/b -> token={batch_tok:?}, resp={batch_resp:?}");

    let fwd_tok = backup
        .put_or_forward(b"forwarded/key".to_vec(), b"from-backup".to_vec())
        .await?;
    println!("5. Backup-forwarded put from r1 -> token={fwd_tok:?}");

    let (_, current_db) = primary.get_linearizable(b"service/db").await?;
    let (_, rev1_db) = primary.get_at_linearizable(b"service/db", 1).await?;
    let (_, prefix_entries) = primary.scan_prefix_linearizable(b"config/").await?;
    println!(
        "6. Linearizable reads: latest={:?}, rev1={:?}, config/ count={}",
        current_db.map(|e| String::from_utf8_lossy(&e.value).into_owned()),
        rev1_db.map(|e| String::from_utf8_lossy(&e.value).into_owned()),
        prefix_entries.len(),
    );

    let (compact_tok, compact_resp) = primary.compact_revisions(2).await?;
    println!("7. Compact MVCC history up to rev 2 -> token={compact_tok:?}, resp={compact_resp:?}");
    Ok(())
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let temp_dir = TempClusterDir::create()?;
    let lookup = MemoryLookup::new();
    let group_id = GroupId::from_label(b"example-vsr-redb-kv");

    let mut endpoints = Vec::with_capacity(3);
    for _ in 0..3 {
        let ep = Endpoint::builder(presets::Minimal)
            .relay_mode(RelayMode::Disabled)
            .bind()
            .await?;
        if let Ok(addr_lookup) = ep.address_lookup() {
            addr_lookup.add(lookup.clone());
        }
        lookup.set_endpoint_info(ep.addr());
        endpoints.push(ep);
    }

    let voters: Vec<_> = endpoints
        .iter()
        .map(|ep| peer_id_from_endpoint(ep.id()))
        .collect();
    let replica_cfg = ReplicaConfig::new(voters)?;

    let mut routers = Vec::with_capacity(3);
    let mut runtimes = Vec::with_capacity(3);
    let mut stores = Vec::with_capacity(3);

    for (idx, ep) in endpoints.iter().enumerate() {
        let node_dir = temp_dir.path.join(format!("r{idx}"));
        let wal_dir = node_dir.join("wal");
        let db_path = node_dir.join("state.redb");

        let storage = FileWalStorage::open(&wal_dir, WalLoadMode::Strict)?;
        let sm = RedbKvStateMachine::open(&db_path)?;
        let reader = sm.reader();
        let engine = VsrEngine::new(
            group_id,
            peer_id_from_endpoint(ep.id()),
            replica_cfg.clone(),
            VsrConfig::lan(),
            sm,
            SimInstant(0),
        )?;
        let (prepared, proto) = VsrRuntime::prepare(
            ep.clone(),
            engine,
            Box::new(storage),
            VsrRuntimeConfig::new(group_id).with_rpc_timeout(Duration::from_secs(10)),
        )?;
        let router = Router::builder(ep.clone()).accept(VSR_ALPN, proto).spawn();
        let runtime = prepared.start();
        let client_id = ClientId(u64::try_from(idx.saturating_add(1))?);
        let store = VsrKvStore::new(runtime.clone(), reader, client_id);

        routers.push(router);
        runtimes.push(runtime);
        stores.push(store);
    }

    let primary = stores
        .first()
        .ok_or("missing primary store handle")?
        .clone();
    let backup = stores.get(1).ok_or("missing backup store handle")?.clone();

    run_demo(&primary, &backup).await?;

    drop(primary);
    drop(backup);
    drop(stores);
    for runtime in runtimes {
        runtime.shutdown().await;
    }
    for router in routers {
        router.shutdown().await?;
    }
    for ep in endpoints {
        ep.close().await;
    }

    println!("=== Cluster shut down cleanly ===");
    Ok(())
}
