use std::{
    fs,
    io::{BufRead as _, Write as _},
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use anyhow::{Context as _, Result, bail};
use clap::Args;
use iroh::{Endpoint, RelayMode, SecretKey, endpoint::presets, protocol::Router};
use iroh_gossip::{Gossip, TopicId};
use membermesh::core::{MemberMetadata, PeerId, SimInstant};
use membermesh::{
    AdmissionPolicy, DEFAULT_DISCOVERY_PORT, DEFAULT_MULTICAST_ADDR, DiscoveryConfig, MemberMesh,
    OpenAdmission, SYNC_ALPN, SharedSecretAdmission, peer_id_from_endpoint,
};
use membermesh_vsr::{
    AutopilotConfig, CasCondition, ClientId, FileWalStorage, GroupId, KvEntry, KvResponse,
    RedbKvStateMachine, ReplicaConfig, VSR_ALPN, VsrConfig, VsrEngine, VsrEvent, VsrKvStore,
    VsrRuntime, VsrRuntimeConfig, VsrStorage as _, WalLoadMode,
};
use tokio::sync::mpsc;

use crate::{Profile, decode_ticket, encode_ticket};

#[derive(Debug, Args)]
pub(crate) struct VsrArgs {
    /// Human-readable cluster topic & VSR group label (hashed with BLAKE3).
    #[arg(long)]
    pub(crate) topic: String,

    /// Persistent directory for node identity (`node.key`), WAL (`wal/`), and MVCC DB (`state.redb`).
    #[arg(long = "data-dir")]
    pub(crate) data_dir: PathBuf,

    /// Bootstrap a fresh 1-voter founding VSR group if `--data-dir` has no persisted WAL state.
    #[arg(long)]
    pub(crate) founder: bool,

    /// Hex-encoded bootstrap `EndpointAddr` ticket printed by an existing node (repeatable).
    #[arg(long = "bootstrap")]
    pub(crate) bootstrap: Vec<String>,

    /// Enable automatic LAN peer discovery via UDP multicast (can be combined with --bootstrap).
    #[arg(long = "auto-discover")]
    pub(crate) auto_discover: bool,

    /// SWIM Autopilot target voter count (must be positive odd: 1, 3, 5, ...).
    #[arg(long = "target-voters", default_value_t = 3)]
    pub(crate) target_voters: usize,

    /// SWIM Autopilot minimum voter quorum floor preserved during demotions.
    #[arg(long = "min-quorum", default_value_t = 1)]
    pub(crate) min_quorum: usize,

    /// Timing profile controlling SWIM probes, VSR heartbeats, and election timeouts.
    #[arg(long, value_enum, default_value_t = Profile::Lan)]
    pub(crate) profile: Profile,

    /// Optional shared passphrase enabling keyed BLAKE3 cluster admission.
    #[arg(long)]
    pub(crate) secret: Option<String>,

    /// Disable iroh relay servers (useful for pure LAN or offline loopback demos).
    #[arg(long)]
    pub(crate) no_relay: bool,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) enum ReplCommand {
    Help,
    Status,
    Put {
        key: String,
        value: String,
    },
    Delete {
        key: String,
    },
    Cas {
        key: String,
        expected: CasCondition,
        value: String,
    },
    Get {
        key: String,
    },
    GetLinearizable {
        key: String,
    },
    GetAt {
        key: String,
        revision: u64,
    },
    Scan {
        prefix: String,
    },
    Compact {
        revision: u64,
    },
    Quit,
}

/// Restores the engine from `storage`, or starts it fresh as the founder or a joining spare.
fn open_engine(
    storage: &FileWalStorage,
    sm: RedbKvStateMachine,
    group_id: GroupId,
    local_peer: PeerId,
    vsr_config: VsrConfig,
    founder: bool,
) -> Result<VsrEngine<RedbKvStateMachine>> {
    let persisted = storage.load().context("load persisted VSR WAL")?;
    let engine = if let Some(state) = persisted {
        VsrEngine::from_persisted(group_id, local_peer, vsr_config, sm, state, SimInstant(0))
            .context("restore VsrEngine from persisted WAL/snapshot")?
    } else if founder {
        VsrEngine::new(
            group_id,
            local_peer,
            ReplicaConfig::new(vec![local_peer])?,
            vsr_config,
            sm,
            SimInstant(0),
        )
        .context("initialize founding VsrEngine")?
    } else {
        VsrEngine::new_joining(
            group_id,
            local_peer,
            ReplicaConfig::new(vec![local_peer])?,
            vsr_config,
            sm,
            SimInstant(0),
        )
        .context("initialize joining VsrEngine")?
    };
    Ok(engine)
}

fn print_banner(
    args: &VsrArgs,
    endpoint: &Endpoint,
    group_id: GroupId,
    resumed_from_disk: bool,
    autopilot: &AutopilotConfig,
) -> Result<()> {
    let ticket = encode_ticket(&endpoint.addr()).context("encode bootstrap ticket")?;
    let role_mode = if resumed_from_disk {
        "resumed from disk WAL + redb snapshot"
    } else if args.founder {
        "founding 1-voter primary"
    } else {
        "joining spare (waiting for Autopilot promotion)"
    };
    println!("Node ID:   {}", endpoint.id());
    println!("Group ID:  {group_id:?} (topic {:?})", args.topic);
    println!("Data Dir:  {}", args.data_dir.display());
    println!("VSR Mode:  {role_mode}");
    println!(
        "Autopilot: target_voters={}, min_quorum={}",
        autopilot.target_voters, autopilot.min_quorum
    );
    println!("Bootstrap: --bootstrap {ticket}");
    if args.auto_discover {
        println!(
            "Discovery: enabled (UDP multicast {DEFAULT_MULTICAST_ADDR}:{DEFAULT_DISCOVERY_PORT})"
        );
    } else {
        println!("Discovery: disabled (pass --auto-discover to enable LAN multicast)");
    }
    print_repl_help();
    Ok(())
}

/// Reads commands until `quit`, end of input or Ctrl+C, printing VSR events as they arrive.
async fn run_repl(store: &VsrKvStore, runtime: &VsrRuntime<RedbKvStateMachine>, mesh: &MemberMesh) {
    let mut vsr_events = runtime.subscribe();
    let mut stdin_rx = spawn_stdin_reader();
    print_prompt();

    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                println!("\nCtrl+C received, shutting down VSR node...");
                break;
            }
            maybe_line = stdin_rx.recv() => {
                let Some(line) = maybe_line else {
                    break;
                };
                match parse_repl_command(&line) {
                    Ok(Some(ReplCommand::Quit)) => break,
                    Ok(Some(cmd)) => {
                        if let Err(err) = execute_repl_command(&cmd, store, runtime, mesh).await {
                            println!("error: {err}");
                        }
                    }
                    Ok(None) => {}
                    Err(err) => println!("parse error: {err}"),
                }
                print_prompt();
            }
            event = vsr_events.recv() => {
                if let Ok(ev) = event {
                    print_vsr_event(&ev);
                    print_prompt();
                }
            }
        }
    }
}

pub(crate) async fn run_vsr(args: VsrArgs) -> Result<()> {
    let autopilot = AutopilotConfig {
        target_voters: args.target_voters,
        min_quorum: args.min_quorum,
        min_peer_stability: Duration::from_secs(3),
        dead_peer_grace: Duration::from_secs(30),
        reconcile_interval: Duration::from_secs(1),
    };
    autopilot
        .validate()
        .context("invalid SWIM Autopilot voter configuration")?;

    let mut bootstrap = Vec::with_capacity(args.bootstrap.len());
    for raw in &args.bootstrap {
        bootstrap.push(decode_ticket(raw).context("invalid --bootstrap ticket")?);
    }

    fs::create_dir_all(&args.data_dir)
        .with_context(|| format!("create data dir {}", args.data_dir.display()))?;
    let wal_dir = args.data_dir.join("wal");
    fs::create_dir_all(&wal_dir)
        .with_context(|| format!("create WAL dir {}", wal_dir.display()))?;
    let key_path = args.data_dir.join("node.key");
    let db_path = args.data_dir.join("state.redb");

    let existing_key = load_secret_key(&key_path)?;
    let relay_mode = if args.no_relay {
        RelayMode::Disabled
    } else {
        RelayMode::Default
    };

    let mut builder = Endpoint::builder(presets::N0).relay_mode(relay_mode);
    if let Some(ref key) = existing_key {
        builder = builder.secret_key(key.clone());
    }
    let endpoint = builder.bind().await.context("bind iroh endpoint")?;
    if existing_key.is_none() {
        save_secret_key(&key_path, endpoint.secret_key())?;
    }

    let topic_id = TopicId::from_bytes(*blake3::hash(args.topic.as_bytes()).as_bytes());
    let group_id = GroupId::from_label(args.topic.as_bytes());
    let local_peer = peer_id_from_endpoint(endpoint.id());

    let admission: Arc<dyn AdmissionPolicy> = match args.secret {
        Some(ref pass) => Arc::new(SharedSecretAdmission::from_passphrase(pass)),
        None => Arc::new(OpenAdmission),
    };

    let gossip = Gossip::builder().spawn(endpoint.clone());
    let (mut prepared_mesh, ctrl_proto) = MemberMesh::prepare_attach(
        endpoint.clone(),
        gossip.clone(),
        topic_id,
        args.profile.into(),
        MemberMetadata::default(),
    );
    prepared_mesh = prepared_mesh.with_admission(admission);
    if args.auto_discover {
        prepared_mesh = prepared_mesh.with_discovery(DiscoveryConfig::default());
    }

    let storage =
        FileWalStorage::open(&wal_dir, WalLoadMode::RecoverTornTail).context("open VSR WAL")?;
    let sm = RedbKvStateMachine::open(&db_path).context("open redb MVCC state machine")?;
    let reader = sm.reader();
    let vsr_config = vsr_config_for_profile(args.profile);

    let resumed_from_disk = storage.load().context("load persisted VSR WAL")?.is_some();
    let engine = open_engine(&storage, sm, group_id, local_peer, vsr_config, args.founder)?;

    let (prepared_vsr, vsr_proto) = VsrRuntime::prepare(
        endpoint.clone(),
        engine,
        Box::new(storage),
        VsrRuntimeConfig::new(group_id).with_autopilot(autopilot.clone()),
    )
    .context("prepare VSR runtime")?;

    let router = Router::builder(endpoint.clone())
        .accept(iroh_gossip::ALPN, gossip)
        .accept(SYNC_ALPN, ctrl_proto)
        .accept(VSR_ALPN, vsr_proto)
        .spawn();

    let mesh = prepared_mesh
        .start(bootstrap)
        .await
        .context("start SWIM mesh actor")?;
    let runtime = prepared_vsr.with_mesh(mesh.clone()).start();
    let client_id = client_id_from_peer(local_peer);
    let store = VsrKvStore::new(runtime.clone(), reader, client_id);

    print_banner(&args, &endpoint, group_id, resumed_from_disk, &autopilot)?;

    run_repl(&store, &runtime, &mesh).await;

    drop(store);
    runtime.shutdown().await;
    if let Err(err) = mesh.leave().await {
        eprintln!("leave warning: {err}");
    }
    mesh.shutdown().await;
    if let Err(err) = router.shutdown().await {
        eprintln!("router shutdown warning: {err}");
    }
    endpoint.close().await;
    Ok(())
}

const fn vsr_config_for_profile(profile: Profile) -> VsrConfig {
    match profile {
        Profile::Lan => VsrConfig::lan(),
        Profile::Wan | Profile::Relay => VsrConfig::wan(),
    }
}

fn client_id_from_peer(peer: PeerId) -> ClientId {
    let raw = peer
        .as_bytes()
        .get(..8)
        .and_then(|slice| <[u8; 8]>::try_from(slice).ok())
        .map_or(1, u64::from_le_bytes);
    ClientId(raw.max(1))
}

pub(crate) fn load_secret_key(path: &Path) -> Result<Option<SecretKey>> {
    if !path.exists() {
        return Ok(None);
    }
    let bytes = fs::read(path).with_context(|| format!("read secret key {}", path.display()))?;
    let fixed: [u8; 32] = bytes.as_slice().try_into().map_err(|err| {
        anyhow::anyhow!(
            "invalid secret key length in {}: expected 32 bytes, found {}: {err}",
            path.display(),
            bytes.len()
        )
    })?;
    Ok(Some(SecretKey::from_bytes(&fixed)))
}

pub(crate) fn save_secret_key(path: &Path, key: &SecretKey) -> Result<()> {
    fs::write(path, key.to_bytes())
        .with_context(|| format!("write secret key {}", path.display()))?;
    Ok(())
}

fn spawn_stdin_reader() -> mpsc::UnboundedReceiver<String> {
    let (tx, rx) = mpsc::unbounded_channel();
    std::thread::spawn(move || {
        let stdin = std::io::stdin();
        for line in stdin.lock().lines() {
            match line {
                Ok(text) => {
                    if tx.send(text).is_err() {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
    });
    rx
}

fn print_prompt() {
    print!("vsr> ");
    if let Err(err) = std::io::stdout().flush() {
        eprintln!("could not flush the prompt: {err}");
    }
}

fn print_repl_help() {
    println!(
        "\nREPL commands:
  help                          Show this command list
  status                        Show VSR epoch/view/commit/voters + SWIM + redb stats
  put <key> <value...>          Write key via primary or forward over /membermesh/vsr/1
  del <key>                     Delete key via primary or forward
  cas <key> <none|rev> <val...> Compare-and-swap (must not exist, or mod_revision == rev)
  get <key>                     Lock-free local MVCC read via redb snapshot
  get-lin <key>                 Linearizable quorum ReadIndex lookup on primary
  get-at <key> <rev>            Historical MVCC read at revision <rev>
  scan [prefix]                 Prefix scan on local redb MVCC state
  compact <rev>                 Prune MVCC history below <rev> and compact WAL
  quit | exit                   Gracefully leave cluster and shut down\n"
    );
}

pub(crate) fn parse_repl_command(line: &str) -> Result<Option<ReplCommand>> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }

    let (cmd, rest) = split_first_token(trimmed);
    let parsed = match cmd {
        "help" | "?" => ReplCommand::Help,
        "status" => ReplCommand::Status,
        "put" => {
            let (key, value) = split_first_token(rest);
            if key.is_empty() || value.is_empty() {
                bail!("usage: put <key> <value...>");
            }
            ReplCommand::Put {
                key: key.to_owned(),
                value: value.to_owned(),
            }
        }
        "del" | "delete" => {
            let (key, trailing) = split_first_token(rest);
            if key.is_empty() || !trailing.is_empty() {
                bail!("usage: del <key>");
            }
            ReplCommand::Delete {
                key: key.to_owned(),
            }
        }
        "cas" => {
            let (key, after_key) = split_first_token(rest);
            let (cond_tok, value) = split_first_token(after_key);
            if key.is_empty() || cond_tok.is_empty() || value.is_empty() {
                bail!("usage: cas <key> <none|rev> <value...>");
            }
            let expected = if cond_tok == "none" {
                CasCondition::MustNotExist
            } else {
                let rev: u64 = cond_tok
                    .parse()
                    .context("cas condition must be `none` or a u64 revision")?;
                CasCondition::ModRevision(rev)
            };
            ReplCommand::Cas {
                key: key.to_owned(),
                expected,
                value: value.to_owned(),
            }
        }
        "get" => {
            let (key, trailing) = split_first_token(rest);
            if key.is_empty() || !trailing.is_empty() {
                bail!("usage: get <key>");
            }
            ReplCommand::Get {
                key: key.to_owned(),
            }
        }
        "get-lin" => {
            let (key, trailing) = split_first_token(rest);
            if key.is_empty() || !trailing.is_empty() {
                bail!("usage: get-lin <key>");
            }
            ReplCommand::GetLinearizable {
                key: key.to_owned(),
            }
        }
        "get-at" => {
            let (key, rev_str) = split_first_token(rest);
            let (rev_tok, trailing) = split_first_token(rev_str);
            if key.is_empty() || rev_tok.is_empty() || !trailing.is_empty() {
                bail!("usage: get-at <key> <rev>");
            }
            let revision: u64 = rev_tok.parse().context("revision must be a u64")?;
            ReplCommand::GetAt {
                key: key.to_owned(),
                revision,
            }
        }
        "scan" => ReplCommand::Scan {
            prefix: rest.trim().to_owned(),
        },
        "compact" => {
            let (rev_tok, trailing) = split_first_token(rest);
            if rev_tok.is_empty() || !trailing.is_empty() {
                bail!("usage: compact <rev>");
            }
            let revision: u64 = rev_tok.parse().context("revision must be a u64")?;
            ReplCommand::Compact { revision }
        }
        "quit" | "exit" => ReplCommand::Quit,
        other => bail!("unknown command {other:?} (type `help` for syntax)"),
    };
    Ok(Some(parsed))
}

fn split_first_token(input: &str) -> (&str, &str) {
    let trimmed = input.trim_start();
    trimmed
        .find(char::is_whitespace)
        .map_or((trimmed, ""), |idx| {
            let token = trimmed.get(..idx).unwrap_or("");
            let rest = trimmed.get(idx..).unwrap_or("").trim_start();
            (token, rest)
        })
}

async fn print_status(
    store: &VsrKvStore,
    runtime: &VsrRuntime<RedbKvStateMachine>,
    mesh: &MemberMesh,
) -> Result<()> {
    let st = runtime.status().await?;
    let swim_members = mesh.members().await.map_or(0, |m| m.len());
    let rev = store.reader().revision()?;
    let compacted = store.reader().compacted_revision()?;
    let key_count = store.reader().len()?;
    let primary = st
        .primary
        .map_or_else(|| "none".to_owned(), |p| p.fmt_short());
    let voters: Vec<String> = st.config.voters().iter().map(PeerId::fmt_short).collect();
    println!(
        "VSR epoch={} view={} status={:?} primary={} is_primary={} commit_op={} applied_op={} snapshot_op={} voters={:?} swim_active={} kv_rev={} kv_compacted={} kv_keys={}",
        st.epoch,
        st.view,
        st.status,
        primary,
        st.is_primary,
        st.commit_op,
        st.applied_op,
        st.snapshot_op,
        voters,
        swim_members,
        rev,
        compacted,
        key_count,
    );
    Ok(())
}

/// Compacts the KV history through `revision`, then the VSR log.
async fn compact(
    store: &VsrKvStore,
    runtime: &VsrRuntime<RedbKvStateMachine>,
    revision: u64,
) -> Result<()> {
    let (token, resp) = store.compact_revisions(revision).await?;
    let wal_compacted = runtime.compact_now().await?;
    match resp {
        KvResponse::Compact {
            compacted_revision,
            pruned_entries,
        } => {
            println!(
                "compacted rev={compacted_revision} pruned={pruned_entries} wal_snapshot_op={wal_compacted:?} token={token:?}"
            );
        }
        KvResponse::Rejected { reason } => println!("rejected: {reason}"),
        KvResponse::Put { .. }
        | KvResponse::Delete { .. }
        | KvResponse::CompareAndSwap { .. }
        | KvResponse::Batch { .. }
        | _ => println!("unexpected response: {resp:?}"),
    }
    Ok(())
}

async fn execute_repl_command(
    cmd: &ReplCommand,
    store: &VsrKvStore,
    runtime: &VsrRuntime<RedbKvStateMachine>,
    mesh: &MemberMesh,
) -> Result<()> {
    match cmd {
        ReplCommand::Help => print_repl_help(),
        ReplCommand::Status => {
            print_status(store, runtime, mesh).await?;
        }
        ReplCommand::Put { key, value } => {
            let token = store
                .put_or_forward(key.as_bytes().to_vec(), value.as_bytes().to_vec())
                .await?;
            println!("ok key={key:?} token={token:?}");
        }
        ReplCommand::Delete { key } => {
            let token = store.delete_or_forward(key.as_bytes().to_vec()).await?;
            println!("deleted key={key:?} token={token:?}");
        }
        ReplCommand::Cas {
            key,
            expected,
            value,
        } => {
            let token = store
                .compare_and_swap_or_forward(
                    key.as_bytes().to_vec(),
                    expected.clone(),
                    Some(value.as_bytes().to_vec()),
                )
                .await?;
            println!("cas committed key={key:?} token={token:?}");
        }
        ReplCommand::Get { key } => {
            let entry = store.reader().get(key.as_bytes())?;
            print_kv_entry(key, entry.as_ref());
        }
        ReplCommand::GetLinearizable { key } => {
            let (token, entry) = store.get_linearizable(key.as_bytes()).await?;
            println!("linearizable token={token:?}");
            print_kv_entry(key, entry.as_ref());
        }
        ReplCommand::GetAt { key, revision } => {
            let entry = store.reader().get_at(key.as_bytes(), *revision)?;
            print_kv_entry(key, entry.as_ref());
        }
        ReplCommand::Scan { prefix } => {
            let entries = store.reader().scan_prefix(prefix.as_bytes())?;
            println!("{} entries matching prefix {prefix:?}:", entries.len());
            for entry in entries {
                println!(
                    "  {:?} => {:?} (mod_rev={}, ver={}, create_rev={})",
                    String::from_utf8_lossy(&entry.key),
                    String::from_utf8_lossy(&entry.value),
                    entry.mod_revision,
                    entry.version,
                    entry.create_revision
                );
            }
        }
        ReplCommand::Compact { revision } => compact(store, runtime, *revision).await?,
        ReplCommand::Quit => {}
    }
    Ok(())
}

fn print_kv_entry(key: &str, entry: Option<&KvEntry>) {
    match entry {
        Some(e) => println!(
            "key={key:?} value={:?} mod_rev={} create_rev={} ver={} token={:?}",
            String::from_utf8_lossy(&e.value),
            e.mod_revision,
            e.create_revision,
            e.version,
            e.fencing_token
        ),
        None => println!("key={key:?} <not found>"),
    }
}

fn print_vsr_event(event: &VsrEvent) {
    match event {
        VsrEvent::LeaderChanged { token, primary } => {
            println!(
                "\n[vsr-event] LeaderChanged primary={} token={token:?}",
                primary.fmt_short()
            );
        }
        VsrEvent::Reconfigured { epoch, config } => {
            let voters: Vec<String> = config.voters().iter().map(PeerId::fmt_short).collect();
            println!("\n[vsr-event] Reconfigured epoch={epoch} voters={voters:?}");
        }
        VsrEvent::Recovered { token, primary } => {
            println!(
                "\n[vsr-event] Recovered primary={} token={token:?}",
                primary.fmt_short()
            );
        }
        VsrEvent::Compacted { snapshot_op } => {
            println!("\n[vsr-event] Compacted snapshot_op={snapshot_op}");
        }
        VsrEvent::AnnouncementPublished(ann) => {
            println!(
                "\n[vsr-event] AnnouncementPublished primary={} epoch={} view={} op={}",
                ann.payload.primary.fmt_short(),
                ann.payload.epoch,
                ann.payload.view,
                ann.payload.commit_op
            );
        }
        other => println!("\n[vsr-event] {other:?}"),
    }
}
