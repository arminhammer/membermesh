# membermesh

Peer-to-peer cluster membership, deterministic join ordering, and **Viewstamped Replication Revisited (VSR)** strong consensus built natively on [`iroh`](https://crates.io/crates/iroh) and [`iroh-gossip`](https://crates.io/crates/iroh-gossip).

## Workspace Crates

| Crate | Purpose |
|---|---|
| [`membermesh`](crates/membermesh) | SWIM + Lifeguard + CRDT peer-to-peer membership, advisory leader election, cryptographic admission, LAN multicast auto-discovery, and `membermesh::core` Sans-I/O engine |
| [`membermesh-vsr`](crates/membermesh-vsr) | Viewstamped Replication Revisited (VSR) consensus, monotonic fencing tokens, durable `FileWalStorage`, streaming snapshots, embedded `redb` MVCC replicated KV store (`RedbKvStateMachine`, `VsrKvStore`), and SWIM Autopilot |
| [`membermesh-cli`](crates/membermesh-cli) | Interactive demo CLI with SWIM cluster mode (`start`) and persistent replicated VSR + `redb` MVCC KV shell (`vsr`) |
| [`membermesh-testkit`](crates/membermesh-testkit) | Offline `LocalIrohCluster` + `PartitionMatrix`, virtual-clock `SimCluster`, `iroh-gossip` co-simulation, and `TraceRecorder` invariant checker |

## Core Guarantees

- **Dynamic Membership (`membermesh`)**: Peers join and leave dynamically via `iroh-gossip` dissemination plus direct `/membermesh/1` QUIC failure detection and Push/Pull anti-entropy sync.
- **Deterministic Ordering & Advisory Leader**: Active members sort by immutable Lamport `(join_seq, peer_id)` rather than wall clocks, with quorum-gated advisory leadership via `leader_with_quorum(min_alive)`.
- **Cryptographic Claim Integrity & Pluggable Admission**: Self-claims and indirect alerts are Ed25519-signed against `EndpointId` with `OpenAdmission`, `AllowListAdmission`, and `SharedSecretAdmission`.
- **Strong VSR Consensus (`membermesh-vsr`)**: Linearizable quorum writes, deterministic view changes, wiped-node recovery, monotonic `FencingToken(epoch, view, commit_op)`, `ReadIndex` / lease-backed reads, chunked/streaming `/membermesh/vsr/1` snapshot transfer, embedded `redb` MVCC KV state, and SWIM Autopilot single-step voter reconfiguration.

## Architecture

```mermaid
flowchart TB
    Caller["Application Caller"] --> MeshAPI["MemberMesh / EventStream"]
    Caller --> VsrAPI["VsrRuntime / VsrKvStore / KvReadHandle"]
    MeshAPI --> Actor["MeshActor Runtime (tokio)"]
    Actor --> Engine["membermesh::core::Engine (Sans-I/O SWIM + Lifeguard + CRDT)"]
    VsrAPI --> VsrRT["VsrRuntime Actor + SWIM Autopilot"]
    VsrRT --> VsrEng["VsrEngine (Sans-I/O VSR + WAL + RedbKvStateMachine)"]
    VsrRT --> Wal["FileWalStorage (MVW1 WAL + MVS1 Snapshots)"]
    Actor --> GossipBridge["GossipBridge (iroh-gossip / PlumTree)"]
    Actor --> Sync["ControlProtocol (/membermesh/1 QUIC)"]
    VsrRT --> VsrProto["VsrProtocol (/membermesh/vsr/1 QUIC)"]
    GossipBridge --> Router["iroh Endpoint + Protocol Router"]
    Sync --> Router
    VsrProto --> Router
```

See [docs/vsr-architecture.md](docs/vsr-architecture.md) for details on AP vs. CP design boundaries, persist-before-send safety invariants, `redb` MVCC tables, streaming snapshots, and SWIM Autopilot.

## Quickstart (Library)

### Standalone SWIM Membership Node

```rust,no_run
use std::sync::Arc;
use iroh_gossip::TopicId;
use membermesh::{MemberMesh, SharedSecretAdmission};

# async fn run() -> Result<(), membermesh::MemberMeshError> {
let topic = TopicId::from_bytes(*blake3::hash(b"my-cluster").as_bytes());
let admission = Arc::new(SharedSecretAdmission::from_passphrase("cluster-secret"));

let node = MemberMesh::builder(topic)
    .admission(admission)
    .auto_discovery(true) // Optional UDP multicast LAN peer discovery
    .spawn()
    .await?;

if let Some(leader) = node.leader_with_quorum(2).await? {
    println!("quorum leader: {} (seq {})", leader.peer_id, leader.join_seq);
}

node.leave().await?;
node.shutdown().await;
# Ok(())
# }
```

### Composable Router Attachment (`MemberMesh` + Custom Protocols)

Apps managing their own `iroh::Endpoint` and `Router` can multiplex `iroh_gossip::ALPN`, `SYNC_ALPN` (`/membermesh/1`), and `VSR_ALPN` (`/membermesh/vsr/1`) on one `Router`:

```rust,no_run
# use iroh::{Endpoint, protocol::Router};
# use iroh_gossip::{Gossip, TopicId};
# use membermesh::{MemberMesh, MemberMetadata, ProtocolConfig, SYNC_ALPN};
# async fn attach_example(endpoint: Endpoint, topic: TopicId) -> Result<(), membermesh::MemberMeshError> {
let gossip = Gossip::builder().spawn(endpoint.clone());
let (prepared, control) = MemberMesh::prepare_attach(
    endpoint.clone(),
    gossip.clone(),
    topic,
    ProtocolConfig::lan(),
    MemberMetadata::default(),
);

let _router = Router::builder(endpoint)
    .accept(iroh_gossip::ALPN, gossip)
    .accept(SYNC_ALPN, control)
    .spawn();

let mesh = prepared.start(vec![]).await?;
# mesh.shutdown().await;
# Ok(())
# }
```

### Strong Consensus & Replicated MVCC KV (`membermesh-vsr`)

Run the two included offline 3-node `iroh` examples directly from the workspace:

```bash
# 3-node persistent FileWalStorage + RedbKvStateMachine MVCC cluster (Put, CAS, Batch, Forward, ReadIndex, Compact)
cargo run -p membermesh-vsr --example vsr_redb_kv_cluster --locked

# 1-voter founder + 2 SWIM joining spares auto-promoted by Autopilot + signed leader discovery
cargo run -p membermesh-vsr --example vsr_swim_autopilot --locked
```

## CLI Demos

### 1. SWIM Cluster Membership Demo (`start`)

Run a zero-ticket LAN cluster across terminals using UDP multicast discovery (`239.255.42.99:5354`) or explicit `--bootstrap` tickets:

Terminal 1:

```bash
cargo run -p membermesh-cli -- start --topic demo --no-relay --auto-discover --metadata node-a
```

Terminal 2:

```bash
cargo run -p membermesh-cli -- start --topic demo --no-relay --auto-discover --metadata node-b
```

* **Explicit tickets**: Omit `--auto-discover` and copy the printed `--bootstrap <HEX_TICKET>` from Terminal 1 into Terminal 2.
* **Admission enforcement**: Add `--secret my-cluster-secret` to both commands to enforce `SharedSecretAdmission`.
* **Failover**: Press `Ctrl+C` in the `LEADER` terminal to observe graceful leave and promotion.

### 2. Persistent Replicated VSR + `redb` MVCC KV Demo (`vsr`)

Start a 3-node SWIM + VSR + `redb` cluster with Autopilot auto-promotion and an interactive KV shell:

Terminal 1 (1-voter founder):

```bash
cargo run -p membermesh-cli -- vsr --topic kv-demo --data-dir /tmp/vsr-node0 --founder --no-relay --auto-discover
```

Terminal 2 & Terminal 3 (joining spares promoted automatically into a 3-voter quorum):

```bash
cargo run -p membermesh-cli -- vsr --topic kv-demo --data-dir /tmp/vsr-node1 --no-relay --auto-discover
cargo run -p membermesh-cli -- vsr --topic kv-demo --data-dir /tmp/vsr-node2 --no-relay --auto-discover
```

Inside any node's `vsr>` prompt (even a non-primary follower, which forwards writes over `/membermesh/vsr/1`):

```text
vsr> status
vsr> put service/db 10.0.0.1:5432
vsr> put service/db 10.0.0.2:5432
vsr> get service/db
vsr> get-at service/db 1
vsr> cas lock/leader none worker-alpha
vsr> scan service/
vsr> compact 1
```

Stop and restart any node with the same `--data-dir` to resume cleanly from its persisted `node.key`, `wal/`, and `state.redb`.

## Observability (OpenTelemetry Metrics & Tracing)

OpenTelemetry (`opentelemetry` `0.33`) metrics and structured `tracing` spans (`membermesh.actor.*`, `membermesh.rpc.*`, `membermesh.engine.*`, `membermesh.vsr.*`) are built directly into both `membermesh` and `membermesh-vsr` (meter name `"membermesh"`). Pass a custom `opentelemetry::metrics::Meter` via `MemberMesh::builder(topic).meter(meter)`, `PreparedMemberMesh::with_meter(meter)`, or `PreparedVsrRuntime::with_meter(meter)` (or configure a global `opentelemetry::global::set_meter_provider`).

### `membermesh` Metrics

| Metric | Type | Attributes |
|---|---|---|
| `membermesh.members.active`, `.alive`, `.suspect` | `Gauge<u64>` | `topic` |
| `membermesh.cluster.epoch`, `.lha.score`, `.is_leader` | `Gauge<u64>` | `topic` |
| `membermesh.events.total` | `Counter<u64>` | `topic`, `event` |
| `membermesh.gossip.broadcast.total` | `Counter<u64>` | `topic`, `outcome` |
| `membermesh.gossip.broadcast.bytes` | `Histogram<u64>` | `topic`, `outcome` |
| `membermesh.gossip.received.total` | `Counter<u64>` | `topic`, `kind` |
| `membermesh.rpc.sent.total`, `membermesh.rpc.duration` | `Counter<u64>` / `Histogram<f64>` | `method`, `outcome` |
| `membermesh.rpc.received.total` | `Counter<u64>` | `method` |
| `membermesh.admission.checks.total` | `Counter<u64>` | `topic`, `outcome` |

### `membermesh-vsr` Metrics

| Metric | Type | Attributes |
|---|---|---|
| `membermesh.vsr.epoch`, `.view`, `.commit_op`, `.snapshot_op` | `Gauge<u64>` | `group` |
| `membermesh.vsr.is_primary`, `.voters` | `Gauge<u64>` | `group` |
| `membermesh.vsr.commits.total`, `.view_changes.total`, `.recoveries.total`, `.compactions.total` | `Counter<u64>` | `group` |
| `membermesh.vsr.rpc.sent.total` | `Counter<u64>` | `group`, `kind`, `outcome` |
| `membermesh.vsr.rpc.received.total` | `Counter<u64>` | `group`, `kind` |
| `membermesh.vsr.commit.duration`, `.persist.duration` | `Histogram<f64>` | `group` |
| `membermesh.vsr.snapshot.transfers.total`, `.bytes.total` | `Counter<u64>` | `group`, `direction`, `outcome` |
| `membermesh.vsr.snapshot.transfer.duration` | `Histogram<f64>` | `group`, `direction`, `outcome` |

## Verification & Testing

- **Full workspace suite** (unit tests, `proptest` fuzzing, `stateright` model checks across SWIM & VSR, deterministic simulation `dst_vsr`, live offline `iroh` + `redb` BDD scenarios, doc tests):
  ```bash
  cargo test --workspace --locked
  ```
- **Targeted `membermesh-vsr` checks**:
  ```bash
  cargo test -p membermesh-vsr --test model_check_vsr --locked
  cargo test -p membermesh-vsr --test dst_vsr --locked
  cargo test -p membermesh-vsr --test features --locked
  ```
- **LAN auto-discovery tests**:
  ```bash
  cargo test -p membermesh --lib discovery --locked
  cargo test -p membermesh --test features --locked
  ```
- **Long-horizon soak & scale BDD suite**:
  ```bash
  BDD_SLOW=1 cargo test -p membermesh --test features --locked
  BDD_SLOW=1 cargo test -p membermesh-vsr --test features --locked
  ```
- **Workspace quality gate**:
  ```bash
  cargo fmt --all -- --check
  cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
  RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked
  cargo deny --all-features --offline check licenses bans sources
  ```
- **Kani proof harnesses** (if `cargo-kani` is installed):
  ```bash
  cargo kani --workspace
  ```

## Pain Points & Protocol Notes

- [docs/vsr-architecture.md](docs/vsr-architecture.md) — `membermesh-vsr` consensus, WAL, streaming snapshots, `redb` MVCC schema, and Autopilot architecture.
- [docs/pain-points.md](docs/pain-points.md) — Documented `iroh`, `iroh-gossip`, VSR durability, streaming snapshot, and `redb` integration edge cases and mitigations.
