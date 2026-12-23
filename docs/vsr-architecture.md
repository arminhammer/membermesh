# `membermesh-vsr` Architecture & Guarantees

`membermesh-vsr` adds strong **Viewstamped Replication Revisited (VSR)** consensus, monotonic fencing tokens, durable WAL/snapshot storage, an embedded `redb` MVCC replicated key-value store, and **SWIM Autopilot** dynamic committee management on top of [`membermesh`](../crates/membermesh) and [`iroh`](https://crates.io/crates/iroh).

---

## 1. Choosing Between `membermesh` (AP) and `membermesh-vsr` (CP)

| Concern | `membermesh` (SWIM + Lifeguard + CRDT) | `membermesh-vsr` (VSR + WAL + `redb` MVCC) |
|---|---|---|
| **Consistency Model** | Eventually consistent (AP gossip + `/membermesh/1` Push/Pull sync) | Linearizable consensus (CP majority quorum in `2f + 1` voters) |
| **Partition Behavior** | Both sides stay available; `leader_with_quorum(min_alive)` suppresses minority after detection settles | Strict single-primary guarantee; minority partitions cannot commit writes or pass `ReadIndex` |
| **Leader Authority** | Advisory deterministic `(join_seq, PeerId)` ordering | Quorum-committed view + epoch with strictly monotonic `FencingToken(epoch, view, commit_op)` |
| **Typical Workload** | Peer discovery, node health, metadata dissemination, Autopilot feeder | Distributed locks/leases, metadata control planes, atomic CAS config, replicated KV state |
| **QUIC ALPN** | `iroh_gossip::ALPN` + `/membermesh/1` (`SYNC_ALPN`) | `/membermesh/vsr/1` (`VSR_ALPN`) multiplexed on the same `iroh::protocol::Router` |

Both layers share a single `iroh::Endpoint` and `iroh::protocol::Router` per node:

```mermaid
flowchart TB
    Caller["Application / VsrKvStore"] --> VsrRT["VsrRuntime (tokio actor + forwarding)"]
    Caller --> KvReader["KvReadHandle (lock-free redb MVCC snapshots)"]
    VsrRT --> Engine["VsrEngine (Pure Sans-I/O VSR + Reconfig + Recovery)"]
    Engine --> SM["StateMachine / RedbKvStateMachine (kv_current, kv_history, kv_meta)"]
    VsrRT --> WAL["FileWalStorage (MVW1 WAL + MVS1 snapshots)"]
    VsrRT <--> Autopilot["SWIM Autopilot & Signed Leader Announcements"]
    Autopilot <--> Mesh["MemberMesh (iroh-gossip + /membermesh/1)"]
    VsrRT --> VsrProto["VsrProtocol (/membermesh/vsr/1 QUIC + Streaming Snapshots)"]
    Mesh --> Router["iroh Endpoint + Protocol Router"]
    VsrProto --> Router
```

---

## 2. Sans-I/O `VsrEngine` & Persist-Before-Send Invariant

`VsrEngine<S>` is a pure deterministic state machine driven by `VsrInput` events (`Tick`, `Envelope`, `Persisted`, `Propose`, `ProposeReconfiguration`, `RequestLinearizableRead`, `RequestLeasedRead`, `SnapshotReceived`) and producing `VsrAction` effects (`Send`, `Persist`, `Committed`, `SnapshotNeeded`, `Compact`, `Reconfigured`, `Recovered`, `AnnounceLeader`, `ScheduleWakeup`).

Critical crash-safety invariant enforced by `VsrEngine`:
1. Whenever view, epoch, `last_normal_view`, or uncommitted/committed log entries advance, `VsrEngine` emits `VsrAction::Persist(PersistRequest)` with a unique `PersistId`.
2. Dependent outbound protocol messages (`PrepareOk`, `DoViewChange`, `StartView`, `RecoveryResponse`) are held internally in deferred send queues until the storage worker finishes `File::sync_all()` and feeds back `VsrInput::Persisted { id }`.
3. Every `VsrMessage` is wrapped in `SignedVsrEnvelope` and signed/verified with `IrohSigner` / `IrohVerifier` (Ed25519 keys tied directly to `EndpointId`).

### Durable Formats (`FileWalStorage`)
The WAL uses checksummed `MVW1` records and snapshots use `MVS1`. A directory without `CURRENT` uses the legacy `wal.log` and optional `snapshot.bin`. The first successful snapshot installation upgrades it automatically. Back up the whole directory before upgrading. Older binaries cannot read the new generations and may see stale legacy data.

Each installation stages the inactive pair (`snapshot.a` and `wal.a`, or their `.b` counterparts), syncs both files and the directory, then atomically renames a checksummed `MVC1` manifest to `CURRENT` and syncs the directory again. The manifest binds the snapshot and the initial WAL prefix by hash. Subsequent writes append to the active WAL. Use `wal_path()` and `snapshot_path()` to resolve the active paths after compaction. Keep a single writer per directory and preserve `CURRENT` with its files.

A staging failure leaves the old generation selected. After an uncertain append or publication sync, reopen storage before writing again. Strict mode rejects torn frames. Recovery mode can truncate an incomplete trailing append beyond the published prefix. Neither mode accepts a damaged published pair. Before restoring the state machine, the engine requires every committed operation after the snapshot in order, without gaps or duplicates.

The CI workspace tests run the storage fault matrix and seeded duplicate-request simulation. Reproduce them locally with `cargo test --locked -p membermesh-vsr --lib storage::tests` and `cargo test --locked -p membermesh-vsr --test dst_vsr fault_retries`.

---

## 3. Monotonic Fencing Tokens & Linearizable Reads

Every committed VSR mutation produces a `FencingToken`:

```text
FencingToken {
    epoch: EpochNumber,   // Incremented on voter reconfiguration
    view: ViewNumber,     // Incremented on view change
    commit_op: OpNumber,  // Strictly monotonic log position within (epoch, view)
}
```

Downstream resources (storage volumes, lease locks, workers) reject any request carrying a token `<= last_seen_token`, preventing stale zombie primaries from committing split-brain side effects.

### Read Modes
- **`ReadIndex` (`linearizable_read` / `VsrKvStore::get_linearizable`)**: Confirms `f + 1` quorum heartbeats after `commit_op` is applied locally, guaranteeing strict linearizability without relying on wall-clock synchronization.
- **Primary Lease (`leased_read` / `VsrKvStore::get_leased`)**: Zero-RTT reads valid only while the monotonic quorum lease window (`lease_duration_ms < view_change_timeout_ms`) remains active.
- **Local Lock-Free MVCC (`KvReadHandle`)**: Backed directly by `redb`'s concurrent MVCC read transactions (`begin_read()`), providing snapshot-isolated `get`, `get_at`, `scan_prefix`, `scan_prefix_at`, and `scan_range` with zero blocking on `VsrEngine` writes.
- **Backup Forwarding (`propose_or_forward` / `read_or_forward` / `VsrKvStore::*_or_forward`)**: Non-primary voters or spares transparently route requests to the active primary over `/membermesh/vsr/1`, falling back to `discover_vsr_leader` when local view hints are stale.

---

## 4. Embedded `redb` MVCC Key-Value Store (`RedbKvStateMachine`)

`RedbKvStateMachine` implements `StateMachine` on top of an embedded `redb` database (`redb` `5.0.0`, disk-backed via `RedbKvStateMachine::open` or ephemeral via `RedbKvStateMachine::in_memory`).

### Tables & Versioning
- `kv_current`: Latest live `KvEntry` (`key`, `value`, `create_revision`, `mod_revision`, `version`, `fencing_token`).
- `kv_history`: Composite key `(&[u8], u64)` mapping `(key, mod_revision)` to `Put(KvEntry)` or `Tombstone { mod_revision, fencing_token }` for historical time-travel queries and `CompactedRevision` errors past the compaction floor.
- `kv_meta`: Global MVCC `revision`, `compacted_revision`, and `last_token`.

### Operations
- `Put`, `Delete`, `CompareAndSwap` (`MustNotExist`, `ModRevision`, `Version`, `ValueEquals`), multi-key single-revision `Batch`, and deterministic history pruning `Compact { up_to_revision }`.
- Streaming **`MKV1`** snapshots serialize logical MVCC tables (with `u64` counts, records, and BLAKE3 integrity verification), decoupled from `redb` physical B-tree pages so `StateMachine::restore` produces identical deterministic state across nodes and architectures.

---

## 5. Streaming Snapshot Transfer (`GetSnapshotChunk` & `/membermesh/vsr/1`)

- Snapshots up to `inline_snapshot_threshold_bytes` (64 KiB default) replicate inline inside `NewStateMsg`, `StartViewMsg`, `EpochTransitionMsg`, and `RecoveryResponseMsg`.
- Larger snapshots carry a compact `SnapshotDescriptor` (`snapshot_op`, `epoch`, `total_bytes`, `chunk_size`, `blake3_hash`).
- `VsrEngine` keeps a bounded 3-entry `SnapshotCache` and falls back to chunked `GetSnapshotChunk` / `SnapshotChunk` frames (for `VsrSimCluster` and fallback transport), while `VsrRuntime` opens dedicated bi-directional `/membermesh/vsr/1` QUIC streams (`StreamSnapshot` RPC) checking chunk-level + full-snapshot BLAKE3 hashes before emitting `VsrInput::SnapshotReceived`.

---

## 6. SWIM Autopilot & Signed Leader Discovery

When `VsrRuntimeConfig::with_autopilot(AutopilotConfig)` and `PreparedVsrRuntime::with_mesh(mesh)` are enabled:
1. **Stability & Demotion**: The VSR primary periodically samples SWIM `members()` and `peer_age()`. Once a non-voter remains `Alive` for at least `min_peer_stability` and active voters < `target_voters`, `compute_autopilot_step` proposes a single-step `EpochTransition` adding that voter. Voters absent from `Alive` longer than `dead_peer_grace` (while respecting `min_quorum`) are cleanly stepped down one at a time.
2. **Signed Leader Announcements**: On view/epoch leader changes, the primary signs a `SignedLeaderAnnouncement` and publishes it into SWIM `MemberMetadata` (`MVLA` prefix). Any cluster peer can call `discover_vsr_leader(&mesh, group_id)` to verify signatures and route client writes to the active primary.

---

## 7. Verification Suite

- **Exhaustive Model Checking (`stateright`)**: `crates/membermesh-vsr/tests/model_check_vsr.rs` explores 3-node VSR normal-op, view-change, recovery, and single-step reconfiguration state spaces, asserting agreement, prefix consistency, and strict `FencingToken` monotonicity.
- **Deterministic Simulation (`VsrSimCluster`)**: `crates/membermesh-vsr/tests/dst_vsr.rs` injects asymmetric partitions, packet drops/reordering, crash + wiped recovery, epoch reconfiguration, `ReadIndex` / lease expiry, 600 KiB chunked snapshot catch-up, and `RedbKvStateMachine` replication across deterministic virtual clocks.
- **Live Offline `iroh` + Disk WAL / `redb` BDD (`cucumber`)**: `crates/membermesh-vsr/tests/features/` exercises multi-node QUIC replication, leader failover, torn WAL recovery, wiped-node quorum recovery, live SWIM Autopilot promotion, OpenTelemetry metrics/tracing spans, streaming snapshots, and disk `RedbKvStateMachine` reopen.
