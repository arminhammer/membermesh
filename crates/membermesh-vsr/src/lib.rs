#![deny(missing_docs)]
//! Pure Sans-I/O Viewstamped Replication Revisited (VSR) consensus, durable WAL/snapshot
//! persistence, embedded `redb` MVCC storage, and monotonic fencing tokens for `membermesh`.
//!
//! # Key Components
//!
//! - **Sans-I/O Consensus**: [`VsrEngine`] drives replication, view changes, wiped-node quorum
//!   recovery, single-step epoch reconfiguration, linearizable `ReadIndex` / lease reads, and
//!   monotonic [`FencingToken`] issuance behind a pluggable [`StateMachine`].
//! - **Async `iroh` Runtime**: [`VsrRuntime`] and [`VsrProtocol`] multiplex `/membermesh/vsr/1`
//!   RPCs and streaming snapshot transfers onto any `iroh` `Router`, backed by
//!   [`FileWalStorage`].
//! - **Embedded `redb` MVCC KV**: [`RedbKvStateMachine`] provides ACID versioned state with
//!   lock-free [`KvReadHandle`] snapshots and ergonomic [`VsrKvStore`] read/write/CAS/batch calls.
//! - **SWIM Autopilot & Discovery**: [`AutopilotConfig`] automates single-step voter promotion
//!   and demotion from [`membermesh`] health observations, while [`discover_vsr_leader`] queries
//!   signed leader announcements from SWIM metadata.
//! - **Deterministic Simulation**: [`VsrSimCluster`] verifies multi-node fault, partition, and
//!   snapshot catch-up scenarios under deterministic virtual time.
//!
//! # Example
//!
//! ```
//! use membermesh::core::{ClaimSigner as _, SimInstant};
//! use membermesh_vsr::{
//!     ClientId, Ed25519Signer, GroupId, LeaderOnlyStateMachine, OpNumber, ReplicaConfig,
//!     RequestId, VsrConfig, VsrSimCluster,
//! };
//!
//! let mut cluster = VsrSimCluster::new(
//!     &["r0", "r1", "r2"],
//!     GroupId::from_label(b"example-group"),
//!     VsrConfig::lan(),
//!     |_| LeaderOnlyStateMachine,
//!     42,
//! )
//! .expect("valid VSR cluster");
//!
//! let primary = cluster.primary_name().expect("initial primary");
//! cluster.propose(&primary, ClientId(1), RequestId(1), b"cmd-1".to_vec());
//! cluster.run_until_quiescent(1_000).expect("commit converges");
//!
//! assert_eq!(
//!     cluster.engine(&primary).expect("primary").commit_op(),
//!     OpNumber(1)
//! );
//! ```

mod autopilot;
mod engine;
mod error;
mod kv;
mod runtime;
/// Deterministic virtual-clock simulator and safety invariant checker for VSR clusters.
pub mod sim;
mod snapshot;
mod state_machine;
mod storage;
pub mod telemetry;
mod transport;
mod types;
mod wire;

pub use autopilot::{
    AutopilotConfig, compute_autopilot_step, decode_leader_announcement_metadata,
    discover_vsr_leader, encode_leader_announcement_metadata,
};
pub use engine::{PersistRequest, VsrAction, VsrEngine, VsrInput};
pub use error::{
    CompactError, ConfigError, EngineError, ProposeError, ReadError, ReconfigureError,
    RuntimeClosedError, SnapshotError, StateMachineError, StorageError, TransportError, WireError,
};
pub use kv::{
    CasCondition, KvCommand, KvEntry, KvMutation, KvReadHandle, KvResponse, RedbKvStateMachine,
    VsrKvStore,
};
pub use runtime::{
    PreparedVsrRuntime, VsrCommitResult, VsrEvent, VsrForwardedCommit, VsrRuntime,
    VsrRuntimeConfig, VsrStatusSnapshot,
};
pub use sim::{VsrFaultProfile, VsrSimCluster};
pub use state_machine::{LeaderOnlyStateMachine, StateMachine};
pub use storage::{
    FileWalStorage, MemoryStorage, PersistedState, SnapshotRecord, VsrStorage, WalLoadMode,
};
pub use transport::{VSR_ALPN, VsrProtocol, VsrTransportClient};
pub use types::{
    ClientId, DEFAULT_INLINE_SNAPSHOT_THRESHOLD_BYTES, DEFAULT_MAX_SNAPSHOT_BYTES,
    DEFAULT_MAX_VSR_FRAME_BYTES, DEFAULT_SNAPSHOT_CHUNK_BYTES, EpochNumber, FencingToken, GroupId,
    LogEntry, LogOperation, OpNumber, PersistId, ReplicaConfig, ReplicaStatus, RequestId,
    SnapshotDescriptor, ViewNumber, VsrConfig,
};
pub use wire::{
    DoViewChangeMsg, Ed25519Signer, Ed25519Verifier, EpochTransitionMsg, GetSnapshotChunkMsg,
    LeaderAnnouncement, NewStateMsg, PrepareMsg, RecoveryPrimaryState, RecoveryResponseMsg,
    SignedLeaderAnnouncement, SignedVsrEnvelope, SnapshotChunkMsg, StartViewMsg, VSR_WIRE_VERSION,
    VsrMessage,
};
