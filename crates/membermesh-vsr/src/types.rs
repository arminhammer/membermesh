use std::{collections::BTreeSet, fmt};

use membermesh::core::PeerId;
use serde::{Deserialize, Serialize};

use crate::VsrError;

/// Default maximum encoded VSR frame size in bytes (256 KiB).
pub const DEFAULT_MAX_VSR_FRAME_BYTES: usize = 256 * 1024;

/// Consensus group identifier allowing multiple independent VSR groups over one transport.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct GroupId([u8; 32]);

impl GroupId {
    /// Creates a [`GroupId`] from raw 32 bytes (e.g. an `iroh-gossip` `TopicId`).
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Derives a deterministic [`GroupId`] from an arbitrary label via BLAKE3.
    #[must_use]
    pub fn from_label(label: &[u8]) -> Self {
        Self(*blake3::hash(label).as_bytes())
    }

    /// Returns the raw 32-byte representation.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Returns the first 5 bytes as lowercase hex for concise logs.
    #[must_use]
    pub fn fmt_short(&self) -> String {
        encode_hex(&self.0[..5])
    }
}

impl From<[u8; 32]> for GroupId {
    fn from(bytes: [u8; 32]) -> Self {
        Self::from_bytes(bytes)
    }
}

impl fmt::Debug for GroupId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "GroupId({})", self.fmt_short())
    }
}

impl fmt::Display for GroupId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&encode_hex(&self.0))
    }
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        let hi = usize::from(byte >> 4);
        let lo = usize::from(byte & 0x0f);
        if let (Some(&h), Some(&l)) = (HEX.get(hi), HEX.get(lo)) {
            out.push(char::from(h));
            out.push(char::from(l));
        }
    }
    out
}

/// Monotonic configuration epoch incremented on each committed voter reconfiguration.
#[derive(
    Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug, Default, Serialize, Deserialize,
)]
pub struct EpochNumber(pub u64);

impl EpochNumber {
    /// Returns the next epoch number, saturating at `u64::MAX`.
    #[must_use]
    pub const fn next(self) -> Self {
        Self(self.0.saturating_add(1))
    }
}

impl fmt::Display for EpochNumber {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Monotonic view number within an epoch; `view % config.len()` determines the primary.
#[derive(
    Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug, Default, Serialize, Deserialize,
)]
pub struct ViewNumber(pub u64);

impl ViewNumber {
    /// Returns the next view number, saturating at `u64::MAX`.
    #[must_use]
    pub const fn next(self) -> Self {
        Self(self.0.saturating_add(1))
    }
}

impl fmt::Display for ViewNumber {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// 1-based log operation sequence number (`0` represents an empty log / no commits yet).
#[derive(
    Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug, Default, Serialize, Deserialize,
)]
pub struct OpNumber(pub u64);

impl OpNumber {
    /// Returns the next operation number, saturating at `u64::MAX`.
    #[must_use]
    pub const fn next(self) -> Self {
        Self(self.0.saturating_add(1))
    }
}

impl fmt::Display for OpNumber {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Client session identifier used for request deduplication.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug, Serialize, Deserialize)]
pub struct ClientId(pub u64);

impl fmt::Display for ClientId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Per-client monotonic request identifier used for exactly-once client deduplication.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug, Serialize, Deserialize)]
pub struct RequestId(pub u64);

impl RequestId {
    /// Returns the next request identifier, saturating at `u64::MAX`.
    #[must_use]
    pub const fn next(self) -> Self {
        Self(self.0.saturating_add(1))
    }
}

impl fmt::Display for RequestId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Opaque correlation identifier matching [`crate::VsrAction::Persist`] and [`crate::VsrInput::Persisted`].
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug, Serialize, Deserialize)]
pub struct PersistId(pub u64);

impl PersistId {
    /// Returns the next persist identifier, saturating at `u64::MAX`.
    #[must_use]
    pub const fn next(self) -> Self {
        Self(self.0.saturating_add(1))
    }
}

impl fmt::Display for PersistId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Strictly monotonic consensus fencing token ordered by `(epoch, view, commit_op)`.
///
/// Downstream services should persist the highest observed [`FencingToken`] and reject writes
/// carrying any smaller token from a stale leader.
#[derive(
    Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug, Default, Serialize, Deserialize,
)]
pub struct FencingToken {
    /// Active configuration epoch.
    pub epoch: EpochNumber,
    /// Active VSR view number within `epoch`.
    pub view: ViewNumber,
    /// Highest committed log operation at the time this token was minted.
    pub commit_op: OpNumber,
}

/// Validated, ordered list of voting replicas for a VSR configuration epoch.
///
/// Every replica in the same epoch agrees on the exact index order so primary rotation
/// (`view % config.len()`) is completely deterministic.
#[derive(Clone, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
pub struct ReplicaConfig {
    voters: Vec<PeerId>,
}

impl ReplicaConfig {
    /// Validates and constructs a [`ReplicaConfig`].
    ///
    /// # Errors
    ///
    /// Returns [`VsrError::InvalidConfiguration`] if `voters` is empty or contains duplicates.
    pub fn new(voters: Vec<PeerId>) -> Result<Self, VsrError> {
        if voters.is_empty() {
            return Err(VsrError::InvalidConfiguration(
                "voter set must contain at least one replica".to_owned(),
            ));
        }
        let mut seen = BTreeSet::new();
        for peer in &voters {
            if !seen.insert(*peer) {
                return Err(VsrError::InvalidConfiguration(format!(
                    "duplicate voter {} in replica configuration",
                    peer.fmt_short()
                )));
            }
        }
        Ok(Self { voters })
    }

    /// Returns the ordered voter slice.
    #[must_use]
    pub fn voters(&self) -> &[PeerId] {
        &self.voters
    }

    /// Returns the number of voting replicas.
    #[must_use]
    pub fn len(&self) -> usize {
        self.voters.len()
    }

    /// Returns `true` if the voter set is empty (never true for validated instances).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.voters.is_empty()
    }

    /// Returns the majority quorum threshold (`voters.len() / 2 + 1`).
    #[must_use]
    pub fn quorum(&self) -> usize {
        self.voters.len() / 2 + 1
    }

    /// Returns the deterministic primary for `view` (`voters[view % voters.len()]`).
    #[must_use]
    pub fn primary_for_view(&self, view: ViewNumber) -> Option<PeerId> {
        let len = u64::try_from(self.voters.len()).ok()?;
        let idx = usize::try_from(view.0.checked_rem(len)?).ok()?;
        self.voters.get(idx).copied()
    }

    /// Returns the zero-based position of `peer` in the voter ring, if present.
    #[must_use]
    pub fn replica_index(&self, peer: PeerId) -> Option<usize> {
        self.voters.iter().position(|p| *p == peer)
    }

    /// Returns `true` if `peer` is a member of this voter set.
    #[must_use]
    pub fn contains(&self, peer: PeerId) -> bool {
        self.voters.contains(&peer)
    }

    /// Computes a canonical BLAKE3 digest binding `(group_id, voters)` for genesis & announcements.
    #[must_use]
    pub fn config_hash(&self, group_id: GroupId) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"membermesh-vsr-config-v1");
        hasher.update(group_id.as_bytes());
        for peer in &self.voters {
            hasher.update(peer.as_bytes());
        }
        *hasher.finalize().as_bytes()
    }
}

/// Operating mode of a VSR replica.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug, Serialize, Deserialize)]
pub enum ReplicaStatus {
    /// Processing normal-case replication, commits, and reads.
    Normal,
    /// Participating in a view change to elect the next primary.
    ViewChange,
    /// Recovering log and state-machine state after a diskless or wiped restart.
    Recovering,
}

/// Replicated operation stored inside a VSR log entry.
#[derive(Clone, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
pub enum LogOperation {
    /// Client state-machine mutation identified by `(client_id, request_id)`.
    Command {
        /// Originating client identifier.
        client_id: ClientId,
        /// Per-client request sequence number.
        request_id: RequestId,
        /// Opaque command payload passed to [`crate::StateMachine::apply`].
        payload: Vec<u8>,
    },
    /// Consensus barrier / view initialization no-op entry.
    NoOp,
    /// Single-step voter committee reconfiguration transitioning to `new_epoch`.
    Reconfiguration {
        /// Epoch number active immediately after this entry commits.
        new_epoch: EpochNumber,
        /// Validated new voter committee.
        new_config: ReplicaConfig,
    },
}

/// Single entry in the replicated VSR write-ahead log.
#[derive(Clone, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
pub struct LogEntry {
    /// Epoch in which this entry was proposed.
    pub epoch: EpochNumber,
    /// View in which this entry was proposed.
    pub view: ViewNumber,
    /// 1-based operation sequence number.
    pub op: OpNumber,
    /// Operation payload.
    pub operation: LogOperation,
}

/// Timing and framing configuration parameters for [`crate::VsrEngine`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VsrConfig {
    /// Interval between primary heartbeats (ms).
    pub heartbeat_interval_ms: u64,
    /// Idle timeout before backups initiate a view change (ms).
    pub view_change_timeout_ms: u64,
    /// Interval for retransmitting unacknowledged `Prepare` / `StartViewChange` messages (ms).
    pub prepare_retransmit_ms: u64,
    /// Duration of a quorum-backed primary read lease (ms); must stay strictly below `view_change_timeout_ms`.
    pub lease_duration_ms: u64,
    /// Maximum encoded wire envelope size in bytes.
    pub max_frame_bytes: usize,
    /// Maximum number of concurrent uncommitted prepares accepted by a primary.
    pub max_inflight_prepares: usize,
    /// Automatic state-machine snapshot & WAL compaction interval in applied ops (`0` disables auto-compaction).
    pub snapshot_interval_ops: u64,
}

impl Default for VsrConfig {
    fn default() -> Self {
        Self::lan()
    }
}

impl VsrConfig {
    /// Preset tuned for local-area networks and fast simulation runs.
    #[must_use]
    pub const fn lan() -> Self {
        Self {
            heartbeat_interval_ms: 50,
            view_change_timeout_ms: 250,
            prepare_retransmit_ms: 60,
            lease_duration_ms: 150,
            max_frame_bytes: DEFAULT_MAX_VSR_FRAME_BYTES,
            max_inflight_prepares: 256,
            snapshot_interval_ops: 0,
        }
    }

    /// Preset tuned for wide-area networks with higher jitter tolerance.
    #[must_use]
    pub const fn wan() -> Self {
        Self {
            heartbeat_interval_ms: 250,
            view_change_timeout_ms: 1_500,
            prepare_retransmit_ms: 300,
            lease_duration_ms: 900,
            max_frame_bytes: DEFAULT_MAX_VSR_FRAME_BYTES,
            max_inflight_prepares: 512,
            snapshot_interval_ops: 0,
        }
    }

    /// Configures automatic snapshot & log compaction every `ops` applied operations (`0` disables).
    #[must_use]
    pub const fn with_snapshot_interval(mut self, ops: u64) -> Self {
        self.snapshot_interval_ops = ops;
        self
    }

    /// Validates configuration invariants.
    ///
    /// # Errors
    ///
    /// Returns [`VsrError::InvalidConfiguration`] if timers, lease bounds, or limits are invalid.
    pub fn validate(&self) -> Result<(), VsrError> {
        if self.heartbeat_interval_ms == 0 {
            return Err(VsrError::InvalidConfiguration(
                "heartbeat_interval_ms must be greater than zero".to_owned(),
            ));
        }
        if self.view_change_timeout_ms <= self.heartbeat_interval_ms {
            return Err(VsrError::InvalidConfiguration(
                "view_change_timeout_ms must exceed heartbeat_interval_ms".to_owned(),
            ));
        }
        if self.lease_duration_ms >= self.view_change_timeout_ms {
            return Err(VsrError::InvalidConfiguration(
                "lease_duration_ms must stay strictly less than view_change_timeout_ms".to_owned(),
            ));
        }
        if self.max_frame_bytes < 1024 {
            return Err(VsrError::InvalidConfiguration(
                "max_frame_bytes must be at least 1024 bytes".to_owned(),
            ));
        }
        if self.max_inflight_prepares == 0 {
            return Err(VsrError::InvalidConfiguration(
                "max_inflight_prepares must be greater than zero".to_owned(),
            ));
        }
        Ok(())
    }
}
