use crate::ConfigError;
use std::{collections::BTreeSet, fmt};

use membermesh::core::PeerId;
use serde::{Deserialize, Serialize};

/// Default maximum encoded VSR frame size in bytes (256 KiB).
pub const DEFAULT_MAX_VSR_FRAME_BYTES: usize = 256 * 1024;

/// Default chunk payload size in bytes for chunked/streaming VSR snapshot transfers (64 KiB).
pub const DEFAULT_SNAPSHOT_CHUNK_BYTES: usize = 64 * 1024;

/// Default byte threshold above which snapshots switch from inline envelopes to out-of-band/chunked transfer (64 KiB).
pub const DEFAULT_INLINE_SNAPSHOT_THRESHOLD_BYTES: usize = 64 * 1024;

/// Default upper bound on accepted serialized state-machine snapshot size in bytes (64 MiB).
pub const DEFAULT_MAX_SNAPSHOT_BYTES: u64 = 64 * 1024 * 1024;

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
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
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
#[expect(
    clippy::exhaustive_structs,
    reason = "a transparent newtype: the single field is the whole value"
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
#[expect(
    clippy::exhaustive_structs,
    reason = "a transparent newtype: the single field is the whole value"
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
#[expect(
    clippy::exhaustive_structs,
    reason = "a transparent newtype: the single field is the whole value"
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
#[expect(
    clippy::exhaustive_structs,
    reason = "a transparent newtype: the single field is the whole value"
)]
pub struct ClientId(pub u64);

impl fmt::Display for ClientId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Per-client monotonic request identifier used for exactly-once client deduplication.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug, Serialize, Deserialize)]
#[expect(
    clippy::exhaustive_structs,
    reason = "a transparent newtype: the single field is the whole value"
)]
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
#[expect(
    clippy::exhaustive_structs,
    reason = "a transparent newtype: the single field is the whole value"
)]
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
#[expect(
    clippy::exhaustive_structs,
    reason = "a signed or wire record: a new field is a protocol break, so callers may name every field"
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
    /// Returns [`ConfigError`] if `voters` is empty or contains duplicates.
    pub fn new(voters: Vec<PeerId>) -> Result<Self, ConfigError> {
        if voters.is_empty() {
            return Err(ConfigError::invalid(
                "voter set must contain at least one replica".to_owned(),
            ));
        }
        let mut seen = BTreeSet::new();
        for peer in &voters {
            if !seen.insert(*peer) {
                return Err(ConfigError::invalid(format!(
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
    pub const fn len(&self) -> usize {
        self.voters.len()
    }

    /// Returns `true` if the voter set is empty (never true for validated instances).
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.voters.is_empty()
    }

    /// Returns the majority quorum threshold (`voters.len() / 2 + 1`).
    #[must_use]
    pub const fn quorum(&self) -> usize {
        (self.voters.len() / 2).saturating_add(1)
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
#[non_exhaustive]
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
#[non_exhaustive]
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
#[expect(
    clippy::exhaustive_structs,
    reason = "a signed or wire record: a new field is a protocol break, so callers may name every field"
)]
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

/// Content-addressed metadata describing a VSR state-machine snapshot for chunked/streaming transfer.
#[derive(Clone, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
#[expect(
    clippy::exhaustive_structs,
    reason = "a signed or wire record: a new field is a protocol break, so callers may name every field"
)]
pub struct SnapshotDescriptor {
    /// Highest applied operation index reflected by this snapshot.
    pub snapshot_op: OpNumber,
    /// Configuration epoch in which this snapshot was produced.
    pub epoch: EpochNumber,
    /// Exact uncompressed snapshot payload size in bytes.
    pub total_bytes: u64,
    /// Full-payload BLAKE3 digest verifying complete reassembly.
    pub blake3_hash: [u8; 32],
    /// Fixed chunk size in bytes used for indexed slicing (final chunk may be shorter).
    pub chunk_size: u32,
}

impl SnapshotDescriptor {
    /// Builds a content-addressed [`SnapshotDescriptor`] from serialized snapshot bytes.
    #[must_use]
    pub fn from_bytes(
        snapshot_op: OpNumber,
        epoch: EpochNumber,
        bytes: &[u8],
        chunk_size: u32,
    ) -> Self {
        Self {
            snapshot_op,
            epoch,
            total_bytes: u64::try_from(bytes.len()).unwrap_or(u64::MAX),
            blake3_hash: *blake3::hash(bytes).as_bytes(),
            chunk_size,
        }
    }

    /// Returns the total number of chunks required to transfer `total_bytes`, or `None` if invalid.
    #[must_use]
    pub fn chunk_count(&self) -> Option<u32> {
        if self.chunk_size == 0 {
            return None;
        }
        if self.total_bytes == 0 {
            return Some(0);
        }
        let chunks = self.total_bytes.div_ceil(u64::from(self.chunk_size));
        u32::try_from(chunks).ok()
    }

    /// Returns the expected payload length in bytes of `chunk_index`, or `None` if out of range.
    #[must_use]
    pub fn expected_chunk_len(&self, chunk_index: u32) -> Option<usize> {
        let count = self.chunk_count()?;
        if chunk_index >= count {
            return None;
        }
        let start = u64::from(chunk_index).checked_mul(u64::from(self.chunk_size))?;
        let remaining = self.total_bytes.checked_sub(start)?;
        let len = remaining.min(u64::from(self.chunk_size));
        usize::try_from(len).ok()
    }

    /// Returns `true` iff `bytes` matches both `total_bytes` and `blake3_hash`.
    #[must_use]
    pub fn verify_bytes(&self, bytes: &[u8]) -> bool {
        u64::try_from(bytes.len()).ok() == Some(self.total_bytes)
            && *blake3::hash(bytes).as_bytes() == self.blake3_hash
    }
}

/// Timing and framing configuration parameters for [`crate::VsrEngine`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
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
    /// Fixed chunk payload size in bytes for chunked/streaming snapshot transfer.
    pub snapshot_chunk_bytes: usize,
    /// Snapshots up to this byte size are sent inline inside protocol envelopes; larger snapshots transfer out-of-band.
    pub inline_snapshot_threshold_bytes: usize,
    /// Maximum serialized snapshot byte size accepted from peers or during compaction.
    pub max_snapshot_bytes: u64,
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
            snapshot_chunk_bytes: DEFAULT_SNAPSHOT_CHUNK_BYTES,
            inline_snapshot_threshold_bytes: DEFAULT_INLINE_SNAPSHOT_THRESHOLD_BYTES,
            max_snapshot_bytes: DEFAULT_MAX_SNAPSHOT_BYTES,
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
            snapshot_chunk_bytes: DEFAULT_SNAPSHOT_CHUNK_BYTES,
            inline_snapshot_threshold_bytes: DEFAULT_INLINE_SNAPSHOT_THRESHOLD_BYTES,
            max_snapshot_bytes: DEFAULT_MAX_SNAPSHOT_BYTES,
        }
    }

    /// Configures automatic snapshot & log compaction every `ops` applied operations (`0` disables).
    #[must_use]
    pub const fn with_snapshot_interval(mut self, ops: u64) -> Self {
        self.snapshot_interval_ops = ops;
        self
    }

    /// Configures fixed chunk payload size in bytes for chunked/streaming snapshot transfer.
    #[must_use]
    pub const fn with_snapshot_chunk_bytes(mut self, bytes: usize) -> Self {
        self.snapshot_chunk_bytes = bytes;
        self
    }

    /// Configures byte threshold above which snapshots transfer via chunked/streaming RPC instead of inline envelopes.
    #[must_use]
    pub const fn with_inline_snapshot_threshold(mut self, bytes: usize) -> Self {
        self.inline_snapshot_threshold_bytes = bytes;
        self
    }

    /// Configures the maximum accepted snapshot byte size.
    #[must_use]
    pub const fn with_max_snapshot_bytes(mut self, bytes: u64) -> Self {
        self.max_snapshot_bytes = bytes;
        self
    }

    /// Validates configuration invariants.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError`] if timers, lease bounds, or limits are invalid.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.heartbeat_interval_ms == 0 {
            return Err(ConfigError::invalid(
                "heartbeat_interval_ms must be greater than zero".to_owned(),
            ));
        }
        if self.view_change_timeout_ms <= self.heartbeat_interval_ms {
            return Err(ConfigError::invalid(
                "view_change_timeout_ms must exceed heartbeat_interval_ms".to_owned(),
            ));
        }
        if self.lease_duration_ms >= self.view_change_timeout_ms {
            return Err(ConfigError::invalid(
                "lease_duration_ms must stay strictly less than view_change_timeout_ms".to_owned(),
            ));
        }
        if self.max_frame_bytes < 1024 {
            return Err(ConfigError::invalid(
                "max_frame_bytes must be at least 1024 bytes".to_owned(),
            ));
        }
        if self.max_inflight_prepares == 0 {
            return Err(ConfigError::invalid(
                "max_inflight_prepares must be greater than zero".to_owned(),
            ));
        }
        if self.snapshot_chunk_bytes < 256 {
            return Err(ConfigError::invalid(
                "snapshot_chunk_bytes must be at least 256 bytes".to_owned(),
            ));
        }
        if self.snapshot_chunk_bytes.saturating_add(512) > self.max_frame_bytes {
            return Err(ConfigError::invalid(
                "snapshot_chunk_bytes plus framing overhead must not exceed max_frame_bytes"
                    .to_owned(),
            ));
        }
        if self.max_snapshot_bytes < u64::try_from(self.snapshot_chunk_bytes).unwrap_or(u64::MAX) {
            return Err(ConfigError::invalid(
                "max_snapshot_bytes must be at least snapshot_chunk_bytes".to_owned(),
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn peer(byte: u8) -> PeerId {
        PeerId::from_bytes([byte; 32])
    }

    #[test]
    fn a_group_id_prints_as_hex() {
        let group = GroupId::from([0xab; 32]);
        assert_eq!(group.as_bytes(), &[0xab; 32]);
        assert_eq!(group.to_string(), "ab".repeat(32));
        assert_eq!(group.fmt_short(), "ababababab");
        assert_eq!(format!("{group:?}"), "GroupId(ababababab)");
    }

    #[test]
    fn counters_print_their_value_and_saturate() {
        assert_eq!(EpochNumber(1).next().to_string(), "2");
        assert_eq!(ViewNumber(1).next().to_string(), "2");
        assert_eq!(OpNumber(1).next().to_string(), "2");
        assert_eq!(RequestId(1).next().to_string(), "2");
        assert_eq!(PersistId(1).next().to_string(), "2");
        assert_eq!(ClientId(7).to_string(), "7");
        assert_eq!(OpNumber(u64::MAX).next(), OpNumber(u64::MAX));
    }

    #[test]
    fn a_voter_set_must_be_non_empty_and_distinct() {
        let empty = ReplicaConfig::new(Vec::new()).expect_err("no voters");
        assert!(empty.to_string().contains("at least one replica"));
        let duplicate = ReplicaConfig::new(vec![peer(1), peer(1)]).expect_err("duplicate");
        assert!(duplicate.to_string().contains("duplicate voter"));
        let config = ReplicaConfig::new(vec![peer(1), peer(2), peer(3)]).expect("three voters");
        assert!(!config.is_empty());
        assert_eq!(config.replica_index(peer(2)), Some(1));
        assert_eq!(config.replica_index(peer(9)), None);
    }

    #[test]
    fn a_snapshot_descriptor_bounds_its_chunks() {
        let mut descriptor =
            SnapshotDescriptor::from_bytes(OpNumber(1), EpochNumber(0), b"abcde", 2);
        assert_eq!(descriptor.chunk_count(), Some(3));
        assert_eq!(descriptor.expected_chunk_len(2), Some(1));
        assert_eq!(descriptor.expected_chunk_len(3), None);
        descriptor.total_bytes = 0;
        assert_eq!(descriptor.chunk_count(), Some(0));
        descriptor.chunk_size = 0;
        assert_eq!(descriptor.chunk_count(), None);
    }

    #[test]
    fn the_default_timing_is_the_lan_preset() {
        assert_eq!(VsrConfig::default(), VsrConfig::lan());
        assert_eq!(
            VsrConfig::lan()
                .with_max_snapshot_bytes(1 << 20)
                .max_snapshot_bytes,
            1 << 20
        );
    }

    /// A way to break a config, and what validation then says.
    type Case = (fn(&mut VsrConfig), &'static str);

    #[test]
    fn each_broken_timing_invariant_is_reported() {
        let cases: [Case; 8] = [
            (
                |c| c.heartbeat_interval_ms = 0,
                "heartbeat_interval_ms must",
            ),
            (
                |c| c.view_change_timeout_ms = 1,
                "view_change_timeout_ms must",
            ),
            (|c| c.lease_duration_ms = 10_000, "lease_duration_ms must"),
            (|c| c.max_frame_bytes = 1, "max_frame_bytes must"),
            (
                |c| c.max_inflight_prepares = 0,
                "max_inflight_prepares must",
            ),
            (|c| c.snapshot_chunk_bytes = 1, "at least 256 bytes"),
            (
                |c| c.snapshot_chunk_bytes = c.max_frame_bytes,
                "framing overhead",
            ),
            (|c| c.max_snapshot_bytes = 1, "max_snapshot_bytes must"),
        ];
        for (break_it, expected) in cases {
            let mut config = VsrConfig::lan();
            break_it(&mut config);
            let error = config.validate().expect_err(expected);
            assert!(error.to_string().contains(expected), "{error}");
        }
        assert!(VsrConfig::lan().validate().is_ok());
    }
}
