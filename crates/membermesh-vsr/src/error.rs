use membermesh::core::PeerId;
use thiserror::Error;

use crate::{ReplicaStatus, ViewNumber};

/// Errors produced by the Sans-I/O VSR engine, wire codec, and state machines.
#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum VsrError {
    /// Voter configuration is empty, contains duplicates, or violates invariants.
    #[error("invalid VSR configuration: {0}")]
    InvalidConfiguration(String),

    /// Ed25519 signature verification failed for a signed envelope or announcement.
    #[error("invalid signature on VSR payload from {sender_short}")]
    InvalidSignature {
        /// Short identifier of the claimed sender.
        sender_short: String,
    },

    /// Envelope `sender` field did not match the signing key's public identity.
    #[error("signer identity {signer_short} does not match claimed sender {claimed_short}")]
    SenderMismatch {
        /// Short identifier claimed in the envelope/announcement.
        claimed_short: String,
        /// Short identifier of the signer.
        signer_short: String,
    },

    /// Wire protocol version does not match [`crate::VSR_WIRE_VERSION`].
    #[error("unsupported VSR wire version {got} (expected {expected})")]
    UnsupportedVersion {
        /// Version byte found in the frame.
        got: u8,
        /// Supported version byte.
        expected: u8,
    },

    /// Wire frame exceeds the configured byte limit.
    #[error("VSR frame size {len} exceeds maximum {max} bytes")]
    FrameTooLarge {
        /// Actual encoded byte length.
        len: usize,
        /// Configured limit in bytes.
        max: usize,
    },

    /// Canonical serialization failure.
    #[error("failed to encode VSR payload: {0}")]
    Encode(String),

    /// Canonical deserialization or malformed payload failure.
    #[error("failed to decode VSR payload: {0}")]
    Decode(String),

    /// Operation requires the primary replica for the active view.
    #[error("replica is not primary in view {view}")]
    NotPrimary {
        /// Active view number.
        view: ViewNumber,
        /// Primary replica for `view`, if known.
        primary: Option<PeerId>,
    },

    /// Operation requires [`ReplicaStatus::Normal`].
    #[error("replica is not in Normal status (current: {status:?})")]
    NotNormal {
        /// Current replica status.
        status: ReplicaStatus,
    },

    /// Leader lease expired or has not yet been established by a quorum.
    #[error("VSR leader lease expired or unconfirmed")]
    LeaseExpired,

    /// Another epoch reconfiguration is already uncommitted in the log.
    #[error("VSR epoch reconfiguration already in progress")]
    ReconfigurationInProgress,

    /// Sender or local peer is not part of the active voter configuration.
    #[error("peer {peer_short} is not a voter in the active configuration")]
    NotVoter {
        /// Short identifier of the non-voter peer.
        peer_short: String,
    },

    /// Application [`crate::StateMachine`] failed during apply or snapshot restore.
    #[error("VSR state machine error: {0}")]
    StateMachine(String),

    /// Snapshot transfer failed size, chunk, or BLAKE3 integrity validation.
    #[error("corrupt VSR snapshot payload or checksum mismatch: {0}")]
    CorruptSnapshot(String),

    /// Durable storage I/O or serialization failure.
    #[error("VSR storage I/O error: {0}")]
    Storage(String),

    /// Checksum, magic header, or frame integrity failure while loading durable storage.
    #[error("corrupt VSR durable storage: {0}")]
    CorruptStorage(String),

    /// Underlying `iroh` QUIC transport, membership, or forwarding error.
    #[error("VSR transport error: {0}")]
    Transport(String),

    /// Direct QUIC replication or forwarded client request timed out.
    #[error("VSR RPC timed out")]
    RpcTimeout,

    /// Async VSR runtime has closed or been shut down.
    #[error("VSR runtime is closed")]
    Closed,
}
