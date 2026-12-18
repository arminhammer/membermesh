//! Errors of the VSR crate: one struct per failing operation.
//!
//! Each error records a [`Backtrace`] where it is created and keeps its upstream cause in
//! [`Error::source`]. The failure kind stays private; ask with the `is_*` methods.
//! Equality compares the failure kind only.

use std::{backtrace::Backtrace, error::Error, fmt, io, sync::Arc};

use membermesh::core::PeerId;

use crate::{ReplicaStatus, ViewNumber};

type Cause = Arc<dyn Error + Send + Sync + 'static>;

/// The message of an upstream error whose type is not kept.
#[derive(Debug)]
struct CauseMessage(String);

impl fmt::Display for CauseMessage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl Error for CauseMessage {}

macro_rules! error_struct {
    ($(#[$doc:meta])* $name:ident, $kind:ident) => {
        $(#[$doc])*
        #[derive(Clone, Debug)]
        pub struct $name {
            kind: $kind,
            cause: Option<Cause>,
            backtrace: Arc<Backtrace>,
        }

        impl $name {
            fn new(kind: $kind) -> Self {
                Self {
                    kind,
                    cause: None,
                    backtrace: Arc::new(Backtrace::capture()),
                }
            }

            /// Where the error was created, if `RUST_BACKTRACE` enabled capture.
            #[must_use]
            pub fn backtrace(&self) -> &Backtrace {
                &self.backtrace
            }
        }

        impl PartialEq for $name {
            fn eq(&self, other: &Self) -> bool {
                self.kind == other.kind
            }
        }

        impl Eq for $name {}

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                fmt::Display::fmt(&self.kind, f)
            }
        }

        impl Error for $name {
            fn source(&self) -> Option<&(dyn Error + 'static)> {
                self.cause
                    .as_deref()
                    .map(|cause| -> &(dyn Error + 'static) { cause })
            }
        }
    };
}

/// Adds the constructor for errors that wrap an upstream cause.
macro_rules! wraps_cause {
    ($($name:ident, $kind:ident;)+) => {$(
        impl $name {
            fn caused_by(kind: $kind, cause: impl Error + Send + Sync + 'static) -> Self {
                Self {
                    cause: Some(Arc::new(cause)),
                    ..Self::new(kind)
                }
            }
        }
    )+};
}

wraps_cause! {
    WireError, WireKind;
    StateMachineError, StateMachineKind;
    StorageError, StorageKind;
    TransportError, TransportKind;
    ProposeError, ProposeKind;
    ReadError, ReadKind;
    ReconfigureError, ReconfigureKind;
    CompactError, CompactKind;
    EngineError, EngineKind;
}

/// Adds `because`, for errors whose upstream cause is kept as a message.
macro_rules! keeps_cause_message {
    ($($name:ident),+) => {$(
        impl $name {
            pub(crate) fn because(mut self, cause: impl fmt::Display) -> Self {
                self.cause = Some(Arc::new(CauseMessage(cause.to_string())));
                self
            }
        }
    )+};
}

keeps_cause_message!(
    ProposeError,
    ReadError,
    ReconfigureError,
    CompactError,
    RuntimeClosedError,
    StateMachineError,
    SnapshotError,
    StorageError,
    TransportError,
    WireError
);

// ---- configuration --------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ConfigKind(String);

impl fmt::Display for ConfigKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid VSR configuration: {}", self.0)
    }
}

error_struct!(
    /// A replica, voter set or autopilot configuration violates an invariant.
    ConfigError,
    ConfigKind
);

impl ConfigError {
    pub(crate) fn invalid(reason: impl Into<String>) -> Self {
        Self::new(ConfigKind(reason.into()))
    }
}

// ---- wire -----------------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum WireKind {
    Encode,
    Decode,
    FrameTooLarge { len: usize, max: usize },
    UnsupportedVersion { got: u8, expected: u8 },
    InvalidSignature { sender_short: String },
    SenderMismatch { claimed: String, signer: String },
}

impl fmt::Display for WireKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Encode => f.write_str("failed to encode VSR payload"),
            Self::Decode => f.write_str("failed to decode VSR payload"),
            Self::FrameTooLarge { len, max } => {
                write!(f, "VSR frame size {len} exceeds maximum {max} bytes")
            }
            Self::UnsupportedVersion { got, expected } => {
                write!(
                    f,
                    "unsupported VSR wire version {got} (expected {expected})"
                )
            }
            Self::InvalidSignature { sender_short } => {
                write!(f, "invalid signature on VSR payload from {sender_short}")
            }
            Self::SenderMismatch { claimed, signer } => write!(
                f,
                "signer identity {signer} does not match claimed sender {claimed}"
            ),
        }
    }
}

error_struct!(
    /// A VSR payload could not be encoded, decoded or authenticated.
    WireError,
    WireKind
);

impl WireError {
    pub(crate) fn encode(cause: impl Error + Send + Sync + 'static) -> Self {
        Self::caused_by(WireKind::Encode, cause)
    }

    pub(crate) fn decode(cause: impl Error + Send + Sync + 'static) -> Self {
        Self::caused_by(WireKind::Decode, cause)
    }

    pub(crate) fn frame_too_large(len: usize, max: usize) -> Self {
        Self::new(WireKind::FrameTooLarge { len, max })
    }

    pub(crate) fn unsupported_version(got: u8, expected: u8) -> Self {
        Self::new(WireKind::UnsupportedVersion { got, expected })
    }

    pub(crate) fn invalid_signature(sender_short: String) -> Self {
        Self::new(WireKind::InvalidSignature { sender_short })
    }

    pub(crate) fn sender_mismatch(claimed: String, signer: String) -> Self {
        Self::new(WireKind::SenderMismatch { claimed, signer })
    }

    /// Whether signature verification failed.
    #[must_use]
    pub const fn is_invalid_signature(&self) -> bool {
        matches!(self.kind, WireKind::InvalidSignature { .. })
    }

    /// Whether the claimed sender differs from the signer.
    #[must_use]
    pub const fn is_sender_mismatch(&self) -> bool {
        matches!(self.kind, WireKind::SenderMismatch { .. })
    }

    /// Whether the frame exceeded the size limit.
    #[must_use]
    pub const fn is_frame_too_large(&self) -> bool {
        matches!(self.kind, WireKind::FrameTooLarge { .. })
    }

    /// Whether the frame used an unsupported protocol version.
    #[must_use]
    pub const fn is_unsupported_version(&self) -> bool {
        matches!(self.kind, WireKind::UnsupportedVersion { .. })
    }
}

// ---- snapshot -------------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SnapshotKind(String);

impl fmt::Display for SnapshotKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "corrupt VSR snapshot payload or checksum mismatch: {}",
            self.0
        )
    }
}

error_struct!(
    /// A snapshot failed size, chunk or BLAKE3 integrity validation.
    SnapshotError,
    SnapshotKind
);

impl SnapshotError {
    pub(crate) fn corrupt(reason: impl Into<String>) -> Self {
        Self::new(SnapshotKind(reason.into()))
    }
}

// ---- state machine --------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum StateMachineKind {
    Failed(String),
    Compacted { revision: u64, compacted: u64 },
}

impl fmt::Display for StateMachineKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Failed(what) => write!(f, "VSR state machine error: {what}"),
            Self::Compacted {
                revision,
                compacted,
            } => write!(
                f,
                "VSR state machine error: requested revision {revision} has been compacted (floor: {compacted})"
            ),
        }
    }
}

error_struct!(
    /// A [`crate::StateMachine`] could not read, write or restore its state.
    StateMachineError,
    StateMachineKind
);

impl StateMachineError {
    /// A failure described by `what`. For [`crate::StateMachine`] implementations.
    #[must_use]
    pub fn failed(what: impl Into<String>) -> Self {
        Self::new(StateMachineKind::Failed(what.into()))
    }

    /// A failure with an upstream cause. For [`crate::StateMachine`] implementations.
    #[must_use]
    pub fn with_cause(what: impl Into<String>, cause: impl Error + Send + Sync + 'static) -> Self {
        Self::caused_by(StateMachineKind::Failed(what.into()), cause)
    }

    pub(crate) fn compacted(revision: u64, compacted: u64) -> Self {
        Self::new(StateMachineKind::Compacted {
            revision,
            compacted,
        })
    }

    /// Whether the requested revision has already been compacted away.
    #[must_use]
    pub const fn is_compacted(&self) -> bool {
        matches!(self.kind, StateMachineKind::Compacted { .. })
    }
}

// ---- storage --------------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum StorageKind {
    Failed(String),
    Corrupt(String),
}

impl fmt::Display for StorageKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Failed(what) => write!(f, "VSR storage I/O error: {what}"),
            Self::Corrupt(what) => write!(f, "corrupt VSR durable storage: {what}"),
        }
    }
}

error_struct!(
    /// Durable storage could not be read or written.
    StorageError,
    StorageKind
);

impl StorageError {
    /// A failure described by `what`. For [`crate::VsrStorage`] implementations.
    #[must_use]
    pub fn failed(what: impl Into<String>) -> Self {
        Self::new(StorageKind::Failed(what.into()))
    }

    /// Stored data failed an integrity check. For [`crate::VsrStorage`] implementations.
    #[must_use]
    pub fn corrupt(what: impl Into<String>) -> Self {
        Self::new(StorageKind::Corrupt(what.into()))
    }

    pub(crate) fn with_cause(
        what: impl Into<String>,
        cause: impl Error + Send + Sync + 'static,
    ) -> Self {
        Self::caused_by(StorageKind::Failed(what.into()), cause)
    }

    /// Whether stored data failed an integrity check.
    #[must_use]
    pub const fn is_corrupt(&self) -> bool {
        matches!(self.kind, StorageKind::Corrupt(_))
    }
}

impl From<io::Error> for StorageError {
    fn from(err: io::Error) -> Self {
        Self::with_cause(err.to_string(), err)
    }
}

// ---- transport ------------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum TransportKind {
    Closed,
    Timeout,
    Connection(String),
    NotFound(String),
    Wire,
    Snapshot,
}

impl fmt::Display for TransportKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Closed => f.write_str("VSR runtime is closed"),
            Self::Timeout => f.write_str("VSR RPC timed out"),
            Self::Connection(what) => write!(f, "VSR transport error: {what}"),
            Self::NotFound(what) => write!(f, "VSR peer has no such snapshot: {what}"),
            Self::Wire => f.write_str("VSR peer exchanged an invalid frame"),
            Self::Snapshot => f.write_str("VSR snapshot transfer was corrupt"),
        }
    }
}

error_struct!(
    /// A direct VSR exchange with a peer failed.
    TransportError,
    TransportKind
);

impl TransportError {
    pub(crate) fn closed() -> Self {
        Self::new(TransportKind::Closed)
    }

    pub(crate) fn timeout() -> Self {
        Self::new(TransportKind::Timeout)
    }

    pub(crate) fn connection(cause: impl Error + Send + Sync + 'static) -> Self {
        Self::caused_by(TransportKind::Connection(cause.to_string()), cause)
    }

    pub(crate) fn unreachable_peer(what: impl Into<String>) -> Self {
        Self::new(TransportKind::Connection(what.into()))
    }

    pub(crate) fn not_found(what: String) -> Self {
        Self::new(TransportKind::NotFound(what))
    }

    /// Whether the peer did not answer in time.
    #[must_use]
    pub const fn is_timeout(&self) -> bool {
        matches!(self.kind, TransportKind::Timeout)
    }

    /// Whether the local runtime has shut down.
    #[must_use]
    pub const fn is_closed(&self) -> bool {
        matches!(self.kind, TransportKind::Closed)
    }

    /// Whether the peer does not hold the requested snapshot.
    #[must_use]
    pub const fn is_not_found(&self) -> bool {
        matches!(self.kind, TransportKind::NotFound(_))
    }
}

impl From<WireError> for TransportError {
    fn from(err: WireError) -> Self {
        Self::caused_by(TransportKind::Wire, err)
    }
}

impl From<SnapshotError> for TransportError {
    fn from(err: SnapshotError) -> Self {
        Self::caused_by(TransportKind::Snapshot, err)
    }
}

// ---- client operations ----------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum ProposeKind {
    NotPrimary {
        view: ViewNumber,
        primary: Option<PeerId>,
    },
    NotNormal(ReplicaStatus),
    ReconfigurationInProgress,
    Overloaded,
    Rejected(String),
    Timeout,
    Closed,
    Storage,
    Transport,
    Encode,
}

impl fmt::Display for ProposeKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotPrimary { view, .. } => write!(f, "replica is not primary in view {view}"),
            Self::NotNormal(status) => {
                write!(f, "replica is not in Normal status (current: {status:?})")
            }
            Self::ReconfigurationInProgress => {
                f.write_str("VSR epoch reconfiguration already in progress")
            }
            Self::Overloaded => f.write_str("too many VSR writes in flight"),
            Self::Rejected(reason) => write!(f, "primary rejected the write: {reason}"),
            Self::Timeout => f.write_str("VSR write timed out"),
            Self::Closed => f.write_str("VSR runtime is closed"),
            Self::Storage => f.write_str("VSR write refused: durable storage failed"),
            Self::Transport => f.write_str("could not forward the write to the primary"),
            Self::Encode => f.write_str("failed to encode the write"),
        }
    }
}

error_struct!(
    /// A write was not committed, or its outcome is unknown.
    ProposeError,
    ProposeKind
);

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum ReadKind {
    NotPrimary {
        view: ViewNumber,
        primary: Option<PeerId>,
    },
    NotNormal(ReplicaStatus),
    LeaseExpired,
    Rejected(String),
    Timeout,
    Closed,
    Storage,
    Transport,
    StateMachine,
}

impl fmt::Display for ReadKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotPrimary { view, .. } => write!(f, "replica is not primary in view {view}"),
            Self::NotNormal(status) => {
                write!(f, "replica is not in Normal status (current: {status:?})")
            }
            Self::LeaseExpired => f.write_str("VSR leader lease expired or unconfirmed"),
            Self::Rejected(reason) => write!(f, "primary rejected the read: {reason}"),
            Self::Timeout => f.write_str("VSR read timed out"),
            Self::Closed => f.write_str("VSR runtime is closed"),
            Self::Storage => f.write_str("VSR read refused: durable storage failed"),
            Self::Transport => f.write_str("could not forward the read to the primary"),
            Self::StateMachine => f.write_str("could not read the VSR state machine"),
        }
    }
}

error_struct!(
    /// A linearizable or leased read could not be served.
    ReadError,
    ReadKind
);

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum ReconfigureKind {
    NotPrimary {
        view: ViewNumber,
        primary: Option<PeerId>,
    },
    NotNormal(ReplicaStatus),
    InProgress,
    Invalid(String),
    Timeout,
    Closed,
    Storage,
}

impl fmt::Display for ReconfigureKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotPrimary { view, .. } => write!(f, "replica is not primary in view {view}"),
            Self::NotNormal(status) => {
                write!(f, "replica is not in Normal status (current: {status:?})")
            }
            Self::InProgress => f.write_str("VSR epoch reconfiguration already in progress"),
            Self::Invalid(reason) => write!(f, "invalid VSR configuration: {reason}"),
            Self::Timeout => f.write_str("VSR reconfiguration timed out"),
            Self::Closed => f.write_str("VSR runtime is closed"),
            Self::Storage => f.write_str("VSR reconfiguration refused: durable storage failed"),
        }
    }
}

error_struct!(
    /// The voter set could not be changed.
    ReconfigureError,
    ReconfigureKind
);

macro_rules! client_error {
    ($name:ident, $kind:ident) => {
        impl $name {
            pub(crate) fn not_primary(view: ViewNumber, primary: Option<PeerId>) -> Self {
                Self::new($kind::NotPrimary { view, primary })
            }

            pub(crate) fn not_normal(status: ReplicaStatus) -> Self {
                Self::new($kind::NotNormal(status))
            }

            pub(crate) fn timeout() -> Self {
                Self::new($kind::Timeout)
            }

            pub(crate) fn closed() -> Self {
                Self::new($kind::Closed)
            }

            /// Whether this replica is not the primary.
            #[must_use]
            pub const fn is_not_primary(&self) -> bool {
                matches!(self.kind, $kind::NotPrimary { .. })
            }

            /// The primary to retry against, if the replica knows it.
            #[must_use]
            pub const fn primary(&self) -> Option<PeerId> {
                match self.kind {
                    $kind::NotPrimary { primary, .. } => primary,
                    _ => None,
                }
            }

            /// Whether the replica is changing view or recovering.
            #[must_use]
            pub const fn is_not_normal(&self) -> bool {
                matches!(self.kind, $kind::NotNormal(_))
            }

            /// Whether no answer arrived in time.
            #[must_use]
            pub const fn is_timeout(&self) -> bool {
                matches!(self.kind, $kind::Timeout)
            }

            /// Whether the runtime has shut down.
            #[must_use]
            pub const fn is_closed(&self) -> bool {
                matches!(self.kind, $kind::Closed)
            }

            /// Whether the replica stopped because durable storage failed.
            #[must_use]
            pub const fn is_storage(&self) -> bool {
                matches!(self.kind, $kind::Storage)
            }
        }

        impl From<StorageError> for $name {
            fn from(err: StorageError) -> Self {
                Self::caused_by($kind::Storage, err)
            }
        }
    };
}

client_error!(ProposeError, ProposeKind);
client_error!(ReadError, ReadKind);
client_error!(ReconfigureError, ReconfigureKind);

impl ProposeError {
    pub(crate) fn reconfiguration_in_progress() -> Self {
        Self::new(ProposeKind::ReconfigurationInProgress)
    }

    pub(crate) fn overloaded() -> Self {
        Self::new(ProposeKind::Overloaded)
    }

    pub(crate) fn rejected(reason: String) -> Self {
        Self::new(ProposeKind::Rejected(reason))
    }
}

impl From<TransportError> for ProposeError {
    fn from(err: TransportError) -> Self {
        let kind = match err.kind {
            TransportKind::Timeout => ProposeKind::Timeout,
            TransportKind::Closed => ProposeKind::Closed,
            TransportKind::Connection(_)
            | TransportKind::NotFound(_)
            | TransportKind::Wire
            | TransportKind::Snapshot => ProposeKind::Transport,
        };
        Self::caused_by(kind, err)
    }
}

impl From<WireError> for ProposeError {
    fn from(err: WireError) -> Self {
        Self::caused_by(ProposeKind::Encode, err)
    }
}

impl ReadError {
    pub(crate) fn lease_expired() -> Self {
        Self::new(ReadKind::LeaseExpired)
    }

    pub(crate) fn rejected(reason: String) -> Self {
        Self::new(ReadKind::Rejected(reason))
    }

    /// Whether the leader lease expired or was never confirmed.
    #[must_use]
    pub const fn is_lease_expired(&self) -> bool {
        matches!(self.kind, ReadKind::LeaseExpired)
    }
}

impl From<TransportError> for ReadError {
    fn from(err: TransportError) -> Self {
        let kind = match err.kind {
            TransportKind::Timeout => ReadKind::Timeout,
            TransportKind::Closed => ReadKind::Closed,
            TransportKind::Connection(_)
            | TransportKind::NotFound(_)
            | TransportKind::Wire
            | TransportKind::Snapshot => ReadKind::Transport,
        };
        Self::caused_by(kind, err)
    }
}

impl From<StateMachineError> for ReadError {
    fn from(err: StateMachineError) -> Self {
        Self::caused_by(ReadKind::StateMachine, err)
    }
}

impl ReconfigureError {
    pub(crate) fn in_progress() -> Self {
        Self::new(ReconfigureKind::InProgress)
    }

    pub(crate) fn invalid(reason: impl Into<String>) -> Self {
        Self::new(ReconfigureKind::Invalid(reason.into()))
    }

    /// Whether another reconfiguration is still uncommitted.
    #[must_use]
    pub const fn is_in_progress(&self) -> bool {
        matches!(self.kind, ReconfigureKind::InProgress)
    }
}

// ---- runtime queries ------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum RuntimeClosedKind {
    Closed,
}

impl fmt::Display for RuntimeClosedKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("VSR runtime is closed")
    }
}

error_struct!(
    /// The runtime has shut down, so it could not be queried.
    RuntimeClosedError,
    RuntimeClosedKind
);

impl RuntimeClosedError {
    pub(crate) fn closed() -> Self {
        Self::new(RuntimeClosedKind::Closed)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum CompactKind {
    Closed,
    Storage,
    StateMachine,
    UnknownReplica(String),
}

impl fmt::Display for CompactKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Closed => f.write_str("VSR runtime is closed"),
            Self::Storage => f.write_str("VSR compaction could not be persisted"),
            Self::StateMachine => f.write_str("VSR state machine could not produce a snapshot"),
            Self::UnknownReplica(name) => write!(f, "unknown replica `{name}`"),
        }
    }
}

error_struct!(
    /// The log could not be compacted into a snapshot.
    CompactError,
    CompactKind
);

impl CompactError {
    pub(crate) fn closed() -> Self {
        Self::new(CompactKind::Closed)
    }

    pub(crate) fn unknown_replica(name: &str) -> Self {
        Self::new(CompactKind::UnknownReplica(name.to_owned()))
    }

    /// Whether durable storage failed.
    #[must_use]
    pub const fn is_storage(&self) -> bool {
        matches!(self.kind, CompactKind::Storage)
    }

    /// Whether the state machine could not produce a snapshot. The log is left unchanged.
    #[must_use]
    pub const fn is_state_machine(&self) -> bool {
        matches!(self.kind, CompactKind::StateMachine)
    }
}

impl From<StateMachineError> for CompactError {
    fn from(err: StateMachineError) -> Self {
        Self::caused_by(CompactKind::StateMachine, err)
    }
}

impl From<StorageError> for CompactError {
    fn from(err: StorageError) -> Self {
        Self::caused_by(CompactKind::Storage, err)
    }
}

// ---- engine and simulator construction ------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum EngineKind {
    Config,
    StateMachine,
    Storage,
}

impl fmt::Display for EngineKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Config => "could not build the VSR engine: invalid configuration",
            Self::StateMachine => "could not build the VSR engine: state could not be restored",
            Self::Storage => "could not build the VSR engine: durable storage failed",
        })
    }
}

error_struct!(
    /// A [`crate::VsrEngine`] or simulated replica could not be created or restarted.
    EngineError,
    EngineKind
);

impl EngineError {
    /// Whether the configuration was invalid.
    #[must_use]
    pub const fn is_config(&self) -> bool {
        matches!(self.kind, EngineKind::Config)
    }
}

impl From<ConfigError> for EngineError {
    fn from(err: ConfigError) -> Self {
        Self::caused_by(EngineKind::Config, err)
    }
}

impl From<StateMachineError> for EngineError {
    fn from(err: StateMachineError) -> Self {
        Self::caused_by(EngineKind::StateMachine, err)
    }
}

impl From<StorageError> for EngineError {
    fn from(err: StorageError) -> Self {
        Self::caused_by(EngineKind::Storage, err)
    }
}

#[cfg(test)]
mod tests {
    use std::backtrace::BacktraceStatus;

    use super::*;

    fn cause() -> io::Error {
        io::Error::other("disk on fire")
    }

    /// The message of `error`, after checking that equality follows the kind alone.
    fn message<E: Error + Clone + Eq + fmt::Debug>(error: &E) -> String {
        assert_eq!(*error, error.clone());
        error.to_string()
    }

    fn source_message(error: &dyn Error) -> String {
        error.source().map(ToString::to_string).unwrap_or_default()
    }

    #[test]
    fn a_config_error_says_what_is_invalid() {
        let error = ConfigError::invalid("no voters");
        assert_eq!(message(&error), "invalid VSR configuration: no voters");
        assert!(error.source().is_none());
        assert_ne!(error.backtrace().status(), BacktraceStatus::Unsupported);
    }

    #[test]
    fn a_wire_error_names_its_kind() {
        let encode = WireError::encode(cause());
        assert_eq!(message(&encode), "failed to encode VSR payload");
        assert_eq!(source_message(&encode), "disk on fire");
        let decode = WireError::decode(cause());
        assert_eq!(message(&decode), "failed to decode VSR payload");

        let large = WireError::frame_too_large(9, 8);
        assert_eq!(message(&large), "VSR frame size 9 exceeds maximum 8 bytes");
        assert!(large.is_frame_too_large());
        let version = WireError::unsupported_version(2, 1);
        assert_eq!(
            message(&version),
            "unsupported VSR wire version 2 (expected 1)"
        );
        assert!(version.is_unsupported_version());
        let signature = WireError::invalid_signature("ab12".into());
        assert_eq!(
            message(&signature),
            "invalid signature on VSR payload from ab12"
        );
        assert!(signature.is_invalid_signature());
        let sender = WireError::sender_mismatch("ab".into(), "cd".into());
        assert_eq!(
            message(&sender),
            "signer identity cd does not match claimed sender ab"
        );
        assert!(sender.is_sender_mismatch());
        assert_ne!(sender.backtrace().status(), BacktraceStatus::Unsupported);
        assert_eq!(source_message(&sender.because("why")), "why");
    }

    #[test]
    fn a_snapshot_error_says_what_failed_validation() {
        let error = SnapshotError::corrupt("short chunk");
        assert_eq!(
            message(&error),
            "corrupt VSR snapshot payload or checksum mismatch: short chunk"
        );
        assert_ne!(error.backtrace().status(), BacktraceStatus::Unsupported);
        assert_eq!(source_message(&error.because("why")), "why");
    }

    #[test]
    fn a_state_machine_error_tells_compaction_from_failure() {
        let failed = StateMachineError::failed("no table");
        assert_eq!(message(&failed), "VSR state machine error: no table");
        assert!(!failed.is_compacted());
        let wrapped = StateMachineError::with_cause("no table", cause());
        assert_eq!(source_message(&wrapped), "disk on fire");
        let compacted = StateMachineError::compacted(1, 2);
        assert_eq!(
            message(&compacted),
            "VSR state machine error: requested revision 1 has been compacted (floor: 2)"
        );
        assert!(compacted.is_compacted());
        assert_ne!(compacted.backtrace().status(), BacktraceStatus::Unsupported);
        assert_eq!(source_message(&failed.because("why")), "why");
    }

    #[test]
    fn a_storage_error_tells_corruption_from_failure() {
        let failed = StorageError::failed("no space");
        assert_eq!(message(&failed), "VSR storage I/O error: no space");
        assert!(!failed.is_corrupt());
        let corrupt = StorageError::corrupt("bad crc");
        assert_eq!(message(&corrupt), "corrupt VSR durable storage: bad crc");
        assert!(corrupt.is_corrupt());
        let from_io = StorageError::from(cause());
        assert_eq!(source_message(&from_io), "disk on fire");
        assert_ne!(from_io.backtrace().status(), BacktraceStatus::Unsupported);
        assert_eq!(source_message(&failed.because("why")), "why");
    }

    #[test]
    fn a_transport_error_names_its_kind() {
        let closed = TransportError::closed();
        assert_eq!(message(&closed), "VSR runtime is closed");
        assert!(closed.is_closed());
        let timeout = TransportError::timeout();
        assert_eq!(message(&timeout), "VSR RPC timed out");
        assert!(timeout.is_timeout());
        let connection = TransportError::connection(cause());
        assert_eq!(message(&connection), "VSR transport error: disk on fire");
        let unreachable = TransportError::unreachable_peer("no route");
        assert_eq!(message(&unreachable), "VSR transport error: no route");
        let missing = TransportError::not_found("op 4".into());
        assert_eq!(message(&missing), "VSR peer has no such snapshot: op 4");
        assert!(missing.is_not_found());
        let wire = TransportError::from(WireError::decode(cause()));
        assert_eq!(message(&wire), "VSR peer exchanged an invalid frame");
        let snapshot = TransportError::from(SnapshotError::corrupt("short"));
        assert_eq!(message(&snapshot), "VSR snapshot transfer was corrupt");
        assert_ne!(snapshot.backtrace().status(), BacktraceStatus::Unsupported);
        assert_eq!(source_message(&closed.because("why")), "why");
    }

    macro_rules! assert_client_error {
        ($name:ident, $operation:literal) => {{
            let primary = PeerId::from_bytes([7; 32]);
            let view = ViewNumber(3);
            let not_primary = $name::not_primary(view, Some(primary));
            assert_eq!(message(&not_primary), "replica is not primary in view 3");
            assert!(not_primary.is_not_primary());
            assert_eq!(not_primary.primary(), Some(primary));
            let not_normal = $name::not_normal(ReplicaStatus::ViewChange);
            assert_eq!(
                message(&not_normal),
                "replica is not in Normal status (current: ViewChange)"
            );
            assert!(not_normal.is_not_normal());
            assert_eq!(not_normal.primary(), None);
            let timeout = $name::timeout();
            assert_eq!(message(&timeout), concat!("VSR ", $operation, " timed out"));
            assert!(timeout.is_timeout());
            let closed = $name::closed();
            assert_eq!(message(&closed), "VSR runtime is closed");
            assert!(closed.is_closed());
            let storage = $name::from(StorageError::failed("no space"));
            assert_eq!(
                message(&storage),
                concat!("VSR ", $operation, " refused: durable storage failed")
            );
            assert!(storage.is_storage());
            assert_eq!(source_message(&storage), "VSR storage I/O error: no space");
            assert_ne!(storage.backtrace().status(), BacktraceStatus::Unsupported);
            assert_eq!(source_message(&closed.because("why")), "why");
        }};
    }

    #[test]
    fn a_propose_error_names_its_kind() {
        assert_client_error!(ProposeError, "write");
        let pending = ProposeError::reconfiguration_in_progress();
        assert_eq!(
            message(&pending),
            "VSR epoch reconfiguration already in progress"
        );
        assert_eq!(
            message(&ProposeError::overloaded()),
            "too many VSR writes in flight"
        );
        assert_eq!(
            message(&ProposeError::rejected("full".into())),
            "primary rejected the write: full"
        );
        assert_eq!(
            message(&ProposeError::from(WireError::decode(cause()))),
            "failed to encode the write"
        );
    }

    #[test]
    fn a_read_error_names_its_kind() {
        assert_client_error!(ReadError, "read");
        let expired = ReadError::lease_expired();
        assert_eq!(message(&expired), "VSR leader lease expired or unconfirmed");
        assert!(expired.is_lease_expired());
        assert_eq!(
            message(&ReadError::rejected("stale".into())),
            "primary rejected the read: stale"
        );
        assert_eq!(
            message(&ReadError::from(StateMachineError::failed("gone"))),
            "could not read the VSR state machine"
        );
    }

    #[test]
    fn a_reconfigure_error_names_its_kind() {
        assert_client_error!(ReconfigureError, "reconfiguration");
        let pending = ReconfigureError::in_progress();
        assert!(pending.is_in_progress());
        assert_eq!(
            message(&pending),
            "VSR epoch reconfiguration already in progress"
        );
        assert_eq!(
            message(&ReconfigureError::invalid("two primaries")),
            "invalid VSR configuration: two primaries"
        );
    }

    #[test]
    fn a_transport_failure_keeps_its_meaning_for_the_client() {
        let cases = [
            (TransportError::timeout(), "timed out"),
            (TransportError::closed(), "VSR runtime is closed"),
            (TransportError::unreachable_peer("x"), "could not forward"),
        ];
        for (transport, expected) in cases {
            let propose = ProposeError::from(transport.clone());
            assert!(message(&propose).contains(expected), "{propose}");
            let read = ReadError::from(transport);
            assert!(message(&read).contains(expected), "{read}");
        }
    }

    #[test]
    fn a_closed_runtime_cannot_be_queried() {
        let error = RuntimeClosedError::closed();
        assert_eq!(message(&error), "VSR runtime is closed");
        assert_ne!(error.backtrace().status(), BacktraceStatus::Unsupported);
        assert_eq!(source_message(&error.because("why")), "why");
    }

    #[test]
    fn a_compact_error_names_its_kind() {
        let closed = CompactError::closed();
        assert_eq!(message(&closed), "VSR runtime is closed");
        assert!(!closed.is_storage());
        assert_eq!(
            message(&CompactError::unknown_replica("r9")),
            "unknown replica `r9`"
        );
        let storage = CompactError::from(StorageError::failed("no space"));
        assert_eq!(message(&storage), "VSR compaction could not be persisted");
        assert!(storage.is_storage());
        let state = CompactError::from(StateMachineError::failed("gone"));
        assert_eq!(
            message(&state),
            "VSR state machine could not produce a snapshot"
        );
        assert!(state.is_state_machine());
        assert_ne!(state.backtrace().status(), BacktraceStatus::Unsupported);
        assert_eq!(source_message(&closed.because("why")), "why");
    }

    #[test]
    fn an_engine_error_names_its_cause() {
        let config = EngineError::from(ConfigError::invalid("no voters"));
        assert!(config.is_config());
        assert_eq!(
            message(&config),
            "could not build the VSR engine: invalid configuration"
        );
        assert_eq!(
            message(&EngineError::from(StateMachineError::failed("gone"))),
            "could not build the VSR engine: state could not be restored"
        );
        assert_eq!(
            message(&EngineError::from(StorageError::failed("gone"))),
            "could not build the VSR engine: durable storage failed"
        );
        assert_ne!(config.backtrace().status(), BacktraceStatus::Unsupported);
    }
}
