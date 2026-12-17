//! Errors of `membermesh::core`: one struct per failing situation.
//!
//! Each error records a [`Backtrace`] where it is created and keeps its upstream cause in
//! [`Error::source`]. The failure kind stays private; ask with the `is_*` methods.

use std::{backtrace::Backtrace, error::Error, fmt, sync::Arc};

use super::PeerId;

type Cause = Arc<dyn Error + Send + Sync + 'static>;

#[derive(Debug)]
struct CauseMessage(String);

impl fmt::Display for CauseMessage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl Error for CauseMessage {}

/// The parts every error carries besides its kind.
#[derive(Clone, Debug)]
struct Context {
    backtrace: Arc<Backtrace>,
    cause: Option<Cause>,
}

impl Context {
    fn new() -> Self {
        Self {
            backtrace: Arc::new(Backtrace::capture()),
            cause: None,
        }
    }

    fn caused_by(cause: impl Error + Send + Sync + 'static) -> Self {
        Self {
            cause: Some(Arc::new(cause)),
            ..Self::new()
        }
    }
}

macro_rules! error_struct {
    ($name:ident, $kind:ident) => {
        impl $name {
            /// Where the error was created, if `RUST_BACKTRACE` enabled capture.
            #[must_use]
            pub fn backtrace(&self) -> &Backtrace {
                &self.context.backtrace
            }
        }

        impl Error for $name {
            fn source(&self) -> Option<&(dyn Error + 'static)> {
                self.context
                    .cause
                    .as_deref()
                    .map(|cause| -> &(dyn Error + 'static) { cause })
            }
        }
    };
}

#[derive(Clone, Copy, Debug)]
pub(crate) enum SizeLimitKind {
    Metadata,
    AddrHint,
}

/// A member's metadata or address hint is larger than the protocol allows.
#[derive(Clone, Debug)]
pub struct SizeLimitError {
    kind: SizeLimitKind,
    size: usize,
    max: usize,
    context: Context,
}

impl SizeLimitError {
    pub(crate) fn new(kind: SizeLimitKind, size: usize, max: usize) -> Self {
        Self {
            kind,
            size,
            max,
            context: Context::new(),
        }
    }

    /// Whether the member metadata was too large.
    #[must_use]
    pub const fn is_metadata(&self) -> bool {
        matches!(self.kind, SizeLimitKind::Metadata)
    }

    /// Whether the address hint was too large.
    #[must_use]
    pub const fn is_addr_hint(&self) -> bool {
        matches!(self.kind, SizeLimitKind::AddrHint)
    }

    /// Byte length that was provided.
    #[must_use]
    pub const fn size(&self) -> usize {
        self.size
    }

    /// Largest byte length allowed.
    #[must_use]
    pub const fn max(&self) -> usize {
        self.max
    }

    /// Where the error was created, if `RUST_BACKTRACE` enabled capture.
    #[must_use]
    pub fn backtrace(&self) -> &Backtrace {
        &self.context.backtrace
    }
}

impl fmt::Display for SizeLimitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let what = match self.kind {
            SizeLimitKind::Metadata => "member metadata",
            SizeLimitKind::AddrHint => "address hint",
        };
        write!(
            f,
            "{what} size {} exceeds maximum {} bytes",
            self.size, self.max
        )
    }
}

impl Error for SizeLimitError {}

#[derive(Clone, Debug)]
pub(crate) enum ClaimKind {
    InvalidSignature { peer_short: String },
    SubjectMismatch { subject: String, signer: String },
    Encode,
    AdmissionDenied { peer_short: String },
}

/// A claim or alert could not be signed, verified or admitted.
#[derive(Clone, Debug)]
pub struct ClaimError {
    kind: ClaimKind,
    context: Context,
}

error_struct!(ClaimError, ClaimKind);

impl ClaimError {
    fn new(kind: ClaimKind) -> Self {
        Self {
            kind,
            context: Context::new(),
        }
    }

    /// The signature does not verify for `peer`. For [`super::ClaimVerifier`] implementations.
    #[must_use]
    pub fn invalid_signature(peer: PeerId) -> Self {
        Self::new(ClaimKind::InvalidSignature {
            peer_short: peer.fmt_short(),
        })
    }

    /// `peer` is not admitted to the cluster. For [`super::ClaimPolicy`] implementations.
    #[must_use]
    pub fn admission_denied(peer: PeerId) -> Self {
        Self::new(ClaimKind::AdmissionDenied {
            peer_short: peer.fmt_short(),
        })
    }

    /// Records what led to this error. Only the message is kept, so that the upstream type is not
    /// part of this API.
    #[must_use]
    pub fn because(mut self, cause: impl fmt::Display) -> Self {
        self.context.cause = Some(Arc::new(CauseMessage(cause.to_string())));
        self
    }

    pub(crate) fn subject_mismatch(subject: PeerId, signer: PeerId) -> Self {
        Self::new(ClaimKind::SubjectMismatch {
            subject: subject.fmt_short(),
            signer: signer.fmt_short(),
        })
    }

    pub(crate) fn encode(cause: postcard::Error) -> Self {
        Self {
            kind: ClaimKind::Encode,
            context: Context::caused_by(cause),
        }
    }

    /// Whether signature verification failed.
    #[must_use]
    pub const fn is_invalid_signature(&self) -> bool {
        matches!(self.kind, ClaimKind::InvalidSignature { .. })
    }

    /// Whether the claim subject differs from the signer.
    #[must_use]
    pub const fn is_subject_mismatch(&self) -> bool {
        matches!(self.kind, ClaimKind::SubjectMismatch { .. })
    }

    /// Whether the admission policy rejected the peer.
    #[must_use]
    pub const fn is_admission_denied(&self) -> bool {
        matches!(self.kind, ClaimKind::AdmissionDenied { .. })
    }
}

impl fmt::Display for ClaimError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.kind {
            ClaimKind::InvalidSignature { peer_short } => {
                write!(f, "invalid signature for peer {peer_short}")
            }
            ClaimKind::SubjectMismatch { subject, signer } => {
                write!(f, "claim subject {subject} does not match signer {signer}")
            }
            ClaimKind::Encode => f.write_str("failed to encode claim for signing"),
            ClaimKind::AdmissionDenied { peer_short } => {
                write!(f, "cluster admission denied for peer {peer_short}")
            }
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) enum WireKind {
    Empty,
    FrameTooLarge { size: usize, max: usize },
    UnsupportedVersion { version: u8 },
    Encode,
    Decode,
}

/// A wire frame could not be encoded or decoded.
#[derive(Clone, Debug)]
pub struct WireError {
    kind: WireKind,
    context: Context,
}

error_struct!(WireError, WireKind);

impl WireError {
    fn new(kind: WireKind) -> Self {
        Self {
            kind,
            context: Context::new(),
        }
    }

    /// Attaches the upstream error that led here.
    pub(crate) fn caused_by(mut self, cause: impl Error + Send + Sync + 'static) -> Self {
        self.context.cause = Some(Arc::new(cause));
        self
    }

    pub(crate) fn empty() -> Self {
        Self::new(WireKind::Empty)
    }

    pub(crate) fn frame_too_large(size: usize, max: usize) -> Self {
        Self::new(WireKind::FrameTooLarge { size, max })
    }

    pub(crate) fn unsupported_version(version: u8) -> Self {
        Self::new(WireKind::UnsupportedVersion { version })
    }

    pub(crate) fn encode(cause: postcard::Error) -> Self {
        Self {
            kind: WireKind::Encode,
            context: Context::caused_by(cause),
        }
    }

    pub(crate) fn decode(cause: postcard::Error) -> Self {
        Self {
            kind: WireKind::Decode,
            context: Context::caused_by(cause),
        }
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

    /// Whether the bytes could not be decoded.
    #[must_use]
    pub const fn is_decode(&self) -> bool {
        matches!(self.kind, WireKind::Decode | WireKind::Empty)
    }
}

impl fmt::Display for WireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.kind {
            WireKind::Empty => f.write_str("wire decoding failed: empty frame"),
            WireKind::FrameTooLarge { size, max } => {
                write!(f, "wire frame size {size} exceeds maximum {max} bytes")
            }
            WireKind::UnsupportedVersion { version } => {
                write!(f, "unsupported wire protocol version {version}")
            }
            WireKind::Encode => f.write_str("wire encoding failed"),
            WireKind::Decode => f.write_str("wire decoding failed"),
        }
    }
}

/// A protocol configuration violates an invariant.
#[derive(Clone, Debug)]
pub struct ConfigError {
    reason: &'static str,
    context: Context,
}

impl ConfigError {
    pub(crate) fn new(reason: &'static str) -> Self {
        Self {
            reason,
            context: Context::new(),
        }
    }

    /// The invariant that was violated.
    #[must_use]
    pub const fn reason(&self) -> &str {
        self.reason
    }

    /// Where the error was created, if `RUST_BACKTRACE` enabled capture.
    #[must_use]
    pub fn backtrace(&self) -> &Backtrace {
        &self.context.backtrace
    }
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid protocol configuration: {}", self.reason)
    }
}

impl Error for ConfigError {}

#[derive(Clone, Copy, Debug)]
pub(crate) enum FoundingKind {
    Config,
    Claim,
}

/// A [`super::Engine`] could not found or join a cluster.
#[derive(Clone, Debug)]
pub struct FoundingError {
    kind: FoundingKind,
    context: Context,
}

error_struct!(FoundingError, FoundingKind);

impl FoundingError {
    /// Whether the protocol configuration was invalid.
    #[must_use]
    pub const fn is_config(&self) -> bool {
        matches!(self.kind, FoundingKind::Config)
    }

    /// Whether a claim could not be signed, verified or admitted.
    #[must_use]
    pub const fn is_claim(&self) -> bool {
        matches!(self.kind, FoundingKind::Claim)
    }
}

impl From<ConfigError> for FoundingError {
    fn from(err: ConfigError) -> Self {
        Self {
            kind: FoundingKind::Config,
            context: Context::caused_by(err),
        }
    }
}

impl From<ClaimError> for FoundingError {
    fn from(err: ClaimError) -> Self {
        Self {
            kind: FoundingKind::Claim,
            context: Context::caused_by(err),
        }
    }
}

impl fmt::Display for FoundingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self.kind {
            FoundingKind::Config => "could not start the protocol engine: invalid configuration",
            FoundingKind::Claim => "could not start the protocol engine: claim rejected",
        })
    }
}
