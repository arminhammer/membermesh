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

#[cfg(test)]
mod tests {
    use std::backtrace::BacktraceStatus;

    use super::*;

    fn peer(byte: u8) -> PeerId {
        PeerId::from_bytes([byte; 32])
    }

    fn decode_failure() -> postcard::Error {
        postcard::Error::DeserializeUnexpectedEnd
    }

    #[test]
    fn a_size_limit_error_reports_what_was_too_large() {
        let metadata = SizeLimitError::new(SizeLimitKind::Metadata, 9, 8);
        assert_eq!(
            metadata.to_string(),
            "member metadata size 9 exceeds maximum 8 bytes"
        );
        assert!(metadata.is_metadata() && !metadata.is_addr_hint());
        assert_eq!((metadata.size(), metadata.max()), (9, 8));
        assert!(metadata.source().is_none());
        assert_ne!(metadata.backtrace().status(), BacktraceStatus::Unsupported);
        let hint = SizeLimitError::new(SizeLimitKind::AddrHint, 9, 8);
        assert!(hint.is_addr_hint());
        assert!(hint.to_string().starts_with("address hint"));
    }

    #[test]
    fn a_claim_error_says_why_the_claim_was_rejected() {
        let signature = ClaimError::invalid_signature(peer(1));
        assert!(signature.is_invalid_signature());
        assert!(
            signature
                .to_string()
                .starts_with("invalid signature for peer")
        );
        let denied = ClaimError::admission_denied(peer(1));
        assert!(denied.is_admission_denied());
        assert!(denied.to_string().starts_with("cluster admission denied"));
        let mismatch = ClaimError::subject_mismatch(peer(1), peer(2));
        assert!(mismatch.is_subject_mismatch());
        assert!(mismatch.to_string().contains("does not match signer"));
        let encode = ClaimError::encode(decode_failure());
        assert_eq!(encode.to_string(), "failed to encode claim for signing");
        assert!(encode.source().is_some());
        assert_ne!(encode.backtrace().status(), BacktraceStatus::Unsupported);
        let explained = denied.because("not on the list");
        assert_eq!(
            explained.source().map(ToString::to_string),
            Some("not on the list".to_owned())
        );
    }

    #[test]
    fn a_wire_error_says_what_was_wrong_with_the_frame() {
        let empty = WireError::empty();
        assert!(empty.is_decode());
        assert_eq!(empty.to_string(), "wire decoding failed: empty frame");
        let large = WireError::frame_too_large(9, 8);
        assert!(large.is_frame_too_large());
        assert_eq!(
            large.to_string(),
            "wire frame size 9 exceeds maximum 8 bytes"
        );
        let version = WireError::unsupported_version(3);
        assert!(version.is_unsupported_version());
        assert_eq!(version.to_string(), "unsupported wire protocol version 3");
        let encode = WireError::encode(decode_failure());
        assert_eq!(encode.to_string(), "wire encoding failed");
        let decode = WireError::decode(decode_failure());
        assert!(decode.is_decode());
        assert_eq!(decode.to_string(), "wire decoding failed");
        assert!(decode.source().is_some());
        assert_ne!(decode.backtrace().status(), BacktraceStatus::Unsupported);
        let wrapped = empty.caused_by(decode_failure());
        assert!(wrapped.source().is_some());
    }

    #[test]
    fn a_founding_error_says_whether_config_or_claim_failed() {
        let config = ConfigError::new("no suspicion");
        assert_eq!(config.reason(), "no suspicion");
        assert_eq!(
            config.to_string(),
            "invalid protocol configuration: no suspicion"
        );
        assert_ne!(config.backtrace().status(), BacktraceStatus::Unsupported);
        let founding = FoundingError::from(config);
        assert!(founding.is_config() && !founding.is_claim());
        assert!(founding.to_string().ends_with("invalid configuration"));
        assert_ne!(founding.backtrace().status(), BacktraceStatus::Unsupported);
        let claim = FoundingError::from(ClaimError::admission_denied(peer(1)));
        assert!(claim.is_claim());
        assert!(claim.to_string().ends_with("claim rejected"));
    }
}
