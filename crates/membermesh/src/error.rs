//! Errors of the `membermesh` networking and lifecycle API: one struct per failing operation.
//!
//! Each error records a [`Backtrace`] where it is created and keeps its upstream cause in
//! [`Error::source`]. The failure kind stays private; ask with the `is_*` methods.

use std::{backtrace::Backtrace, error::Error, fmt, sync::Arc};

use crate::core::{ClaimError, FoundingError, WireError};

type Cause = Arc<dyn Error + Send + Sync + 'static>;

/// Keeps the message of an error type that must not appear in the public API.
#[derive(Debug)]
struct External(String);

impl fmt::Display for External {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl Error for External {}

fn external(err: impl fmt::Display) -> Cause {
    Arc::new(External(err.to_string()))
}

macro_rules! error_struct {
    ($(#[$doc:meta])* $name:ident, $kind:ident, $display:literal) => {
        $(#[$doc])*
        #[derive(Clone, Debug)]
        pub struct $name {
            kind: $kind,
            cause: Option<Cause>,
            backtrace: Arc<Backtrace>,
        }

        impl $name {
            fn with_cause(kind: $kind, cause: Option<Cause>) -> Self {
                Self {
                    kind,
                    cause,
                    backtrace: Arc::new(Backtrace::capture()),
                }
            }

            /// Where the error was created, if `RUST_BACKTRACE` enabled capture.
            #[must_use]
            pub fn backtrace(&self) -> &Backtrace {
                &self.backtrace
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{}: {}", $display, self.kind.message())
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

/// A `PeerId` is not a valid `iroh` endpoint public key.
#[derive(Clone, Debug)]
pub struct InvalidEndpointIdError {
    cause: Cause,
    backtrace: Arc<Backtrace>,
}

impl InvalidEndpointIdError {
    pub(crate) fn new(cause: impl fmt::Display) -> Self {
        Self {
            cause: external(cause),
            backtrace: Arc::new(Backtrace::capture()),
        }
    }

    /// Where the error was created, if `RUST_BACKTRACE` enabled capture.
    #[must_use]
    pub fn backtrace(&self) -> &Backtrace {
        &self.backtrace
    }
}

impl fmt::Display for InvalidEndpointIdError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("invalid endpoint public key")
    }
}

impl Error for InvalidEndpointIdError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(&*self.cause)
    }
}

/// The mesh actor has shut down, so it could not be queried.
#[derive(Clone, Debug)]
pub struct ClosedError {
    cause: Cause,
    backtrace: Arc<Backtrace>,
}

impl ClosedError {
    pub(crate) fn caused_by(cause: impl fmt::Display) -> Self {
        Self {
            cause: external(cause),
            backtrace: Arc::new(Backtrace::capture()),
        }
    }

    /// Where the error was created, if `RUST_BACKTRACE` enabled capture.
    #[must_use]
    pub fn backtrace(&self) -> &Backtrace {
        &self.backtrace
    }
}

impl fmt::Display for ClosedError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("membermesh actor is closed")
    }
}

impl Error for ClosedError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(&*self.cause)
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) enum StartKind {
    Bind,
    Gossip,
    Claim,
}

impl StartKind {
    const fn message(self) -> &'static str {
        match self {
            Self::Bind => "could not bind the iroh endpoint",
            Self::Gossip => "could not subscribe to the gossip topic",
            Self::Claim => "could not create the local membership claim",
        }
    }
}

error_struct!(
    /// A mesh could not be started.
    StartError,
    StartKind,
    "failed to start membermesh"
);

impl StartError {
    pub(crate) fn bind(cause: impl fmt::Display) -> Self {
        Self::with_cause(StartKind::Bind, Some(external(cause)))
    }

    pub(crate) fn gossip(cause: impl fmt::Display) -> Self {
        Self::with_cause(StartKind::Gossip, Some(external(cause)))
    }

    /// Whether binding the endpoint failed.
    #[must_use]
    pub const fn is_bind(&self) -> bool {
        matches!(self.kind, StartKind::Bind)
    }

    /// Whether joining the gossip topic failed.
    #[must_use]
    pub const fn is_gossip(&self) -> bool {
        matches!(self.kind, StartKind::Gossip)
    }
}

impl From<FoundingError> for StartError {
    fn from(err: FoundingError) -> Self {
        Self::with_cause(StartKind::Claim, Some(Arc::new(err)))
    }
}

impl From<ClaimError> for StartError {
    fn from(err: ClaimError) -> Self {
        Self::with_cause(StartKind::Claim, Some(Arc::new(err)))
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) enum UpdateKind {
    Closed,
    Gossip,
    Claim,
    Wire,
}

impl UpdateKind {
    const fn message(self) -> &'static str {
        match self {
            Self::Closed => "membermesh actor is closed",
            Self::Gossip => "gossip failed",
            Self::Claim => "could not sign or verify a claim",
            Self::Wire => "could not encode the gossip frame",
        }
    }
}

error_struct!(
    /// A change to this node's membership (join, metadata, leave) could not be applied.
    UpdateError,
    UpdateKind,
    "membership update failed"
);

impl UpdateError {
    pub(crate) fn closed_by(cause: impl fmt::Display) -> Self {
        Self::with_cause(UpdateKind::Closed, Some(external(cause)))
    }

    pub(crate) fn gossip(cause: impl fmt::Display) -> Self {
        Self::with_cause(UpdateKind::Gossip, Some(external(cause)))
    }

    /// Whether the mesh actor has shut down.
    #[must_use]
    pub const fn is_closed(&self) -> bool {
        matches!(self.kind, UpdateKind::Closed)
    }

    /// Whether the gossip layer failed.
    #[must_use]
    pub const fn is_gossip(&self) -> bool {
        matches!(self.kind, UpdateKind::Gossip)
    }
}

impl From<ClaimError> for UpdateError {
    fn from(err: ClaimError) -> Self {
        Self::with_cause(UpdateKind::Claim, Some(Arc::new(err)))
    }
}

impl From<WireError> for UpdateError {
    fn from(err: WireError) -> Self {
        Self::with_cause(UpdateKind::Wire, Some(Arc::new(err)))
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) enum RpcKind {
    Closed,
    InvalidPeer,
    Transport,
    Timeout,
    Wire,
}

impl RpcKind {
    const fn message(self) -> &'static str {
        match self {
            Self::Closed => "no control handler is running",
            Self::InvalidPeer => "invalid peer identity",
            Self::Transport => "transport error",
            Self::Timeout => "timed out",
            Self::Wire => "invalid control frame",
        }
    }
}

error_struct!(
    /// A direct control or anti-entropy RPC failed.
    RpcError,
    RpcKind,
    "control RPC failed"
);

impl RpcError {
    pub(crate) fn closed() -> Self {
        Self::with_cause(RpcKind::Closed, None)
    }

    pub(crate) fn timeout(cause: impl fmt::Display) -> Self {
        Self::with_cause(RpcKind::Timeout, Some(external(cause)))
    }

    pub(crate) fn transport(cause: impl fmt::Display) -> Self {
        Self::with_cause(RpcKind::Transport, Some(external(cause)))
    }

    /// Whether the peer did not answer in time.
    #[must_use]
    pub const fn is_timeout(&self) -> bool {
        matches!(self.kind, RpcKind::Timeout)
    }

    /// Whether the QUIC connection or stream failed.
    #[must_use]
    pub const fn is_transport(&self) -> bool {
        matches!(self.kind, RpcKind::Transport)
    }

    /// Whether a frame was oversized or malformed.
    #[must_use]
    pub const fn is_wire(&self) -> bool {
        matches!(self.kind, RpcKind::Wire)
    }
}

impl From<WireError> for RpcError {
    fn from(err: WireError) -> Self {
        Self::with_cause(RpcKind::Wire, Some(Arc::new(err)))
    }
}

impl From<InvalidEndpointIdError> for RpcError {
    fn from(err: InvalidEndpointIdError) -> Self {
        Self::with_cause(RpcKind::InvalidPeer, Some(Arc::new(err)))
    }
}

#[cfg(test)]
mod tests {
    use std::backtrace::BacktraceStatus;

    use super::*;
    use crate::core::{ConfigError, PeerId};

    fn source_message(error: &dyn Error) -> String {
        error.source().map(ToString::to_string).unwrap_or_default()
    }

    #[test]
    fn an_invalid_endpoint_id_keeps_the_reason_as_its_source() {
        let error = InvalidEndpointIdError::new("not on the curve");
        assert_eq!(error.to_string(), "invalid endpoint public key");
        assert_eq!(source_message(&error), "not on the curve");
        assert_ne!(error.backtrace().status(), BacktraceStatus::Unsupported);
    }

    #[test]
    fn a_closed_actor_cannot_be_queried() {
        let error = ClosedError::caused_by("channel closed");
        assert_eq!(error.to_string(), "membermesh actor is closed");
        assert_eq!(source_message(&error), "channel closed");
        assert_ne!(error.backtrace().status(), BacktraceStatus::Unsupported);
    }

    #[test]
    fn a_start_error_names_the_step_that_failed() {
        let bind = StartError::bind("in use");
        assert_eq!(
            bind.to_string(),
            "failed to start membermesh: could not bind the iroh endpoint"
        );
        assert!(bind.is_bind() && !bind.is_gossip());
        assert_eq!(source_message(&bind), "in use");
        assert_ne!(bind.backtrace().status(), BacktraceStatus::Unsupported);

        let gossip = StartError::gossip("no topic");
        assert!(gossip.is_gossip());
        assert!(
            gossip
                .to_string()
                .ends_with("subscribe to the gossip topic")
        );

        let claim = StartError::from(ClaimError::admission_denied(PeerId::from_bytes([1; 32])));
        let founding = StartError::from(FoundingError::from(ConfigError::new("no suspicion")));
        for error in [claim, founding] {
            assert!(
                error
                    .to_string()
                    .ends_with("could not create the local membership claim")
            );
            assert!(error.source().is_some());
        }
    }

    #[test]
    fn an_update_error_names_what_failed() {
        let closed = UpdateError::closed_by("gone");
        assert!(closed.is_closed() && !closed.is_gossip());
        assert_eq!(
            closed.to_string(),
            "membership update failed: membermesh actor is closed"
        );
        assert_ne!(closed.backtrace().status(), BacktraceStatus::Unsupported);
        let gossip = UpdateError::gossip("lagged");
        assert!(gossip.is_gossip());
        assert!(gossip.to_string().ends_with("gossip failed"));
        assert_eq!(source_message(&gossip), "lagged");
        let claim = UpdateError::from(ClaimError::admission_denied(PeerId::from_bytes([1; 32])));
        assert!(claim.to_string().ends_with("sign or verify a claim"));
        let wire = UpdateError::from(WireError::empty());
        assert!(wire.to_string().ends_with("encode the gossip frame"));
    }

    #[test]
    fn an_rpc_error_names_what_failed() {
        let closed = RpcError::closed();
        assert_eq!(
            closed.to_string(),
            "control RPC failed: no control handler is running"
        );
        assert!(closed.source().is_none());
        assert_ne!(closed.backtrace().status(), BacktraceStatus::Unsupported);
        let timeout = RpcError::timeout("5s");
        assert!(timeout.is_timeout() && !timeout.is_transport() && !timeout.is_wire());
        assert!(timeout.to_string().ends_with("timed out"));
        let transport = RpcError::transport("reset");
        assert!(transport.is_transport());
        assert!(transport.to_string().ends_with("transport error"));
        let wire = RpcError::from(WireError::empty());
        assert!(wire.is_wire());
        assert!(wire.to_string().ends_with("invalid control frame"));
        let peer = RpcError::from(InvalidEndpointIdError::new("bad"));
        assert!(peer.to_string().ends_with("invalid peer identity"));
    }
}
