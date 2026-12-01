use std::fmt;

use crate::{FencingToken, VsrError};

/// Deterministic replicated state machine driven by [`crate::VsrEngine`].
///
/// Every implementation MUST be strictly deterministic: identical `(token, command)` sequences
/// applied across replicas must produce identical internal state, outputs, and snapshots.
pub trait StateMachine: Send + Sync + 'static {
    /// Application output emitted when a command commits and executes.
    type Output: Clone + fmt::Debug + PartialEq + Eq + Send + Sync + 'static;

    /// Applies a committed command along with its consensus [`FencingToken`].
    fn apply(&mut self, token: FencingToken, command: &[u8]) -> Self::Output;

    /// Captures a deterministic snapshot of the full state-machine state.
    fn snapshot(&self) -> Vec<u8>;

    /// Restores state-machine state from a previously captured snapshot.
    ///
    /// # Errors
    ///
    /// Returns [`VsrError::StateMachine`] if `snapshot` is corrupt or invalid.
    fn restore(&mut self, snapshot: &[u8]) -> Result<(), VsrError>;

    /// Streams a deterministic snapshot into `writer`.
    ///
    /// Backwards-compatible default delegates to [`Self::snapshot`].
    ///
    /// # Errors
    ///
    /// Returns [`VsrError::Storage`] or [`VsrError::StateMachine`] on write failure.
    fn write_snapshot(&self, writer: &mut dyn std::io::Write) -> Result<(), VsrError> {
        let bytes = self.snapshot();
        writer
            .write_all(&bytes)
            .map_err(|err| VsrError::Storage(err.to_string()))
    }

    /// Restores state-machine state by streaming from `reader`.
    ///
    /// Backwards-compatible default buffers into memory and delegates to [`Self::restore`].
    ///
    /// # Errors
    ///
    /// Returns [`VsrError::Storage`] or [`VsrError::StateMachine`] on read or restore failure.
    fn read_snapshot(&mut self, reader: &mut dyn std::io::Read) -> Result<(), VsrError> {
        let mut buf = Vec::new();
        reader
            .read_to_end(&mut buf)
            .map_err(|err| VsrError::Storage(err.to_string()))?;
        self.restore(&buf)
    }
}

/// Built-in lightweight [`StateMachine`] for pure leader election and fencing tokens.
///
/// Commands act as quorum barriers / fencing checkpoints without maintaining an application KV log,
/// returning the committed [`FencingToken`] upon apply.
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct LeaderOnlyStateMachine;

impl StateMachine for LeaderOnlyStateMachine {
    type Output = FencingToken;

    fn apply(&mut self, token: FencingToken, _command: &[u8]) -> Self::Output {
        token
    }

    fn snapshot(&self) -> Vec<u8> {
        Vec::new()
    }

    fn restore(&mut self, snapshot: &[u8]) -> Result<(), VsrError> {
        if !snapshot.is_empty() {
            return Err(VsrError::StateMachine(
                "LeaderOnlyStateMachine expects empty snapshot".to_owned(),
            ));
        }
        Ok(())
    }
}
