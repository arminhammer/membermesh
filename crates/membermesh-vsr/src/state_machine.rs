use crate::StateMachineError;
use std::fmt;

use crate::FencingToken;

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
    ///
    /// # Errors
    ///
    /// Returns [`StateMachineError`] if the state cannot be read or serialized. The engine then
    /// keeps its log: never return a partial or empty snapshot in place of an error.
    fn snapshot(&self) -> Result<Vec<u8>, StateMachineError>;

    /// Restores state-machine state from a previously captured snapshot.
    ///
    /// # Errors
    ///
    /// Returns [`StateMachineError`] if `snapshot` is corrupt or invalid.
    fn restore(&mut self, snapshot: &[u8]) -> Result<(), StateMachineError>;
}

/// Built-in lightweight [`StateMachine`] for pure leader election and fencing tokens.
///
/// Commands act as quorum barriers / fencing checkpoints without maintaining an application KV log,
/// returning the committed [`FencingToken`] upon apply.
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
#[expect(
    clippy::exhaustive_structs,
    reason = "a stateless marker that callers construct by name"
)]
pub struct LeaderOnlyStateMachine;

impl StateMachine for LeaderOnlyStateMachine {
    type Output = FencingToken;

    fn apply(&mut self, token: FencingToken, _command: &[u8]) -> Self::Output {
        token
    }

    fn snapshot(&self) -> Result<Vec<u8>, StateMachineError> {
        Ok(Vec::new())
    }

    fn restore(&mut self, snapshot: &[u8]) -> Result<(), StateMachineError> {
        if !snapshot.is_empty() {
            return Err(StateMachineError::failed(
                "LeaderOnlyStateMachine expects empty snapshot".to_owned(),
            ));
        }
        Ok(())
    }
}
