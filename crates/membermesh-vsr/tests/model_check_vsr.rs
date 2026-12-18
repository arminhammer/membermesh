//! Exhaustive bounded Stateright model checker for the Sans-I/O [`VsrEngine`].

#![expect(
    clippy::expect_used,
    clippy::indexing_slicing,
    reason = "test harness helpers: a failed expectation should fail the test"
)]

use std::collections::{BTreeMap, BTreeSet};

use membermesh::core::{ClaimError, ClaimSigner, ClaimVerifier, PeerId, SimInstant};
use membermesh_vsr::{
    ClientId, EpochNumber, FencingToken, GroupId, LeaderOnlyStateMachine, LogOperation, OpNumber,
    ReplicaConfig, ReplicaStatus, RequestId, SignedVsrEnvelope, ViewNumber, VsrAction, VsrConfig,
    VsrEngine, VsrInput,
};
use stateright::{Checker as _, Model, Property};

#[derive(Clone, Debug)]
struct FastSigner(PeerId);

impl FastSigner {
    const fn from_index(idx: u8) -> Self {
        Self(PeerId::from_bytes([idx.saturating_add(10); 32]))
    }
}

impl ClaimSigner for FastSigner {
    fn peer_id(&self) -> PeerId {
        self.0
    }

    fn sign(&self, payload: &[u8]) -> [u8; 64] {
        let mut sig = [0u8; 64];
        let hash = blake3::hash(payload);
        sig[..32].copy_from_slice(self.0.as_bytes());
        sig[32..64].copy_from_slice(hash.as_bytes());
        sig
    }
}

#[derive(Clone, Copy, Debug, Default)]
struct FastVerifier;

impl ClaimVerifier for FastVerifier {
    fn verify(
        &self,
        peer_id: PeerId,
        payload: &[u8],
        signature: &[u8; 64],
    ) -> Result<(), ClaimError> {
        let hash = blake3::hash(payload);
        if &signature[..32] == peer_id.as_bytes() && &signature[32..64] == hash.as_bytes() {
            Ok(())
        } else {
            Err(ClaimError::invalid_signature(peer_id))
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum ReplayStep {
    Propose(u8),
    ViewTimeoutTick(u64),
    Deliver(Vec<u8>),
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct VsrModelState {
    traces: [Vec<(u64, ReplayStep)>; 3],
    in_flight: BTreeSet<(usize, Vec<u8>)>,
    committed_ops: BTreeMap<u64, Vec<u8>>,
    proposed_mask: u8,
    primary_failed: bool,
    step_count: u8,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum VsrModelAction {
    ProposeCmd(u8),
    Deliver { to: usize, frame: Vec<u8> },
    CrashPrimaryAndTriggerViewChange,
}

struct VsrModel {
    group_id: GroupId,
    signers: [FastSigner; 3],
    config: ReplicaConfig,
    vsr_config: VsrConfig,
}

fn drive_with_immediate_persist(
    engine: &mut VsrEngine<LeaderOnlyStateMachine>,
    now: SimInstant,
    input: VsrInput,
    signer: &FastSigner,
) -> Vec<VsrAction<FencingToken>> {
    let verifier = FastVerifier;
    let mut emitted = Vec::new();
    let mut pending_inputs = vec![input];
    while let Some(next_in) = pending_inputs.pop() {
        for action in engine.handle_input(now, next_in, signer, &verifier) {
            if let VsrAction::Persist(req) = action {
                pending_inputs.push(VsrInput::Persisted { id: req.id });
            } else {
                emitted.push(action);
            }
        }
    }
    emitted
}

impl VsrModel {
    fn new() -> Self {
        let signers = [
            FastSigner::from_index(0),
            FastSigner::from_index(1),
            FastSigner::from_index(2),
        ];
        let config = ReplicaConfig::new(signers.iter().map(ClaimSigner::peer_id).collect())
            .expect("valid config");
        Self {
            group_id: GroupId::from_bytes([0x55; 32]),
            signers,
            config,
            vsr_config: VsrConfig::lan(),
        }
    }

    fn peer_idx(&self, id: PeerId) -> Option<usize> {
        self.signers.iter().position(|s| s.peer_id() == id)
    }

    fn rebuild_engines(&self, state: &VsrModelState) -> [VsrEngine<LeaderOnlyStateMachine>; 3] {
        let verifier = FastVerifier;
        std::array::from_fn(|idx| {
            let mut engine = VsrEngine::new(
                self.group_id,
                self.signers[idx].peer_id(),
                self.config.clone(),
                self.vsr_config.clone(),
                LeaderOnlyStateMachine,
                SimInstant(0),
            )
            .expect("engine");
            for (ts, step) in &state.traces[idx] {
                let input = match step {
                    ReplayStep::Propose(cmd) => VsrInput::Propose {
                        client_id: ClientId(1),
                        request_id: RequestId(u64::from(*cmd)),
                        payload: vec![*cmd],
                    },
                    ReplayStep::ViewTimeoutTick(_) => VsrInput::Tick,
                    ReplayStep::Deliver(bytes) => {
                        let env = SignedVsrEnvelope::decode_and_verify(
                            bytes,
                            self.vsr_config.max_frame_bytes,
                            &verifier,
                        )
                        .expect("valid replay envelope");
                        VsrInput::envelope(env)
                    }
                };
                let _ = drive_with_immediate_persist(
                    &mut engine,
                    SimInstant(*ts),
                    input,
                    &self.signers[idx],
                );
            }
            engine
        })
    }

    fn apply_node_input(
        &self,
        next: &mut VsrModelState,
        node: usize,
        ts: u64,
        step: ReplayStep,
        input: VsrInput,
    ) {
        let mut engines = self.rebuild_engines(next);
        let actions = drive_with_immediate_persist(
            &mut engines[node],
            SimInstant(ts),
            input,
            &self.signers[node],
        );
        next.traces[node].push((ts, step));

        for action in actions {
            match action {
                VsrAction::Send { to, envelope } => {
                    if let Some(to_idx) = self.peer_idx(to) {
                        if next.primary_failed && to_idx == 0 {
                            continue;
                        }
                        if let Ok(bytes) = envelope.encode(self.vsr_config.max_frame_bytes) {
                            next.in_flight.insert((to_idx, bytes));
                        }
                    }
                }
                VsrAction::Committed { op, .. } => {
                    if let Some(entry) = engines[node].log_entry(op)
                        && let LogOperation::Command { payload, .. } = &entry.operation
                    {
                        next.committed_ops.insert(op.0, payload.clone());
                    }
                }
                VsrAction::Persist(_)
                | VsrAction::LinearizableReadReady { .. }
                | VsrAction::ReadFailed { .. }
                | VsrAction::ProposalRejected { .. }
                | VsrAction::ReconfigurationRejected { .. }
                | VsrAction::LeaderChanged { .. }
                | VsrAction::Reconfigured { .. }
                | VsrAction::AnnounceLeader(_)
                | VsrAction::ScheduleWakeup(_)
                | VsrAction::Compact(_)
                | VsrAction::SnapshotNeeded { .. }
                | VsrAction::Recovered { .. }
                | _ => {}
            }
        }
    }
}

impl Model for VsrModel {
    type State = VsrModelState;
    type Action = VsrModelAction;

    fn init_states(&self) -> Vec<Self::State> {
        vec![VsrModelState {
            traces: [Vec::new(), Vec::new(), Vec::new()],
            in_flight: BTreeSet::new(),
            committed_ops: BTreeMap::new(),
            proposed_mask: 0,
            primary_failed: false,
            step_count: 0,
        }]
    }

    fn actions(&self, state: &Self::State, actions: &mut Vec<Self::Action>) {
        if state.step_count >= 8 {
            return;
        }
        let engines = self.rebuild_engines(state);

        // Deliver one in-flight message (not picking it models arbitrary drops/delays).
        for (to, frame) in &state.in_flight {
            if state.primary_failed && *to == 0 {
                continue;
            }
            actions.push(VsrModelAction::Deliver {
                to: *to,
                frame: frame.clone(),
            });
        }

        // Propose command 1 in initial view 0, or command 2 once failover to view 1 completes.
        if state.proposed_mask == 0 && !state.primary_failed && engines[0].is_primary() {
            actions.push(VsrModelAction::ProposeCmd(1));
        } else if state.proposed_mask == 1
            && state.primary_failed
            && engines[1].view() == ViewNumber(1)
            && engines[1].is_primary()
        {
            actions.push(VsrModelAction::ProposeCmd(2));
        }

        // Model crashing initial primary r0 once after cmd 1 is proposed.
        if !state.primary_failed && state.proposed_mask != 0 {
            actions.push(VsrModelAction::CrashPrimaryAndTriggerViewChange);
        }
    }

    fn next_state(&self, state: &Self::State, action: Self::Action) -> Option<Self::State> {
        let mut next = state.clone();
        next.step_count = next.step_count.saturating_add(1);

        match action {
            VsrModelAction::ProposeCmd(cmd) => {
                let engines = self.rebuild_engines(state);
                let primary_idx = engines
                    .iter()
                    .enumerate()
                    .find(|(i, e)| !(state.primary_failed && *i == 0) && e.is_primary())
                    .map(|(i, _)| i)?;
                next.proposed_mask |= 1 << cmd.saturating_sub(1);
                let ts = if state.primary_failed {
                    self.vsr_config.view_change_timeout_ms.saturating_add(10)
                } else {
                    0
                };
                self.apply_node_input(
                    &mut next,
                    primary_idx,
                    ts,
                    ReplayStep::Propose(cmd),
                    VsrInput::Propose {
                        client_id: ClientId(1),
                        request_id: RequestId(u64::from(cmd)),
                        payload: vec![cmd],
                    },
                );
            }
            VsrModelAction::Deliver { to, frame } => {
                next.in_flight.remove(&(to, frame.clone()));
                let env = SignedVsrEnvelope::decode_and_verify(
                    &frame,
                    self.vsr_config.max_frame_bytes,
                    &FastVerifier,
                )
                .ok()?;
                let ts = if state.primary_failed {
                    self.vsr_config.view_change_timeout_ms.saturating_add(10)
                } else {
                    0
                };
                self.apply_node_input(
                    &mut next,
                    to,
                    ts,
                    ReplayStep::Deliver(frame),
                    VsrInput::envelope(env),
                );
            }
            VsrModelAction::CrashPrimaryAndTriggerViewChange => {
                next.primary_failed = true;
                next.in_flight.retain(|(to, _)| *to != 0);
                let ts = self.vsr_config.view_change_timeout_ms.saturating_add(10);
                for backup in [1usize, 2usize] {
                    self.apply_node_input(
                        &mut next,
                        backup,
                        ts,
                        ReplayStep::ViewTimeoutTick(ts),
                        VsrInput::Tick,
                    );
                }
            }
        }

        Some(next)
    }

    fn properties(&self) -> Vec<Property<Self>> {
        vec![
            Property::<Self>::always(
                "at most one Normal primary per (epoch, view)",
                |model, state| {
                    let engines = model.rebuild_engines(state);
                    let mut primaries: BTreeMap<(EpochNumber, ViewNumber), PeerId> =
                        BTreeMap::new();
                    for eng in &engines {
                        if eng.is_primary() {
                            let key = (eng.epoch(), eng.view());
                            if let Some(&prev) = primaries.get(&key) {
                                if prev != eng.local_id() {
                                    return false;
                                }
                            } else {
                                primaries.insert(key, eng.local_id());
                            }
                        }
                    }
                    true
                },
            ),
            Property::<Self>::always(
                "committed prefix agreement across replicas and history",
                |model, state| {
                    let engines = model.rebuild_engines(state);
                    let mut ref_ops: BTreeMap<u64, Vec<u8>> = state.committed_ops.clone();
                    for eng in &engines {
                        for op_u64 in 1..=eng.commit_op().0 {
                            let Some(entry) = eng.log_entry(OpNumber(op_u64)) else {
                                return false;
                            };
                            if let LogOperation::Command { payload, .. } = &entry.operation {
                                if let Some(prev) = ref_ops.get(&op_u64) {
                                    if prev != payload {
                                        return false;
                                    }
                                } else {
                                    ref_ops.insert(op_u64, payload.clone());
                                }
                            }
                        }
                    }
                    true
                },
            ),
            Property::<Self>::sometimes("can commit in initial view 0", |model, state| {
                let engines = model.rebuild_engines(state);
                engines[0].view() == ViewNumber(0) && engines[0].commit_op() >= OpNumber(1)
            }),
            Property::<Self>::sometimes("can fail over to view 1 and commit op", |model, state| {
                let engines = model.rebuild_engines(state);
                engines[1].view() == ViewNumber(1)
                    && engines[1].status() == ReplicaStatus::Normal
                    && engines[1].is_primary()
                    && engines[1].commit_op() >= OpNumber(1)
            }),
        ]
    }
}

#[test]
fn stateright_vsr_safety_and_liveness_hold() {
    let checker = VsrModel::new().checker().threads(2).spawn_bfs().join();
    checker.assert_properties();
}
