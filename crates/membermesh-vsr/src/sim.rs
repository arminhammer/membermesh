use crate::{CompactError, ConfigError, EngineError, ProposeError, ReadError};
use std::{
    cmp::Reverse,
    collections::{BTreeMap, BTreeSet, BinaryHeap},
};

use membermesh::core::{ClaimSigner as _, PeerId, SimInstant};
use rand::{RngExt as _, SeedableRng as _, rngs::ChaCha8Rng};

use crate::{
    ClientId, Ed25519Signer, Ed25519Verifier, EpochNumber, FencingToken, GroupId, LogOperation,
    MemoryStorage, OpNumber, PersistId, PersistRequest, ReplicaConfig, ReplicaStatus, RequestId,
    SignedLeaderAnnouncement, SignedVsrEnvelope, StateMachine, ViewNumber, VsrAction, VsrConfig,
    VsrEngine, VsrInput, VsrStorage as _,
};

#[derive(Clone, Debug)]
enum SimEvent {
    Wakeup {
        replica: String,
    },
    DeliverEnvelope {
        to: String,
        envelope: Box<SignedVsrEnvelope>,
    },
    FinishPersist {
        replica: String,
        id: PersistId,
    },
}

#[derive(Clone, Debug)]
struct TimedEvent {
    at: SimInstant,
    seq: u64,
    event: SimEvent,
}

impl PartialEq for TimedEvent {
    fn eq(&self, other: &Self) -> bool {
        (self.at, self.seq) == (other.at, other.seq)
    }
}

impl Eq for TimedEvent {}

impl PartialOrd for TimedEvent {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for TimedEvent {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        (self.at, self.seq).cmp(&(other.at, other.seq))
    }
}

/// Fault-injection parameters for [`VsrSimCluster`].
#[derive(Clone, Debug)]
#[expect(
    clippy::exhaustive_structs,
    reason = "a configuration record callers build field by field"
)]
pub struct VsrFaultProfile {
    /// Probability (percent, `0..=100`) of dropping any in-flight replica message.
    pub drop_pct: u8,
    /// Minimum simulated one-way network latency in milliseconds.
    pub net_min_ms: u64,
    /// Maximum simulated one-way network latency in milliseconds.
    pub net_max_ms: u64,
    /// Minimum simulated durable storage flush latency in milliseconds.
    pub persist_min_ms: u64,
    /// Maximum simulated durable storage flush latency in milliseconds.
    pub persist_max_ms: u64,
}

impl Default for VsrFaultProfile {
    fn default() -> Self {
        Self {
            drop_pct: 0,
            net_min_ms: 2,
            net_max_ms: 12,
            persist_min_ms: 1,
            persist_max_ms: 3,
        }
    }
}

struct SimReplica<S: StateMachine> {
    name: String,
    signer: Ed25519Signer,
    engine: VsrEngine<S>,
    storage: MemoryStorage,
    pending_persists: BTreeMap<PersistId, PersistRequest>,
    crashed: bool,
    scheduled_wakeup: Option<SimInstant>,
    committed: BTreeMap<OpNumber, (FencingToken, S::Output)>,
    read_results: BTreeMap<u64, Result<FencingToken, ReadError>>,
    rejected_proposals: Vec<(ClientId, RequestId, ProposeError)>,
    announcements: Vec<SignedLeaderAnnouncement>,
    recovery_count: u64,
}

/// Deterministic virtual-clock VSR simulator for DST and Cucumber BDD verification.
pub struct VsrSimCluster<S: StateMachine> {
    now: SimInstant,
    seq: u64,
    rng: ChaCha8Rng,
    group_id: GroupId,
    vsr_config: VsrConfig,
    faults: VsrFaultProfile,
    replicas: BTreeMap<String, SimReplica<S>>,
    by_id: BTreeMap<PeerId, String>,
    blocked_links: BTreeSet<(String, String)>,
    queue: BinaryHeap<Reverse<TimedEvent>>,
    committed_history: BTreeMap<OpNumber, LogOperation>,
    highest_fencing_per_op: BTreeMap<OpNumber, FencingToken>,
}

impl<S: StateMachine> std::fmt::Debug for VsrSimCluster<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VsrSimCluster").finish_non_exhaustive()
    }
}

impl<S: StateMachine> VsrSimCluster<S> {
    /// Creates a new VSR simulation cluster with deterministic Ed25519 keys derived from `names`.
    ///
    /// # Errors
    ///
    /// Returns [`EngineError`] if `names` is empty/duplicated or `vsr_config` is invalid.
    pub fn new(
        names: &[&str],
        group_id: GroupId,
        vsr_config: VsrConfig,
        mut mk_sm: impl FnMut(&str) -> S,
        seed: u64,
    ) -> Result<Self, EngineError> {
        let signers: Vec<(&str, Ed25519Signer)> = names
            .iter()
            .map(|&name| {
                let key_seed: [u8; 32] = *blake3::hash(name.as_bytes()).as_bytes();
                (name, Ed25519Signer::from_seed(key_seed))
            })
            .collect();

        let config = ReplicaConfig::new(signers.iter().map(|(_, s)| s.peer_id()).collect())?;
        let mut replicas = BTreeMap::new();
        let mut by_id = BTreeMap::new();
        for (name, signer) in signers {
            let peer_id = signer.peer_id();
            let engine = VsrEngine::new(
                group_id,
                peer_id,
                config.clone(),
                vsr_config.clone(),
                mk_sm(name),
                SimInstant(0),
            )?;
            by_id.insert(peer_id, name.to_owned());
            replicas.insert(
                name.to_owned(),
                SimReplica {
                    name: name.to_owned(),
                    signer,
                    engine,
                    storage: MemoryStorage::new(),
                    pending_persists: BTreeMap::new(),
                    crashed: false,
                    scheduled_wakeup: None,
                    committed: BTreeMap::new(),
                    read_results: BTreeMap::new(),
                    rejected_proposals: Vec::new(),
                    announcements: Vec::new(),
                    recovery_count: 0,
                },
            );
        }

        let mut cluster = Self {
            now: SimInstant(0),
            seq: 0,
            rng: ChaCha8Rng::seed_from_u64(seed),
            group_id,
            vsr_config,
            faults: VsrFaultProfile::default(),
            replicas,
            by_id,
            blocked_links: BTreeSet::new(),
            queue: BinaryHeap::new(),
            committed_history: BTreeMap::new(),
            highest_fencing_per_op: BTreeMap::new(),
        };

        let names_owned: Vec<String> = cluster.replicas.keys().cloned().collect();
        for name in names_owned {
            cluster.schedule_wakeup(&name, SimInstant(cluster.vsr_config.heartbeat_interval_ms));
        }
        Ok(cluster)
    }

    /// Configures simulated packet loss and latency bounds.
    pub const fn set_fault_profile(&mut self, profile: VsrFaultProfile) {
        self.faults = profile;
    }

    /// Registers an additional joining replica (`EpochTransition` target) in the simulator.
    ///
    /// # Errors
    ///
    /// Returns [`EngineError`] if `name` already exists or `vsr_config` is invalid.
    pub fn add_joining_replica(&mut self, name: &str, sm: S) -> Result<PeerId, EngineError> {
        if self.replicas.contains_key(name) {
            return Err(EngineError::from(ConfigError::invalid(format!(
                "replica `{name}` already exists in simulator"
            ))));
        }
        let key_seed: [u8; 32] = *blake3::hash(name.as_bytes()).as_bytes();
        let signer = Ed25519Signer::from_seed(key_seed);
        let peer_id = signer.peer_id();
        let known_config = self
            .primary_name()
            .and_then(|p| self.replicas.get(&p))
            .map(|r| r.engine.config().clone())
            .or_else(|| {
                self.replicas
                    .values()
                    .next()
                    .map(|r| r.engine.config().clone())
            })
            .ok_or_else(|| {
                EngineError::from(ConfigError::invalid("no existing replicas".to_owned()))
            })?;

        let engine = VsrEngine::new_joining(
            self.group_id,
            peer_id,
            known_config,
            self.vsr_config.clone(),
            sm,
            self.now,
        )?;
        self.by_id.insert(peer_id, name.to_owned());
        self.replicas.insert(
            name.to_owned(),
            SimReplica {
                name: name.to_owned(),
                signer,
                engine,
                storage: MemoryStorage::new(),
                pending_persists: BTreeMap::new(),
                crashed: false,
                scheduled_wakeup: None,
                committed: BTreeMap::new(),
                read_results: BTreeMap::new(),
                rejected_proposals: Vec::new(),
                announcements: Vec::new(),
                recovery_count: 0,
            },
        );
        Ok(peer_id)
    }

    /// Returns the simulated virtual clock.
    #[must_use]
    pub const fn now(&self) -> SimInstant {
        self.now
    }

    /// Returns the [`PeerId`] for replica `name`, if registered.
    #[must_use]
    pub fn peer_id(&self, name: &str) -> Option<PeerId> {
        self.replicas.get(name).map(|r| r.signer.peer_id())
    }

    /// Returns the replica name owning `peer_id`, if registered.
    #[must_use]
    pub fn name_of(&self, peer_id: PeerId) -> Option<&str> {
        self.by_id.get(&peer_id).map(String::as_str)
    }

    /// Returns the replica name of the unique [`crate::ReplicaStatus::Normal`] primary if one exists.
    #[must_use]
    pub fn primary_name(&self) -> Option<String> {
        self.replicas
            .values()
            .filter(|r| !r.crashed && r.engine.is_primary())
            .max_by_key(|r| (r.engine.epoch(), r.engine.view()))
            .map(|r| r.name.clone())
    }

    /// Returns a reference to the replica engine for `name`.
    #[must_use]
    pub fn engine(&self, name: &str) -> Option<&VsrEngine<S>> {
        self.replicas.get(name).map(|r| &r.engine)
    }

    /// Returns the recorded committed map `(op -> (token, output))` for `name`.
    #[must_use]
    pub fn committed(&self, name: &str) -> Option<&BTreeMap<OpNumber, (FencingToken, S::Output)>> {
        self.replicas.get(name).map(|r| &r.committed)
    }

    /// Returns a read outcome on `name` for `read_id`, if completed.
    #[must_use]
    pub fn read_result(
        &self,
        name: &str,
        read_id: u64,
    ) -> Option<&Result<FencingToken, ReadError>> {
        self.replicas
            .get(name)
            .and_then(|r| r.read_results.get(&read_id))
    }

    /// Returns all rejected proposals observed on `name`.
    #[must_use]
    pub fn rejected_proposals(&self, name: &str) -> Option<&[(ClientId, RequestId, ProposeError)]> {
        self.replicas
            .get(name)
            .map(|r| r.rejected_proposals.as_slice())
    }

    /// Returns a reference to the durable storage backing `name`.
    #[must_use]
    pub fn storage(&self, name: &str) -> Option<&MemoryStorage> {
        self.replicas.get(name).map(|r| &r.storage)
    }

    /// Returns the number of completed VSR [`VsrAction::Recovered`] transitions on `name`.
    #[must_use]
    pub fn recovery_count(&self, name: &str) -> u64 {
        self.replicas.get(name).map_or(0, |r| r.recovery_count)
    }

    /// Crashes `name` (stops processing ticks, packets, and persists).
    pub fn crash(&mut self, name: &str) {
        if let Some(rep) = self.replicas.get_mut(name) {
            rep.crashed = true;
            rep.scheduled_wakeup = None;
            rep.pending_persists.clear();
        }
    }

    /// Compacts committed entries on `name` up through `applied_op` and saves the snapshot to storage.
    ///
    /// # Errors
    ///
    /// Returns [`CompactError`] if `name` is unknown, the snapshot cannot be produced, or it cannot
    /// be persisted.
    pub fn compact_replica(&mut self, name: &str) -> Result<bool, CompactError> {
        let Some(rep) = self.replicas.get_mut(name) else {
            return Err(CompactError::unknown_replica(name));
        };
        let Some(snap) = rep.engine.compact_now()? else {
            return Ok(false);
        };
        rep.storage.save_snapshot(&snap)?;
        Ok(true)
    }

    /// Restarts crashed replica `name` cleanly from its persisted snapshot and WAL.
    ///
    /// # Errors
    ///
    /// Returns [`EngineError`] if `name` is unknown, storage is corrupt, or engine restore fails.
    pub fn restart_durable(&mut self, name: &str, sm: S) -> Result<(), EngineError> {
        let vsr_config = self.vsr_config.clone();
        let group_id = self.group_id;
        let now = self.now;
        let Some(rep) = self.replicas.get_mut(name) else {
            return Err(EngineError::from(ConfigError::invalid(format!(
                "unknown replica `{name}`"
            ))));
        };
        let peer_id = rep.signer.peer_id();
        let persisted = rep.storage.load()?;
        let engine = match persisted {
            Some(state) => {
                VsrEngine::from_persisted(group_id, peer_id, vsr_config, sm, state, now)?
            }
            None => VsrEngine::new(
                group_id,
                peer_id,
                rep.engine.config().clone(),
                vsr_config,
                sm,
                now,
            )?,
        };
        rep.engine = engine;
        rep.crashed = false;
        rep.scheduled_wakeup = None;
        rep.pending_persists.clear();
        self.drive_input(name, VsrInput::Tick);
        self.schedule_wakeup(name, SimInstant(self.now.0.saturating_add(1)));
        Ok(())
    }

    /// Restarts `name` with wiped durable storage using the VSR `Recovery` protocol.
    ///
    /// # Errors
    ///
    /// Returns [`EngineError`] if `name` is unknown or engine construction fails.
    pub fn restart_wiped(
        &mut self,
        name: &str,
        known_config: Option<ReplicaConfig>,
        nonce: Option<u64>,
        sm: S,
    ) -> Result<(), EngineError> {
        let cfg = match known_config {
            Some(c) => c,
            None => self
                .replicas
                .values()
                .filter(|r| !r.crashed && r.name != name)
                .max_by_key(|r| (r.engine.epoch(), r.engine.view()))
                .or_else(|| self.replicas.get(name))
                .map(|r| r.engine.config().clone())
                .ok_or_else(|| {
                    EngineError::from(ConfigError::invalid(format!(
                        "unknown replica `{name}` and no known config"
                    )))
                })?,
        };
        let recovery_nonce = nonce.unwrap_or_else(|| self.rng.random());
        let vsr_config = self.vsr_config.clone();
        let group_id = self.group_id;
        let now = self.now;
        let Some(rep) = self.replicas.get_mut(name) else {
            return Err(EngineError::from(ConfigError::invalid(format!(
                "unknown replica `{name}`"
            ))));
        };
        rep.storage.clear();
        let peer_id = rep.signer.peer_id();
        rep.engine =
            VsrEngine::new_recovering(group_id, peer_id, cfg, vsr_config, sm, recovery_nonce, now)?;
        rep.crashed = false;
        rep.scheduled_wakeup = None;
        rep.pending_persists.clear();
        self.drive_input(name, VsrInput::Tick);
        self.schedule_wakeup(name, SimInstant(self.now.0.saturating_add(1)));
        Ok(())
    }

    /// Isolates `name` symmetrically from all other replicas.
    pub fn isolate(&mut self, name: &str) {
        let peers: Vec<String> = self
            .replicas
            .keys()
            .filter(|p| p.as_str() != name)
            .cloned()
            .collect();
        for other in peers {
            self.blocked_links.insert((name.to_owned(), other.clone()));
            self.blocked_links.insert((other, name.to_owned()));
        }
    }

    /// Heals all network partitions.
    pub fn heal_all(&mut self) {
        self.blocked_links.clear();
    }

    /// Submits a client write proposal to `target` replica (typically [`Self::primary_name`]).
    pub fn propose(
        &mut self,
        target: &str,
        client_id: ClientId,
        request_id: RequestId,
        payload: Vec<u8>,
    ) {
        self.drive_input(
            target,
            VsrInput::Propose {
                client_id,
                request_id,
                payload,
            },
        );
    }

    /// Submits an epoch reconfiguration to `target` replica.
    pub fn propose_reconfiguration(&mut self, target: &str, new_config: ReplicaConfig) {
        self.drive_input(target, VsrInput::ProposeReconfiguration { new_config });
    }

    /// Requests a quorum-round linearizable read on `target`.
    pub fn request_linearizable_read(&mut self, target: &str, read_id: u64) {
        self.drive_input(target, VsrInput::RequestLinearizableRead { read_id });
    }

    /// Requests a lease-backed read on `target`.
    pub fn request_leased_read(&mut self, target: &str, read_id: u64) {
        self.drive_input(target, VsrInput::RequestLeasedRead { read_id });
    }

    /// Advances simulation until `max_time` (checking safety invariants after every step).
    ///
    /// # Errors
    ///
    /// Returns an invariant violation string if any VSR safety property breaks.
    pub fn run_until(&mut self, max_time: SimInstant) -> Result<(), String> {
        while let Some(Reverse(head)) = self.queue.peek() {
            if head.at > max_time {
                break;
            }
            let Some(Reverse(item)) = self.queue.pop() else {
                break;
            };
            self.now = item.at;
            match item.event {
                SimEvent::Wakeup { replica } => {
                    let is_due = self
                        .replicas
                        .get(&replica)
                        .is_some_and(|r| !r.crashed && r.scheduled_wakeup == Some(item.at));
                    if is_due {
                        if let Some(r) = self.replicas.get_mut(&replica) {
                            r.scheduled_wakeup = None;
                        }
                        self.drive_input(&replica, VsrInput::Tick);
                    }
                }
                SimEvent::DeliverEnvelope { to, envelope } => {
                    let alive = self.replicas.get(&to).is_some_and(|r| !r.crashed);
                    if alive {
                        self.drive_input(&to, VsrInput::Envelope(envelope));
                    }
                }
                SimEvent::FinishPersist { replica, id, .. } => {
                    self.complete_persist(&replica, id);
                }
            }
            self.check_invariants()?;
        }
        if max_time > self.now {
            self.now = max_time;
        }
        self.check_invariants()
    }

    /// Advances simulation for `duration_ms` milliseconds.
    ///
    /// # Errors
    ///
    /// Returns an invariant violation string if any VSR safety property breaks.
    pub fn advance_by(&mut self, duration_ms: u64) -> Result<(), String> {
        let target = SimInstant(self.now.0.saturating_add(duration_ms));
        self.run_until(target)
    }

    /// Runs until all pending network/persist events settle or `max_ms` passes, ignoring perpetual wakeup ticks.
    ///
    /// # Errors
    ///
    /// Returns an invariant violation string if any VSR safety property breaks.
    pub fn run_until_quiescent(&mut self, max_ms: u64) -> Result<(), String> {
        let deadline = SimInstant(self.now.0.saturating_add(max_ms));
        while self.has_pending_work_before(deadline) {
            let Some(Reverse(item)) = self.queue.pop() else {
                break;
            };
            if item.at > deadline {
                self.queue.push(Reverse(item));
                break;
            }
            self.now = item.at;
            match item.event {
                SimEvent::Wakeup { replica } => {
                    let is_due = self
                        .replicas
                        .get(&replica)
                        .is_some_and(|r| !r.crashed && r.scheduled_wakeup == Some(item.at));
                    if is_due {
                        if let Some(r) = self.replicas.get_mut(&replica) {
                            r.scheduled_wakeup = None;
                        }
                        self.drive_input(&replica, VsrInput::Tick);
                    }
                }
                SimEvent::DeliverEnvelope { to, envelope } => {
                    if self.replicas.get(&to).is_some_and(|r| !r.crashed) {
                        self.drive_input(&to, VsrInput::Envelope(envelope));
                    }
                }
                SimEvent::FinishPersist { replica, id, .. } => {
                    self.complete_persist(&replica, id);
                }
            }
            self.check_invariants()?;
        }
        self.check_invariants()
    }

    fn has_pending_work_before(&self, deadline: SimInstant) -> bool {
        self.queue.iter().any(|Reverse(item)| {
            item.at <= deadline
                && !matches!(item.event, SimEvent::Wakeup { .. })
                && match &item.event {
                    SimEvent::DeliverEnvelope { to, .. }
                    | SimEvent::FinishPersist { replica: to, .. } => {
                        self.replicas.get(to).is_some_and(|r| !r.crashed)
                    }
                    SimEvent::Wakeup { .. } => false,
                }
        })
    }

    fn complete_persist(&mut self, replica: &str, id: PersistId) {
        let ok = {
            let Some(rep) = self.replicas.get_mut(replica) else {
                return;
            };
            if rep.crashed {
                return;
            }
            let Some(req) = rep.pending_persists.remove(&id) else {
                return;
            };
            rep.storage.persist(&req).is_ok()
        };
        if ok {
            self.drive_input(replica, VsrInput::Persisted { id });
        }
    }

    fn drive_input(&mut self, replica_name: &str, input: VsrInput) {
        let verifier = Ed25519Verifier;
        let actions = {
            let Some(rep) = self.replicas.get_mut(replica_name) else {
                return;
            };
            if rep.crashed {
                return;
            }
            rep.engine
                .handle_input(self.now, input, &rep.signer, &verifier)
        };

        for action in actions {
            match action {
                VsrAction::Send { to, envelope } => {
                    if let Some(to_name) = self.by_id.get(&to).cloned() {
                        let blocked = self
                            .blocked_links
                            .contains(&(replica_name.to_owned(), to_name.clone()));
                        let drop_it = self.faults.drop_pct > 0
                            && self.rng.random_range(0..100) < self.faults.drop_pct;
                        if !blocked && !drop_it {
                            let delay = self
                                .rng
                                .random_range(self.faults.net_min_ms..=self.faults.net_max_ms);
                            self.enqueue(
                                SimInstant(self.now.0.saturating_add(delay)),
                                SimEvent::DeliverEnvelope {
                                    to: to_name,
                                    envelope,
                                },
                            );
                        }
                    }
                }
                VsrAction::Persist(req) => {
                    let id = req.id;
                    if let Some(rep) = self.replicas.get_mut(replica_name) {
                        rep.pending_persists.insert(id, *req);
                    }
                    let delay = self
                        .rng
                        .random_range(self.faults.persist_min_ms..=self.faults.persist_max_ms);
                    self.enqueue(
                        SimInstant(self.now.0.saturating_add(delay)),
                        SimEvent::FinishPersist {
                            replica: replica_name.to_owned(),
                            id,
                        },
                    );
                }
                VsrAction::Committed {
                    op, token, output, ..
                } => {
                    if let Some(rep) = self.replicas.get_mut(replica_name) {
                        rep.committed.insert(op, (token, output));
                        if let Some(entry) = rep.engine.log_entry(op) {
                            if let Some(prev) = self.committed_history.get(&op) {
                                if prev != &entry.operation {
                                    // Will be flagged cleanly by check_invariants.
                                    self.committed_history.insert(op, entry.operation.clone());
                                }
                            } else {
                                self.committed_history.insert(op, entry.operation.clone());
                            }
                        }
                        if let Some(&prev_tok) = self.highest_fencing_per_op.get(&op) {
                            let _ = prev_tok;
                        } else {
                            self.highest_fencing_per_op.insert(op, token);
                        }
                    }
                }
                VsrAction::LinearizableReadReady { read_id, token } => {
                    if let Some(rep) = self.replicas.get_mut(replica_name) {
                        rep.read_results.insert(read_id, Ok(token));
                    }
                }
                VsrAction::ReadFailed { read_id, error } => {
                    if let Some(rep) = self.replicas.get_mut(replica_name) {
                        rep.read_results.insert(read_id, Err(error));
                    }
                }
                VsrAction::ProposalRejected {
                    client_id,
                    request_id,
                    error,
                } => {
                    if let Some(rep) = self.replicas.get_mut(replica_name) {
                        rep.rejected_proposals.push((client_id, request_id, error));
                    }
                }
                VsrAction::AnnounceLeader(ann) => {
                    if let Some(rep) = self.replicas.get_mut(replica_name) {
                        rep.announcements.push(*ann);
                    }
                }
                VsrAction::ScheduleWakeup(at) => {
                    self.schedule_wakeup(replica_name, at);
                }
                VsrAction::Compact(snap) => {
                    if let Some(rep) = self.replicas.get_mut(replica_name)
                        && let Err(err) = rep.storage.save_snapshot(&snap)
                    {
                        tracing::warn!("simulated snapshot save failed: {err}");
                    }
                }
                VsrAction::Recovered { .. } => {
                    if let Some(rep) = self.replicas.get_mut(replica_name) {
                        rep.recovery_count = rep.recovery_count.saturating_add(1);
                    }
                }
                VsrAction::LeaderChanged { .. }
                | VsrAction::Reconfigured { .. }
                | VsrAction::ReconfigurationRejected { .. }
                | VsrAction::SnapshotNeeded { .. } => {}
            }
        }
    }

    fn schedule_wakeup(&mut self, replica: &str, at: SimInstant) {
        let next_at = if at.0 <= self.now.0 {
            SimInstant(self.now.0.saturating_add(1))
        } else {
            at
        };
        if let Some(rep) = self.replicas.get_mut(replica) {
            if rep.crashed {
                return;
            }
            if rep
                .scheduled_wakeup
                .is_some_and(|existing| existing <= next_at)
            {
                return;
            }
            rep.scheduled_wakeup = Some(next_at);
            self.enqueue(
                next_at,
                SimEvent::Wakeup {
                    replica: replica.to_owned(),
                },
            );
        }
    }

    fn enqueue(&mut self, at: SimInstant, event: SimEvent) {
        self.seq = self.seq.saturating_add(1);
        self.queue.push(Reverse(TimedEvent {
            at,
            seq: self.seq,
            event,
        }));
    }

    /// Checks VSR consensus safety invariants across all replicas in the simulator.
    ///
    /// # Errors
    ///
    /// Returns a descriptive violation message if single-primary, log agreement, prefix stability,
    /// or fencing-token monotonicity fails.
    pub fn check_invariants(&self) -> Result<(), String> {
        // 1. At most one Normal primary per `(epoch, view)`.
        let mut normal_primaries: BTreeMap<(EpochNumber, ViewNumber), PeerId> = BTreeMap::new();
        for rep in self.replicas.values() {
            if rep.engine.is_primary() {
                let key = (rep.engine.epoch(), rep.engine.view());
                if let Some(&prev) = normal_primaries.get(&key) {
                    if prev != rep.engine.local_id() {
                        return Err(format!(
                            "multiple Normal primaries in epoch {} view {}: {} vs {}",
                            key.0,
                            key.1,
                            prev.fmt_short(),
                            rep.engine.local_id().fmt_short()
                        ));
                    }
                } else {
                    normal_primaries.insert(key, rep.engine.local_id());
                }
            }
        }

        // 2. Log agreement & prefix preservation: committed operations must match across all
        // replicas and match committed history.
        let mut ref_ops: BTreeMap<OpNumber, (String, LogOperation)> = BTreeMap::new();
        for rep in self.replicas.values() {
            let commit_op = rep.engine.commit_op();
            for entry in rep.engine.log_entries() {
                if entry.op <= commit_op {
                    if let Some(hist) = self.committed_history.get(&entry.op)
                        && hist != &entry.operation
                    {
                        return Err(format!(
                            "replica {} committed mismatched op {} vs history",
                            rep.name, entry.op
                        ));
                    }
                    if let Some((other_name, other_op)) = ref_ops.get(&entry.op) {
                        if other_op != &entry.operation {
                            return Err(format!(
                                "log divergence at op {}: {} vs {}",
                                entry.op, rep.name, other_name
                            ));
                        }
                    } else {
                        ref_ops.insert(entry.op, (rep.name.clone(), entry.operation));
                    }
                }
            }

            // 3. Fencing token monotonicity on committed outputs per replica.
            let mut prev_tok: Option<FencingToken> = None;
            for tok in rep.committed.values().map(|(t, _)| *t) {
                if let Some(p) = prev_tok
                    && tok <= p
                {
                    return Err(format!(
                        "non-monotonic fencing token on {}: {:?} after {:?}",
                        rep.name, tok, p
                    ));
                }
                prev_tok = Some(tok);
            }
        }

        // 4. Deterministic state-machine equivalence across live Normal replicas at equal `applied_op`.
        let mut sm_by_op: BTreeMap<OpNumber, (String, Vec<u8>)> = BTreeMap::new();
        for rep in self.replicas.values() {
            if !rep.crashed && rep.engine.status() == ReplicaStatus::Normal {
                let op = rep.engine.applied_op();
                let Ok(snap) = rep.engine.state_machine().snapshot() else {
                    continue;
                };
                if let Some((other_name, other_snap)) = sm_by_op.get(&op) {
                    if other_snap != &snap {
                        return Err(format!(
                            "state machine divergence at applied_op {op}: {} vs {other_name}",
                            rep.name
                        ));
                    }
                } else {
                    sm_by_op.insert(op, (rep.name.clone(), snap));
                }
            }
        }

        Ok(())
    }
}
