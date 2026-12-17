use crate::{ConfigError, WireError};
use membermesh::ClosedError;
use std::{
    collections::BTreeMap,
    time::{Duration, Instant},
};

use membermesh::core::{MemberMetadata, MemberStatus, MemberView, PeerAge, PeerId};
use membermesh::{IrohVerifier, MemberMesh};

use crate::{GroupId, ReplicaConfig, SignedLeaderAnnouncement};

const LEADER_ANNOUNCEMENT_MAGIC: &[u8; 4] = b"MVLA";

/// Configuration controlling automated SWIM-to-VSR voter committee management.
#[derive(Clone, Debug, PartialEq, Eq)]
#[expect(
    clippy::exhaustive_structs,
    reason = "a configuration record callers build field by field"
)]
pub struct AutopilotConfig {
    /// Target odd number of VSR voters (`1`, `3`, `5`, ...).
    pub target_voters: usize,
    /// Minimum voter count preserved when demoting dead voters (`>= 1`).
    pub min_quorum: usize,
    /// Minimum observed SWIM `Alive` uptime before a non-voter is promoted to voter.
    pub min_peer_stability: Duration,
    /// Grace period after a voter leaves `Alive` before Autopilot removes it.
    pub dead_peer_grace: Duration,
    /// Cadence between Autopilot reconciliation passes on the VSR primary.
    pub reconcile_interval: Duration,
}

impl Default for AutopilotConfig {
    fn default() -> Self {
        Self {
            target_voters: 3,
            min_quorum: 1,
            min_peer_stability: Duration::from_secs(10),
            dead_peer_grace: Duration::from_secs(30),
            reconcile_interval: Duration::from_secs(1),
        }
    }
}

impl AutopilotConfig {
    /// Validates Autopilot quorum bounds.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError`] if `target_voters` is even/zero or `min_quorum` exceeds `target_voters`.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.target_voters == 0 || self.target_voters.is_multiple_of(2) {
            return Err(ConfigError::invalid(
                "AutopilotConfig::target_voters must be a positive odd number".to_owned(),
            ));
        }
        if self.min_quorum == 0 || self.min_quorum > self.target_voters {
            return Err(ConfigError::invalid(
                "AutopilotConfig::min_quorum must be within 1..=target_voters".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Encodes a signed VSR leader announcement into bounded SWIM [`MemberMetadata`].
///
/// # Errors
///
/// Returns [`WireError`] if serialization or metadata size limits fail.
pub fn encode_leader_announcement_metadata(
    ann: &SignedLeaderAnnouncement,
) -> Result<MemberMetadata, WireError> {
    let encoded = ann.encode(membermesh::core::MAX_METADATA_BYTES)?;
    let mut buf = Vec::with_capacity(
        LEADER_ANNOUNCEMENT_MAGIC
            .len()
            .saturating_add(encoded.len()),
    );
    buf.extend_from_slice(LEADER_ANNOUNCEMENT_MAGIC);
    buf.extend_from_slice(&encoded);
    MemberMetadata::try_new(buf).map_err(WireError::encode)
}

/// Decodes and cryptographically verifies a VSR leader announcement stored in [`MemberMetadata`].
#[must_use]
pub fn decode_leader_announcement_metadata(
    meta: &MemberMetadata,
) -> Option<SignedLeaderAnnouncement> {
    let payload = meta.as_bytes().strip_prefix(LEADER_ANNOUNCEMENT_MAGIC)?;
    SignedLeaderAnnouncement::decode_and_verify(
        payload,
        membermesh::core::MAX_METADATA_BYTES,
        &IrohVerifier,
    )
    .ok()
}

/// Scans active SWIM cluster members for the newest verified [`SignedLeaderAnnouncement`] for `group_id`.
///
/// # Errors
///
/// Returns [`ClosedError`] if querying the local [`MemberMesh`] actor fails.
pub async fn discover_vsr_leader(
    mesh: &MemberMesh,
    group_id: GroupId,
) -> Result<Option<SignedLeaderAnnouncement>, ClosedError> {
    let members = mesh.members().await?;
    Ok(members
        .into_iter()
        .filter_map(|m| decode_leader_announcement_metadata(&m.metadata))
        .filter(|ann| ann.payload.group_id == group_id)
        .max_by_key(|ann| (ann.payload.epoch, ann.payload.view, ann.payload.commit_op)))
}

/// Pure single-step Autopilot reconciliation computing at most one safe voter addition or removal.
///
/// Returns `Some(next_config)` if a single-step VSR epoch reconfiguration should be proposed,
/// or `None` if no safe change is needed or eligible yet.
#[must_use]
pub fn compute_autopilot_step(
    current: &ReplicaConfig,
    local_id: PeerId,
    members: &[MemberView],
    peer_ages: &BTreeMap<PeerId, PeerAge>,
    missing_since: &BTreeMap<PeerId, Instant>,
    now: Instant,
    cfg: &AutopilotConfig,
) -> Option<ReplicaConfig> {
    if cfg.validate().is_err() || !current.contains(local_id) {
        return None;
    }

    let alive_set: BTreeMap<PeerId, &MemberView> = members
        .iter()
        .filter(|m| m.status == MemberStatus::Alive)
        .map(|m| (m.peer_id, m))
        .collect();

    // Priority 1: Remove one long-dead/unhealthy non-local voter while respecting `min_quorum`.
    if current.len() > cfg.min_quorum {
        for &voter in current.voters() {
            if voter == local_id || alive_set.contains_key(&voter) {
                continue;
            }
            let expired = missing_since
                .get(&voter)
                .is_some_and(|since| now.saturating_duration_since(*since) >= cfg.dead_peer_grace);
            if expired {
                let next: Vec<PeerId> = current
                    .voters()
                    .iter()
                    .copied()
                    .filter(|&p| p != voter)
                    .collect();
                return ReplicaConfig::new(next).ok();
            }
        }
    }

    // Priority 2: Promote one stable Alive non-voter if below `target_voters`.
    if current.len() < cfg.target_voters {
        for member in members {
            if member.status != MemberStatus::Alive || current.contains(member.peer_id) {
                continue;
            }
            let stable = peer_ages
                .get(&member.peer_id)
                .is_some_and(|age| age.observed_alive_for >= cfg.min_peer_stability);
            if stable {
                let mut next = current.voters().to_vec();
                next.push(member.peer_id);
                return ReplicaConfig::new(next).ok();
            }
        }
    }

    None
}

#[cfg(test)]
mod tests {

    use iroh::SecretKey;
    use membermesh::IrohSigner;
    use membermesh::core::{ClaimSigner as _, SessionId, SimInstant};

    use super::*;
    use crate::{EpochNumber, LeaderAnnouncement, OpNumber, ViewNumber};

    fn signer(byte: u8) -> IrohSigner {
        IrohSigner::new(SecretKey::from_bytes(&[byte; 32]))
    }

    fn member_view(peer_id: PeerId, join_seq: u64, status: MemberStatus) -> MemberView {
        MemberView {
            peer_id,
            session_id: SessionId(join_seq),
            join_seq,
            status,
            incarnation: membermesh::core::Incarnation(1),
            metadata: MemberMetadata::default(),
            addr_hint: None,
            joined_at_unix_ms: 0,
            observed_alive_since: SimInstant(0),
        }
    }

    #[test]
    fn leader_announcement_metadata_roundtrips_and_rejects_tamper() {
        let s = signer(1);
        let ann = SignedLeaderAnnouncement::sign(
            LeaderAnnouncement {
                group_id: GroupId::from_label(b"auto-test"),
                epoch: EpochNumber(2),
                view: ViewNumber(1),
                primary: s.peer_id(),
                commit_op: OpNumber(42),
                config_hash: [0xaa; 32],
            },
            &s,
        )
        .unwrap();

        let meta = encode_leader_announcement_metadata(&ann).unwrap();
        let decoded = decode_leader_announcement_metadata(&meta).expect("valid decode");
        assert_eq!(decoded, ann);

        let mut raw = meta.as_bytes().to_vec();
        if let Some(last) = raw.last_mut() {
            *last ^= 0xff;
        }
        let tampered = MemberMetadata::try_new(raw).unwrap();
        assert!(decode_leader_announcement_metadata(&tampered).is_none());
    }

    #[test]
    fn autopilot_respects_stability_order_dead_grace_and_min_quorum() {
        let p0 = signer(1).peer_id();
        let p1 = signer(2).peer_id();
        let p2 = signer(3).peer_id();
        let p3 = signer(4).peer_id();

        let cfg = AutopilotConfig {
            target_voters: 3,
            min_quorum: 2,
            min_peer_stability: Duration::from_secs(5),
            dead_peer_grace: Duration::from_secs(10),
            reconcile_interval: Duration::from_secs(1),
        };
        let now = Instant::now();
        let current = ReplicaConfig::new(vec![p0, p1]).unwrap();
        let members = vec![
            member_view(p0, 1, MemberStatus::Alive),
            member_view(p1, 2, MemberStatus::Alive),
            member_view(p2, 3, MemberStatus::Alive),
            member_view(p3, 4, MemberStatus::Alive),
        ];

        // Below min_peer_stability -> no promotion yet.
        let mut ages = BTreeMap::new();
        ages.insert(
            p2,
            PeerAge {
                join_seq: 3,
                observed_alive_for: Duration::from_secs(2),
                joined_at_unix_ms: 0,
            },
        );
        ages.insert(
            p3,
            PeerAge {
                join_seq: 4,
                observed_alive_for: Duration::from_secs(10),
                joined_at_unix_ms: 0,
            },
        );
        // p3 IS stable and promoted before unstable p2.
        let next =
            compute_autopilot_step(&current, p0, &members, &ages, &BTreeMap::new(), now, &cfg)
                .expect("promote p3");
        assert_eq!(next.voters(), &[p0, p1, p3]);

        // Test dead voter grace & min_quorum floor.
        let full = ReplicaConfig::new(vec![p0, p1, p3]).unwrap();
        let dead_members = vec![
            member_view(p0, 1, MemberStatus::Alive),
            member_view(p1, 2, MemberStatus::Dead),
            member_view(p3, 4, MemberStatus::Alive),
        ];
        let mut missing = BTreeMap::new();
        missing.insert(p1, now);
        let at_4s = now + Duration::from_secs(4);
        assert!(
            compute_autopilot_step(&full, p0, &dead_members, &ages, &missing, at_4s, &cfg)
                .is_none()
        );

        let at_12s = now + Duration::from_secs(12);
        let shrunk =
            compute_autopilot_step(&full, p0, &dead_members, &ages, &missing, at_12s, &cfg)
                .expect("demote expired p1");
        assert_eq!(shrunk.voters(), &[p0, p3]);

        // Even if p3 becomes dead too, min_quorum=2 prevents shrinking below 2 voters.
        let both_dead = vec![member_view(p0, 1, MemberStatus::Alive)];
        missing.insert(p3, now);
        let at_20s = now + Duration::from_secs(20);
        assert!(
            compute_autopilot_step(&shrunk, p0, &both_dead, &ages, &missing, at_20s, &cfg)
                .is_none()
        );
    }
}
