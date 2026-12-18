use crate::WireError;
use ed25519_dalek::{Signature, Signer as _, SigningKey, VerifyingKey};
use membermesh::core::{ClaimError, ClaimSigner, ClaimVerifier, PeerId};
use serde::{Deserialize, Serialize};

use crate::{
    EpochNumber, GroupId, LogEntry, OpNumber, ReplicaConfig, SnapshotDescriptor, ViewNumber,
};

/// Wire format version for VSR protocol frames and announcements.
pub const VSR_WIRE_VERSION: u8 = 1;

const VSR_MSG_SIGNING_DOMAIN: &[u8] = b"membermesh-vsr-msg-v1";
const VSR_ANNOUNCE_SIGNING_DOMAIN: &[u8] = b"membermesh-vsr-announce-v1";

/// [`ClaimSigner`] backed by an `ed25519_dalek::SigningKey` for transport-independent VSR auth.
#[derive(Clone, Debug)]
pub struct Ed25519Signer {
    signing_key: SigningKey,
    peer_id: PeerId,
}

impl Ed25519Signer {
    /// Derives a deterministic [`Ed25519Signer`] from a 32-byte seed.
    #[must_use]
    pub fn from_seed(seed: [u8; 32]) -> Self {
        let signing_key = SigningKey::from_bytes(&seed);
        let peer_id = PeerId::from_bytes(signing_key.verifying_key().to_bytes());
        Self {
            signing_key,
            peer_id,
        }
    }

    /// Wraps an existing [`SigningKey`].
    #[must_use]
    pub fn new(signing_key: SigningKey) -> Self {
        let peer_id = PeerId::from_bytes(signing_key.verifying_key().to_bytes());
        Self {
            signing_key,
            peer_id,
        }
    }

    /// Returns a reference to the underlying [`SigningKey`].
    #[must_use]
    pub const fn signing_key(&self) -> &SigningKey {
        &self.signing_key
    }
}

impl ClaimSigner for Ed25519Signer {
    fn peer_id(&self) -> PeerId {
        self.peer_id
    }

    fn sign(&self, payload: &[u8]) -> [u8; 64] {
        self.signing_key.sign(payload).to_bytes()
    }
}

/// [`ClaimVerifier`] validating Ed25519 signatures against 32-byte [`PeerId`] public keys.
#[derive(Clone, Copy, Default, Debug)]
#[expect(
    clippy::exhaustive_structs,
    reason = "a stateless marker that callers construct by name"
)]
pub struct Ed25519Verifier;

impl ClaimVerifier for Ed25519Verifier {
    fn verify(
        &self,
        peer_id: PeerId,
        payload: &[u8],
        signature: &[u8; 64],
    ) -> Result<(), ClaimError> {
        let key = VerifyingKey::from_bytes(peer_id.as_bytes())
            .map_err(|err| ClaimError::invalid_signature(peer_id).because(err))?;
        let sig = Signature::from_bytes(signature);
        key.verify_strict(payload, &sig)
            .map_err(|err| ClaimError::invalid_signature(peer_id).because(err))
    }
}

/// Payload for [`VsrMessage::Prepare`].
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[expect(
    clippy::exhaustive_structs,
    reason = "a signed or wire record: a new field is a protocol break, so callers may name every field"
)]
pub struct PrepareMsg {
    /// Active configuration epoch.
    pub epoch: EpochNumber,
    /// Active view number.
    pub view: ViewNumber,
    /// Operation sequence number of `entry`.
    pub op: OpNumber,
    /// Log entry being prepared.
    pub entry: LogEntry,
    /// Highest committed operation known to the primary.
    pub commit_op: OpNumber,
}

/// Payload for [`VsrMessage::DoViewChange`].
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[expect(
    clippy::exhaustive_structs,
    reason = "a signed or wire record: a new field is a protocol break, so callers may name every field"
)]
pub struct DoViewChangeMsg {
    /// Active configuration epoch.
    pub epoch: EpochNumber,
    /// Target view number being transitioned to.
    pub view: ViewNumber,
    /// Latest view in which `replica` operated normally.
    pub last_normal_view: ViewNumber,
    /// Highest operation number in `replica`'s log.
    pub op_number: OpNumber,
    /// Highest committed operation known to `replica`.
    pub commit_op: OpNumber,
    /// Highest compacted operation included in `snapshot` (`0` if uncompacted).
    pub snapshot_op: OpNumber,
    /// Optional serialized [`crate::StateMachine`] snapshot when inline transfer applies.
    pub snapshot: Option<Vec<u8>>,
    /// Content-addressed metadata for chunked/streaming snapshot transfer when `snapshot_op > 0`.
    pub snapshot_descriptor: Option<SnapshotDescriptor>,
    /// Log entries held by `replica` strictly after `snapshot_op`.
    pub entries: Vec<LogEntry>,
    /// Originating replica identity.
    pub replica: PeerId,
}

/// Payload for [`VsrMessage::StartView`].
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[expect(
    clippy::exhaustive_structs,
    reason = "a signed or wire record: a new field is a protocol break, so callers may name every field"
)]
pub struct StartViewMsg {
    /// Active configuration epoch.
    pub epoch: EpochNumber,
    /// Newly activated view number.
    pub view: ViewNumber,
    /// Highest operation number installed by the new primary.
    pub op_number: OpNumber,
    /// Highest committed operation number in the new view.
    pub commit_op: OpNumber,
    /// Highest compacted operation included in `snapshot` (`0` if uncompacted).
    pub snapshot_op: OpNumber,
    /// Optional serialized [`crate::StateMachine`] snapshot when inline transfer applies.
    pub snapshot: Option<Vec<u8>>,
    /// Content-addressed metadata for chunked/streaming snapshot transfer when `snapshot_op > 0`.
    pub snapshot_descriptor: Option<SnapshotDescriptor>,
    /// Authoritative log entries installed strictly after `snapshot_op`.
    pub entries: Vec<LogEntry>,
}

/// Payload for [`VsrMessage::NewState`] carrying missing log entries or a snapshot during catch-up.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[expect(
    clippy::exhaustive_structs,
    reason = "a signed or wire record: a new field is a protocol break, so callers may name every field"
)]
pub struct NewStateMsg {
    /// Active configuration epoch.
    pub epoch: EpochNumber,
    /// Active view number.
    pub view: ViewNumber,
    /// Highest committed operation on the primary.
    pub commit_op: OpNumber,
    /// Snapshot horizon included in `snapshot` or `snapshot_descriptor` (`0` when only tail entries are sent).
    pub snapshot_op: OpNumber,
    /// Serialized [`crate::StateMachine`] snapshot when inline transfer applies.
    pub snapshot: Option<Vec<u8>>,
    /// Content-addressed metadata when the snapshot exceeds inline frame thresholds.
    pub snapshot_descriptor: Option<SnapshotDescriptor>,
    /// Contiguous suffix of log entries starting after `max(from_op, snapshot_op)`.
    pub entries: Vec<LogEntry>,
}

/// Authoritative state snapshot + tail log returned by the active primary inside [`RecoveryResponseMsg`].
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[expect(
    clippy::exhaustive_structs,
    reason = "a signed or wire record: a new field is a protocol break, so callers may name every field"
)]
pub struct RecoveryPrimaryState {
    /// Active validated voter committee for the response's epoch.
    pub config: ReplicaConfig,
    /// Highest operation number in the primary's log.
    pub op_number: OpNumber,
    /// Highest committed operation number on the primary.
    pub commit_op: OpNumber,
    /// Snapshot horizon included in `snapshot`.
    pub snapshot_op: OpNumber,
    /// Serialized deterministic [`crate::StateMachine`] snapshot when inline transfer applies (empty if out-of-band).
    pub snapshot: Vec<u8>,
    /// Content-addressed metadata for chunked/streaming snapshot transfer when `snapshot_op > 0`.
    pub snapshot_descriptor: Option<SnapshotDescriptor>,
    /// Log entries strictly after `snapshot_op`.
    pub entries: Vec<LogEntry>,
}

/// Payload for [`VsrMessage::RecoveryResponse`] sent by `Normal` replicas to a recovering peer.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[expect(
    clippy::exhaustive_structs,
    reason = "a signed or wire record: a new field is a protocol break, so callers may name every field"
)]
pub struct RecoveryResponseMsg {
    /// Responder's active configuration epoch.
    pub epoch: EpochNumber,
    /// Responder's active view number.
    pub view: ViewNumber,
    /// Recovery nonce echoed from [`VsrMessage::Recovery`].
    pub nonce: u64,
    /// Responding replica identity.
    pub replica: PeerId,
    /// Present only when the responder is the active primary for `(epoch, view)`.
    pub primary_state: Option<RecoveryPrimaryState>,
}

/// Payload for [`VsrMessage::EpochTransition`] advancing a replica or newly joined voter cleanly.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[expect(
    clippy::exhaustive_structs,
    reason = "a signed or wire record: a new field is a protocol break, so callers may name every field"
)]
pub struct EpochTransitionMsg {
    /// New epoch activated by the committed reconfiguration.
    pub new_epoch: EpochNumber,
    /// New validated voter configuration for `new_epoch`.
    pub new_config: ReplicaConfig,
    /// Committed operation number at the reconfiguration point.
    pub commit_op: OpNumber,
    /// Serialized deterministic [`crate::StateMachine`] snapshot at `commit_op` (empty if out-of-band).
    pub snapshot: Vec<u8>,
    /// Content-addressed metadata for chunked/streaming snapshot transfer when non-inline.
    pub snapshot_descriptor: Option<SnapshotDescriptor>,
    /// Committed log entries for auditability and replay in simulation/epoch catch-up.
    pub entries: Vec<LogEntry>,
}

/// Request for a single indexed chunk of a content-addressed snapshot.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[expect(
    clippy::exhaustive_structs,
    reason = "a signed or wire record: a new field is a protocol break, so callers may name every field"
)]
pub struct GetSnapshotChunkMsg {
    /// Responder's configuration epoch.
    pub epoch: EpochNumber,
    /// Responder's view number.
    pub view: ViewNumber,
    /// Snapshot operation horizon being requested.
    pub snapshot_op: OpNumber,
    /// Content-addressed BLAKE3 hash identifying the snapshot payload.
    pub blake3_hash: [u8; 32],
    /// Zero-based chunk index to fetch.
    pub chunk_index: u32,
}

/// Response carrying one verified chunk of a content-addressed snapshot.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[expect(
    clippy::exhaustive_structs,
    reason = "a signed or wire record: a new field is a protocol break, so callers may name every field"
)]
pub struct SnapshotChunkMsg {
    /// Sender's configuration epoch.
    pub epoch: EpochNumber,
    /// Sender's view number.
    pub view: ViewNumber,
    /// Descriptor of the full snapshot this chunk belongs to.
    pub descriptor: SnapshotDescriptor,
    /// Zero-based chunk index.
    pub chunk_index: u32,
    /// BLAKE3 digest of `data`.
    pub chunk_blake3: [u8; 32],
    /// Raw chunk payload bytes.
    pub data: Vec<u8>,
}

/// All VSR protocol RPC payloads exchanged between replicas.
#[non_exhaustive]
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub enum VsrMessage {
    /// Normal-case log replication proposal from the primary.
    Prepare(Box<PrepareMsg>),
    /// Normal-case persistence acknowledgement from a backup to the primary.
    PrepareOk {
        /// Active configuration epoch.
        epoch: EpochNumber,
        /// Active view number.
        view: ViewNumber,
        /// Prepared operation number.
        op: OpNumber,
        /// Acknowledging replica identity.
        replica: PeerId,
    },
    /// Normal-case commit notification from the primary.
    Commit {
        /// Active configuration epoch.
        epoch: EpochNumber,
        /// Active view number.
        view: ViewNumber,
        /// Highest committed operation number.
        commit_op: OpNumber,
    },
    /// View-change initiation broadcast when a backup suspects the current primary.
    StartViewChange {
        /// Active configuration epoch.
        epoch: EpochNumber,
        /// Target view number.
        view: ViewNumber,
        /// Sending replica identity.
        replica: PeerId,
    },
    /// View-change state transfer sent to the deterministic primary of `view`.
    DoViewChange(Box<DoViewChangeMsg>),
    /// Authoritative view activation broadcast by the new primary.
    StartView(Box<StartViewMsg>),
    /// Primary liveness heartbeat and linearizable read / lease probe.
    Heartbeat {
        /// Active configuration epoch.
        epoch: EpochNumber,
        /// Active view number.
        view: ViewNumber,
        /// Highest committed operation on the primary.
        commit_op: OpNumber,
        /// Monotonic probe sequence for correlating `HeartbeatAck` rounds.
        read_seq: u64,
    },
    /// Backup confirmation responding to a [`VsrMessage::Heartbeat`].
    HeartbeatAck {
        /// Active configuration epoch.
        epoch: EpochNumber,
        /// Active view number.
        view: ViewNumber,
        /// Highest committed operation applied on the backup.
        commit_op: OpNumber,
        /// Echoed probe sequence from [`VsrMessage::Heartbeat`].
        read_seq: u64,
        /// Responding replica identity.
        replica: PeerId,
    },
    /// Log catch-up request sent by a lagging backup to the primary.
    GetState {
        /// Active configuration epoch.
        epoch: EpochNumber,
        /// Active view number.
        view: ViewNumber,
        /// Highest operation number currently present on the backup.
        from_op: OpNumber,
    },
    /// Log catch-up response carrying missing entries and/or snapshot.
    NewState(Box<NewStateMsg>),
    /// Epoch catch-up notification for lagging voters or newly promoted voters.
    EpochTransition(Box<EpochTransitionMsg>),
    /// Fresh recovery request emitted by a replica restarting without durable state.
    Recovery {
        /// Fresh random/monotonic nonce matching responses to this recovery attempt.
        nonce: u64,
        /// Recovering replica identity.
        replica: PeerId,
    },
    /// Quorum recovery confirmation (plus primary state snapshot) from a [`crate::ReplicaStatus::Normal`] replica.
    RecoveryResponse(Box<RecoveryResponseMsg>),
    /// Indexed chunk request for a content-addressed snapshot that exceeded inline frame size.
    GetSnapshotChunk(GetSnapshotChunkMsg),
    /// Indexed snapshot chunk payload carrying per-chunk and full-snapshot integrity metadata.
    SnapshotChunk(Box<SnapshotChunkMsg>),
}

#[derive(Serialize)]
struct EnvelopeSignable<'a> {
    version: u8,
    group_id: GroupId,
    sender: PeerId,
    message: &'a VsrMessage,
}

/// Ed25519-signed VSR protocol envelope routed to a specific [`GroupId`].
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[expect(
    clippy::exhaustive_structs,
    reason = "a signed or wire record: a new field is a protocol break, so callers may name every field"
)]
pub struct SignedVsrEnvelope {
    /// Wire version byte (`VSR_WIRE_VERSION`).
    pub version: u8,
    /// Target VSR consensus group identifier.
    pub group_id: GroupId,
    /// Claimed sender identity matching `signature`.
    pub sender: PeerId,
    /// Inner VSR protocol payload.
    pub message: VsrMessage,
    /// Ed25519 signature over `(VSR_MSG_SIGNING_DOMAIN, version, group_id, sender, message)`.
    #[serde(with = "sig_bytes")]
    pub signature: [u8; 64],
}

impl SignedVsrEnvelope {
    /// Signs `message` for `group_id` using `signer`.
    ///
    /// # Errors
    ///
    /// Returns [`WireError`] if canonical serialization fails.
    pub fn sign(
        group_id: GroupId,
        message: VsrMessage,
        signer: &impl ClaimSigner,
    ) -> Result<Self, WireError> {
        let sender = signer.peer_id();
        let signable = canonical_signable(
            VSR_MSG_SIGNING_DOMAIN,
            &EnvelopeSignable {
                version: VSR_WIRE_VERSION,
                group_id,
                sender,
                message: &message,
            },
        )?;
        let signature = signer.sign(&signable);
        Ok(Self {
            version: VSR_WIRE_VERSION,
            group_id,
            sender,
            message,
            signature,
        })
    }

    /// Verifies protocol version, canonical signing bytes, and Ed25519 signature.
    ///
    /// # Errors
    ///
    /// Returns [`WireError`] or [`WireError`].
    pub fn verify(&self, verifier: &impl ClaimVerifier) -> Result<(), WireError> {
        if self.version != VSR_WIRE_VERSION {
            return Err(WireError::unsupported_version(
                self.version,
                VSR_WIRE_VERSION,
            ));
        }
        let signable = canonical_signable(
            VSR_MSG_SIGNING_DOMAIN,
            &EnvelopeSignable {
                version: self.version,
                group_id: self.group_id,
                sender: self.sender,
                message: &self.message,
            },
        )?;
        verifier
            .verify(self.sender, &signable, &self.signature)
            .map_err(|err| WireError::invalid_signature(self.sender.fmt_short()).because(err))
    }

    /// Encodes the signed envelope into bytes bounded by `max_bytes`.
    ///
    /// # Errors
    ///
    /// Returns [`WireError`] or [`WireError`].
    pub fn encode(&self, max_bytes: usize) -> Result<Vec<u8>, WireError> {
        let bytes = postcard::to_allocvec(self).map_err(WireError::encode)?;
        if bytes.len() > max_bytes {
            return Err(WireError::frame_too_large(bytes.len(), max_bytes));
        }
        Ok(bytes)
    }

    /// Decodes a bounded wire frame and verifies both its version and Ed25519 signature.
    ///
    /// # Errors
    ///
    /// Returns [`WireError`], [`WireError`],
    /// [`WireError`], or [`WireError`].
    pub fn decode_and_verify(
        bytes: &[u8],
        max_bytes: usize,
        verifier: &impl ClaimVerifier,
    ) -> Result<Self, WireError> {
        if bytes.len() > max_bytes {
            return Err(WireError::frame_too_large(bytes.len(), max_bytes));
        }
        let envelope: Self = postcard::from_bytes(bytes).map_err(WireError::decode)?;
        envelope.verify(verifier)?;
        Ok(envelope)
    }
}

/// Metadata broadcast to non-voter peers indicating the active quorum-elected VSR leader.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[expect(
    clippy::exhaustive_structs,
    reason = "a signed or wire record: a new field is a protocol break, so callers may name every field"
)]
pub struct LeaderAnnouncement {
    /// Target consensus group.
    pub group_id: GroupId,
    /// Current configuration epoch.
    pub epoch: EpochNumber,
    /// Current active view number.
    pub view: ViewNumber,
    /// Current primary replica for `(epoch, view)`.
    pub primary: PeerId,
    /// Committed operation height at announcement time.
    pub commit_op: OpNumber,
    /// BLAKE3 digest binding `(group_id, voters)` for this epoch.
    pub config_hash: [u8; 32],
}

/// Signed [`LeaderAnnouncement`] verifiable by non-voter mesh peers over gossip or RPC.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[expect(
    clippy::exhaustive_structs,
    reason = "a signed or wire record: a new field is a protocol break, so callers may name every field"
)]
pub struct SignedLeaderAnnouncement {
    /// Wire version byte.
    pub version: u8,
    /// Announcement payload.
    pub payload: LeaderAnnouncement,
    /// Ed25519 signature produced by `payload.primary`.
    #[serde(with = "sig_bytes")]
    pub signature: [u8; 64],
}

impl SignedLeaderAnnouncement {
    /// Signs a [`LeaderAnnouncement`] using `signer`.
    ///
    /// # Errors
    ///
    /// Returns [`WireError`] if `payload.primary != signer.peer_id()`,
    /// or [`WireError`] if serialization fails.
    pub fn sign(payload: LeaderAnnouncement, signer: &impl ClaimSigner) -> Result<Self, WireError> {
        let signer_id = signer.peer_id();
        if payload.primary != signer_id {
            return Err(WireError::sender_mismatch(
                payload.primary.fmt_short(),
                signer_id.fmt_short(),
            ));
        }
        let signable = canonical_signable(VSR_ANNOUNCE_SIGNING_DOMAIN, &payload)?;
        let signature = signer.sign(&signable);
        Ok(Self {
            version: VSR_WIRE_VERSION,
            payload,
            signature,
        })
    }

    /// Verifies wire version and the Ed25519 signature produced by `payload.primary`.
    ///
    /// # Errors
    ///
    /// Returns [`WireError`] or [`WireError`].
    pub fn verify(&self, verifier: &impl ClaimVerifier) -> Result<(), WireError> {
        if self.version != VSR_WIRE_VERSION {
            return Err(WireError::unsupported_version(
                self.version,
                VSR_WIRE_VERSION,
            ));
        }
        let signable = canonical_signable(VSR_ANNOUNCE_SIGNING_DOMAIN, &self.payload)?;
        verifier
            .verify(self.payload.primary, &signable, &self.signature)
            .map_err(|err| {
                WireError::invalid_signature(self.payload.primary.fmt_short()).because(err)
            })
    }

    /// Encodes the signed announcement into bytes bounded by `max_bytes`.
    ///
    /// # Errors
    ///
    /// Returns [`WireError`] or [`WireError`].
    pub fn encode(&self, max_bytes: usize) -> Result<Vec<u8>, WireError> {
        let bytes = postcard::to_allocvec(self).map_err(WireError::encode)?;
        if bytes.len() > max_bytes {
            return Err(WireError::frame_too_large(bytes.len(), max_bytes));
        }
        Ok(bytes)
    }

    /// Decodes a bounded wire frame and verifies version and signature.
    ///
    /// # Errors
    ///
    /// Returns [`WireError`], [`WireError`],
    /// [`WireError`], or [`WireError`].
    pub fn decode_and_verify(
        bytes: &[u8],
        max_bytes: usize,
        verifier: &impl ClaimVerifier,
    ) -> Result<Self, WireError> {
        if bytes.len() > max_bytes {
            return Err(WireError::frame_too_large(bytes.len(), max_bytes));
        }
        let ann: Self = postcard::from_bytes(bytes).map_err(WireError::decode)?;
        ann.verify(verifier)?;
        Ok(ann)
    }
}

fn canonical_signable<T: Serialize>(domain: &[u8], value: &T) -> Result<Vec<u8>, WireError> {
    let encoded = postcard::to_allocvec(value).map_err(WireError::encode)?;
    let mut out = Vec::with_capacity(domain.len().saturating_add(encoded.len()));
    out.extend_from_slice(domain);
    out.extend_from_slice(&encoded);
    Ok(out)
}

mod sig_bytes {
    use serde::{Deserializer, Serializer};

    pub(super) fn serialize<S>(sig: &[u8; 64], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_bytes(sig)
    }

    pub(super) fn deserialize<'de, D>(deserializer: D) -> Result<[u8; 64], D::Error>
    where
        D: Deserializer<'de>,
    {
        struct SigVisitor;

        impl serde::de::Visitor<'_> for SigVisitor {
            type Value = [u8; 64];

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a 64-byte Ed25519 signature")
            }

            fn visit_bytes<E>(self, v: &[u8]) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                v.try_into().map_err(|err| {
                    E::custom(format_args!("expected 64 bytes, got {}: {err}", v.len()))
                })
            }
        }

        deserializer.deserialize_bytes(SigVisitor)
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;
    use crate::{ClientId, DEFAULT_MAX_VSR_FRAME_BYTES, LogOperation, RequestId};

    #[test]
    fn signed_envelope_rejects_tamper_wrong_sender_and_bad_version() {
        let alice = Ed25519Signer::from_seed([1u8; 32]);
        let mallory = Ed25519Signer::from_seed([2u8; 32]);
        let verifier = Ed25519Verifier;
        let group = GroupId::from_label(b"test-group");

        let msg = VsrMessage::Heartbeat {
            epoch: EpochNumber(1),
            view: ViewNumber(2),
            commit_op: OpNumber(3),
            read_seq: 9,
        };
        let env = SignedVsrEnvelope::sign(group, msg, &alice).expect("sign");
        let encoded = env.encode(DEFAULT_MAX_VSR_FRAME_BYTES).expect("encode");
        let decoded =
            SignedVsrEnvelope::decode_and_verify(&encoded, DEFAULT_MAX_VSR_FRAME_BYTES, &verifier)
                .expect("decode valid");
        assert_eq!(decoded, env);

        let mut tampered_sender = env.clone();
        tampered_sender.sender = mallory.peer_id();
        assert!(matches!(
            tampered_sender.verify(&verifier),
            Err(ref e) if e.is_invalid_signature()
        ));

        let mut tampered_sig = env.clone();
        tampered_sig.signature[0] ^= 0xff;
        assert!(matches!(
            tampered_sig.verify(&verifier),
            Err(ref e) if e.is_invalid_signature()
        ));

        let mut bad_ver = env;
        bad_ver.version = VSR_WIRE_VERSION + 1;
        assert!(matches!(
            bad_ver.verify(&verifier),
            Err(ref e) if e.is_unsupported_version()
        ));
    }

    #[test]
    fn decode_never_panics_and_enforces_frame_limit() {
        let alice = Ed25519Signer::from_seed([7u8; 32]);
        let verifier = Ed25519Verifier;
        let group = GroupId::from_bytes([9u8; 32]);

        let oversized = SignedVsrEnvelope::sign(
            group,
            VsrMessage::Prepare(Box::new(PrepareMsg {
                epoch: EpochNumber(0),
                view: ViewNumber(0),
                op: OpNumber(1),
                entry: LogEntry {
                    epoch: EpochNumber(0),
                    view: ViewNumber(0),
                    op: OpNumber(1),
                    operation: LogOperation::Command {
                        client_id: ClientId(1),
                        request_id: RequestId(1),
                        payload: vec![0xAA; 2048],
                    },
                },
                commit_op: OpNumber(0),
            })),
            &alice,
        )
        .expect("sign oversized");
        assert!(matches!(
            oversized.encode(512),
            Err(ref e) if e.is_frame_too_large()
        ));
        assert!(matches!(
            SignedVsrEnvelope::decode_and_verify(&[0xFF; 513], 512, &verifier),
            Err(ref e) if e.is_frame_too_large()
        ));
    }

    proptest! {
        #[test]
        fn wire_roundtrip_and_fuzz_decode_safety(
            seed in any::<[u8; 32]>(),
            group in any::<[u8; 32]>(),
            epoch in any::<u64>(),
            view in any::<u64>(),
            op in any::<u64>(),
            read_seq in any::<u64>(),
            garbage in prop::collection::vec(any::<u8>(), 0..512),
        ) {
            let signer = Ed25519Signer::from_seed(seed);
            let verifier = Ed25519Verifier;
            let gid = GroupId::from_bytes(group);

            let env = SignedVsrEnvelope::sign(
                gid,
                VsrMessage::Heartbeat {
                    epoch: EpochNumber(epoch),
                    view: ViewNumber(view),
                    commit_op: OpNumber(op),
                    read_seq,
                },
                &signer,
            ).expect("sign");
            let bytes = env.encode(DEFAULT_MAX_VSR_FRAME_BYTES).expect("encode");
            let round = SignedVsrEnvelope::decode_and_verify(&bytes, DEFAULT_MAX_VSR_FRAME_BYTES, &verifier).expect("verify");
            prop_assert_eq!(round, env);

            let ann = SignedLeaderAnnouncement::sign(
                LeaderAnnouncement {
                    group_id: gid,
                    epoch: EpochNumber(epoch),
                    view: ViewNumber(view),
                    primary: signer.peer_id(),
                    commit_op: OpNumber(op),
                    config_hash: group,
                },
                &signer,
            ).expect("sign ann");
            let ann_bytes = ann.encode(DEFAULT_MAX_VSR_FRAME_BYTES).expect("encode ann");
            let ann_round = SignedLeaderAnnouncement::decode_and_verify(&ann_bytes, DEFAULT_MAX_VSR_FRAME_BYTES, &verifier).expect("verify ann");
            prop_assert_eq!(ann_round, ann);

            // Only a panic would fail this: any result is acceptable.
            drop(std::hint::black_box(SignedVsrEnvelope::decode_and_verify(&garbage, DEFAULT_MAX_VSR_FRAME_BYTES, &verifier)));
            // Only a panic would fail this: any result is acceptable.
            drop(std::hint::black_box(SignedLeaderAnnouncement::decode_and_verify(&garbage, DEFAULT_MAX_VSR_FRAME_BYTES, &verifier)));
        }
    }

    #[test]
    fn snapshot_chunk_messages_roundtrip_and_verify() {
        let alice = Ed25519Signer::from_seed([5u8; 32]);
        let verifier = Ed25519Verifier;
        let group = GroupId::from_label(b"snap-wire");
        let payload = vec![0x42_u8; 700];
        let desc = SnapshotDescriptor::from_bytes(OpNumber(9), EpochNumber(2), &payload, 512);

        let get_msg = VsrMessage::GetSnapshotChunk(GetSnapshotChunkMsg {
            epoch: EpochNumber(2),
            view: ViewNumber(1),
            snapshot_op: OpNumber(9),
            blake3_hash: desc.blake3_hash,
            chunk_index: 1,
        });
        let get_env = SignedVsrEnvelope::sign(group, get_msg, &alice).expect("sign get");
        let get_bytes = get_env
            .encode(DEFAULT_MAX_VSR_FRAME_BYTES)
            .expect("encode get");
        let decoded_get = SignedVsrEnvelope::decode_and_verify(
            &get_bytes,
            DEFAULT_MAX_VSR_FRAME_BYTES,
            &verifier,
        )
        .expect("decode get");
        assert_eq!(decoded_get, get_env);

        let chunk_slice = payload.get(512..).expect("chunk slice").to_vec();
        let chunk_msg = VsrMessage::SnapshotChunk(Box::new(SnapshotChunkMsg {
            epoch: EpochNumber(2),
            view: ViewNumber(1),
            descriptor: desc,
            chunk_index: 1,
            chunk_blake3: *blake3::hash(&chunk_slice).as_bytes(),
            data: chunk_slice,
        }));
        let chunk_env = SignedVsrEnvelope::sign(group, chunk_msg, &alice).expect("sign chunk");
        let chunk_bytes = chunk_env
            .encode(DEFAULT_MAX_VSR_FRAME_BYTES)
            .expect("encode chunk");
        let decoded_chunk = SignedVsrEnvelope::decode_and_verify(
            &chunk_bytes,
            DEFAULT_MAX_VSR_FRAME_BYTES,
            &verifier,
        )
        .expect("decode chunk");
        assert_eq!(decoded_chunk, chunk_env);
    }
}
