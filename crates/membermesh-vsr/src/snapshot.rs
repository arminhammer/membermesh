use std::{collections::BTreeMap, sync::Arc};

use membermesh::core::SimInstant;

use crate::{SnapshotDescriptor, VsrError};

const MAX_CACHED_SNAPSHOTS: usize = 3;
const MIN_SNAPSHOT_CHUNK_BYTES: u32 = 256;

/// Bounded content-addressed snapshot cache allowing lagging peers or QUIC streams
/// to fetch chunks from recently superseded or active snapshots without blocking on state-machine serialization.
#[derive(Clone, Debug, Default)]
pub(crate) struct SnapshotCache {
    entries: BTreeMap<[u8; 32], (SnapshotDescriptor, Arc<[u8]>)>,
}

impl SnapshotCache {
    pub(crate) fn insert(&mut self, descriptor: SnapshotDescriptor, bytes: Arc<[u8]>) {
        let key = descriptor.blake3_hash;
        self.entries.insert(key, (descriptor, bytes));
        while self.entries.len() > MAX_CACHED_SNAPSHOTS {
            let evict_key = self
                .entries
                .iter()
                .filter(|(k, _)| **k != key)
                .min_by_key(|(_, (d, _))| (d.epoch, d.snapshot_op))
                .map(|(k, _)| *k);
            let Some(victim) = evict_key else {
                break;
            };
            self.entries.remove(&victim);
        }
    }

    pub(crate) fn get(&self, blake3_hash: &[u8; 32]) -> Option<(&SnapshotDescriptor, &Arc<[u8]>)> {
        self.entries.get(blake3_hash).map(|(d, b)| (d, b))
    }

    pub(crate) fn slice_chunk(
        &self,
        blake3_hash: &[u8; 32],
        chunk_index: u32,
    ) -> Option<(SnapshotDescriptor, [u8; 32], Vec<u8>)> {
        let (desc, bytes) = self.entries.get(blake3_hash)?;
        let expected_len = desc.expected_chunk_len(chunk_index)?;
        let start =
            usize::try_from(u64::from(chunk_index).checked_mul(u64::from(desc.chunk_size))?)
                .ok()?;
        let end = start.checked_add(expected_len)?;
        let slice = bytes.get(start..end)?;
        let chunk_blake3 = *blake3::hash(slice).as_bytes();
        Some((desc.clone(), chunk_blake3, slice.to_vec()))
    }
}

/// Chunked reassembly state machine verifying per-chunk and full-snapshot BLAKE3 digests.
#[derive(Clone, Debug)]
pub(crate) struct SnapshotAssembler {
    descriptor: SnapshotDescriptor,
    total_chunks: u32,
    chunks: Vec<Option<Vec<u8>>>,
    received_count: u32,
    received_bytes: u64,
    in_flight: BTreeMap<u32, SimInstant>,
}

impl SnapshotAssembler {
    pub(crate) fn new(
        descriptor: SnapshotDescriptor,
        max_snapshot_bytes: u64,
        max_chunk_bytes: usize,
    ) -> Result<Self, VsrError> {
        if descriptor.total_bytes == 0 {
            return Err(VsrError::CorruptSnapshot(
                "cannot assemble empty 0-byte snapshot descriptor".to_owned(),
            ));
        }
        if descriptor.total_bytes > max_snapshot_bytes {
            return Err(VsrError::CorruptSnapshot(format!(
                "snapshot size {} exceeds configured limit {}",
                descriptor.total_bytes, max_snapshot_bytes
            )));
        }
        if descriptor.chunk_size < MIN_SNAPSHOT_CHUNK_BYTES {
            return Err(VsrError::CorruptSnapshot(format!(
                "snapshot chunk_size {} is below minimum {MIN_SNAPSHOT_CHUNK_BYTES}",
                descriptor.chunk_size
            )));
        }
        let chunk_size_usize = usize::try_from(descriptor.chunk_size).map_err(|_| {
            VsrError::CorruptSnapshot("snapshot chunk_size exceeds usize".to_owned())
        })?;
        if chunk_size_usize > max_chunk_bytes {
            return Err(VsrError::CorruptSnapshot(format!(
                "snapshot chunk_size {chunk_size_usize} exceeds max chunk limit {max_chunk_bytes}"
            )));
        }
        let total_chunks = descriptor
            .chunk_count()
            .filter(|&c| c > 0)
            .ok_or_else(|| VsrError::CorruptSnapshot("invalid snapshot chunk count".to_owned()))?;
        let chunks_len = usize::try_from(total_chunks).map_err(|_| {
            VsrError::CorruptSnapshot("snapshot chunk count exceeds usize".to_owned())
        })?;
        Ok(Self {
            descriptor,
            total_chunks,
            chunks: vec![None; chunks_len],
            received_count: 0,
            received_bytes: 0,
            in_flight: BTreeMap::new(),
        })
    }

    pub(crate) const fn descriptor(&self) -> &SnapshotDescriptor {
        &self.descriptor
    }

    pub(crate) const fn is_complete(&self) -> bool {
        self.received_count == self.total_chunks
    }

    pub(crate) fn first_missing_chunk(&self) -> u32 {
        for (idx, slot) in self.chunks.iter().enumerate() {
            if slot.is_none() {
                return u32::try_from(idx).unwrap_or(self.total_chunks);
            }
        }
        self.total_chunks
    }

    pub(crate) fn insert_chunk(
        &mut self,
        chunk_index: u32,
        chunk_blake3: [u8; 32],
        data: Vec<u8>,
    ) -> Result<bool, VsrError> {
        if chunk_index >= self.total_chunks {
            return Err(VsrError::CorruptSnapshot(format!(
                "chunk index {chunk_index} out of bounds (total {})",
                self.total_chunks
            )));
        }
        let expected_len = self
            .descriptor
            .expected_chunk_len(chunk_index)
            .ok_or_else(|| {
                VsrError::CorruptSnapshot(format!("invalid chunk index {chunk_index}"))
            })?;
        if data.len() != expected_len {
            return Err(VsrError::CorruptSnapshot(format!(
                "chunk {chunk_index} length {} does not match expected {expected_len}",
                data.len()
            )));
        }
        let actual_hash = *blake3::hash(&data).as_bytes();
        if actual_hash != chunk_blake3 {
            return Err(VsrError::CorruptSnapshot(format!(
                "chunk {chunk_index} BLAKE3 mismatch"
            )));
        }
        self.in_flight.remove(&chunk_index);

        let slot_idx = usize::try_from(chunk_index)
            .map_err(|_| VsrError::CorruptSnapshot("chunk index exceeds usize".to_owned()))?;
        let slot = self.chunks.get_mut(slot_idx).ok_or_else(|| {
            VsrError::CorruptSnapshot(format!("chunk slot {chunk_index} missing"))
        })?;
        if slot.is_some() {
            return Ok(false);
        }

        self.received_bytes = self
            .received_bytes
            .saturating_add(u64::try_from(data.len()).unwrap_or(0));
        self.received_count = self.received_count.saturating_add(1);
        *slot = Some(data);
        Ok(true)
    }

    pub(crate) fn next_chunks_to_request(
        &mut self,
        now: SimInstant,
        window: usize,
        retransmit_ms: u64,
    ) -> Vec<u32> {
        self.in_flight
            .retain(|_, sent_at| now.0.saturating_sub(sent_at.0) < retransmit_ms);
        let mut selected = Vec::new();
        for (idx, slot) in self.chunks.iter().enumerate() {
            if self.in_flight.len() >= window {
                break;
            }
            if slot.is_some() {
                continue;
            }
            let Ok(chunk_idx) = u32::try_from(idx) else {
                break;
            };
            if self.in_flight.contains_key(&chunk_idx) {
                continue;
            }
            self.in_flight.insert(chunk_idx, now);
            selected.push(chunk_idx);
        }
        selected
    }

    pub(crate) fn finish(self) -> Result<Vec<u8>, VsrError> {
        if !self.is_complete() {
            return Err(VsrError::CorruptSnapshot(format!(
                "incomplete snapshot: received {}/{} chunks",
                self.received_count, self.total_chunks
            )));
        }
        let capacity = usize::try_from(self.descriptor.total_bytes).map_err(|_| {
            VsrError::CorruptSnapshot("snapshot total_bytes exceeds usize".to_owned())
        })?;
        let mut out = Vec::with_capacity(capacity);
        for (idx, maybe_chunk) in self.chunks.into_iter().enumerate() {
            let chunk = maybe_chunk.ok_or_else(|| {
                VsrError::CorruptSnapshot(format!("missing chunk {idx} during finish"))
            })?;
            out.extend_from_slice(&chunk);
        }
        if !self.descriptor.verify_bytes(&out) {
            return Err(VsrError::CorruptSnapshot(
                "full snapshot BLAKE3 or byte-length mismatch after reassembly".to_owned(),
            ));
        }
        Ok(out)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::{EpochNumber, OpNumber};

    #[test]
    fn assembler_reassembles_out_of_order_and_handles_duplicates() {
        let payload: Vec<u8> = (0..1300_usize)
            .map(|i| u8::try_from((i * 17) % 251).unwrap())
            .collect();
        let desc = SnapshotDescriptor::from_bytes(OpNumber(10), EpochNumber(1), &payload, 512);
        assert_eq!(desc.chunk_count(), Some(3));
        assert_eq!(desc.expected_chunk_len(0), Some(512));
        assert_eq!(desc.expected_chunk_len(1), Some(512));
        assert_eq!(desc.expected_chunk_len(2), Some(276));
        assert_eq!(desc.expected_chunk_len(3), None);

        let mut cache = SnapshotCache::default();
        cache.insert(desc.clone(), Arc::from(payload.clone()));

        let mut asm = SnapshotAssembler::new(desc, 1024 * 1024, 64 * 1024).expect("assembler");
        assert_eq!(asm.first_missing_chunk(), 0);

        let (_, h2, c2) = cache.slice_chunk(&asm.descriptor().blake3_hash, 2).unwrap();
        let (_, h0, c0) = cache.slice_chunk(&asm.descriptor().blake3_hash, 0).unwrap();
        let (_, h1, c1) = cache.slice_chunk(&asm.descriptor().blake3_hash, 1).unwrap();

        assert!(asm.insert_chunk(2, h2, c2).expect("insert 2"));
        assert!(!asm.is_complete());
        assert_eq!(asm.first_missing_chunk(), 0);

        assert!(asm.insert_chunk(0, h0, c0.clone()).expect("insert 0"));
        assert_eq!(asm.first_missing_chunk(), 1);
        // Duplicate insert returns false and does not double-count.
        assert!(!asm.insert_chunk(0, h0, c0).expect("dup 0"));
        assert!(!asm.is_complete());

        assert!(asm.insert_chunk(1, h1, c1).expect("insert 1"));
        assert!(asm.is_complete());
        assert_eq!(asm.first_missing_chunk(), 3);

        let reassembled = asm.finish().expect("finish");
        assert_eq!(reassembled, payload);
    }

    #[test]
    fn assembler_rejects_corrupt_chunk_full_hash_and_oversized_limits() {
        let payload = vec![0xAB_u8; 600];
        let desc = SnapshotDescriptor::from_bytes(OpNumber(4), EpochNumber(0), &payload, 256);

        assert!(matches!(
            SnapshotAssembler::new(desc.clone(), 500, 1024),
            Err(VsrError::CorruptSnapshot(_))
        ));

        let mut asm = SnapshotAssembler::new(desc.clone(), 4096, 1024).expect("asm");
        let bad_chunk = vec![0xCD_u8; 256];
        let claimed_hash = *blake3::hash(payload.get(..256).unwrap()).as_bytes();
        assert!(matches!(
            asm.insert_chunk(0, claimed_hash, bad_chunk),
            Err(VsrError::CorruptSnapshot(_))
        ));

        // Insert valid chunk bytes with matching per-chunk hashes, against a descriptor with corrupted full hash.
        let mut wrong_desc = desc;
        wrong_desc.blake3_hash[0] ^= 0xFF;
        let mut bad_full_asm = SnapshotAssembler::new(wrong_desc, 4096, 1024).expect("bad_full");
        for idx in 0..3_u32 {
            let start = usize::try_from(idx * 256).unwrap();
            let end = (start + 256).min(payload.len());
            let slice = payload.get(start..end).unwrap().to_vec();
            let h = *blake3::hash(&slice).as_bytes();
            bad_full_asm.insert_chunk(idx, h, slice).expect("chunk");
        }
        assert!(matches!(
            bad_full_asm.finish(),
            Err(VsrError::CorruptSnapshot(_))
        ));
    }

    #[test]
    fn assembler_window_retransmits_and_cache_evicts_oldest() {
        let payload = vec![7u8; 1024];
        let desc = SnapshotDescriptor::from_bytes(OpNumber(5), EpochNumber(0), &payload, 256);
        let mut asm = SnapshotAssembler::new(desc, 4096, 1024).expect("asm");

        assert_eq!(
            asm.next_chunks_to_request(SimInstant(10), 2, 100),
            vec![0, 1]
        );
        // Window full before retransmit timeout.
        assert_eq!(
            asm.next_chunks_to_request(SimInstant(50), 2, 100),
            [] as [u32; 0]
        );
        // After retransmit window expires, 0 and 1 are eligible again.
        assert_eq!(
            asm.next_chunks_to_request(SimInstant(120), 2, 100),
            vec![0, 1]
        );

        let mut cache = SnapshotCache::default();
        for op in 1..=4_u64 {
            let bytes = vec![u8::try_from(op).unwrap(); 32];
            let d = SnapshotDescriptor::from_bytes(OpNumber(op), EpochNumber(0), &bytes, 256);
            cache.insert(d, Arc::from(bytes));
        }
        // Only the newest 3 remain (op 2, 3, 4).
        let d1 = SnapshotDescriptor::from_bytes(OpNumber(1), EpochNumber(0), &[1u8; 32], 256);
        let d4 = SnapshotDescriptor::from_bytes(OpNumber(4), EpochNumber(0), &[4u8; 32], 256);
        assert!(cache.get(&d1.blake3_hash).is_none());
        assert!(cache.get(&d4.blake3_hash).is_some());
    }
}
