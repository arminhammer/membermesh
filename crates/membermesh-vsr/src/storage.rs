use crate::StorageError;
use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    io::Write as _,
    path::{Path, PathBuf},
};

use serde::{Deserialize, Serialize};

use crate::{EpochNumber, LogEntry, OpNumber, PersistRequest, ReplicaConfig, ViewNumber};

const WAL_MAGIC: [u8; 4] = *b"MVW1";
const SNAP_MAGIC: [u8; 4] = *b"MVS1";
const RECORD_HEADER_LEN: usize = 4 + 4 + 32; // magic + len(u32 LE) + blake3(32)
const MAX_WAL_RECORD_BYTES: usize = 128 * 1024 * 1024;

/// Behavior when encountering an incomplete trailing WAL frame during [`FileWalStorage::open`].
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
#[non_exhaustive]
pub enum WalLoadMode {
    /// Reject any truncated trailing frame or checksum mismatch as [`StorageError`].
    Strict,
    /// Safely truncate an incomplete trailing EOF write while rejecting mid-file corruption or bad checksums.
    #[default]
    RecoverTornTail,
}

/// Compacted durable snapshot of state-machine state and replica metadata at `snapshot_op`.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[expect(
    clippy::exhaustive_structs,
    reason = "storage implementations construct it from what they read back"
)]
pub struct SnapshotRecord {
    /// Configuration epoch at the time of compaction.
    pub epoch: EpochNumber,
    /// Active view number at the time of compaction.
    pub view: ViewNumber,
    /// Latest normal-mode view number.
    pub last_normal_view: ViewNumber,
    /// Highest committed operation reflected in this snapshot (may exceed `snapshot_op` only during transitions).
    pub commit_op: OpNumber,
    /// Active validated voter committee for `epoch`.
    pub config: ReplicaConfig,
    /// Highest applied operation reflected in `snapshot`.
    pub snapshot_op: OpNumber,
    /// Deterministically serialized [`crate::StateMachine`] snapshot payload.
    pub snapshot: Vec<u8>,
}

/// Complete durable replica state reconstructed from snapshot + WAL records on restart.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[expect(
    clippy::exhaustive_structs,
    reason = "storage implementations construct it from what they read back"
)]
pub struct PersistedState {
    /// Active configuration epoch.
    pub epoch: EpochNumber,
    /// Active view number.
    pub view: ViewNumber,
    /// Highest view in which the replica operated normally.
    pub last_normal_view: ViewNumber,
    /// Highest committed operation number persisted.
    pub commit_op: OpNumber,
    /// Active voter committee.
    pub config: ReplicaConfig,
    /// Highest operation compacted into `snapshot`.
    pub snapshot_op: OpNumber,
    /// Deterministically serialized state-machine snapshot at `snapshot_op`.
    pub snapshot: Vec<u8>,
    /// Log entries retained strictly after `snapshot_op`.
    pub entries: Vec<LogEntry>,
}

/// Trait abstracting synchronous durable WAL and snapshot persistence for [`crate::VsrEngine`].
pub trait VsrStorage: Send + Sync {
    /// Loads previously persisted state if any durable records exist, or returns `Ok(None)` if empty.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError`] or [`StorageError`] on I/O or integrity failure.
    fn load(&self) -> Result<Option<PersistedState>, StorageError>;

    /// Durably appends the metadata and log delta described by `req`.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError`] on I/O or serialization failure.
    fn persist(&mut self, req: &PersistRequest) -> Result<(), StorageError>;

    /// Atomically persists a snapshot and compacts WAL entries at or below `snap.snapshot_op`.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError`] on I/O or serialization failure.
    fn save_snapshot(&mut self, snap: &SnapshotRecord) -> Result<(), StorageError>;
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
struct WalRecord {
    epoch: EpochNumber,
    view: ViewNumber,
    last_normal_view: ViewNumber,
    commit_op: OpNumber,
    config: ReplicaConfig,
    replace_uncommitted: bool,
    snapshot_op: Option<OpNumber>,
    snapshot: Option<Vec<u8>>,
    entries: Vec<LogEntry>,
}

impl From<&PersistRequest> for WalRecord {
    fn from(req: &PersistRequest) -> Self {
        Self {
            epoch: req.epoch,
            view: req.view,
            last_normal_view: req.last_normal_view,
            commit_op: req.commit_op,
            config: req.config.clone(),
            replace_uncommitted: req.replace_uncommitted,
            snapshot_op: req.snapshot_op,
            snapshot: req.snapshot.clone(),
            entries: req.entries.clone(),
        }
    }
}

/// In-memory [`VsrStorage`] implementation used by tests and deterministic simulation.
#[derive(Clone, Default, Debug)]
pub struct MemoryStorage {
    state: Option<PersistedState>,
}

impl MemoryStorage {
    /// Creates an empty [`MemoryStorage`].
    #[must_use]
    pub const fn new() -> Self {
        Self { state: None }
    }

    /// Wipes all persisted state in memory (simulating disk loss or wiped-node restart).
    pub fn clear(&mut self) {
        self.state = None;
    }
}

impl VsrStorage for MemoryStorage {
    fn load(&self) -> Result<Option<PersistedState>, StorageError> {
        Ok(self.state.clone())
    }

    fn persist(&mut self, req: &PersistRequest) -> Result<(), StorageError> {
        let rec = WalRecord::from(req);
        if rec.snapshot_op.is_some() || rec.snapshot.is_some() {
            if let Some(next) = prepare_snapshot(self.state.as_ref(), &rec)? {
                self.state = Some(next);
            }
        } else {
            self.state = Some(apply_wal_record(self.state.take(), &rec));
        }
        Ok(())
    }

    fn save_snapshot(&mut self, snap: &SnapshotRecord) -> Result<(), StorageError> {
        self.persist(&snapshot_request(snap))
    }
}

// Compaction is a snapshot-bearing persist that preserves the log suffix.
fn snapshot_request(snap: &SnapshotRecord) -> PersistRequest {
    PersistRequest {
        id: crate::PersistId(0),
        epoch: snap.epoch,
        view: snap.view,
        last_normal_view: snap.last_normal_view,
        commit_op: snap.commit_op,
        config: snap.config.clone(),
        entries: Vec::new(),
        replace_uncommitted: false,
        snapshot_op: Some(snap.snapshot_op),
        snapshot: Some(snap.snapshot.clone()),
    }
}

impl PersistedState {
    pub(crate) fn validate_commits(&self) -> Result<(), StorageError> {
        let mut through = self.snapshot_op;
        let mut previous = self.snapshot_op;
        for entry in &self.entries {
            if entry.op <= previous {
                return Err(StorageError::corrupt(
                    "out-of-order or duplicate log operation",
                ));
            }
            previous = entry.op;
            if entry.op <= self.commit_op {
                if through.0.checked_add(1) != Some(entry.op.0) {
                    return Err(StorageError::corrupt("gap in committed log"));
                }
                through = entry.op;
            }
        }
        if through != self.commit_op {
            return Err(StorageError::corrupt(
                "snapshot and log do not cover the commit index",
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
struct Generation {
    second: bool,
    // The WAL prefix published with the snapshot is never a recoverable torn append.
    prefix_len: u64,
    snapshot_hash: [u8; 32],
    prefix_hash: [u8; 32],
}

impl Generation {
    fn paths(self, dir: &Path) -> (PathBuf, PathBuf) {
        let suffix = if self.second { "b" } else { "a" };
        (
            dir.join(format!("snapshot.{suffix}")),
            dir.join(format!("wal.{suffix}")),
        )
    }
}

const CURRENT_MAGIC: [u8; 4] = *b"MVC1";

/// BLAKE3-checksummed file-backed WAL + atomic snapshot storage implementation of [`VsrStorage`].
#[derive(Debug)]
pub struct FileWalStorage {
    dir: PathBuf,
    wal_path: PathBuf,
    snapshot_path: PathBuf,
    generation: Option<Generation>,
    needs_reopen: bool,
    state: Option<PersistedState>,
}

impl FileWalStorage {
    /// Opens or initializes durable storage in `dir`, validating checksums according to `mode`.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError`] on OS I/O errors or [`StorageError`] if any
    /// snapshot or WAL record fails checksum/magic verification (or has a torn tail in [`WalLoadMode::Strict`]).
    pub fn open(dir: impl AsRef<Path>, mode: WalLoadMode) -> Result<Self, StorageError> {
        let dir = dir.as_ref().to_path_buf();
        fs::create_dir_all(&dir).map_err(StorageError::from)?;

        let current = dir.join("CURRENT");
        let generation: Option<Generation> = if current.try_exists()? {
            Some(read_single_record(&current, CURRENT_MAGIC, None)?)
        } else {
            None
        };
        let (snapshot_path, wal_path) = generation.map_or_else(
            || (dir.join("snapshot.bin"), dir.join("wal.log")),
            |g| g.paths(&dir),
        );
        let snap_opt = if generation.is_some() || snapshot_path.try_exists()? {
            Some(read_single_record::<SnapshotRecord>(
                &snapshot_path,
                SNAP_MAGIC,
                generation.map(|g| g.snapshot_hash),
            )?)
        } else {
            None
        };

        let mut state = snap_opt.map(|snap| PersistedState {
            epoch: snap.epoch,
            view: snap.view,
            last_normal_view: snap.last_normal_view,
            commit_op: snap.commit_op,
            config: snap.config,
            snapshot_op: snap.snapshot_op,
            snapshot: snap.snapshot,
            entries: Vec::new(),
        });

        if generation.is_some() || wal_path.try_exists()? {
            let records = read_wal_file(&wal_path, mode, generation.as_ref())?;
            for rec in records {
                state = Some(apply_wal_record(state, &rec));
            }
        }

        if let Some(st) = &state {
            st.validate_commits()?;
        }
        Ok(Self {
            generation,
            needs_reopen: false,
            dir,
            wal_path,
            snapshot_path,
            state,
        })
    }

    /// Returns the base directory managed by this storage instance.
    #[must_use]
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Returns the path to the active write-ahead log, which can change after compaction.
    #[must_use]
    pub fn wal_path(&self) -> &Path {
        &self.wal_path
    }

    /// Returns the path to the active snapshot, which can change after compaction.
    #[must_use]
    pub fn snapshot_path(&self) -> &Path {
        &self.snapshot_path
    }
}

impl VsrStorage for FileWalStorage {
    fn load(&self) -> Result<Option<PersistedState>, StorageError> {
        Ok(self.state.clone())
    }

    fn persist(&mut self, req: &PersistRequest) -> Result<(), StorageError> {
        let rec = WalRecord::from(req);
        if self.needs_reopen {
            return Err(StorageError::failed(
                "reopen storage after an uncertain write",
            ));
        }
        if rec.snapshot_op.is_some() || rec.snapshot.is_some() {
            return prepare_snapshot(self.state.as_ref(), &rec)?
                .map_or_else(|| Ok(()), |next| self.install(next));
        }

        let frame = encode_framed_record(WAL_MAGIC, &rec)?;
        let mut file = OpenOptions::new()
            .create(self.generation.is_none())
            .append(true)
            .open(&self.wal_path)
            .map_err(StorageError::from)?;
        // A failed append may leave a partial frame. Require recovery before any retry.
        self.needs_reopen = true;
        file.write_all(&frame).map_err(StorageError::from)?;
        file.sync_data().map_err(StorageError::from)?;
        if self.state.is_none() {
            sync_dir(&self.dir)?;
        }

        self.needs_reopen = false;
        let next = apply_wal_record(self.state.take(), &rec);
        self.state = Some(next);
        Ok(())
    }

    fn save_snapshot(&mut self, snap: &SnapshotRecord) -> Result<(), StorageError> {
        self.persist(&snapshot_request(snap))
    }
}

impl FileWalStorage {
    fn install(&mut self, next: PersistedState) -> Result<(), StorageError> {
        let snap = SnapshotRecord {
            epoch: next.epoch,
            view: next.view,
            last_normal_view: next.last_normal_view,
            commit_op: next.commit_op,
            config: next.config.clone(),
            snapshot_op: next.snapshot_op,
            snapshot: next.snapshot.clone(),
        };
        let snapshot = encode_framed_record(SNAP_MAGIC, &snap)?;
        let tail = if next.entries.is_empty() {
            Vec::new()
        } else {
            encode_framed_record(
                WAL_MAGIC,
                &WalRecord {
                    epoch: next.epoch,
                    view: next.view,
                    last_normal_view: next.last_normal_view,
                    commit_op: next.commit_op,
                    config: next.config.clone(),
                    replace_uncommitted: false,
                    snapshot_op: None,
                    snapshot: None,
                    entries: next.entries.clone(),
                },
            )?
        };
        let generation = Generation {
            snapshot_hash: *blake3::hash(&snapshot).as_bytes(),
            prefix_hash: *blake3::hash(&tail).as_bytes(),
            second: self.generation.is_some_and(|g| !g.second),
            prefix_len: u64::try_from(tail.len())
                .map_err(|err| StorageError::with_cause("WAL too long", err))?,
        };
        let (snapshot_path, wal_path) = generation.paths(&self.dir);
        // Only the inactive pair is replaced. Sync both names before publishing CURRENT.
        self.replace_file("snapshot.bin.tmp", &snapshot_path, &snapshot)?;
        self.replace_file("wal.log.tmp", &wal_path, &tail)?;
        sync_dir(&self.dir)?;
        self.replace_file(
            "CURRENT.tmp",
            &self.dir.join("CURRENT"),
            &encode_framed_record(CURRENT_MAGIC, &generation)?,
        )?;
        // Rename is visible now. If the directory sync fails, neither slot is safe to reuse.
        self.needs_reopen = true;
        sync_dir(&self.dir)?;
        self.needs_reopen = false;
        self.generation = Some(generation);
        self.snapshot_path = snapshot_path;
        self.wal_path = wal_path;
        self.state = Some(next);
        Ok(())
    }

    fn replace_file(&self, tmp: &str, path: &Path, bytes: &[u8]) -> Result<(), StorageError> {
        let staging = self.dir.join(tmp);
        write_all_synced(&staging, bytes)?;
        fs::rename(staging, path)?;
        Ok(())
    }
}

fn prepare_snapshot(
    state: Option<&PersistedState>,
    rec: &WalRecord,
) -> Result<Option<PersistedState>, StorageError> {
    if rec.snapshot_op.is_none() || rec.snapshot.is_none() {
        return Err(StorageError::failed(
            "snapshot requires both bytes and operation",
        ));
    }
    if stale_snapshot(state, rec) {
        return Ok(None);
    }
    let next = apply_wal_record(state.cloned(), rec);
    next.validate_commits()?;
    Ok(Some(next))
}

fn stale_snapshot(state: Option<&PersistedState>, rec: &WalRecord) -> bool {
    state.is_some_and(|s| {
        rec.epoch < s.epoch || rec.snapshot_op.is_some_and(|op| op < s.snapshot_op)
    })
}

fn apply_wal_record(prev: Option<PersistedState>, rec: &WalRecord) -> PersistedState {
    if let Some(ref st) = prev
        && stale_snapshot(Some(st), rec)
    {
        return st.clone();
    }

    let (
        prev_epoch,
        prev_view,
        prev_last_normal_view,
        prev_commit_op,
        prev_snapshot_op,
        prev_snapshot,
        mut log_map,
    ) = match prev {
        Some(st) => {
            let mut map = BTreeMap::new();
            for entry in st.entries {
                map.insert(entry.op, entry);
            }
            (
                Some(st.epoch),
                st.view,
                st.last_normal_view,
                st.commit_op,
                st.snapshot_op,
                st.snapshot,
                map,
            )
        }
        None => (
            None,
            ViewNumber(0),
            ViewNumber(0),
            OpNumber(0),
            OpNumber(0),
            Vec::new(),
            BTreeMap::new(),
        ),
    };

    let (snapshot_op, snapshot) = match (rec.snapshot_op, rec.snapshot.as_ref()) {
        (Some(op), Some(bytes)) if op >= prev_snapshot_op => (op, bytes.clone()),
        _ => (prev_snapshot_op, prev_snapshot),
    };

    let commit_op = prev_commit_op.max(rec.commit_op);
    let view = if prev_epoch == Some(rec.epoch) {
        prev_view.max(rec.view)
    } else {
        rec.view
    };
    let last_normal_view = if prev_epoch == Some(rec.epoch) {
        prev_last_normal_view.max(rec.last_normal_view)
    } else {
        rec.last_normal_view
    };

    if rec.replace_uncommitted {
        let cutoff = commit_op.max(snapshot_op);
        log_map.retain(|&op, _| op <= cutoff);
    }

    log_map.retain(|&op, _| op > snapshot_op);
    for entry in &rec.entries {
        if entry.op > snapshot_op {
            log_map.insert(entry.op, entry.clone());
        }
    }

    PersistedState {
        epoch: rec.epoch,
        view,
        last_normal_view,
        commit_op,
        config: rec.config.clone(),
        snapshot_op,
        snapshot,
        entries: log_map.into_values().collect(),
    }
}

fn encode_framed_record<T: Serialize>(magic: [u8; 4], value: &T) -> Result<Vec<u8>, StorageError> {
    let payload = postcard::to_allocvec(value)
        .map_err(|err| StorageError::with_cause("failed to encode record", err))?;
    let payload_len = u32::try_from(payload.len()).map_err(|err| {
        StorageError::failed("WAL record payload exceeds u32".to_owned()).because(err)
    })?;
    if payload.len() > MAX_WAL_RECORD_BYTES {
        return Err(StorageError::failed(format!(
            "WAL record size {} exceeds maximum {MAX_WAL_RECORD_BYTES}",
            payload.len()
        )));
    }
    let checksum = blake3::hash(&payload);
    let mut frame = Vec::with_capacity(RECORD_HEADER_LEN.saturating_add(payload.len()));
    frame.extend_from_slice(&magic);
    frame.extend_from_slice(&payload_len.to_le_bytes());
    frame.extend_from_slice(checksum.as_bytes());
    frame.extend_from_slice(&payload);
    Ok(frame)
}

fn write_all_synced(path: &Path, bytes: &[u8]) -> Result<(), StorageError> {
    let mut file = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(path)
        .map_err(StorageError::from)?;
    file.write_all(bytes).map_err(StorageError::from)?;
    file.sync_all().map_err(StorageError::from)?;
    Ok(())
}

fn sync_dir(dir: &Path) -> Result<(), StorageError> {
    let handle = File::open(dir).map_err(StorageError::from)?;
    handle.sync_all().map_err(StorageError::from)?;
    Ok(())
}

enum DecodeFrameResult<T> {
    Ok(T, usize),
    TruncatedTail,
}

fn decode_framed_record<T: for<'de> Deserialize<'de>>(
    bytes: &[u8],
    offset: usize,
    expected_magic: [u8; 4],
) -> Result<DecodeFrameResult<T>, StorageError> {
    let slice = bytes
        .get(offset..)
        .ok_or_else(|| StorageError::corrupt("offset out of bounds".to_owned()))?;

    let Some(header) = slice.get(..RECORD_HEADER_LEN) else {
        return Ok(DecodeFrameResult::TruncatedTail);
    };
    let magic_bytes: [u8; 4] = header
        .get(..4)
        .and_then(|s| s.try_into().ok())
        .ok_or_else(|| StorageError::corrupt("invalid header magic slice".to_owned()))?;
    if magic_bytes != expected_magic {
        return Err(StorageError::corrupt(format!(
            "unexpected record magic {magic_bytes:?}"
        )));
    }
    let len_bytes: [u8; 4] = header
        .get(4..8)
        .and_then(|s| s.try_into().ok())
        .ok_or_else(|| StorageError::corrupt("invalid header length slice".to_owned()))?;
    let payload_len = usize::try_from(u32::from_le_bytes(len_bytes)).map_err(|err| {
        StorageError::corrupt("record length exceeds usize".to_owned()).because(err)
    })?;
    if payload_len > MAX_WAL_RECORD_BYTES {
        return Err(StorageError::corrupt(format!(
            "record length {payload_len} exceeds limit"
        )));
    }
    let expected_hash: [u8; 32] = header
        .get(8..40)
        .and_then(|s| s.try_into().ok())
        .ok_or_else(|| StorageError::corrupt("invalid header hash slice".to_owned()))?;

    let total_len = RECORD_HEADER_LEN.saturating_add(payload_len);
    let Some(payload) = slice.get(RECORD_HEADER_LEN..total_len) else {
        return Ok(DecodeFrameResult::TruncatedTail);
    };

    let actual_hash = blake3::hash(payload);
    if actual_hash.as_bytes() != &expected_hash {
        return Err(StorageError::corrupt(
            "BLAKE3 checksum mismatch in durable storage record".to_owned(),
        ));
    }
    let decoded: T = postcard::from_bytes(payload)
        .map_err(|err| StorageError::corrupt(format!("postcard decode failed: {err}")))?;
    Ok(DecodeFrameResult::Ok(decoded, total_len))
}

fn read_single_record<T: for<'de> Deserialize<'de>>(
    path: &Path,
    magic: [u8; 4],
    expected: Option<[u8; 32]>,
) -> Result<T, StorageError> {
    let bytes = fs::read(path)?;
    if expected.is_some_and(|hash| hash != *blake3::hash(&bytes).as_bytes()) {
        return Err(StorageError::corrupt("snapshot does not match CURRENT"));
    }
    match decode_framed_record(&bytes, 0, magic)? {
        DecodeFrameResult::TruncatedTail => {
            Err(StorageError::corrupt("storage record truncated".to_owned()))
        }
        DecodeFrameResult::Ok(snap, consumed) => {
            if consumed != bytes.len() {
                return Err(StorageError::corrupt(
                    "trailing garbage in storage record".to_owned(),
                ));
            }
            Ok(snap)
        }
    }
}

fn read_wal_file(
    path: &Path,
    mode: WalLoadMode,
    generation: Option<&Generation>,
) -> Result<Vec<WalRecord>, StorageError> {
    let bytes = fs::read(path)?;
    let prefix = usize::try_from(generation.map_or(0, |g| g.prefix_len))
        .map_err(|err| StorageError::with_cause("invalid prefix length", err))?;
    if let Some(g) = generation {
        let published = bytes
            .get(..prefix)
            .ok_or_else(|| StorageError::corrupt("truncated published WAL"))?;
        if *blake3::hash(published).as_bytes() != g.prefix_hash {
            return Err(StorageError::corrupt("WAL prefix does not match CURRENT"));
        }
    }
    let mut records = Vec::new();
    let mut offset = 0usize;

    while offset < bytes.len() {
        match decode_framed_record(&bytes, offset, WAL_MAGIC)? {
            DecodeFrameResult::Ok(rec, consumed) => {
                if offset == 0 && prefix != 0 && consumed != prefix {
                    return Err(StorageError::corrupt("invalid published WAL length"));
                }
                records.push(rec);
                offset = offset.saturating_add(consumed);
            }
            DecodeFrameResult::TruncatedTail if offset < prefix => {
                return Err(StorageError::corrupt("torn published WAL"));
            }
            DecodeFrameResult::TruncatedTail => match mode {
                WalLoadMode::Strict => {
                    return Err(StorageError::corrupt(format!(
                        "truncated trailing WAL record at byte offset {offset}"
                    )));
                }
                WalLoadMode::RecoverTornTail => {
                    let file = OpenOptions::new()
                        .write(true)
                        .open(path)
                        .map_err(StorageError::from)?;
                    file.set_len(u64::try_from(offset).map_err(|err| {
                        StorageError::failed("offset exceeds u64".to_owned()).because(err)
                    })?)
                    .map_err(StorageError::from)?;
                    file.sync_all().map_err(StorageError::from)?;
                    break;
                }
            },
        }
    }

    Ok(records)
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};

    use membermesh::core::ClaimSigner as _;

    use super::*;
    use crate::{ClientId, Ed25519Signer, LogOperation, PersistId, RequestId};

    static DIR_SEQ: AtomicU64 = AtomicU64::new(1);

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(label: &str) -> Self {
            let seq = DIR_SEQ.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "membermesh-vsr-test-{label}-{}-{seq}",
                std::process::id()
            ));
            // Absent before the first run, so failing to remove it is fine.
            drop(fs::remove_dir_all(&path));
            fs::create_dir_all(&path).expect("create temp dir");
            Self(path)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            // Absent before the first run, so failing to remove it is fine.
            drop(fs::remove_dir_all(&self.0));
        }
    }

    fn test_config() -> ReplicaConfig {
        let s0 = Ed25519Signer::from_seed([1u8; 32]).peer_id();
        let s1 = Ed25519Signer::from_seed([2u8; 32]).peer_id();
        let s2 = Ed25519Signer::from_seed([3u8; 32]).peer_id();
        ReplicaConfig::new(vec![s0, s1, s2]).expect("config")
    }

    fn make_req(id: u64, op: u64, commit_op: u64, cfg: &ReplicaConfig) -> PersistRequest {
        PersistRequest {
            id: PersistId(id),
            epoch: EpochNumber(0),
            view: ViewNumber(0),
            last_normal_view: ViewNumber(0),
            commit_op: OpNumber(commit_op),
            config: cfg.clone(),
            entries: vec![LogEntry {
                epoch: EpochNumber(0),
                view: ViewNumber(0),
                op: OpNumber(op),
                operation: LogOperation::Command {
                    client_id: ClientId(1),
                    request_id: RequestId(op),
                    payload: format!("cmd-{op}").into_bytes(),
                },
            }],
            replace_uncommitted: false,
            snapshot_op: None,
            snapshot: None,
        }
    }

    #[test]
    fn file_wal_roundtrip_snapshot_compaction_and_corruption_checks() {
        let dir = TempDir::new("wal-compaction");
        let cfg = test_config();

        {
            let mut wal = FileWalStorage::open(&dir.0, WalLoadMode::Strict).expect("open");
            assert!(wal.load().expect("load").is_none());
            wal.persist(&make_req(1, 1, 1, &cfg)).expect("p1");
            wal.persist(&make_req(2, 2, 2, &cfg)).expect("p2");
            wal.persist(&make_req(3, 3, 3, &cfg)).expect("p3");

            wal.save_snapshot(&SnapshotRecord {
                epoch: EpochNumber(0),
                view: ViewNumber(0),
                last_normal_view: ViewNumber(0),
                commit_op: OpNumber(2),
                config: cfg,
                snapshot_op: OpNumber(2),
                snapshot: b"snap-at-2".to_vec(),
            })
            .expect("save snapshot");
        }

        // Reload and verify snapshot_op = 2, commit_op = 3, only op 3 remains in entries.
        {
            let wal = FileWalStorage::open(&dir.0, WalLoadMode::Strict).expect("reopen");
            let loaded = wal.load().expect("load").expect("some state");
            assert_eq!(loaded.snapshot_op, OpNumber(2));
            assert_eq!(loaded.commit_op, OpNumber(3));
            assert_eq!(loaded.snapshot, b"snap-at-2");
            assert_eq!(loaded.entries.len(), 1);
            assert_eq!(loaded.entries.first().map(|e| e.op), Some(OpNumber(3)));

            // Append 5 torn trailing bytes to the active WAL.
            let mut file = OpenOptions::new()
                .append(true)
                .open(wal.wal_path())
                .expect("append");
            file.write_all(&[0x4d, 0x56, 0x57, 0x00, 0x01])
                .expect("write torn tail");
            file.sync_all().expect("sync");
        }

        assert!(matches!(
            FileWalStorage::open(&dir.0, WalLoadMode::Strict),
            Err(ref err) if err.is_corrupt()
        ));

        let recovered =
            FileWalStorage::open(&dir.0, WalLoadMode::RecoverTornTail).expect("recover torn tail");
        let loaded = recovered.load().expect("load").expect("state");
        assert_eq!(loaded.entries.len(), 1);
        assert_eq!(loaded.entries.first().map(|e| e.op), Some(OpNumber(3)));

        // Corrupt a payload byte inside the active snapshot and verify detection.
        let mut snap_bytes = fs::read(recovered.snapshot_path()).expect("read snap");
        if let Some(last_byte) = snap_bytes.last_mut() {
            *last_byte ^= 0xff;
        }
        fs::write(recovered.snapshot_path(), snap_bytes).expect("write corrupt snap");

        assert!(matches!(
            FileWalStorage::open(&dir.0, WalLoadMode::RecoverTornTail),
            Err(ref err) if err.is_corrupt()
        ));
    }

    #[test]
    fn persist_with_snapshot_offloads_to_snapshot_file_and_preserves_monotonic_epoch() {
        let dir = TempDir::new("wal-persist-snap");
        let cfg = test_config();
        let big_snap = vec![0x5A_u8; 512 * 1024];

        let mut wal = FileWalStorage::open(&dir.0, WalLoadMode::Strict).expect("open");
        wal.persist(&make_req(1, 1, 1, &cfg)).expect("p1");
        wal.persist(&PersistRequest {
            id: PersistId(2),
            epoch: EpochNumber(1),
            view: ViewNumber(2),
            last_normal_view: ViewNumber(2),
            commit_op: OpNumber(5),
            config: cfg.clone(),
            entries: vec![LogEntry {
                epoch: EpochNumber(1),
                view: ViewNumber(2),
                op: OpNumber(6),
                operation: LogOperation::Command {
                    client_id: ClientId(1),
                    request_id: RequestId(6),
                    payload: b"cmd-6".to_vec(),
                },
            }],
            replace_uncommitted: true,
            snapshot_op: Some(OpNumber(5)),
            snapshot: Some(big_snap.clone()),
        })
        .expect("persist snapshot");

        // The snapshot stays outside the WAL.
        assert!(wal.snapshot_path().exists());
        let wal_size = fs::metadata(wal.wal_path()).expect("wal meta").len();
        assert!(wal_size < 4096, "expected compact wal.log, got {wal_size}");

        // Simulate stale epoch-0 persist (e.g. partial crash before WAL rename): must not regress.
        let mut stale_req = make_req(3, 2, 2, &cfg);
        stale_req.epoch = EpochNumber(0);
        let older_record = WalRecord::from(&stale_req);
        let merged = apply_wal_record(wal.load().expect("load"), &older_record);
        assert_eq!(merged.epoch, EpochNumber(1));
        assert_eq!(merged.view, ViewNumber(2));
        assert_eq!(merged.commit_op, OpNumber(5));
        assert_eq!(merged.snapshot_op, OpNumber(5));
        drop(wal);

        let reopened = FileWalStorage::open(&dir.0, WalLoadMode::Strict).expect("reopen");
        let loaded = reopened.load().expect("load").expect("state");
        assert_eq!(loaded.epoch, EpochNumber(1));
        assert_eq!(loaded.snapshot_op, OpNumber(5));
        assert_eq!(loaded.snapshot, big_snap);
        assert_eq!(loaded.entries.len(), 1);
        assert_eq!(loaded.entries.first().map(|e| e.op), Some(OpNumber(6)));
    }

    fn snapshot_request(epoch: u64, op: u64) -> PersistRequest {
        let mut req = make_req(op, op, op, &test_config());
        req.epoch = EpochNumber(epoch);
        req.entries.clear();
        req.snapshot_op = Some(OpNumber(op));
        req.snapshot = Some(Vec::new());
        req
    }

    #[test]
    fn interrupted_install_preserves_the_previous_generation() {
        for path in ["wal.log.tmp", "CURRENT.tmp", "snapshot.bin.tmp"] {
            let dir = TempDir::new("install");
            let open = || FileWalStorage::open(&dir.0, WalLoadMode::Strict).unwrap();
            let mut wal = open();
            wal.persist(&snapshot_request(1, 2)).unwrap();
            let before = wal.load().unwrap();
            let obstacle = dir.0.join(path);
            fs::create_dir(&obstacle).unwrap();
            let mut request = snapshot_request(2, 2);
            request.commit_op = OpNumber(3);
            request.entries = make_req(3, 3, 3, &test_config()).entries;
            assert!(wal.persist(&request).is_err());
            assert_eq!(open().load().unwrap(), before);
            assert_eq!(wal.load().unwrap(), before);
            fs::remove_dir(obstacle).unwrap();
            wal.persist(&request).unwrap();
            assert_eq!(open().load().unwrap(), wal.load().unwrap());
        }
    }

    #[test]
    fn compaction_and_late_snapshots_match_on_both_backends_and_restart() {
        let dir = TempDir::new("late");
        let open = || FileWalStorage::open(&dir.0, WalLoadMode::Strict).unwrap();
        let mut wal = open();
        let mut memory = MemoryStorage::new();
        let stores: [&mut dyn VsrStorage; 2] = [&mut wal, &mut memory];
        for store in stores {
            store.persist(&snapshot_request(1, 2)).unwrap();
            store.persist(&snapshot_request(0, 1)).unwrap();
        }
        assert_eq!(open().load().unwrap(), memory.load().unwrap());
        let mut snap = SnapshotRecord {
            epoch: EpochNumber(1),
            view: ViewNumber(2),
            last_normal_view: ViewNumber(2),
            commit_op: OpNumber(2),
            config: test_config(),
            snapshot_op: OpNumber(2),
            snapshot: Vec::new(),
        };
        let stores: [&mut dyn VsrStorage; 2] = [&mut wal, &mut memory];
        for store in stores {
            store.save_snapshot(&snap).unwrap();
            assert_eq!(store.load().unwrap().unwrap().view, ViewNumber(2));
        }
        snap.snapshot_op = OpNumber(1);
        snap.snapshot = vec![1];
        wal.save_snapshot(&snap).unwrap();
        memory.save_snapshot(&snap).unwrap();
        assert_eq!(open().load().unwrap(), memory.load().unwrap());
        assert_eq!(wal.load().unwrap().unwrap().snapshot_op, OpNumber(2));
    }

    #[test]
    fn engine_rejects_missing_commits_before_restoring() {
        let mut store = MemoryStorage::new();
        store.persist(&snapshot_request(1, 2)).unwrap();
        let mut state = store.load().unwrap().unwrap();
        for commit in [1, 3, 4] {
            state.commit_op = OpNumber(commit);
            if commit == 4 {
                state.entries = make_req(4, 4, 4, &test_config()).entries;
            }
            assert!(
                crate::VsrEngine::from_persisted(
                    crate::GroupId::from_label(b"gap"),
                    state.config.voters()[0],
                    crate::VsrConfig::lan(),
                    crate::LeaderOnlyStateMachine,
                    state.clone(),
                    membermesh::core::SimInstant(0)
                )
                .is_err()
            );
        }
    }

    #[test]
    fn published_pair_cannot_be_replaced_with_an_older_valid_snapshot() {
        let dir = TempDir::new("mixed");
        let mut wal = FileWalStorage::open(&dir.0, WalLoadMode::Strict).unwrap();
        wal.persist(&snapshot_request(1, 2)).unwrap();
        let old = fs::read(wal.snapshot_path()).unwrap();
        wal.persist(&snapshot_request(2, 3)).unwrap();
        fs::write(wal.snapshot_path(), old).unwrap();
        assert!(
            FileWalStorage::open(&dir.0, WalLoadMode::RecoverTornTail)
                .is_err_and(|e| e.is_corrupt())
        );
    }

    #[test]
    fn published_prefix_and_pointer_are_never_repaired_as_torn_appends() {
        let dir = TempDir::new("prefix");
        let open = || FileWalStorage::open(&dir.0, WalLoadMode::RecoverTornTail);
        let mut wal = open().unwrap();
        wal.persist(&make_req(1, 1, 1, &test_config())).unwrap();
        for op in 1..=4 {
            let mut request = snapshot_request(1, op);
            request.entries = make_req(op + 1, op + 1, op, &test_config()).entries;
            wal.persist(&request).unwrap();
            assert_eq!(open().unwrap().load().unwrap(), wal.load().unwrap());
        }
        let original = fs::read(wal.wal_path()).unwrap();
        fs::write(wal.wal_path(), [0; 4]).unwrap();
        assert!(open().is_err_and(|e| e.is_corrupt()));
        fs::write(wal.wal_path(), original).unwrap();
        fs::write(dir.0.join("CURRENT"), [0; 4]).unwrap();
        assert!(open().is_err_and(|e| e.is_corrupt()));
    }
}
