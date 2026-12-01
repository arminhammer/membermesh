use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    io::Write as _,
    path::{Path, PathBuf},
};

use serde::{Deserialize, Serialize};

use crate::{EpochNumber, LogEntry, OpNumber, PersistRequest, ReplicaConfig, ViewNumber, VsrError};

const WAL_MAGIC: [u8; 4] = *b"MVW1";
const SNAP_MAGIC: [u8; 4] = *b"MVS1";
const RECORD_HEADER_LEN: usize = 4 + 4 + 32; // magic + len(u32 LE) + blake3(32)
const MAX_WAL_RECORD_BYTES: usize = 128 * 1024 * 1024;

/// Behavior when encountering an incomplete trailing WAL frame during [`FileWalStorage::open`].
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum WalLoadMode {
    /// Reject any truncated trailing frame or checksum mismatch as [`VsrError::CorruptStorage`].
    Strict,
    /// Safely truncate an incomplete trailing EOF write while rejecting mid-file corruption or bad checksums.
    #[default]
    RecoverTornTail,
}

/// Compacted durable snapshot of state-machine state and replica metadata at `snapshot_op`.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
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
    /// Returns [`VsrError::Storage`] or [`VsrError::CorruptStorage`] on I/O or integrity failure.
    fn load(&self) -> Result<Option<PersistedState>, VsrError>;

    /// Durably appends the metadata and log delta described by `req`.
    ///
    /// # Errors
    ///
    /// Returns [`VsrError::Storage`] on I/O or serialization failure.
    fn persist(&mut self, req: &PersistRequest) -> Result<(), VsrError>;

    /// Atomically persists a snapshot and compacts WAL entries at or below `snap.snapshot_op`.
    ///
    /// # Errors
    ///
    /// Returns [`VsrError::Storage`] on I/O or serialization failure.
    fn save_snapshot(&mut self, snap: &SnapshotRecord) -> Result<(), VsrError>;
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
    snapshot: Option<SnapshotRecord>,
    state: Option<PersistedState>,
}

impl MemoryStorage {
    /// Creates an empty [`MemoryStorage`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            snapshot: None,
            state: None,
        }
    }

    /// Wipes all persisted state in memory (simulating disk loss or wiped-node restart).
    pub fn clear(&mut self) {
        self.snapshot = None;
        self.state = None;
    }
}

impl VsrStorage for MemoryStorage {
    fn load(&self) -> Result<Option<PersistedState>, VsrError> {
        Ok(self.state.clone())
    }

    fn persist(&mut self, req: &PersistRequest) -> Result<(), VsrError> {
        let rec = WalRecord::from(req);
        let next = apply_wal_record(self.state.take(), &rec);
        self.state = Some(next);
        Ok(())
    }

    fn save_snapshot(&mut self, snap: &SnapshotRecord) -> Result<(), VsrError> {
        self.snapshot = Some(snap.clone());
        let mut entries: Vec<LogEntry> = self
            .state
            .as_ref()
            .map(|s| {
                s.entries
                    .iter()
                    .filter(|e| e.op > snap.snapshot_op)
                    .cloned()
                    .collect()
            })
            .unwrap_or_default();
        entries.sort_by_key(|e| e.op);
        let commit_op = self
            .state
            .as_ref()
            .map_or(snap.commit_op, |s| s.commit_op.max(snap.commit_op));
        let epoch = self
            .state
            .as_ref()
            .map_or(snap.epoch, |s| s.epoch.max(snap.epoch));
        let view = self.state.as_ref().map_or(snap.view, |s| {
            if s.epoch > snap.epoch {
                s.view
            } else {
                s.view.max(snap.view)
            }
        });
        let last_normal_view = self.state.as_ref().map_or(snap.last_normal_view, |s| {
            if s.epoch > snap.epoch {
                s.last_normal_view
            } else {
                s.last_normal_view.max(snap.last_normal_view)
            }
        });
        let config = self
            .state
            .as_ref()
            .filter(|s| s.epoch > snap.epoch)
            .map_or_else(|| snap.config.clone(), |s| s.config.clone());

        self.state = Some(PersistedState {
            epoch,
            view,
            last_normal_view,
            commit_op,
            config,
            snapshot_op: snap.snapshot_op,
            snapshot: snap.snapshot.clone(),
            entries,
        });
        Ok(())
    }
}

/// BLAKE3-checksummed file-backed WAL + atomic snapshot storage implementation of [`VsrStorage`].
#[derive(Debug)]
pub struct FileWalStorage {
    dir: PathBuf,
    wal_path: PathBuf,
    snapshot_path: PathBuf,
    state: Option<PersistedState>,
}

impl FileWalStorage {
    /// Opens or initializes durable storage in `dir`, validating checksums according to `mode`.
    ///
    /// # Errors
    ///
    /// Returns [`VsrError::Storage`] on OS I/O errors or [`VsrError::CorruptStorage`] if any
    /// snapshot or WAL record fails checksum/magic verification (or has a torn tail in [`WalLoadMode::Strict`]).
    pub fn open(dir: impl AsRef<Path>, mode: WalLoadMode) -> Result<Self, VsrError> {
        let dir = dir.as_ref().to_path_buf();
        fs::create_dir_all(&dir).map_err(|err| VsrError::Storage(err.to_string()))?;

        let snapshot_path = dir.join("snapshot.bin");
        let wal_path = dir.join("wal.log");

        let snap_opt = if snapshot_path.exists() {
            Some(read_snapshot_file(&snapshot_path)?)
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

        if wal_path.exists() {
            let records = read_wal_file(&wal_path, mode)?;
            for rec in records {
                state = Some(apply_wal_record(state, &rec));
            }
        }

        Ok(Self {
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

    /// Returns the path to the append-only write-ahead log (`wal.log`).
    #[must_use]
    pub fn wal_path(&self) -> &Path {
        &self.wal_path
    }

    /// Returns the path to the latest atomic snapshot (`snapshot.bin`).
    #[must_use]
    pub fn snapshot_path(&self) -> &Path {
        &self.snapshot_path
    }
}

impl VsrStorage for FileWalStorage {
    fn load(&self) -> Result<Option<PersistedState>, VsrError> {
        Ok(self.state.clone())
    }

    fn persist(&mut self, req: &PersistRequest) -> Result<(), VsrError> {
        let rec = WalRecord::from(req);
        if let (Some(snap_op), Some(snap_bytes)) = (req.snapshot_op, req.snapshot.as_ref()) {
            let snap = SnapshotRecord {
                epoch: req.epoch,
                view: req.view,
                last_normal_view: req.last_normal_view,
                commit_op: req.commit_op,
                config: req.config.clone(),
                snapshot_op: snap_op,
                snapshot: snap_bytes.clone(),
            };
            let snap_frame = encode_framed_record(SNAP_MAGIC, &snap)?;
            let snap_tmp = self.dir.join("snapshot.bin.tmp");
            write_all_synced(&snap_tmp, &snap_frame)?;
            fs::rename(&snap_tmp, &self.snapshot_path)
                .map_err(|err| VsrError::Storage(err.to_string()))?;
            sync_dir(&self.dir)?;

            let next = apply_wal_record(self.state.take(), &rec);
            let wal_tmp = self.dir.join("wal.log.tmp");
            if next.entries.is_empty() && next.commit_op == snap_op {
                write_all_synced(&wal_tmp, &[])?;
            } else {
                let tail_rec = WalRecord {
                    epoch: next.epoch,
                    view: next.view,
                    last_normal_view: next.last_normal_view,
                    commit_op: next.commit_op,
                    config: next.config.clone(),
                    replace_uncommitted: req.replace_uncommitted,
                    snapshot_op: None,
                    snapshot: None,
                    entries: next.entries.clone(),
                };
                let wal_frame = encode_framed_record(WAL_MAGIC, &tail_rec)?;
                write_all_synced(&wal_tmp, &wal_frame)?;
            }
            fs::rename(&wal_tmp, &self.wal_path)
                .map_err(|err| VsrError::Storage(err.to_string()))?;
            sync_dir(&self.dir)?;

            self.state = Some(next);
            return Ok(());
        }

        let frame = encode_framed_record(WAL_MAGIC, &rec)?;
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.wal_path)
            .map_err(|err| VsrError::Storage(err.to_string()))?;
        file.write_all(&frame)
            .map_err(|err| VsrError::Storage(err.to_string()))?;
        file.sync_data()
            .map_err(|err| VsrError::Storage(err.to_string()))?;

        let next = apply_wal_record(self.state.take(), &rec);
        self.state = Some(next);
        Ok(())
    }

    fn save_snapshot(&mut self, snap: &SnapshotRecord) -> Result<(), VsrError> {
        let snap_frame = encode_framed_record(SNAP_MAGIC, snap)?;
        let snap_tmp = self.dir.join("snapshot.bin.tmp");
        write_all_synced(&snap_tmp, &snap_frame)?;
        fs::rename(&snap_tmp, &self.snapshot_path)
            .map_err(|err| VsrError::Storage(err.to_string()))?;
        sync_dir(&self.dir)?;

        let tail_entries: Vec<LogEntry> = self
            .state
            .as_ref()
            .map(|s| {
                s.entries
                    .iter()
                    .filter(|e| e.op > snap.snapshot_op)
                    .cloned()
                    .collect()
            })
            .unwrap_or_default();

        let wal_tmp = self.dir.join("wal.log.tmp");
        let cur_ahead = self.state.as_ref().is_some_and(|s| {
            s.commit_op > snap.commit_op
                || s.epoch > snap.epoch
                || s.view > snap.view
                || s.last_normal_view > snap.last_normal_view
                || s.config != snap.config
        });
        if tail_entries.is_empty() && !cur_ahead {
            write_all_synced(&wal_tmp, &[])?;
        } else {
            let cur_state = self.state.as_ref();
            let rec = WalRecord {
                epoch: cur_state.map_or(snap.epoch, |s| s.epoch),
                view: cur_state.map_or(snap.view, |s| s.view),
                last_normal_view: cur_state.map_or(snap.last_normal_view, |s| s.last_normal_view),
                commit_op: cur_state.map_or(snap.commit_op, |s| s.commit_op),
                config: cur_state.map_or_else(|| snap.config.clone(), |s| s.config.clone()),
                replace_uncommitted: false,
                snapshot_op: None,
                snapshot: None,
                entries: tail_entries.clone(),
            };
            let wal_frame = encode_framed_record(WAL_MAGIC, &rec)?;
            write_all_synced(&wal_tmp, &wal_frame)?;
        }
        fs::rename(&wal_tmp, &self.wal_path).map_err(|err| VsrError::Storage(err.to_string()))?;
        sync_dir(&self.dir)?;

        let mut entries = tail_entries;
        entries.sort_by_key(|e| e.op);
        self.state = Some(PersistedState {
            epoch: self
                .state
                .as_ref()
                .map_or(snap.epoch, |s| s.epoch.max(snap.epoch)),
            view: self.state.as_ref().map_or(snap.view, |s| s.view),
            last_normal_view: self
                .state
                .as_ref()
                .map_or(snap.last_normal_view, |s| s.last_normal_view),
            commit_op: self
                .state
                .as_ref()
                .map_or(snap.commit_op, |s| s.commit_op.max(snap.commit_op)),
            config: self
                .state
                .as_ref()
                .map_or_else(|| snap.config.clone(), |s| s.config.clone()),
            snapshot_op: snap.snapshot_op,
            snapshot: snap.snapshot.clone(),
            entries,
        });

        Ok(())
    }
}

fn apply_wal_record(prev: Option<PersistedState>, rec: &WalRecord) -> PersistedState {
    if let Some(ref st) = prev
        && rec.epoch < st.epoch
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

fn encode_framed_record<T: Serialize>(magic: [u8; 4], value: &T) -> Result<Vec<u8>, VsrError> {
    let payload = postcard::to_allocvec(value).map_err(|err| VsrError::Encode(err.to_string()))?;
    let payload_len = u32::try_from(payload.len())
        .map_err(|_| VsrError::Storage("WAL record payload exceeds u32".to_owned()))?;
    if payload.len() > MAX_WAL_RECORD_BYTES {
        return Err(VsrError::Storage(format!(
            "WAL record size {} exceeds maximum {MAX_WAL_RECORD_BYTES}",
            payload.len()
        )));
    }
    let checksum = blake3::hash(&payload);
    let mut frame = Vec::with_capacity(RECORD_HEADER_LEN + payload.len());
    frame.extend_from_slice(&magic);
    frame.extend_from_slice(&payload_len.to_le_bytes());
    frame.extend_from_slice(checksum.as_bytes());
    frame.extend_from_slice(&payload);
    Ok(frame)
}

fn write_all_synced(path: &Path, bytes: &[u8]) -> Result<(), VsrError> {
    let mut file = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(path)
        .map_err(|err| VsrError::Storage(err.to_string()))?;
    file.write_all(bytes)
        .map_err(|err| VsrError::Storage(err.to_string()))?;
    file.sync_all()
        .map_err(|err| VsrError::Storage(err.to_string()))?;
    Ok(())
}

fn sync_dir(dir: &Path) -> Result<(), VsrError> {
    let handle = File::open(dir).map_err(|err| VsrError::Storage(err.to_string()))?;
    handle
        .sync_all()
        .map_err(|err| VsrError::Storage(err.to_string()))?;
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
) -> Result<DecodeFrameResult<T>, VsrError> {
    let slice = bytes
        .get(offset..)
        .ok_or_else(|| VsrError::CorruptStorage("offset out of bounds".to_owned()))?;

    let Some(header) = slice.get(..RECORD_HEADER_LEN) else {
        return Ok(DecodeFrameResult::TruncatedTail);
    };
    let magic_bytes: [u8; 4] = header
        .get(..4)
        .and_then(|s| s.try_into().ok())
        .ok_or_else(|| VsrError::CorruptStorage("invalid header magic slice".to_owned()))?;
    if magic_bytes != expected_magic {
        return Err(VsrError::CorruptStorage(format!(
            "unexpected record magic {magic_bytes:?}"
        )));
    }
    let len_bytes: [u8; 4] = header
        .get(4..8)
        .and_then(|s| s.try_into().ok())
        .ok_or_else(|| VsrError::CorruptStorage("invalid header length slice".to_owned()))?;
    let payload_len = usize::try_from(u32::from_le_bytes(len_bytes))
        .map_err(|_| VsrError::CorruptStorage("record length exceeds usize".to_owned()))?;
    if payload_len > MAX_WAL_RECORD_BYTES {
        return Err(VsrError::CorruptStorage(format!(
            "record length {payload_len} exceeds limit"
        )));
    }
    let expected_hash: [u8; 32] = header
        .get(8..40)
        .and_then(|s| s.try_into().ok())
        .ok_or_else(|| VsrError::CorruptStorage("invalid header hash slice".to_owned()))?;

    let total_len = RECORD_HEADER_LEN + payload_len;
    let Some(payload) = slice.get(RECORD_HEADER_LEN..total_len) else {
        return Ok(DecodeFrameResult::TruncatedTail);
    };

    let actual_hash = blake3::hash(payload);
    if actual_hash.as_bytes() != &expected_hash {
        return Err(VsrError::CorruptStorage(
            "BLAKE3 checksum mismatch in durable storage record".to_owned(),
        ));
    }
    let decoded: T = postcard::from_bytes(payload)
        .map_err(|err| VsrError::CorruptStorage(format!("postcard decode failed: {err}")))?;
    Ok(DecodeFrameResult::Ok(decoded, total_len))
}

fn read_snapshot_file(path: &Path) -> Result<SnapshotRecord, VsrError> {
    let bytes = fs::read(path).map_err(|err| VsrError::Storage(err.to_string()))?;
    match decode_framed_record(&bytes, 0, SNAP_MAGIC)? {
        DecodeFrameResult::TruncatedTail => Err(VsrError::CorruptStorage(
            "snapshot file truncated".to_owned(),
        )),
        DecodeFrameResult::Ok(snap, consumed) => {
            if consumed != bytes.len() {
                return Err(VsrError::CorruptStorage(
                    "trailing garbage in snapshot file".to_owned(),
                ));
            }
            Ok(snap)
        }
    }
}

fn read_wal_file(path: &Path, mode: WalLoadMode) -> Result<Vec<WalRecord>, VsrError> {
    let bytes = fs::read(path).map_err(|err| VsrError::Storage(err.to_string()))?;
    let mut records = Vec::new();
    let mut offset = 0usize;

    while offset < bytes.len() {
        match decode_framed_record(&bytes, offset, WAL_MAGIC)? {
            DecodeFrameResult::Ok(rec, consumed) => {
                records.push(rec);
                offset = offset.saturating_add(consumed);
            }
            DecodeFrameResult::TruncatedTail => match mode {
                WalLoadMode::Strict => {
                    return Err(VsrError::CorruptStorage(format!(
                        "truncated trailing WAL record at byte offset {offset}"
                    )));
                }
                WalLoadMode::RecoverTornTail => {
                    let file = OpenOptions::new()
                        .write(true)
                        .open(path)
                        .map_err(|err| VsrError::Storage(err.to_string()))?;
                    file.set_len(
                        u64::try_from(offset)
                            .map_err(|_| VsrError::Storage("offset exceeds u64".to_owned()))?,
                    )
                    .map_err(|err| VsrError::Storage(err.to_string()))?;
                    file.sync_all()
                        .map_err(|err| VsrError::Storage(err.to_string()))?;
                    break;
                }
            },
        }
    }

    Ok(records)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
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
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path).expect("create temp dir");
            Self(path)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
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

            // Append 5 torn trailing bytes to wal.log.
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
            Err(VsrError::CorruptStorage(_))
        ));

        let recovered =
            FileWalStorage::open(&dir.0, WalLoadMode::RecoverTornTail).expect("recover torn tail");
        let loaded = recovered.load().expect("load").expect("state");
        assert_eq!(loaded.entries.len(), 1);
        assert_eq!(loaded.entries.first().map(|e| e.op), Some(OpNumber(3)));

        // Corrupt a payload byte inside snapshot.bin and verify detection.
        let mut snap_bytes = fs::read(recovered.snapshot_path()).expect("read snap");
        if let Some(last_byte) = snap_bytes.last_mut() {
            *last_byte ^= 0xff;
        }
        fs::write(recovered.snapshot_path(), snap_bytes).expect("write corrupt snap");

        assert!(matches!(
            FileWalStorage::open(&dir.0, WalLoadMode::RecoverTornTail),
            Err(VsrError::CorruptStorage(_))
        ));
    }

    #[test]
    fn persist_with_snapshot_offloads_to_snapshot_bin_and_preserves_monotonic_epoch() {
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

        // Snapshot was routed to snapshot.bin, keeping wal.log compact.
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
}
