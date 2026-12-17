use crate::{ProposeError, ReadError, StateMachineError, WireError};
use std::{
    io::{Cursor, Read, Write},
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

use redb::{
    Database, ReadableDatabase as _, ReadableTable as _, ReadableTableMetadata as _,
    TableDefinition, backends::InMemoryBackend,
};
use serde::{Deserialize, Serialize};

use crate::{
    ClientId, EpochNumber, FencingToken, OpNumber, RequestId, StateMachine, ViewNumber, VsrRuntime,
};

const KV_CURRENT: TableDefinition<'static, &'static [u8], &'static [u8]> =
    TableDefinition::new("kv_current");
const KV_HISTORY: TableDefinition<'static, (&'static [u8], u64), &'static [u8]> =
    TableDefinition::new("kv_history");
const KV_META: TableDefinition<'static, &'static str, &'static [u8]> =
    TableDefinition::new("kv_meta");

const META_REVISION_KEY: &str = "revision";
const META_COMPACTED_KEY: &str = "compacted_revision";
const META_TOKEN_KEY: &str = "last_token";

const SNAPSHOT_MAGIC: [u8; 4] = *b"MKV1";
const MAX_SNAPSHOT_RECORD_BYTES: usize = 64 * 1024 * 1024;

/// Versioned key-value entry stored by [`RedbKvStateMachine`].
#[derive(Clone, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
#[expect(
    clippy::exhaustive_structs,
    reason = "a signed or wire record: a new field is a protocol break, so callers may name every field"
)]
pub struct KvEntry {
    /// Entry key bytes.
    pub key: Vec<u8>,
    /// Entry value bytes.
    pub value: Vec<u8>,
    /// Global MVCC revision at which this key generation was created.
    pub create_revision: u64,
    /// Global MVCC revision of the latest modification.
    pub mod_revision: u64,
    /// Generation counter incremented on each update and reset on delete + recreate.
    pub version: u64,
    /// Strictly monotonic VSR [`FencingToken`] under which this mutation committed.
    pub fencing_token: FencingToken,
}

/// Precondition checked atomically inside [`KvCommand::CompareAndSwap`].
#[derive(Clone, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
#[non_exhaustive]
pub enum CasCondition {
    /// Succeeds only if the key does not currently exist.
    MustNotExist,
    /// Succeeds only if the key currently exists with `mod_revision == rev`.
    ModRevision(u64),
    /// Succeeds only if the key currently exists with `version == ver`.
    Version(u64),
    /// Succeeds only if the key currently exists with `value == expected`.
    ValueEquals(Vec<u8>),
}

/// Single key mutation included in [`KvCommand::Batch`].
#[derive(Clone, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
#[non_exhaustive]
pub enum KvMutation {
    /// Inserts or updates `key` with `value`.
    Put {
        /// Key bytes.
        key: Vec<u8>,
        /// Value bytes.
        value: Vec<u8>,
    },
    /// Deletes `key` if present.
    Delete {
        /// Key bytes.
        key: Vec<u8>,
    },
}

/// Deterministic MVCC key-value command replicated over VSR by [`RedbKvStateMachine`].
#[derive(Clone, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
#[non_exhaustive]
pub enum KvCommand {
    /// Inserts or updates `key` with `value`, bumping global MVCC revision.
    Put {
        /// Key bytes.
        key: Vec<u8>,
        /// Value bytes.
        value: Vec<u8>,
    },
    /// Deletes `key` if present, preserving MVCC tombstone history.
    Delete {
        /// Key bytes.
        key: Vec<u8>,
    },
    /// Atomically updates or deletes `key` if `expected` matches current state.
    CompareAndSwap {
        /// Key bytes.
        key: Vec<u8>,
        /// Atomic precondition evaluated inside the same VSR commit.
        expected: CasCondition,
        /// Replacement value (`Some(v)` updates/inserts; `None` deletes the key).
        new_value: Option<Vec<u8>>,
    },
    /// Atomically applies all `mutations` within a single MVCC revision.
    Batch {
        /// Ordered list of puts and deletes applied under one revision.
        mutations: Vec<KvMutation>,
    },
    /// Prunes superseded MVCC history revisions strictly below `up_to_revision`.
    Compact {
        /// Inclusive retention floor revision (`<=` current revision).
        up_to_revision: u64,
    },
}

impl KvCommand {
    /// Serializes this command into canonical wire bytes for [`crate::VsrRuntime::propose`].
    ///
    /// # Errors
    ///
    /// Returns [`WireError`] if serialization fails.
    pub fn encode(&self) -> Result<Vec<u8>, WireError> {
        postcard::to_allocvec(self).map_err(WireError::encode)
    }

    /// Decodes serialized bytes produced by [`Self::encode`].
    ///
    /// # Errors
    ///
    /// Returns [`WireError`] if `bytes` is malformed.
    pub fn decode(bytes: &[u8]) -> Result<Self, WireError> {
        postcard::from_bytes(bytes).map_err(WireError::decode)
    }
}

/// Deterministic response emitted by [`RedbKvStateMachine`] upon applying a [`KvCommand`].
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[non_exhaustive]
pub enum KvResponse {
    /// Result of [`KvCommand::Put`].
    Put {
        /// New global MVCC revision allocated to the write.
        revision: u64,
        /// Newly written [`KvEntry`].
        entry: KvEntry,
        /// Previous entry if the key existed before this write.
        previous: Option<KvEntry>,
    },
    /// Result of [`KvCommand::Delete`].
    Delete {
        /// Current global MVCC revision (unchanged if the key did not exist).
        revision: u64,
        /// Deleted entry if the key existed.
        deleted: Option<KvEntry>,
    },
    /// Result of [`KvCommand::CompareAndSwap`].
    CompareAndSwap {
        /// `true` if `expected` held and mutation committed; `false` otherwise.
        swapped: bool,
        /// Global MVCC revision after the CAS evaluation.
        revision: u64,
        /// Resulting entry (`None` on miss for absent key or CAS delete).
        current: Option<KvEntry>,
    },
    /// Result of [`KvCommand::Batch`].
    Batch {
        /// Global MVCC revision assigned to all mutations in the batch.
        revision: u64,
        /// Number of mutations executed.
        applied: usize,
    },
    /// Result of [`KvCommand::Compact`].
    Compact {
        /// Updated compaction floor revision.
        compacted_revision: u64,
        /// Number of historical MVCC records removed from `kv_history`.
        pruned_entries: usize,
    },
    /// Deterministic rejection when a command payload or revision bound is invalid.
    Rejected {
        /// Human-readable rejection reason.
        reason: String,
    },
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
enum MvccVersion {
    Put(KvEntry),
    Tombstone {
        mod_revision: u64,
        fencing_token: FencingToken,
    },
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
struct HistoryRecord {
    key: Vec<u8>,
    revision: u64,
    version: MvccVersion,
}

/// Deterministic, crash-safe embedded `redb` MVCC key-value [`StateMachine`] for VSR clusters.
///
/// Mutations are committed via [`crate::VsrRuntime`] / [`VsrEngine`](crate::VsrEngine), while
/// lock-free concurrent MVCC reads can be issued through [`Self::reader`].
#[derive(Debug)]
pub struct RedbKvStateMachine {
    db: Arc<Database>,
}

impl RedbKvStateMachine {
    /// Opens or initializes a durable disk-backed [`RedbKvStateMachine`] database file at `path`.
    ///
    /// # Errors
    ///
    /// Returns [`StateMachineError`] if `redb` cannot open or initialize the database file.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, StateMachineError> {
        let db = Database::create(path.as_ref()).map_err(map_redb_err)?;
        init_schema(&db)?;
        Ok(Self { db: Arc::new(db) })
    }

    /// Creates a pure in-memory [`RedbKvStateMachine`] backed by [`redb::backends::InMemoryBackend`].
    ///
    /// Ideal for deterministic simulation (`VsrSimCluster`), ephemeral nodes, and unit tests.
    ///
    /// # Errors
    ///
    /// Returns [`StateMachineError`] if initialization fails.
    pub fn in_memory() -> Result<Self, StateMachineError> {
        let db = Database::builder()
            .create_with_backend(InMemoryBackend::new())
            .map_err(map_redb_err)?;
        init_schema(&db)?;
        Ok(Self { db: Arc::new(db) })
    }

    /// Returns a cloneable, lock-free [`KvReadHandle`] backed by `redb`'s MVCC snapshot isolation.
    #[must_use]
    pub fn reader(&self) -> KvReadHandle {
        KvReadHandle {
            db: Arc::clone(&self.db),
        }
    }

    fn apply_inner(
        &self,
        token: FencingToken,
        command: &[u8],
    ) -> Result<KvResponse, StateMachineError> {
        let cmd = match KvCommand::decode(command) {
            Ok(c) => c,
            Err(err) => {
                return Ok(KvResponse::Rejected {
                    reason: format!("invalid KvCommand payload: {err}"),
                });
            }
        };

        let write_txn = self.db.begin_write().map_err(map_redb_err)?;
        let resp = {
            let mut current = write_txn.open_table(KV_CURRENT).map_err(map_redb_err)?;
            let mut history = write_txn.open_table(KV_HISTORY).map_err(map_redb_err)?;
            let mut meta = write_txn.open_table(KV_META).map_err(map_redb_err)?;

            let cur_rev = read_meta_u64(&meta, META_REVISION_KEY)?;
            let compacted_rev = read_meta_u64(&meta, META_COMPACTED_KEY)?;

            match cmd {
                KvCommand::Put { key, value } => {
                    let next_rev = cur_rev.saturating_add(1);
                    let (entry, previous) =
                        apply_put(&mut current, &mut history, &key, value, next_rev, token)?;
                    write_meta_state(&mut meta, next_rev, compacted_rev, token)?;
                    KvResponse::Put {
                        revision: next_rev,
                        entry,
                        previous,
                    }
                }
                KvCommand::Delete { key } => {
                    let prev_opt = read_current_entry(&current, &key)?;
                    if let Some(prev) = prev_opt {
                        let next_rev = cur_rev.saturating_add(1);
                        current.remove(key.as_slice()).map_err(map_redb_err)?;
                        write_history_tombstone(&mut history, &key, next_rev, token)?;
                        write_meta_state(&mut meta, next_rev, compacted_rev, token)?;
                        KvResponse::Delete {
                            revision: next_rev,
                            deleted: Some(prev),
                        }
                    } else {
                        KvResponse::Delete {
                            revision: cur_rev,
                            deleted: None,
                        }
                    }
                }
                KvCommand::CompareAndSwap {
                    key,
                    expected,
                    new_value,
                } => {
                    let existing = read_current_entry(&current, &key)?;
                    let matched = match &expected {
                        CasCondition::MustNotExist => existing.is_none(),
                        CasCondition::ModRevision(rev) => {
                            existing.as_ref().is_some_and(|e| e.mod_revision == *rev)
                        }
                        CasCondition::Version(ver) => {
                            existing.as_ref().is_some_and(|e| e.version == *ver)
                        }
                        CasCondition::ValueEquals(val) => {
                            existing.as_ref().is_some_and(|e| &e.value == val)
                        }
                    };
                    if matched {
                        let next_rev = cur_rev.saturating_add(1);
                        let new_cur = if let Some(val) = new_value {
                            let (entry, _) =
                                apply_put(&mut current, &mut history, &key, val, next_rev, token)?;
                            Some(entry)
                        } else {
                            if existing.is_some() {
                                current.remove(key.as_slice()).map_err(map_redb_err)?;
                                write_history_tombstone(&mut history, &key, next_rev, token)?;
                            }
                            None
                        };
                        write_meta_state(&mut meta, next_rev, compacted_rev, token)?;
                        KvResponse::CompareAndSwap {
                            swapped: true,
                            revision: next_rev,
                            current: new_cur,
                        }
                    } else {
                        KvResponse::CompareAndSwap {
                            swapped: false,
                            revision: cur_rev,
                            current: existing,
                        }
                    }
                }
                KvCommand::Batch { mutations } => {
                    if mutations.is_empty() {
                        KvResponse::Batch {
                            revision: cur_rev,
                            applied: 0,
                        }
                    } else {
                        let next_rev = cur_rev.saturating_add(1);
                        let applied = mutations.len();
                        for mutation in mutations {
                            match mutation {
                                KvMutation::Put { key, value } => {
                                    let _ = apply_put(
                                        &mut current,
                                        &mut history,
                                        &key,
                                        value,
                                        next_rev,
                                        token,
                                    )?;
                                }
                                KvMutation::Delete { key } => {
                                    current.remove(key.as_slice()).map_err(map_redb_err)?;
                                    write_history_tombstone(&mut history, &key, next_rev, token)?;
                                }
                            }
                        }
                        write_meta_state(&mut meta, next_rev, compacted_rev, token)?;
                        KvResponse::Batch {
                            revision: next_rev,
                            applied,
                        }
                    }
                }
                KvCommand::Compact { up_to_revision } => {
                    if up_to_revision > cur_rev {
                        return Ok(KvResponse::Rejected {
                            reason: format!(
                                "compact revision {up_to_revision} exceeds current revision {cur_rev}"
                            ),
                        });
                    }
                    if up_to_revision <= compacted_rev {
                        KvResponse::Compact {
                            compacted_revision: compacted_rev,
                            pruned_entries: 0,
                        }
                    } else {
                        let pruned_entries = compact_history(&mut history, up_to_revision)?;
                        write_meta_state(&mut meta, cur_rev, up_to_revision, token)?;
                        KvResponse::Compact {
                            compacted_revision: up_to_revision,
                            pruned_entries,
                        }
                    }
                }
            }
        };
        write_txn.commit().map_err(map_redb_err)?;
        Ok(resp)
    }

    fn reset_empty(&self) -> Result<(), StateMachineError> {
        let write_txn = self.db.begin_write().map_err(map_redb_err)?;
        write_txn.delete_table(KV_CURRENT).map_err(map_redb_err)?;
        write_txn.delete_table(KV_HISTORY).map_err(map_redb_err)?;
        {
            let _ = write_txn.open_table(KV_CURRENT).map_err(map_redb_err)?;
            let _ = write_txn.open_table(KV_HISTORY).map_err(map_redb_err)?;
            let mut meta = write_txn.open_table(KV_META).map_err(map_redb_err)?;
            write_meta_state(&mut meta, 0, 0, FencingToken::default())?;
        }
        write_txn.commit().map_err(map_redb_err)?;
        Ok(())
    }
}

impl RedbKvStateMachine {
    fn encode_snapshot(&self, writer: &mut dyn Write) -> Result<(), StateMachineError> {
        let read_txn = self.db.begin_read().map_err(map_redb_err)?;
        let current = read_txn.open_table(KV_CURRENT).map_err(map_redb_err)?;
        let history = read_txn.open_table(KV_HISTORY).map_err(map_redb_err)?;
        let meta = read_txn.open_table(KV_META).map_err(map_redb_err)?;

        let revision = read_meta_u64(&meta, META_REVISION_KEY)?;
        let compacted_revision = read_meta_u64(&meta, META_COMPACTED_KEY)?;
        let token = read_meta_token(&meta)?;
        let current_count = current.len().map_err(map_redb_err)?;
        let history_count = history.len().map_err(map_redb_err)?;

        writer.write_all(&SNAPSHOT_MAGIC).map_err(io_failed)?;
        write_u64_le(writer, revision)?;
        write_u64_le(writer, compacted_revision)?;
        write_u64_le(writer, token.epoch.0)?;
        write_u64_le(writer, token.view.0)?;
        write_u64_le(writer, token.commit_op.0)?;
        write_u64_le(writer, current_count)?;
        write_u64_le(writer, history_count)?;

        for row in current.iter().map_err(map_redb_err)? {
            let (_, val_guard) = row.map_err(map_redb_err)?;
            write_len_prefixed_record(writer, val_guard.value())?;
        }

        for row in history.iter().map_err(map_redb_err)? {
            let (key_guard, val_guard) = row.map_err(map_redb_err)?;
            let (raw_key, rev) = key_guard.value();
            let ver: MvccVersion = decode_record(val_guard.value(), "corrupt history entry")?;
            let rec = HistoryRecord {
                key: raw_key.to_vec(),
                revision: rev,
                version: ver,
            };
            let encoded = encode_record(&rec)?;
            write_len_prefixed_record(writer, &encoded)?;
        }

        writer.flush().map_err(io_failed)
    }

    fn decode_snapshot(&self, reader: &mut dyn Read) -> Result<(), StateMachineError> {
        let mut magic = [0u8; 4];
        reader.read_exact(&mut magic).map_err(io_failed)?;
        if magic != SNAPSHOT_MAGIC {
            return Err(StateMachineError::failed(
                "invalid RedbKvStateMachine snapshot magic".to_owned(),
            ));
        }

        let revision = read_u64(reader)?;
        let compacted_revision = read_u64(reader)?;
        let epoch = EpochNumber(read_u64(reader)?);
        let view = ViewNumber(read_u64(reader)?);
        let commit_op = OpNumber(read_u64(reader)?);
        let current_count = read_u64(reader)?;
        let history_count = read_u64(reader)?;
        let token = FencingToken {
            epoch,
            view,
            commit_op,
        };

        let write_txn = self.db.begin_write().map_err(map_redb_err)?;
        write_txn.delete_table(KV_CURRENT).map_err(map_redb_err)?;
        write_txn.delete_table(KV_HISTORY).map_err(map_redb_err)?;
        {
            let mut current = write_txn.open_table(KV_CURRENT).map_err(map_redb_err)?;
            let mut history = write_txn.open_table(KV_HISTORY).map_err(map_redb_err)?;
            let mut meta = write_txn.open_table(KV_META).map_err(map_redb_err)?;

            for _ in 0..current_count {
                let rec_bytes = read_len_prefixed_record(reader)?;
                let entry: KvEntry = decode_record(&rec_bytes, "invalid KvEntry in snapshot")?;
                current
                    .insert(entry.key.as_slice(), rec_bytes.as_slice())
                    .map_err(map_redb_err)?;
            }

            for _ in 0..history_count {
                let rec_bytes = read_len_prefixed_record(reader)?;
                let rec: HistoryRecord =
                    decode_record(&rec_bytes, "invalid HistoryRecord in snapshot")?;
                let ver_bytes = encode_record(&rec.version)?;
                history
                    .insert((rec.key.as_slice(), rec.revision), ver_bytes.as_slice())
                    .map_err(map_redb_err)?;
            }

            // Ensure no trailing unparsed bytes remain in the stream.
            let mut extra = [0u8; 1];
            match reader.read(&mut extra) {
                Ok(0) => {}
                Ok(_) => {
                    return Err(StateMachineError::failed(
                        "unexpected trailing bytes in RedbKvStateMachine snapshot".to_owned(),
                    ));
                }
                Err(err) => return Err(io_failed(err)),
            }

            write_meta_state(&mut meta, revision, compacted_revision, token)?;
        }
        write_txn.commit().map_err(map_redb_err)?;
        Ok(())
    }
}

impl StateMachine for RedbKvStateMachine {
    type Output = KvResponse;

    fn apply(&mut self, token: FencingToken, command: &[u8]) -> Self::Output {
        match self.apply_inner(token, command) {
            Ok(resp) => resp,
            Err(err) => KvResponse::Rejected {
                reason: err.to_string(),
            },
        }
    }

    fn snapshot(&self) -> Result<Vec<u8>, StateMachineError> {
        let mut out = Vec::new();
        self.encode_snapshot(&mut out)?;
        Ok(out)
    }

    fn restore(&mut self, snapshot: &[u8]) -> Result<(), StateMachineError> {
        if snapshot.is_empty() {
            return self.reset_empty();
        }
        self.decode_snapshot(&mut Cursor::new(snapshot))
    }
}

/// Lock-free MVCC read handle backed by `redb` snapshot transactions (`begin_read`).
#[derive(Clone, Debug)]
pub struct KvReadHandle {
    db: Arc<Database>,
}

impl KvReadHandle {
    /// Returns the current committed global MVCC revision number.
    ///
    /// # Errors
    ///
    /// Returns [`StateMachineError`] on storage read failure.
    pub fn revision(&self) -> Result<u64, StateMachineError> {
        let txn = self.db.begin_read().map_err(map_redb_err)?;
        let meta = txn.open_table(KV_META).map_err(map_redb_err)?;
        read_meta_u64(&meta, META_REVISION_KEY)
    }

    /// Returns the compacted floor revision below which historical MVCC reads are rejected.
    ///
    /// # Errors
    ///
    /// Returns [`StateMachineError`] on storage read failure.
    pub fn compacted_revision(&self) -> Result<u64, StateMachineError> {
        let txn = self.db.begin_read().map_err(map_redb_err)?;
        let meta = txn.open_table(KV_META).map_err(map_redb_err)?;
        read_meta_u64(&meta, META_COMPACTED_KEY)
    }

    /// Returns the latest committed [`FencingToken`] persisted inside the KV metadata table.
    ///
    /// # Errors
    ///
    /// Returns [`StateMachineError`] on storage read failure.
    pub fn last_fencing_token(&self) -> Result<FencingToken, StateMachineError> {
        let txn = self.db.begin_read().map_err(map_redb_err)?;
        let meta = txn.open_table(KV_META).map_err(map_redb_err)?;
        read_meta_token(&meta)
    }

    /// Reads the latest entry for `key` under a consistent `redb` read snapshot.
    ///
    /// # Errors
    ///
    /// Returns [`StateMachineError`] on storage or decode failure.
    pub fn get(&self, key: &[u8]) -> Result<Option<KvEntry>, StateMachineError> {
        let txn = self.db.begin_read().map_err(map_redb_err)?;
        let table = txn.open_table(KV_CURRENT).map_err(map_redb_err)?;
        read_current_entry(&table, key)
    }

    /// Point-in-time MVCC lookup returning the state of `key` as of `revision`.
    ///
    /// # Errors
    ///
    /// Returns [`StateMachineError`] if `revision < compacted_revision` or on storage failure.
    pub fn get_at(&self, key: &[u8], revision: u64) -> Result<Option<KvEntry>, StateMachineError> {
        let txn = self.db.begin_read().map_err(map_redb_err)?;
        let meta = txn.open_table(KV_META).map_err(map_redb_err)?;
        let compacted = read_meta_u64(&meta, META_COMPACTED_KEY)?;
        if revision < compacted {
            return Err(StateMachineError::compacted(revision, compacted));
        }

        let history = txn.open_table(KV_HISTORY).map_err(map_redb_err)?;
        let mut iter = history
            .range((key, 0)..=(key, revision))
            .map_err(map_redb_err)?;
        let Some(last_row) = iter.next_back() else {
            return Ok(None);
        };
        let (_, val_guard) = last_row.map_err(map_redb_err)?;
        let ver: MvccVersion = decode_record(val_guard.value(), "corrupt MVCC history value")?;
        match ver {
            MvccVersion::Put(entry) => Ok(Some(entry)),
            MvccVersion::Tombstone { .. } => Ok(None),
        }
    }

    /// Returns all live entries whose keys start with `prefix`, ordered lexicographically.
    ///
    /// # Errors
    ///
    /// Returns [`StateMachineError`] on storage or decode failure.
    pub fn scan_prefix(&self, prefix: &[u8]) -> Result<Vec<KvEntry>, StateMachineError> {
        let txn = self.db.begin_read().map_err(map_redb_err)?;
        let current = txn.open_table(KV_CURRENT).map_err(map_redb_err)?;
        let end_bound = prefix_upper_bound(prefix);

        let iter = match end_bound.as_deref() {
            Some(end) => current.range(prefix..end).map_err(map_redb_err)?,
            None => current.range(prefix..).map_err(map_redb_err)?,
        };

        let mut results = Vec::new();
        for row in iter {
            let (key_guard, val_guard) = row.map_err(map_redb_err)?;
            if !key_guard.value().starts_with(prefix) {
                break;
            }
            let entry: KvEntry = decode_record(val_guard.value(), "corrupt KvEntry")?;
            results.push(entry);
        }
        Ok(results)
    }

    /// Historical MVCC prefix scan returning all live entries beginning with `prefix` at `revision`.
    ///
    /// # Errors
    ///
    /// Returns [`StateMachineError`] if `revision < compacted_revision` or on storage failure.
    pub fn scan_prefix_at(
        &self,
        prefix: &[u8],
        revision: u64,
    ) -> Result<Vec<KvEntry>, StateMachineError> {
        let txn = self.db.begin_read().map_err(map_redb_err)?;
        let meta = txn.open_table(KV_META).map_err(map_redb_err)?;
        let compacted = read_meta_u64(&meta, META_COMPACTED_KEY)?;
        if revision < compacted {
            return Err(StateMachineError::compacted(revision, compacted));
        }

        let history = txn.open_table(KV_HISTORY).map_err(map_redb_err)?;
        let end_bound = prefix_upper_bound(prefix);
        let iter = match end_bound.as_deref() {
            Some(end) => history.range((prefix, 0)..(end, 0)).map_err(map_redb_err)?,
            None => history.range((prefix, 0)..).map_err(map_redb_err)?,
        };

        let mut results = Vec::new();
        let mut active_key: Option<Vec<u8>> = None;
        let mut active_version: Option<MvccVersion> = None;

        for row in iter {
            let (key_guard, val_guard) = row.map_err(map_redb_err)?;
            let (row_key, row_rev) = key_guard.value();
            if !row_key.starts_with(prefix) {
                break;
            }
            if row_rev > revision {
                continue;
            }

            let switched = active_key.as_deref() != Some(row_key);
            if switched {
                if let Some(MvccVersion::Put(entry)) = active_version.take() {
                    results.push(entry);
                }
                active_key = Some(row_key.to_vec());
            }

            let ver: MvccVersion = decode_record(val_guard.value(), "corrupt MVCC history entry")?;
            active_version = Some(ver);
        }

        if let Some(MvccVersion::Put(entry)) = active_version {
            results.push(entry);
        }
        Ok(results)
    }

    /// Returns all live entries within the half-open key range `[start, end)`, ordered lexicographically.
    ///
    /// # Errors
    ///
    /// Returns [`StateMachineError`] on storage or decode failure.
    pub fn scan_range(&self, start: &[u8], end: &[u8]) -> Result<Vec<KvEntry>, StateMachineError> {
        if start >= end {
            return Ok(Vec::new());
        }
        let txn = self.db.begin_read().map_err(map_redb_err)?;
        let current = txn.open_table(KV_CURRENT).map_err(map_redb_err)?;
        let mut results = Vec::new();
        for row in current.range(start..end).map_err(map_redb_err)? {
            let (_, val_guard) = row.map_err(map_redb_err)?;
            let entry: KvEntry = decode_record(val_guard.value(), "corrupt KvEntry")?;
            results.push(entry);
        }
        Ok(results)
    }

    /// Returns the number of live keys currently stored in the database.
    ///
    /// # Errors
    ///
    /// Returns [`StateMachineError`] on storage read failure.
    pub fn len(&self) -> Result<usize, StateMachineError> {
        let txn = self.db.begin_read().map_err(map_redb_err)?;
        let current = txn.open_table(KV_CURRENT).map_err(map_redb_err)?;
        let count = current.len().map_err(map_redb_err)?;
        Ok(usize::try_from(count).unwrap_or(usize::MAX))
    }

    /// Returns `true` if no live keys exist in the database.
    ///
    /// # Errors
    ///
    /// Returns [`StateMachineError`] on storage read failure.
    pub fn is_empty(&self) -> Result<bool, StateMachineError> {
        Ok(self.len()? == 0)
    }
}

/// Ergonomic async facade pairing [`VsrRuntime<RedbKvStateMachine>`] with a local [`KvReadHandle`].
///
/// Writes replicate over VSR (directly on the primary or forwarded over `/membermesh/vsr/1`),
/// while reads verify linearizability (`ReadIndex` or primary lease) before querying local MVCC state.
#[derive(Clone, Debug)]
pub struct VsrKvStore {
    runtime: VsrRuntime<RedbKvStateMachine>,
    reader: KvReadHandle,
    client_id: ClientId,
    next_request_id: Arc<AtomicU64>,
}

impl VsrKvStore {
    /// Creates a new [`VsrKvStore`] client handle bound to `runtime` and `reader`.
    #[must_use]
    pub fn new(
        runtime: VsrRuntime<RedbKvStateMachine>,
        reader: KvReadHandle,
        client_id: ClientId,
    ) -> Self {
        Self {
            runtime,
            reader,
            client_id,
            next_request_id: Arc::new(AtomicU64::new(1)),
        }
    }

    /// Returns a reference to the underlying [`VsrRuntime`].
    #[must_use]
    pub const fn runtime(&self) -> &VsrRuntime<RedbKvStateMachine> {
        &self.runtime
    }

    /// Returns a reference to the lock-free [`KvReadHandle`].
    #[must_use]
    pub const fn reader(&self) -> &KvReadHandle {
        &self.reader
    }

    fn next_req(&self) -> RequestId {
        RequestId(self.next_request_id.fetch_add(1, Ordering::Relaxed))
    }

    /// Submits a `Put` directly to this replica (must be primary).
    ///
    /// # Errors
    ///
    /// Returns [`ProposeError`] if not primary, encoding fails, or commit times out.
    pub async fn put(
        &self,
        key: Vec<u8>,
        value: Vec<u8>,
    ) -> Result<(FencingToken, KvResponse), ProposeError> {
        let payload = KvCommand::Put { key, value }.encode()?;
        let res = self
            .runtime
            .propose(self.client_id, self.next_req(), payload)
            .await?;
        Ok((res.token, res.output))
    }

    /// Submits a `Put`, automatically forwarding over `/membermesh/vsr/1` if not primary.
    ///
    /// # Errors
    ///
    /// Returns [`ProposeError`] if no primary is reachable or commit fails.
    pub async fn put_or_forward(
        &self,
        key: Vec<u8>,
        value: Vec<u8>,
    ) -> Result<FencingToken, ProposeError> {
        let payload = KvCommand::Put { key, value }.encode()?;
        let res = self
            .runtime
            .propose_or_forward(self.client_id, self.next_req(), payload)
            .await?;
        Ok(res.token)
    }

    /// Submits a `Delete` directly to this replica (must be primary).
    ///
    /// # Errors
    ///
    /// Returns [`ProposeError`] if not primary or commit fails.
    pub async fn delete(&self, key: Vec<u8>) -> Result<(FencingToken, KvResponse), ProposeError> {
        let payload = KvCommand::Delete { key }.encode()?;
        let res = self
            .runtime
            .propose(self.client_id, self.next_req(), payload)
            .await?;
        Ok((res.token, res.output))
    }

    /// Submits a `Delete`, forwarding to the primary if needed.
    ///
    /// # Errors
    ///
    /// Returns [`ProposeError`] if no primary is reachable or commit fails.
    pub async fn delete_or_forward(&self, key: Vec<u8>) -> Result<FencingToken, ProposeError> {
        let payload = KvCommand::Delete { key }.encode()?;
        let res = self
            .runtime
            .propose_or_forward(self.client_id, self.next_req(), payload)
            .await?;
        Ok(res.token)
    }

    /// Submits an atomic `CompareAndSwap` directly to this replica (must be primary).
    ///
    /// # Errors
    ///
    /// Returns [`ProposeError`] if not primary or commit fails.
    pub async fn compare_and_swap(
        &self,
        key: Vec<u8>,
        expected: CasCondition,
        new_value: Option<Vec<u8>>,
    ) -> Result<(FencingToken, KvResponse), ProposeError> {
        let payload = KvCommand::CompareAndSwap {
            key,
            expected,
            new_value,
        }
        .encode()?;
        let res = self
            .runtime
            .propose(self.client_id, self.next_req(), payload)
            .await?;
        Ok((res.token, res.output))
    }

    /// Submits an atomic `CompareAndSwap`, forwarding to the primary if needed.
    ///
    /// # Errors
    ///
    /// Returns [`ProposeError`] if no primary is reachable or commit fails.
    pub async fn compare_and_swap_or_forward(
        &self,
        key: Vec<u8>,
        expected: CasCondition,
        new_value: Option<Vec<u8>>,
    ) -> Result<FencingToken, ProposeError> {
        let payload = KvCommand::CompareAndSwap {
            key,
            expected,
            new_value,
        }
        .encode()?;
        let res = self
            .runtime
            .propose_or_forward(self.client_id, self.next_req(), payload)
            .await?;
        Ok(res.token)
    }

    /// Submits a multi-key single-revision `Batch` directly to this replica (must be primary).
    ///
    /// # Errors
    ///
    /// Returns [`ProposeError`] if not primary or commit fails.
    pub async fn batch(
        &self,
        mutations: Vec<KvMutation>,
    ) -> Result<(FencingToken, KvResponse), ProposeError> {
        let payload = KvCommand::Batch { mutations }.encode()?;
        let res = self
            .runtime
            .propose(self.client_id, self.next_req(), payload)
            .await?;
        Ok((res.token, res.output))
    }

    /// Submits a multi-key single-revision `Batch`, forwarding to the primary if needed.
    ///
    /// # Errors
    ///
    /// Returns [`ProposeError`] if no primary is reachable or commit fails.
    pub async fn batch_or_forward(
        &self,
        mutations: Vec<KvMutation>,
    ) -> Result<FencingToken, ProposeError> {
        let payload = KvCommand::Batch { mutations }.encode()?;
        let res = self
            .runtime
            .propose_or_forward(self.client_id, self.next_req(), payload)
            .await?;
        Ok(res.token)
    }

    /// Replicates MVCC history compaction up to `up_to_revision` across all voters.
    ///
    /// # Errors
    ///
    /// Returns [`ProposeError`] if not primary or commit fails.
    pub async fn compact_revisions(
        &self,
        up_to_revision: u64,
    ) -> Result<(FencingToken, KvResponse), ProposeError> {
        let payload = KvCommand::Compact { up_to_revision }.encode()?;
        let res = self
            .runtime
            .propose(self.client_id, self.next_req(), payload)
            .await?;
        Ok((res.token, res.output))
    }

    /// Performs a quorum-confirmed `ReadIndex` read of `key` on the primary.
    ///
    /// # Errors
    ///
    /// Returns [`ReadError`] if not primary or quorum read fails.
    pub async fn get_linearizable(
        &self,
        key: &[u8],
    ) -> Result<(FencingToken, Option<KvEntry>), ReadError> {
        let token = self.runtime.linearizable_read().await?;
        let entry = self.reader.get(key)?;
        Ok((token, entry))
    }

    /// Performs a zero-RTT lease-guarded read of `key` on the primary.
    ///
    /// # Errors
    ///
    /// Returns [`ReadError`] if not primary or the leader lease expired.
    pub async fn get_leased(
        &self,
        key: &[u8],
    ) -> Result<(FencingToken, Option<KvEntry>), ReadError> {
        let token = self.runtime.leased_read().await?;
        let entry = self.reader.get(key)?;
        Ok((token, entry))
    }

    /// Performs a quorum-confirmed historical MVCC lookup of `key` at `revision` on the primary.
    ///
    /// # Errors
    ///
    /// Returns [`ReadError`] if not primary, `revision` is compacted, or read fails.
    pub async fn get_at_linearizable(
        &self,
        key: &[u8],
        revision: u64,
    ) -> Result<(FencingToken, Option<KvEntry>), ReadError> {
        let token = self.runtime.linearizable_read().await?;
        let entry = self.reader.get_at(key, revision)?;
        Ok((token, entry))
    }

    /// Performs a quorum-confirmed prefix scan on the primary.
    ///
    /// # Errors
    ///
    /// Returns [`ReadError`] if not primary or read fails.
    pub async fn scan_prefix_linearizable(
        &self,
        prefix: &[u8],
    ) -> Result<(FencingToken, Vec<KvEntry>), ReadError> {
        let token = self.runtime.linearizable_read().await?;
        let entries = self.reader.scan_prefix(prefix)?;
        Ok((token, entries))
    }

    /// Performs a quorum-confirmed half-open range scan `[start, end)` on the primary.
    ///
    /// # Errors
    ///
    /// Returns [`ReadError`] if not primary or read fails.
    pub async fn scan_range_linearizable(
        &self,
        start: &[u8],
        end: &[u8],
    ) -> Result<(FencingToken, Vec<KvEntry>), ReadError> {
        let token = self.runtime.linearizable_read().await?;
        let entries = self.reader.scan_range(start, end)?;
        Ok((token, entries))
    }
}

fn init_schema(db: &Database) -> Result<(), StateMachineError> {
    let write_txn = db.begin_write().map_err(map_redb_err)?;
    {
        let _ = write_txn.open_table(KV_CURRENT).map_err(map_redb_err)?;
        let _ = write_txn.open_table(KV_HISTORY).map_err(map_redb_err)?;
        let mut meta = write_txn.open_table(KV_META).map_err(map_redb_err)?;
        if meta.get(META_REVISION_KEY).map_err(map_redb_err)?.is_none() {
            meta.insert(META_REVISION_KEY, &0_u64.to_le_bytes()[..])
                .map_err(map_redb_err)?;
        }
        if meta
            .get(META_COMPACTED_KEY)
            .map_err(map_redb_err)?
            .is_none()
        {
            meta.insert(META_COMPACTED_KEY, &0_u64.to_le_bytes()[..])
                .map_err(map_redb_err)?;
        }
        if meta.get(META_TOKEN_KEY).map_err(map_redb_err)?.is_none() {
            let tok_bytes = encode_record(&FencingToken::default())?;
            meta.insert(META_TOKEN_KEY, tok_bytes.as_slice())
                .map_err(map_redb_err)?;
        }
    }
    write_txn.commit().map_err(map_redb_err)
}

fn map_redb_err<E: std::fmt::Display>(err: E) -> StateMachineError {
    StateMachineError::failed(err.to_string())
}

fn io_failed(err: std::io::Error) -> StateMachineError {
    StateMachineError::with_cause("I/O failed", err)
}

fn record_too_large(len: usize) -> StateMachineError {
    StateMachineError::failed(format!(
        "KV record length {len} exceeds maximum {MAX_SNAPSHOT_RECORD_BYTES}"
    ))
}

fn encode_record<T: Serialize>(value: &T) -> Result<Vec<u8>, StateMachineError> {
    postcard::to_allocvec(value)
        .map_err(|err| StateMachineError::with_cause("failed to encode record", err))
}

fn decode_record<T: serde::de::DeserializeOwned>(
    bytes: &[u8],
    what: &str,
) -> Result<T, StateMachineError> {
    postcard::from_bytes(bytes)
        .map_err(|err| StateMachineError::with_cause(format!("{what} record"), err))
}

fn read_meta_u64(
    table: &impl redb::ReadableTable<&'static str, &'static [u8]>,
    key: &str,
) -> Result<u64, StateMachineError> {
    let Some(guard) = table.get(key).map_err(map_redb_err)? else {
        return Ok(0);
    };
    let bytes: [u8; 8] = guard.value().try_into().map_err(|err| {
        StateMachineError::failed(format!("corrupt u64 metadata `{key}`")).because(err)
    })?;
    Ok(u64::from_le_bytes(bytes))
}

fn read_meta_token(
    table: &impl redb::ReadableTable<&'static str, &'static [u8]>,
) -> Result<FencingToken, StateMachineError> {
    let Some(guard) = table.get(META_TOKEN_KEY).map_err(map_redb_err)? else {
        return Ok(FencingToken::default());
    };
    decode_record(guard.value(), "corrupt fencing token metadata")
}

fn write_meta_state(
    table: &mut redb::Table<'_, &'static str, &'static [u8]>,
    revision: u64,
    compacted_revision: u64,
    token: FencingToken,
) -> Result<(), StateMachineError> {
    table
        .insert(META_REVISION_KEY, &revision.to_le_bytes()[..])
        .map_err(map_redb_err)?;
    table
        .insert(META_COMPACTED_KEY, &compacted_revision.to_le_bytes()[..])
        .map_err(map_redb_err)?;
    let tok_bytes = encode_record(&token)?;
    table
        .insert(META_TOKEN_KEY, tok_bytes.as_slice())
        .map_err(map_redb_err)?;
    Ok(())
}

fn read_current_entry(
    table: &impl redb::ReadableTable<&'static [u8], &'static [u8]>,
    key: &[u8],
) -> Result<Option<KvEntry>, StateMachineError> {
    let Some(guard) = table.get(key).map_err(map_redb_err)? else {
        return Ok(None);
    };
    let entry: KvEntry = decode_record(guard.value(), "corrupt KvEntry")?;
    Ok(Some(entry))
}

fn apply_put(
    current: &mut redb::Table<'_, &'static [u8], &'static [u8]>,
    history: &mut redb::Table<'_, (&'static [u8], u64), &'static [u8]>,
    key: &[u8],
    value: Vec<u8>,
    revision: u64,
    fencing_token: FencingToken,
) -> Result<(KvEntry, Option<KvEntry>), StateMachineError> {
    let previous = read_current_entry(current, key)?;
    let (create_revision, version) = previous.as_ref().map_or((revision, 1), |prev| {
        (prev.create_revision, prev.version.saturating_add(1))
    });
    let entry = KvEntry {
        key: key.to_vec(),
        value,
        create_revision,
        mod_revision: revision,
        version,
        fencing_token,
    };
    let entry_bytes = encode_record(&entry)?;
    current
        .insert(key, entry_bytes.as_slice())
        .map_err(map_redb_err)?;

    let hist_bytes = encode_record(&MvccVersion::Put(entry.clone()))?;
    history
        .insert((key, revision), hist_bytes.as_slice())
        .map_err(map_redb_err)?;

    Ok((entry, previous))
}

fn write_history_tombstone(
    history: &mut redb::Table<'_, (&'static [u8], u64), &'static [u8]>,
    key: &[u8],
    mod_revision: u64,
    fencing_token: FencingToken,
) -> Result<(), StateMachineError> {
    let tombstone = MvccVersion::Tombstone {
        mod_revision,
        fencing_token,
    };
    let bytes = encode_record(&tombstone)?;
    history
        .insert((key, mod_revision), bytes.as_slice())
        .map_err(map_redb_err)?;
    Ok(())
}

fn compact_history(
    history: &mut redb::Table<'_, (&'static [u8], u64), &'static [u8]>,
    up_to_revision: u64,
) -> Result<usize, StateMachineError> {
    let mut to_delete: Vec<(Vec<u8>, u64)> = Vec::new();
    {
        let mut cur_key: Option<Vec<u8>> = None;
        let mut candidate_below: Option<(u64, bool)> = None;

        for row in history.iter().map_err(map_redb_err)? {
            let (key_guard, val_guard) = row.map_err(map_redb_err)?;
            let (row_key, row_rev) = key_guard.value();

            let switched = cur_key.as_deref() != Some(row_key);
            if switched {
                if let (Some(k), Some((rev, is_tombstone))) =
                    (cur_key.take(), candidate_below.take())
                    && is_tombstone
                {
                    to_delete.push((k, rev));
                }
                cur_key = Some(row_key.to_vec());
            }

            if row_rev <= up_to_revision {
                if let (Some(k), Some((prev_rev, _))) = (cur_key.as_ref(), candidate_below.take()) {
                    to_delete.push((k.clone(), prev_rev));
                }
                let ver: MvccVersion =
                    decode_record(val_guard.value(), "corrupt MVCC history entry")?;
                let is_tombstone = matches!(ver, MvccVersion::Tombstone { .. });
                candidate_below = Some((row_rev, is_tombstone));
            }
        }

        if let (Some(k), Some((rev, is_tombstone))) = (cur_key, candidate_below)
            && is_tombstone
        {
            to_delete.push((k, rev));
        }
    }

    let count = to_delete.len();
    for (k, rev) in to_delete {
        history.remove((k.as_slice(), rev)).map_err(map_redb_err)?;
    }
    Ok(count)
}

fn prefix_upper_bound(prefix: &[u8]) -> Option<Vec<u8>> {
    if prefix.is_empty() {
        return None;
    }
    for idx in (0..prefix.len()).rev() {
        let &byte = prefix.get(idx)?;
        if byte < u8::MAX {
            let mut bound = prefix.get(..=idx)?.to_vec();
            if let Some(last) = bound.last_mut() {
                *last = byte.saturating_add(1);
            }
            return Some(bound);
        }
    }
    None
}

fn write_u64_le(writer: &mut dyn Write, v: u64) -> Result<(), StateMachineError> {
    writer.write_all(&v.to_le_bytes()).map_err(io_failed)
}

fn write_len_prefixed_record(
    writer: &mut dyn Write,
    payload: &[u8],
) -> Result<(), StateMachineError> {
    if payload.len() > MAX_SNAPSHOT_RECORD_BYTES {
        return Err(record_too_large(payload.len()));
    }
    let len_u32 = u32::try_from(payload.len()).unwrap_or(u32::MAX);
    writer
        .write_all(&len_u32.to_le_bytes())
        .map_err(io_failed)?;
    writer.write_all(payload).map_err(io_failed)
}

fn read_u64(reader: &mut dyn Read) -> Result<u64, StateMachineError> {
    let mut bytes = [0u8; 8];
    reader.read_exact(&mut bytes).map_err(io_failed)?;
    Ok(u64::from_le_bytes(bytes))
}

fn read_len_prefixed_record(reader: &mut dyn Read) -> Result<Vec<u8>, StateMachineError> {
    let mut len_buf = [0u8; 4];
    reader.read_exact(&mut len_buf).map_err(io_failed)?;
    let len = usize::try_from(u32::from_le_bytes(len_buf)).unwrap_or(usize::MAX);
    if len > MAX_SNAPSHOT_RECORD_BYTES {
        return Err(record_too_large(len));
    }
    let mut payload = vec![0u8; len];
    reader.read_exact(&mut payload).map_err(io_failed)?;
    Ok(payload)
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;

    static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

    struct TempDbPath(PathBuf);

    impl TempDbPath {
        fn new(label: &str) -> Self {
            let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "membermesh-vsr-kv-{label}-{}-{seq}.redb",
                std::process::id()
            ));
            // Absent before the first run, so failing to remove it is fine.
            drop(std::fs::remove_file(&path));
            Self(path)
        }
    }

    impl Drop for TempDbPath {
        fn drop(&mut self) {
            // Absent before the first run, so failing to remove it is fine.
            drop(std::fs::remove_file(&self.0));
        }
    }

    fn tok(op: u64) -> FencingToken {
        FencingToken {
            epoch: EpochNumber(0),
            view: ViewNumber(0),
            commit_op: OpNumber(op),
        }
    }

    #[test]
    fn mvcc_put_delete_cas_batch_compact_and_scans() {
        let mut sm = RedbKvStateMachine::in_memory().expect("in_memory");
        let reader = sm.reader();
        assert!(reader.is_empty().expect("empty"));

        // Rev 1: Put "app/a" = "v1"
        let r1 = sm.apply(
            tok(1),
            &KvCommand::Put {
                key: b"app/a".to_vec(),
                value: b"v1".to_vec(),
            }
            .encode()
            .unwrap(),
        );
        assert!(matches!(
            r1,
            KvResponse::Put {
                revision: 1,
                previous: None,
                ..
            }
        ));

        // Rev 2: Overwrite "app/a" = "v2" (create_revision stays 1, version increments to 2)
        let r2 = sm.apply(
            tok(2),
            &KvCommand::Put {
                key: b"app/a".to_vec(),
                value: b"v2".to_vec(),
            }
            .encode()
            .unwrap(),
        );
        assert!(matches!(
            r2,
            KvResponse::Put {
                revision: 2,
                entry: KvEntry {
                    create_revision: 1,
                    mod_revision: 2,
                    version: 2,
                    ..
                },
                previous: Some(_),
            }
        ));

        // Rev 3: CAS MustNotExist on existing fails without revision bump
        let cas_miss = sm.apply(
            tok(3),
            &KvCommand::CompareAndSwap {
                key: b"app/a".to_vec(),
                expected: CasCondition::MustNotExist,
                new_value: Some(b"nope".to_vec()),
            }
            .encode()
            .unwrap(),
        );
        assert!(matches!(
            cas_miss,
            KvResponse::CompareAndSwap {
                swapped: false,
                revision: 2,
                ..
            }
        ));
        assert_eq!(reader.revision().unwrap(), 2);

        // CAS MustNotExist on new key "app/b" succeeds at Rev 3
        let cas_new = sm.apply(
            tok(3),
            &KvCommand::CompareAndSwap {
                key: b"app/b".to_vec(),
                expected: CasCondition::MustNotExist,
                new_value: Some(b"b1".to_vec()),
            }
            .encode()
            .unwrap(),
        );
        assert!(matches!(
            cas_new,
            KvResponse::CompareAndSwap {
                swapped: true,
                revision: 3,
                ..
            }
        ));

        // CAS ModRevision, Version, ValueEquals checks
        let cas_mod = sm.apply(
            tok(4),
            &KvCommand::CompareAndSwap {
                key: b"app/a".to_vec(),
                expected: CasCondition::ModRevision(2),
                new_value: Some(b"v3".to_vec()),
            }
            .encode()
            .unwrap(),
        );
        assert!(matches!(
            cas_mod,
            KvResponse::CompareAndSwap {
                swapped: true,
                revision: 4,
                ..
            }
        ));

        let cas_ver_miss = sm.apply(
            tok(5),
            &KvCommand::CompareAndSwap {
                key: b"app/a".to_vec(),
                expected: CasCondition::Version(2),
                new_value: Some(b"stale".to_vec()),
            }
            .encode()
            .unwrap(),
        );
        assert!(matches!(
            cas_ver_miss,
            KvResponse::CompareAndSwap {
                swapped: false,
                revision: 4,
                ..
            }
        ));

        let cas_val = sm.apply(
            tok(5),
            &KvCommand::CompareAndSwap {
                key: b"app/a".to_vec(),
                expected: CasCondition::ValueEquals(b"v3".to_vec()),
                new_value: None,
            }
            .encode()
            .unwrap(),
        );
        assert!(matches!(
            cas_val,
            KvResponse::CompareAndSwap {
                swapped: true,
                revision: 5,
                current: None,
            }
        ));

        // Delete missing key leaves revision unchanged at 5
        let del_miss = sm.apply(
            tok(6),
            &KvCommand::Delete {
                key: b"missing".to_vec(),
            }
            .encode()
            .unwrap(),
        );
        assert!(matches!(
            del_miss,
            KvResponse::Delete {
                revision: 5,
                deleted: None
            }
        ));
    }

    #[test]
    fn mvcc_batch_scans_and_compaction_preserve_timeline() {
        let mut sm = RedbKvStateMachine::in_memory().expect("in_memory");
        let reader = sm.reader();

        for (op, k, v) in [
            (1_u64, "app/a", "v1"),
            (2, "app/a", "v2"),
            (3, "app/b", "b1"),
            (4, "app/a", "v3"),
        ] {
            let _ = sm.apply(
                tok(op),
                &KvCommand::Put {
                    key: k.as_bytes().to_vec(),
                    value: v.as_bytes().to_vec(),
                }
                .encode()
                .unwrap(),
            );
        }
        let _ = sm.apply(
            tok(5),
            &KvCommand::Delete {
                key: b"app/a".to_vec(),
            }
            .encode()
            .unwrap(),
        );

        // Rev 6: Batch multiple mutations under single revision 6
        let batch_res = sm.apply(
            tok(6),
            &KvCommand::Batch {
                mutations: vec![
                    KvMutation::Put {
                        key: b"app/c".to_vec(),
                        value: b"c1".to_vec(),
                    },
                    KvMutation::Put {
                        key: b"other/z".to_vec(),
                        value: b"z1".to_vec(),
                    },
                    KvMutation::Delete {
                        key: b"app/b".to_vec(),
                    },
                ],
            }
            .encode()
            .unwrap(),
        );
        assert!(matches!(
            batch_res,
            KvResponse::Batch {
                revision: 6,
                applied: 3
            }
        ));

        // Historical reads verify MVCC timeline across revisions 1..=6.
        assert_eq!(reader.get_at(b"app/a", 1).unwrap().unwrap().value, b"v1");
        assert_eq!(reader.get_at(b"app/a", 2).unwrap().unwrap().value, b"v2");
        assert_eq!(reader.get_at(b"app/a", 4).unwrap().unwrap().value, b"v3");
        assert!(reader.get_at(b"app/a", 5).unwrap().is_none());
        assert_eq!(reader.get_at(b"app/b", 3).unwrap().unwrap().value, b"b1");
        assert!(reader.get_at(b"app/b", 6).unwrap().is_none());

        let app_rev4: Vec<_> = reader
            .scan_prefix_at(b"app/", 4)
            .unwrap()
            .into_iter()
            .map(|e| (e.key, e.value))
            .collect();
        assert_eq!(
            app_rev4,
            vec![
                (b"app/a".to_vec(), b"v3".to_vec()),
                (b"app/b".to_vec(), b"b1".to_vec()),
            ]
        );

        let cur_range: Vec<_> = reader
            .scan_range(b"app/a", b"other/a")
            .unwrap()
            .into_iter()
            .map(|e| e.key)
            .collect();
        assert_eq!(cur_range, vec![b"app/c".to_vec()]);
        assert_eq!(reader.len().unwrap(), 2);

        // Reject compact beyond current revision.
        let bad_compact = sm.apply(
            tok(7),
            &KvCommand::Compact { up_to_revision: 99 }.encode().unwrap(),
        );
        assert!(matches!(bad_compact, KvResponse::Rejected { .. }));

        // Compact through revision 6 prunes stale history & tombstones, rejects < 6 queries.
        let compact_ok = sm.apply(
            tok(7),
            &KvCommand::Compact { up_to_revision: 6 }.encode().unwrap(),
        );
        assert!(matches!(
            compact_ok,
            KvResponse::Compact {
                compacted_revision: 6,
                pruned_entries,
            } if pruned_entries >= 4
        ));
        assert!(reader.get_at(b"app/a", 4).is_err());
        assert!(reader.scan_prefix_at(b"app/", 5).is_err());
        assert_eq!(reader.get_at(b"app/c", 6).unwrap().unwrap().value, b"c1");
    }

    #[test]
    fn canonical_snapshot_restore_and_disk_reopen_preserve_state() {
        let tmp = TempDbPath::new("durable");
        let snap_bytes = {
            let mut sm = RedbKvStateMachine::open(&tmp.0).expect("open disk redb");
            for i in 1..=4_u64 {
                let _ = sm.apply(
                    tok(i),
                    &KvCommand::Put {
                        key: format!("k-{i}").into_bytes(),
                        value: format!("val-{i}").into_bytes(),
                    }
                    .encode()
                    .unwrap(),
                );
            }
            let _ = sm.apply(
                tok(5),
                &KvCommand::Compact { up_to_revision: 2 }.encode().unwrap(),
            );
            sm.snapshot().expect("snapshot")
        };

        // Reopen from disk and compare canonical snapshot + reader state.
        let disk_reopened = RedbKvStateMachine::open(&tmp.0).expect("reopen disk redb");
        assert_eq!(disk_reopened.snapshot().expect("snapshot"), snap_bytes);
        assert_eq!(disk_reopened.reader().revision().unwrap(), 4);
        assert_eq!(disk_reopened.reader().compacted_revision().unwrap(), 2);
        assert_eq!(disk_reopened.reader().last_fencing_token().unwrap(), tok(5));

        // Restore into an independent in-memory DB.
        let mut target = RedbKvStateMachine::in_memory().expect("in_memory");
        target.restore(&snap_bytes).expect("restore");
        assert_eq!(target.snapshot().expect("snapshot"), snap_bytes);
        assert_eq!(
            target.reader().get(b"k-3").unwrap().unwrap().value,
            b"val-3"
        );
        assert_eq!(
            target.reader().get_at(b"k-2", 2).unwrap().unwrap().value,
            b"val-2"
        );

        // Corrupt magic rejected, empty snapshot resets clean.
        let mut bad = snap_bytes;
        if let Some(b0) = bad.first_mut() {
            *b0 ^= 0xFF;
        }
        assert!(target.restore(&bad).is_err());
        target.restore(&[]).expect("empty reset");
        assert!(target.reader().is_empty().unwrap());
        assert_eq!(target.reader().revision().unwrap(), 0);
    }

    #[test]
    fn a_snapshot_never_holds_a_record_that_restore_would_refuse() {
        let oversized = vec![0_u8; MAX_SNAPSHOT_RECORD_BYTES + 1];
        let error = write_len_prefixed_record(&mut Vec::new(), &oversized).expect_err("too large");
        assert!(error.to_string().contains("exceeds maximum"), "{error}");
    }

    fn run(sm: &mut RedbKvStateMachine, op: u64, command: &KvCommand) -> KvResponse {
        sm.apply(tok(op), &command.encode().expect("encode"))
    }

    fn put(key: &[u8], value: &[u8]) -> KvCommand {
        KvCommand::Put {
            key: key.to_vec(),
            value: value.to_vec(),
        }
    }

    /// Overwrites stored bytes, as disk corruption would.
    fn corrupt(sm: &RedbKvStateMachine, key: &[u8]) {
        let txn = sm.db.begin_write().expect("begin");
        {
            let mut current = txn.open_table(KV_CURRENT).expect("current");
            current.insert(key, &b"\xff"[..]).expect("insert");
            let mut history = txn.open_table(KV_HISTORY).expect("history");
            history.insert((key, 1), &b"\xff"[..]).expect("insert");
        }
        txn.commit().expect("commit");
    }

    fn corrupt_meta(sm: &RedbKvStateMachine, key: &str) {
        let txn = sm.db.begin_write().expect("begin");
        txn.open_table(KV_META)
            .expect("meta")
            .insert(key, &b"\xff"[..])
            .expect("insert");
        txn.commit().expect("commit");
    }

    #[test]
    fn a_command_that_cannot_be_decoded_is_rejected() {
        let mut sm = RedbKvStateMachine::in_memory().expect("in_memory");
        let response = sm.apply(tok(1), b"\xff\xff");
        assert!(
            matches!(&response, KvResponse::Rejected { reason } if reason.contains("invalid KvCommand")),
            "{response:?}"
        );
    }

    #[test]
    fn writes_that_change_nothing_keep_the_revision() {
        let mut sm = RedbKvStateMachine::in_memory().expect("in_memory");
        assert_eq!(
            run(&mut sm, 1, &KvCommand::Delete { key: b"a".to_vec() }),
            KvResponse::Delete {
                revision: 0,
                deleted: None
            }
        );
        assert_eq!(
            run(
                &mut sm,
                2,
                &KvCommand::Batch {
                    mutations: Vec::new()
                }
            ),
            KvResponse::Batch {
                revision: 0,
                applied: 0
            }
        );
        run(&mut sm, 3, &put(b"a", b"1"));
        run(&mut sm, 4, &KvCommand::Compact { up_to_revision: 1 });
        assert_eq!(
            run(&mut sm, 5, &KvCommand::Compact { up_to_revision: 1 }),
            KvResponse::Compact {
                compacted_revision: 1,
                pruned_entries: 0
            }
        );
    }

    #[test]
    fn a_swap_can_delete_or_confirm_absence() {
        let mut sm = RedbKvStateMachine::in_memory().expect("in_memory");
        let absent = KvCommand::CompareAndSwap {
            key: b"a".to_vec(),
            expected: CasCondition::MustNotExist,
            new_value: None,
        };
        assert!(matches!(
            run(&mut sm, 1, &absent),
            KvResponse::CompareAndSwap {
                swapped: true,
                current: None,
                ..
            }
        ));
        run(&mut sm, 2, &put(b"a", b"1"));
        let delete = KvCommand::CompareAndSwap {
            key: b"a".to_vec(),
            expected: CasCondition::ValueEquals(b"1".to_vec()),
            new_value: None,
        };
        assert!(matches!(
            run(&mut sm, 3, &delete),
            KvResponse::CompareAndSwap { swapped: true, .. }
        ));
        assert_eq!(sm.reader().get(b"a").expect("get"), None);
    }

    #[test]
    fn reads_report_corrupt_records() {
        let mut sm = RedbKvStateMachine::in_memory().expect("in_memory");
        run(&mut sm, 1, &put(b"a", b"1"));
        corrupt(&sm, b"a");
        let reader = sm.reader();
        assert!(reader.get(b"a").is_err());
        assert!(reader.get_at(b"a", 1).is_err());
        assert!(reader.scan_prefix(b"a").is_err());
        assert!(reader.scan_prefix_at(b"a", 1).is_err());
        assert!(reader.scan_range(b"a", b"b").is_err());
        assert!(sm.snapshot().is_err());
        assert!(matches!(
            run(&mut sm, 2, &put(b"a", b"2")),
            KvResponse::Rejected { .. }
        ));
        assert!(matches!(
            run(&mut sm, 3, &KvCommand::Compact { up_to_revision: 1 }),
            KvResponse::Rejected { .. }
        ));
    }

    #[test]
    fn reads_report_corrupt_metadata() {
        let sm = RedbKvStateMachine::in_memory().expect("in_memory");
        corrupt_meta(&sm, META_REVISION_KEY);
        corrupt_meta(&sm, META_TOKEN_KEY);
        assert!(sm.reader().revision().is_err());
        assert!(sm.reader().last_fencing_token().is_err());
    }

    #[test]
    fn missing_metadata_reads_as_the_initial_state() {
        let sm = RedbKvStateMachine::in_memory().expect("in_memory");
        let txn = sm.db.begin_write().expect("begin");
        txn.delete_table(KV_META).expect("delete");
        txn.open_table(KV_META).expect("recreate");
        txn.commit().expect("commit");
        assert_eq!(sm.reader().revision().expect("revision"), 0);
        assert_eq!(
            sm.reader().last_fencing_token().expect("token"),
            FencingToken::default()
        );
    }

    #[test]
    fn a_database_that_cannot_be_created_is_an_error() {
        let missing = std::env::temp_dir().join("membermesh-no-such-dir/kv.redb");
        assert!(RedbKvStateMachine::open(missing).is_err());
    }

    #[test]
    fn a_damaged_snapshot_is_refused() {
        let mut sm = RedbKvStateMachine::in_memory().expect("in_memory");
        run(&mut sm, 1, &put(b"a", b"1"));
        let good = sm.snapshot().expect("snapshot");
        let mut restored = RedbKvStateMachine::in_memory().expect("in_memory");

        for len in 1..good.len() {
            let truncated = good.get(..len).expect("prefix");
            assert!(restored.restore(truncated).is_err(), "kept {len} bytes");
        }
        let mut trailing = good.clone();
        trailing.push(0);
        let error = restored.restore(&trailing).expect_err("trailing");
        assert!(error.to_string().contains("trailing"), "{error}");
        let mut huge = good;
        // The first record length follows the 4-byte magic and seven u64 header fields.
        huge.get_mut(60..64)
            .expect("length")
            .copy_from_slice(&u32::MAX.to_le_bytes());
        let error = restored.restore(&huge).expect_err("huge record");
        assert!(error.to_string().contains("exceeds maximum"), "{error}");
    }

    #[test]
    fn a_failing_snapshot_stream_is_reported() {
        struct Broken;
        impl Read for Broken {
            fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
                Err(std::io::Error::other("unplugged"))
            }
        }
        impl Write for Broken {
            fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
                Err(std::io::Error::other("unplugged"))
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        let sm = RedbKvStateMachine::in_memory().expect("in_memory");
        assert!(sm.encode_snapshot(&mut Broken).is_err());
        assert!(sm.decode_snapshot(&mut Broken).is_err());
    }

    #[test]
    fn a_prefix_of_all_ff_bytes_has_no_upper_bound() {
        assert_eq!(prefix_upper_bound(&[0xff, 0xff]), None);
        assert_eq!(prefix_upper_bound(&[1, 0xff]), Some(vec![2]));
        let mut sm = RedbKvStateMachine::in_memory().expect("in_memory");
        run(&mut sm, 1, &put(&[0xff, 1], b"v"));
        assert_eq!(sm.reader().scan_prefix(&[0xff]).expect("scan").len(), 1);
        assert_eq!(
            sm.reader().scan_prefix_at(&[0xff], 1).expect("scan").len(),
            1
        );
    }
}
