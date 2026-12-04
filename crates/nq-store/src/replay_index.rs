//! Exact predecessor identity lookup for a successor store.

use super::*;
use std::fs::{File, Metadata, OpenOptions};

const INDEX_SCHEMA: &str = "
CREATE TABLE generation(ordinal INTEGER PRIMARY KEY, seal TEXT NOT NULL UNIQUE, projection_digest TEXT) STRICT;
CREATE TABLE provider_replay(
    intake_id TEXT PRIMARY KEY,
    replay_digest TEXT NOT NULL,
    replay_result BLOB
) WITHOUT ROWID, STRICT;
CREATE TABLE identity_key(
    kind TEXT NOT NULL,
    identity TEXT NOT NULL,
    archive_seal TEXT NOT NULL REFERENCES generation(seal),
    intake_id TEXT REFERENCES provider_replay(intake_id),
    PRIMARY KEY(kind, identity)
) WITHOUT ROWID, STRICT;
";

/// Versioned commitment to one archive's complete provider intake projection.
pub const REPLAY_PROJECTION_SCHEMA: &str = "nq.archive-replay-commitment/v1";

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ReplayProjectionCommitment {
    pub projection_digest: String,
    pub intake_count: u64,
    pub retired_count: u64,
    pub key_count: u64,
}

struct ProjectionHasher {
    digest: Sha256,
    intake_count: u64,
    retired_count: u64,
    key_count: u64,
}

impl ProjectionHasher {
    fn new() -> Self {
        let mut digest = Sha256::new();
        digest.update(REPLAY_PROJECTION_SCHEMA.as_bytes());
        digest.update(b"\n");
        Self {
            digest,
            intake_count: 0,
            retired_count: 0,
            key_count: 0,
        }
    }

    fn add(&mut self, row: &ProviderReplayIdentity) -> Result<(), StoreError> {
        self.digest.update(
            nq_protocol::canonical_json_bytes(row)
                .map_err(|error| StoreError::CanonicalJson(error.to_string()))?,
        );
        self.digest.update(b"\n");
        self.intake_count += 1;
        self.retired_count += u64::from(row.retired_identity_digest.is_some());
        self.key_count += row.keys().iter().filter(|(_, key)| key.is_some()).count() as u64;
        Ok(())
    }

    fn finish(self) -> ReplayProjectionCommitment {
        ReplayProjectionCommitment {
            projection_digest: format!("sha256:{:x}", self.digest.finalize()),
            intake_count: self.intake_count,
            retired_count: self.retired_count,
            key_count: self.key_count,
        }
    }
}

impl ProviderReplayIdentity {
    fn keys(&self) -> [(&str, Option<&str>); 7] {
        [
            ("intake", Some(&self.intake_id)),
            ("idempotency", Some(&self.idempotency_key)),
            ("attempt", Some(&self.attempt_id)),
            ("request", Some(&self.request_id)),
            ("run", Some(&self.run_id)),
            ("submission", self.submission_id.as_deref()),
            ("report", self.report_id.as_deref()),
        ]
    }
}

impl Store {
    /// Recompute the versioned projection from the selected source snapshot.
    pub fn provider_replay_commitment(&self) -> Result<ReplayProjectionCommitment, StoreError> {
        let mut hasher = ProjectionHasher::new();
        self.visit_provider_replay_identities(|row| hasher.add(&row))?;
        Ok(hasher.finish())
    }
}

/// Exact archive boundary recorded in the successor's main database.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReplayActivation {
    pub index_digest: String,
    pub archive_seals: Vec<String>,
}

pub(super) const ACTIVATION_SCHEMA: &str = "
CREATE TABLE replay_activation (
    singleton INTEGER PRIMARY KEY CHECK(singleton=1),
    binding BLOB NOT NULL
) STRICT;
CREATE TABLE replay_successor_stage (
    singleton INTEGER PRIMARY KEY CHECK(singleton=1)
) STRICT;
CREATE TRIGGER replay_successor_no_unstage BEFORE DELETE ON replay_successor_stage
BEGIN SELECT RAISE(ABORT,'successor staging is immutable'); END;
CREATE TRIGGER replay_successor_no_unstage_update BEFORE UPDATE ON replay_successor_stage
BEGIN SELECT RAISE(ABORT,'successor staging is immutable'); END;
CREATE TABLE replay_rollover_fence (
    singleton INTEGER PRIMARY KEY CHECK(singleton=1),
    handoff_id TEXT NOT NULL,
    successor_genesis_id TEXT,
    successor_fingerprint TEXT
) STRICT;
CREATE TRIGGER replay_rollover_no_intake BEFORE INSERT ON provider_intake_attempts
WHEN EXISTS(SELECT 1 FROM replay_rollover_fence)
  OR (EXISTS(SELECT 1 FROM replay_successor_stage) AND NOT EXISTS(SELECT 1 FROM replay_activation))
BEGIN SELECT RAISE(ABORT,'predecessor is fenced for rollover'); END;
CREATE TRIGGER replay_rollover_no_run BEFORE INSERT ON watcher_runs
WHEN EXISTS(SELECT 1 FROM replay_rollover_fence)
  OR (EXISTS(SELECT 1 FROM replay_successor_stage) AND NOT EXISTS(SELECT 1 FROM replay_activation))
BEGIN SELECT RAISE(ABORT,'predecessor is fenced for rollover'); END;
CREATE TRIGGER replay_activation_no_update BEFORE UPDATE ON replay_activation
BEGIN SELECT RAISE(ABORT,'replay activation is immutable'); END;
CREATE TRIGGER replay_activation_no_delete BEFORE DELETE ON replay_activation
BEGIN SELECT RAISE(ABORT,'replay activation is immutable'); END;
";

pub(super) fn has_schema(connection: &Connection) -> Result<bool, StoreError> {
    Ok(connection.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name='replay_activation')",
        [], |row| row.get(0),
    )?)
}

/// Durable handoff fence and the sole successor it admits.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct RolloverFence {
    pub handoff_id: String,
    pub successor_genesis_id: Option<String>,
    pub successor_fingerprint: Option<String>,
}

pub(super) fn staged(connection: &Connection) -> Result<bool, StoreError> {
    if !has_schema(connection)? {
        return Ok(false);
    }
    Ok(connection.query_row(
        "SELECT EXISTS(SELECT 1 FROM replay_successor_stage)",
        [],
        |row| row.get(0),
    )?)
}

pub(super) fn fence(connection: &Connection) -> Result<Option<RolloverFence>, StoreError> {
    if !has_schema(connection)? {
        return Ok(None);
    }
    Ok(connection
        .query_row(
            "SELECT handoff_id,successor_genesis_id,successor_fingerprint FROM replay_rollover_fence",
            [],
            |row| {
                Ok(RolloverFence {
                    handoff_id: row.get(0)?,
                    successor_genesis_id: row.get(1)?,
                    successor_fingerprint: row.get(2)?,
                })
            },
        )
        .optional()?)
}

pub(super) fn ever_acquired(connection: &Connection) -> Result<bool, StoreError> {
    Ok(connection.query_row(
        "SELECT EXISTS(SELECT 1 FROM watcher_runs)
           OR EXISTS(SELECT 1 FROM sqlite_sequence WHERE name='provider_intake_attempts' AND seq>0)
           OR EXISTS(SELECT 1 FROM local_successor_acquisition_intents)",
        [],
        |row| row.get(0),
    )?)
}

pub(super) fn binding(connection: &Connection) -> Result<Option<ReplayActivation>, StoreError> {
    if !has_schema(connection)? {
        return Ok(None);
    }
    let bytes: Option<Vec<u8>> = connection
        .query_row(
            "SELECT binding FROM replay_activation WHERE singleton=1",
            [],
            |row| row.get(0),
        )
        .optional()?;
    let Some(bytes) = bytes else {
        return Ok(None);
    };
    let canonical = CanonicalDocument::from_canonical_bytes(bytes)?;
    let activation = serde_json::from_slice(canonical.as_bytes())
        .map_err(|error| StoreError::Integrity(format!("invalid replay activation: {error}")))?;
    Ok(Some(activation))
}

/// Adjacent local path of an activated successor replay index.
pub fn index_path(database: &Path) -> PathBuf {
    let mut path = database.as_os_str().to_owned();
    path.push(".replay.sqlite");
    path.into()
}

#[derive(Serialize, serde::Deserialize)]
pub(super) struct HistoricalReplay {
    pub(super) acknowledgment: DurableIntakeAcknowledgment,
    pub(super) canonical_result: String,
    pub(super) receipt: CollectionReceipt,
    pub(super) diagnostic_artifact_id: Option<Sha256Digest>,
}

pub(super) struct ReplayIndex {
    connection: Connection,
    path: PathBuf,
    stamp: Metadata,
}

impl std::fmt::Debug for ReplayIndex {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReplayIndex")
            .field("path", &self.path)
            .finish_non_exhaustive()
    }
}

fn stamp(stat: &Metadata) -> (u64, u64, u64, i64, i64, i64, i64) {
    (
        stat.dev(),
        stat.ino(),
        stat.len(),
        stat.ctime(),
        stat.ctime_nsec(),
        stat.mtime(),
        stat.mtime_nsec(),
    )
}

fn file_digest(path: &Path) -> Result<(String, Metadata), StoreError> {
    let before = std::fs::symlink_metadata(path)?;
    if !before.file_type().is_file() {
        return Err(StoreError::Integrity(
            "replay index is not a regular file".into(),
        ));
    }
    let mut input = File::open(path)?;
    let mut hash = Sha256::new();
    std::io::copy(&mut input, &mut hash)?;
    if stamp(&before) != stamp(&input.metadata()?) {
        return Err(StoreError::Integrity(
            "replay index changed while hashing".into(),
        ));
    }
    Ok((format!("sha256:{:x}", hash.finalize()), before))
}

impl ReplayIndex {
    pub(super) fn open(path: &Path, digest: &str) -> Result<Self, StoreError> {
        let (actual, stat) = file_digest(path)?;
        if actual != digest {
            return Err(StoreError::Integrity(
                "historical replay index digest mismatch".into(),
            ));
        }
        let mut wal = path.as_os_str().to_owned();
        wal.push("-wal");
        match std::fs::symlink_metadata(Path::new(&wal)) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
            Ok(_) => return Err(StoreError::Integrity("unexpected replay index WAL".into())),
        }
        let connection = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        connection.execute_batch("PRAGMA query_only=ON; BEGIN DEFERRED")?;
        let index = Self {
            connection,
            path: path.to_owned(),
            stamp: stat,
        };
        index.check_unchanged()?;
        Ok(index)
    }

    pub(super) fn check_unchanged(&self) -> Result<(), StoreError> {
        if stamp(&self.stamp) != stamp(&std::fs::symlink_metadata(&self.path)?) {
            return Err(StoreError::Integrity(
                "historical replay index changed after admission".into(),
            ));
        }
        Ok(())
    }

    pub(super) fn seals(&self) -> Result<Vec<String>, StoreError> {
        let mut statement = self
            .connection
            .prepare("SELECT seal FROM generation ORDER BY ordinal")?;
        Ok(statement
            .query_map([], |row| row.get(0))?
            .collect::<Result<_, _>>()?)
    }

    pub(super) fn lookup(
        &self,
        kind: &str,
        key: &str,
    ) -> Result<Option<(String, Option<String>)>, StoreError> {
        self.check_unchanged()?;
        let entry = self
            .connection
            .query_row(
                "SELECT archive_seal,intake_id FROM identity_key WHERE kind=?1 AND identity=?2",
                [kind, key],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        self.check_unchanged()?;
        Ok(entry)
    }

    pub(super) fn preflight(
        &self,
        input: &ProviderIntakeInput,
    ) -> Result<Option<HistoricalReplay>, StoreError> {
        let mut owner = None;
        for (kind, key) in [
            ("intake", input.intake_id.as_str()),
            ("idempotency", &input.idempotency_key),
            ("attempt", &input.attempt_id),
            ("request", &input.request_id),
        ] {
            let Some((_, intake_id)) = self.lookup(kind, key)? else {
                continue;
            };
            // Legacy records reserve their known identities without synthesizing
            // a provider acknowledgment or recreating expired content.
            let Some(intake_id) = intake_id else {
                return Err(StoreError::ReplayConflict(format!(
                    "identity {kind} belongs to a legacy predecessor run"
                )));
            };
            if owner
                .as_ref()
                .is_some_and(|existing| existing != &intake_id)
            {
                return Err(StoreError::ReplayConflict(
                    "intake keys name different predecessors".into(),
                ));
            }
            owner = Some(intake_id);
        }
        let Some(owner) = owner else {
            return Ok(None);
        };
        let (digest, result): (String, Option<Vec<u8>>) = self.connection.query_row(
            "SELECT replay_digest,replay_result FROM provider_replay WHERE intake_id=?1",
            [&owner],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        self.check_unchanged()?;
        if digest != provider_intake_digests(input)?.replay_digest {
            return Err(StoreError::ReplayConflict(format!(
                "conflicting use of historical intake {owner}"
            )));
        }
        let result = result.ok_or(StoreError::HistoricalEvidenceExpired(owner))?;
        let historical = serde_json::from_slice(&result).map_err(|error| {
            StoreError::Integrity(format!("invalid historical replay result: {error}"))
        })?;
        Ok(Some(historical))
    }
}

fn insert_key(
    transaction: &Transaction<'_>,
    kind: &str,
    key: &str,
    seal: &str,
    intake_id: Option<&str>,
) -> Result<(), StoreError> {
    transaction.execute(
        "INSERT INTO identity_key VALUES(?1,?2,?3,?4)",
        params![kind, key, seal, intake_id],
    )?;
    Ok(())
}

/// Builds the exact index from independently verified predecessor snapshots.
/// A builder owns a private unpublished SQLite file.
pub struct ReplayIndexBuilder {
    path: PathBuf,
    connection: Connection,
}

impl ReplayIndexBuilder {
    pub fn create(path: &Path) -> Result<Self, StoreError> {
        use std::os::unix::fs::OpenOptionsExt;
        OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(path)?;
        let connection = Connection::open(path)?;
        connection.execute_batch(
            "PRAGMA foreign_keys=ON; PRAGMA journal_mode=DELETE; PRAGMA synchronous=FULL;",
        )?;
        connection.execute_batch(INDEX_SCHEMA)?;
        Ok(Self {
            path: path.to_owned(),
            connection,
        })
    }

    /// Copy an exact prior index into private staging for the next generation.
    /// The archived activation pins the copied bytes and full predecessor set.
    pub fn continue_from(
        path: &Path,
        prior: &Path,
        expected: &ReplayActivation,
    ) -> Result<Self, StoreError> {
        use std::os::unix::fs::OpenOptionsExt;
        let mut destination = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(path)?;
        std::io::copy(&mut File::open(prior)?, &mut destination)?;
        destination.sync_all()?;
        drop(destination);
        let checked = ReplayIndex::open(path, &expected.index_digest)?;
        if checked.seals()? != expected.archive_seals {
            return Err(StoreError::Integrity(
                "copied replay index disagrees with predecessor lineage".into(),
            ));
        }
        drop(checked);
        let connection = Connection::open(path)?;
        connection.execute_batch(
            "PRAGMA foreign_keys=ON; PRAGMA journal_mode=DELETE; PRAGMA synchronous=FULL;",
        )?;
        Ok(Self {
            path: path.to_owned(),
            connection,
        })
    }

    /// Limit growth of the staged index. A capacity failure aborts its append.
    pub fn limit_bytes(&self, bytes: u64) -> Result<(), StoreError> {
        let size: u64 = self
            .connection
            .query_row("PRAGMA page_size", [], |r| r.get(0))?;
        let pages = bytes / size;
        if pages == 0 || pages > u32::MAX.into() {
            return Err(StoreError::Invariant(
                "invalid replay index byte budget".into(),
            ));
        }
        let applied: u64 =
            self.connection
                .query_row(&format!("PRAGMA max_page_count={pages}"), [], |r| r.get(0))?;
        if applied > pages {
            return Err(StoreError::Invariant(
                "prior replay index exceeds the staging byte budget".into(),
            ));
        }
        Ok(())
    }

    fn append_generation(
        &mut self,
        seal: &str,
        predecessors: Option<&ReplayActivation>,
        write: impl FnOnce(&Transaction<'_>) -> Result<(), StoreError>,
    ) -> Result<(), StoreError> {
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let seals = transaction
            .prepare("SELECT seal FROM generation ORDER BY ordinal")?
            .query_map([], |row| row.get::<_, String>(0))?
            .collect::<Result<Vec<_>, _>>()?;
        if seals != predecessors.map_or(&[][..], |binding| binding.archive_seals.as_slice()) {
            return Err(StoreError::Integrity(
                "archive does not continue the complete indexed predecessor chain".into(),
            ));
        }
        transaction.execute("INSERT INTO generation(seal) VALUES(?1)", [seal])?;
        write(&transaction)?;
        transaction.commit()?;
        Ok(())
    }

    /// Append one verified generation with no duplicate identity ownership.
    pub fn append_verified_archive(&mut self, seal: &str, store: &Store) -> Result<(), StoreError> {
        if store.retention_boundary()?.generation > 0
            && store.connection.query_row(
                "SELECT EXISTS(SELECT 1 FROM upgrade_receipts WHERE from_schema_version=3)",
                [],
                |row| row.get::<_, bool>(0),
            )?
        {
            return Err(StoreError::Integrity(
                "cannot prove legacy predecessor completeness after expiry of a v3 migration"
                    .into(),
            ));
        }
        let predecessors = store.replay_activation()?;
        let expected = store.provider_replay_commitment()?;
        self.append_generation(seal, predecessors.as_ref(), |transaction| {
            let mut projected = ProjectionHasher::new();
            store.visit_provider_replay_identities::<StoreError>(|row| {
                let result = if row.retired_identity_digest.is_some() {
                    None
                } else {
                    let (acknowledgment, canonical_result) =
                        provider_acknowledgment_for_intake(&store.connection, &row.intake_id)?
                            .ok_or_else(|| {
                                StoreError::Integrity(
                                    "historical replay lacks its acknowledgment".into(),
                                )
                            })?;
                    let receipt = collection_receipt_for_run(&store.connection, &row.run_id)?;
                    Some(
                        serde_json::to_vec(&HistoricalReplay {
                            acknowledgment,
                            canonical_result: String::from_utf8(canonical_result.as_bytes().to_vec())
                            .map_err(|error| StoreError::Integrity(error.to_string()))?,
                            receipt,
                            diagnostic_artifact_id: store.diagnostic_artifact_id_for_run(&row.run_id)?,
                        })
                        .map_err(|error| StoreError::Integrity(error.to_string()))?,
                    )
                };
                transaction.execute(
                    "INSERT INTO provider_replay VALUES(?1,?2,?3)",
                    params![row.intake_id, row.replay_digest, result],
                )?;
                for (kind, key) in row.keys() {
                    if let Some(key) = key {
                        insert_key(transaction, kind, key, seal, Some(&row.intake_id))?;
                        let actual: (String,String) = transaction.query_row(
                            "SELECT archive_seal,intake_id FROM identity_key WHERE kind=?1 AND identity=?2",
                            [kind,key], |row| Ok((row.get(0)?,row.get(1)?)),
                        )?;
                        if actual.0 != seal || actual.1 != row.intake_id {
                            return Err(StoreError::Integrity("replay index readback disagrees with source identity".into()));
                        }
                    }
                }
                projected.add(&row)?;
                Ok(())
            })?;
            if projected.finish() != expected {
                return Err(StoreError::Integrity("replay index projection changed during construction".into()));
            }
            transaction.execute("UPDATE generation SET projection_digest=?1 WHERE seal=?2",
                params![expected.projection_digest,seal])?;
            let mut legacy = store.connection.prepare(
                "SELECT w.run_id,w.request_id,s.submission_id,r.report_id
                 FROM legacy_v3_watcher_run_intake_gaps g
                 JOIN watcher_runs w ON w.run_id=g.run_id
                 LEFT JOIN raw_submissions s ON s.run_id=w.run_id
                 LEFT JOIN admitted_reports r ON r.submission_id=s.submission_id",
            )?;
            let mut rows = legacy.query([])?;
            while let Some(row) = rows.next()? {
                for (column, kind) in ["run", "request", "submission", "report"]
                    .into_iter()
                    .enumerate()
                {
                    if let Some(key) = row.get::<_, Option<String>>(column)? {
                        insert_key(transaction, kind, &key, seal, None)?;
                    }
                }
            }
            let mut intents = store.connection.prepare(
                "SELECT acquisition_id,run_id,intake_id FROM local_successor_acquisition_intents"
            )?;
            let mut rows = intents.query([])?;
            while let Some(row) = rows.next()? {
                let acquisition: String = row.get(0)?;
                let run: String = row.get(1)?;
                let intake: String = row.get(2)?;
                insert_key(transaction, "acquisition", &acquisition, seal, None)?;
                for (kind, key) in [("run", &run), ("intake", &intake)] {
                    let reserved: Option<(String, Option<String>)> = transaction.query_row(
                        "SELECT archive_seal,intake_id FROM identity_key WHERE kind=?1 AND identity=?2",
                        [kind,key], |row| Ok((row.get(0)?,row.get(1)?)),
                    ).optional()?;
                    if let Some((archive, owner)) = reserved {
                        if archive != seal || owner.as_deref() != Some(intake.as_str()) {
                            return Err(StoreError::ReplayConflict("inconsistent diagnostic predecessor reservation".into()));
                        }
                    } else {
                        insert_key(transaction,kind,key,seal,None)?;
                    }
                }
            }
            Ok(())
        })
    }

    pub fn finish(self) -> Result<String, StoreError> {
        self.connection.close().map_err(|(_, error)| error)?;
        File::open(&self.path)?.sync_all()?;
        Ok(file_digest(&self.path)?.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn exact_key_lookup_refuses_legacy_reuse_and_checks_pinned_contents() {
        let root = tempdir().unwrap();
        let path = root.path().join("replay.sqlite");
        let mut builder = ReplayIndexBuilder::create(&path).unwrap();
        builder
            .append_generation("archive-one", None, |transaction| {
                insert_key(transaction, "request", "old-request", "archive-one", None)
            })
            .unwrap();
        let digest = builder.finish().unwrap();
        let index = ReplayIndex::open(&path, &digest).unwrap();
        assert!(index.lookup("request", "new-request").unwrap().is_none());
        assert!(index.lookup("request", "old-request").unwrap().is_some());
        drop(index);

        let connection = rusqlite::Connection::open(&path).unwrap();
        connection.execute("DELETE FROM identity_key", []).unwrap();
        drop(connection);
        assert!(ReplayIndex::open(&path, &digest).is_err());
    }
}
