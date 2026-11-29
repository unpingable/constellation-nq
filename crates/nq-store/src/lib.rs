#![allow(missing_docs, clippy::doc_markdown, clippy::missing_errors_doc)]

//! Durable, profile-neutral storage for nq-ng.
//!
//! The schema deliberately separates byte-for-byte custody from admitted semantic
//! evidence. Durable facts are append-only. The two mutable tables are explicitly
//! rebuildable pointers to the latest finding and status events.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use chrono::{SecondsFormat, Utc};
use nq_protocol::Sha256Digest;
use rusqlite::{
    Connection, OpenFlags, OptionalExtension, Transaction, TransactionBehavior, params,
};
use serde::Serialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use thiserror::Error;

pub mod capacity;
#[doc(hidden)]
pub mod operation_timing;
mod full_validation;
pub use full_validation::FullValidation;
mod history_scope;
mod retention;
pub use retention::{
    CapacityReport, ExpiryCandidates, ResidueCounts, RetentionBoundary, RetentionReport, RetentionResult,
};

pub use history_scope::{
    EvaluationHead, FullValidationReason, HistoryFrontier, LineageHead, OpenValidation,
    RetentionWitness, SQL_WORK_TICK, SemanticCertification, SemanticState, TableFrontier, VALIDATION_RULES,
    VALIDATION_WATERMARK_SCHEMA, ValidationWatermark, sql_work_count, start_sql_work_count,
    stop_sql_work_count, watermark_path,
};
/// Every append-only history table a validation watermark covers.
pub const HISTORY_TABLE_NAMES: &[&str] = history_scope::HISTORY_TABLES;
use history_scope::{Scope, StoreIdentity};

const SCHEMA: &str = include_str!("schema.sql");
// Pinned public predecessor accepted only by the explicit v5-to-v12 and
// v12-to-v13 migration paths. Normal store opens never use this artifact.
const SCHEMA_V13: &str = include_str!("schema_v13.sql");
const SCHEMA_V13_TO_V14_RETENTION: &str = include_str!("schema_v13_to_v14_retention.sql");
// Pinned bounded-retention predecessor accepted only by the explicit
// v14-to-v15 declared-holes migration. Normal store opens never use it.
const SCHEMA_V14: &str = include_str!("schema_v14.sql");
const SCHEMA_V14_TO_V15_HOLES: &str = include_str!("schema_v14_to_v15_holes.sql");
const SCHEMA_V12: &str = include_str!("schema_v12.sql");
const SCHEMA_V3: &str = include_str!("schema_v3.sql");
const SCHEMA_V4: &str = include_str!("schema_v4.sql");
const SCHEMA_V5: &str = include_str!("schema_v5.sql");
const SCHEMA_V3_TO_V4_PROVIDER: &str = include_str!("schema_v3_to_v4_provider.sql");
const SCHEMA_V4_TO_V5_DIAGNOSTIC_ARTIFACTS: &str =
    include_str!("schema_v4_to_v5_diagnostic_artifacts.sql");
const SCHEMA_V5_TO_V12_LOCAL_CHECKS_NOTIFICATIONS: &str =
    include_str!("schema_v5_to_v12_local_checks_notifications.sql");
const SCHEMA_V12_TO_V13_LOCAL_SUCCESSOR: &str =
    include_str!("schema_v12_to_v13_local_successor.sql");
const APPLICATION_ID: i64 = 1_313_951_303;

const SCHEMA_METADATA_V4: &str = r"CREATE TABLE schema_metadata (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    product TEXT NOT NULL CHECK (product = 'nq-ng'),
    schema_version INTEGER NOT NULL CHECK (schema_version = 4),
    -- Digest of the exact schema.sql artifact compiled into the writing binary.
    -- Rejects stale provisional-candidate databases at startup; it is NOT a
    -- tamper attestation of the live SQLite schema (which the structural
    -- fingerprint checks separately).
    schema_artifact_digest TEXT NOT NULL CHECK (length(schema_artifact_digest) = 71 AND substr(schema_artifact_digest, 1, 7) = 'sha256:'),
    initialized_at TEXT NOT NULL
) STRICT;";

const SCHEMA_METADATA_V4_TRIGGERS: &str = "CREATE TRIGGER immutable_schema_metadata_update BEFORE UPDATE ON schema_metadata BEGIN SELECT RAISE(ABORT, 'append-only table'); END;\n\
     CREATE TRIGGER immutable_schema_metadata_delete BEFORE DELETE ON schema_metadata BEGIN SELECT RAISE(ABORT, 'append-only table'); END;";

const SCHEMA_METADATA_V5: &str = r"CREATE TABLE schema_metadata (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    product TEXT NOT NULL CHECK (product = 'nq-ng'),
    schema_version INTEGER NOT NULL CHECK (schema_version = 5),
    -- Digest of the exact schema.sql artifact compiled into the writing binary.
    -- Rejects stale provisional-candidate databases at startup; it is NOT a
    -- tamper attestation of the live SQLite schema (which the structural
    -- fingerprint checks separately).
    schema_artifact_digest TEXT NOT NULL CHECK (length(schema_artifact_digest) = 71 AND substr(schema_artifact_digest, 1, 7) = 'sha256:'),
    initialized_at TEXT NOT NULL
) STRICT;";

const SCHEMA_METADATA_V5_TRIGGERS: &str = "CREATE TRIGGER immutable_schema_metadata_update BEFORE UPDATE ON schema_metadata BEGIN SELECT RAISE(ABORT, 'append-only table'); END;\n\
     CREATE TRIGGER immutable_schema_metadata_delete BEFORE DELETE ON schema_metadata BEGIN SELECT RAISE(ABORT, 'append-only table'); END;";

const SCHEMA_METADATA_V12: &str = r"CREATE TABLE schema_metadata (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    product TEXT NOT NULL CHECK (product = 'nq-ng'),
    schema_version INTEGER NOT NULL CHECK (schema_version = 12),
    -- Digest of the exact schema.sql artifact compiled into the writing binary.
    -- Rejects stale provisional-candidate databases at startup; it is NOT a
    -- tamper attestation of the live SQLite schema (which the structural
    -- fingerprint checks separately).
    schema_artifact_digest TEXT NOT NULL CHECK (length(schema_artifact_digest) = 71 AND substr(schema_artifact_digest, 1, 7) = 'sha256:'),
    initialized_at TEXT NOT NULL
) STRICT;";

const SCHEMA_METADATA_V12_TRIGGERS: &str = SCHEMA_METADATA_V5_TRIGGERS;

const SCHEMA_METADATA_V13: &str = r"CREATE TABLE schema_metadata (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    product TEXT NOT NULL CHECK (product = 'nq-ng'),
    schema_version INTEGER NOT NULL CHECK (schema_version = 13),
    -- Digest of the exact schema.sql artifact compiled into the writing binary.
    -- Rejects stale provisional-candidate databases at startup; it is NOT a
    -- tamper attestation of the live SQLite schema (which the structural
    -- fingerprint checks separately).
    schema_artifact_digest TEXT NOT NULL CHECK (length(schema_artifact_digest) = 71 AND substr(schema_artifact_digest, 1, 7) = 'sha256:'),
    initialized_at TEXT NOT NULL
) STRICT;";
const SCHEMA_METADATA_V14: &str = r"CREATE TABLE schema_metadata (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    product TEXT NOT NULL CHECK (product = 'nq-ng'),
    schema_version INTEGER NOT NULL CHECK (schema_version = 14),
    -- Digest of the exact schema.sql artifact compiled into the writing binary.
    -- Rejects stale provisional-candidate databases at startup; it is NOT a
    -- tamper attestation of the live SQLite schema (which the structural
    -- fingerprint checks separately).
    schema_artifact_digest TEXT NOT NULL CHECK (length(schema_artifact_digest) = 71 AND substr(schema_artifact_digest, 1, 7) = 'sha256:'),
    initialized_at TEXT NOT NULL
) STRICT;";

const SCHEMA_METADATA_V15: &str = r"CREATE TABLE schema_metadata (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    product TEXT NOT NULL CHECK (product = 'nq-ng'),
    schema_version INTEGER NOT NULL CHECK (schema_version = 15),
    -- Digest of the exact schema.sql artifact compiled into the writing binary.
    -- Rejects stale provisional-candidate databases at startup; it is NOT a
    -- tamper attestation of the live SQLite schema (which the structural
    -- fingerprint checks separately).
    schema_artifact_digest TEXT NOT NULL CHECK (length(schema_artifact_digest) = 71 AND substr(schema_artifact_digest, 1, 7) = 'sha256:'),
    initialized_at TEXT NOT NULL
) STRICT;";

/// Exact schema-artifact digest of the qualified v0.1.0 store. It is retained
/// only to validate an explicit v3-to-v4 upgrade source; normal opening never
/// interprets v3 bytes as current storage.
pub const SCHEMA_V3_ARTIFACT_DIGEST: &str =
    "sha256:3ea4295c7574ed41cc9d4389a216c21103a5b3851509988e300e788292f657e2";

/// Exact schema-artifact digest of the qualified schema-v4 store. It is
/// retained only to validate an explicit v4-to-v5 upgrade source.
pub const SCHEMA_V4_ARTIFACT_DIGEST: &str =
    "sha256:649b514a7cacddf4dbd55dad587947edd8499e9dc1ee6785370654075951cfa1";

/// Exact public schema-v5 artifact accepted as the sole source of the direct
/// additive upgrade. Private lineage versions 6 through 11 are not inputs.
pub const SCHEMA_V5_ARTIFACT_DIGEST: &str =
    "sha256:91455172d1bed3b5e67ae25b7122015fc3d1197ab9b676511a938d4eb658e94b";

/// Exact public schema-v12 artifact accepted only as the direct predecessor of
/// the additive local-successor fence migration.
pub const SCHEMA_V13_ARTIFACT_DIGEST: &str =
    "sha256:ff0963409ac50369d83c6ba9b74041c5eb67d738d97d3c93e30c22aa709f75a7";

/// Exact schema-v14 (bounded retention, strict prefix) artifact accepted only
/// as the direct predecessor of the declared-holes migration.
pub const SCHEMA_V14_ARTIFACT_DIGEST: &str =
    "sha256:fc09a12bbfbacaa6522c46524a7e96be8bade5801484c89150a9a4f1557802b5";

pub const SCHEMA_V12_ARTIFACT_DIGEST: &str =
    "sha256:3a24b66098fb645a0facdb9bb8cae56ba52c5e2930b7c3e33d8dcfa253736064";

/// Schema tag bound into every admission-context digest preimage. Bump only when
/// the constituent set or its canonicalization changes.
pub const ADMISSION_CONTEXT_SCHEMA: &str = "nq-ng.admission_context.v1";

/// Version of the persisted admitted-judgment representation. Bound into every
/// `judgment_digest` and stored beside the judgment so 3B verification pins the
/// exact format it is checking.
pub const JUDGMENT_SCHEMA_VERSION: &str = "nq-ng.judgment.v1";

/// First exact NQ provider-intake custody representation.
pub const PROVIDER_INTAKE_SCHEMA: &str = "nq.provider_intake.v1";

/// First exact durable-processing acknowledgment representation.
pub const PROVIDER_INTAKE_ACK_SCHEMA: &str = "nq.provider_intake_ack.v1";

/// Closed derivation law for the admitted local helper provider's semantics.
pub const LOCAL_PROVIDER_SEMANTIC_SCHEMA: &str = "nq.local_provider_semantics.v1";

/// NQ-derived, local-helper-only provider admission representation.
pub const LOCAL_PROVIDER_ADMISSION_SCHEMA: &str = "nq.local_provider_admission.v1";
static EXPECTED_SCHEMA_FINGERPRINT: LazyLock<Result<String, String>> = LazyLock::new(|| {
    let connection = Connection::open_in_memory().map_err(|error| error.to_string())?;
    connection
        .execute_batch(SCHEMA)
        .map_err(|error| error.to_string())?;
    schema_fingerprint(&connection).map_err(|error| error.to_string())
});
static EXPECTED_SCHEMA_V3_FINGERPRINT: LazyLock<Result<String, String>> = LazyLock::new(|| {
    let connection = Connection::open_in_memory().map_err(|error| error.to_string())?;
    connection
        .execute_batch(SCHEMA_V3)
        .map_err(|error| error.to_string())?;
    schema_fingerprint(&connection).map_err(|error| error.to_string())
});
static EXPECTED_SCHEMA_V4_FINGERPRINT: LazyLock<Result<String, String>> = LazyLock::new(|| {
    let connection = Connection::open_in_memory().map_err(|error| error.to_string())?;
    connection
        .execute_batch(SCHEMA_V4)
        .map_err(|error| error.to_string())?;
    schema_fingerprint(&connection).map_err(|error| error.to_string())
});
static EXPECTED_SCHEMA_V5_FINGERPRINT: LazyLock<Result<String, String>> = LazyLock::new(|| {
    let connection = Connection::open_in_memory().map_err(|error| error.to_string())?;
    connection
        .execute_batch(SCHEMA_V5)
        .map_err(|error| error.to_string())?;
    schema_fingerprint(&connection).map_err(|error| error.to_string())
});
static EXPECTED_SCHEMA_V12_FINGERPRINT: LazyLock<Result<String, String>> = LazyLock::new(|| {
    let connection = Connection::open_in_memory().map_err(|error| error.to_string())?;
    connection
        .execute_batch(SCHEMA_V12)
        .map_err(|error| error.to_string())?;
    schema_fingerprint(&connection).map_err(|error| error.to_string())
});

/// The only schema version understood by this crate.
pub const SCHEMA_VERSION: i64 = 15;

/// Hard ceiling for one page returned through the public read model helpers.
pub const MAX_PUBLIC_QUERY_ROWS: u32 = 1_000;

fn validate_public_query_limit(limit: u32) -> Result<(), StoreError> {
    if (1..=MAX_PUBLIC_QUERY_ROWS).contains(&limit) {
        Ok(())
    } else {
        Err(StoreError::Invariant(format!(
            "public query limit must be between 1 and {MAX_PUBLIC_QUERY_ROWS}"
        )))
    }
}

/// Storage-wide ceiling for any one canonical JSON document.
pub const MAX_STORED_JSON_BYTES: usize = nq_protocol::MAX_RESPONSE_FRAME_BYTES;

/// A materialization plan may contain the previous and desired bounded
/// admission locks plus recovery metadata.
const MAX_BINDING_MATERIALIZATION_BYTES: usize = 3 * 1_048_576;

/// Errors returned at the storage boundary.
#[derive(Debug, Error)]
pub enum StoreError {
    /// Deliberate expiry makes original full-history replay unavailable.
    /// `retained_below_floor` counts the protected evaluations kept at or
    /// below the floor (declared islands); they are not contiguous history.
    #[error(
        "full history unavailable: ordinary history expired through evaluation sequence {through_evaluation_sequence}{}",
        retained_suffix(*.retained_below_floor)
    )]
    HistoryExpired {
        through_evaluation_sequence: i64,
        retained_below_floor: i64,
    },
    #[error(
        "historical identity {0} is unavailable; retained coverage cannot establish prior membership"
    )]
    HistoryIdentityUnavailable(String),
    #[error("historical evidence for {0} expired; identity commitment remains recorded")]
    HistoricalEvidenceExpired(String),
    /// A SQLite operation failed.
    #[error("SQLite error: {0}")]
    Sqlite(#[source] rusqlite::Error),
    /// A filesystem operation failed.
    #[error("filesystem error: {0}")]
    Io(#[from] std::io::Error),
    /// Explicit initialization was required before opening the database.
    #[error("database is not initialized: {0}")]
    NotInitialized(PathBuf),
    /// Initialization never overwrites an existing SQLite schema.
    #[error("database already contains a schema (user_version {found_version})")]
    AlreadyInitialized { found_version: i64 },
    /// A database belongs to another application.
    #[error("database application id {found} is not nq-ng application id {expected}")]
    ApplicationIdMismatch { found: i64, expected: i64 },
    /// Runtime schema upgrades are forbidden.
    #[error("database schema version {found} is incompatible; this binary requires {supported}")]
    SchemaVersionMismatch { found: i64, supported: i64 },
    /// The database failed an integrity or schema invariant check.
    #[error("database integrity check failed: {0}")]
    Integrity(String),
    /// A document was not valid canonical JSON.
    #[error("canonical JSON error: {0}")]
    CanonicalJson(String),
    /// A core storage invariant was violated before SQL was attempted.
    #[error("storage invariant violated: {0}")]
    Invariant(String),
    /// A repeated provider attempt reused an identity for different evidence or
    /// a different bound context.
    #[error("provider intake replay conflict: {0}")]
    ReplayConflict(String),
    /// A validated history could not be recorded as a validation watermark.
    #[error("{0}")]
    WatermarkWrite(String),
    /// The operation was refused without writing: a resource, contention or
    /// concurrent-history condition, distinct from integrity or invariant
    /// failures. A refused write leaves the store unchanged.
    #[error(transparent)]
    Refused(#[from] Refusal),
}

fn retained_suffix(retained: i64) -> String {
    if retained > 0 {
        format!("; {retained} protected evaluations retained below it")
    } else {
        String::new()
    }
}

/// Why a write or retention operation was refused without effect.
#[derive(Clone, Debug, Error, PartialEq, Eq)]
pub enum Refusal {
    /// The persisted envelope, filesystem reserve, inodes or per-file limit
    /// do not admit the operation.
    #[error("capacity refused: {0}")]
    Capacity(String),
    /// A reader or writer prevents the bounded write path (WAL checkpoint or
    /// cooperating operation guard).
    #[error("capacity refused: {0}")]
    Contention(String),
    /// Another writer changed history while expiry validated it; the expiry
    /// was not applied. The phase is `during` or `after`.
    #[error("expiry history changed {0} typed semantic validation; retry against current history")]
    HistoryChanged(&'static str),
}

impl StoreError {
    /// Whether this is a refusal (nothing written, retry may succeed later)
    /// rather than an integrity or invariant failure. SQLite's own
    /// full-database result at the persisted page ceiling is a capacity
    /// refusal too.
    #[must_use]
    pub fn is_refusal(&self) -> bool {
        match self {
            Self::Refused(_) => true,
            Self::Sqlite(rusqlite::Error::SqliteFailure(code, _)) => {
                code.code == rusqlite::ErrorCode::DiskFull
            }
            _ => false,
        }
    }
}

impl From<rusqlite::Error> for StoreError {
    fn from(error: rusqlite::Error) -> Self {
        capacity::classify_sqlite_error(error)
    }
}

/// A canonical JSON document and its SHA-256 semantic digest.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CanonicalDocument {
    bytes: Vec<u8>,
    digest: String,
}

impl CanonicalDocument {
    /// Canonicalize a serializable value with the authoritative protocol routine.
    pub fn from_serializable<T: Serialize>(value: &T) -> Result<Self, StoreError> {
        let bytes = nq_protocol::canonical_json_bytes(value)
            .map_err(|error| StoreError::CanonicalJson(error.to_string()))?;
        validate_document_size(bytes.len())?;
        let digest = sha256_digest(&bytes);
        Ok(Self { bytes, digest })
    }

    /// Accept bytes only when they are already in canonical protocol form.
    pub fn from_canonical_bytes(bytes: Vec<u8>) -> Result<Self, StoreError> {
        validate_document_size(bytes.len())?;
        let value: Value = serde_json::from_slice(&bytes)
            .map_err(|error| StoreError::CanonicalJson(error.to_string()))?;
        let expected = nq_protocol::canonical_json_bytes(&value)
            .map_err(|error| StoreError::CanonicalJson(error.to_string()))?;
        if expected != bytes {
            return Err(StoreError::CanonicalJson(
                "document bytes are valid JSON but not canonical".to_owned(),
            ));
        }
        let digest = sha256_digest(&bytes);
        Ok(Self { bytes, digest })
    }

    /// Return the exact canonical bytes persisted by the store.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Return the lowercase SHA-256 digest of the canonical bytes.
    #[must_use]
    pub fn digest(&self) -> &str {
        &self.digest
    }
}

/// Exact local origin for a diagnostic artifact committed atomically with one
/// collection.
///
/// An admitted/evaluated artifact names its exact evaluation. A run-bearing
/// non-success artifact has no evaluation and retains `None`; the absence is
/// semantic and must never be filled from a later evaluation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DiagnosticArtifactLocalOriginInput {
    pub run_id: String,
    pub evaluation_id: Option<String>,
    pub completed_at: String,
}

/// Opaque canonical diagnostic artifact to commit with one local collection.
///
/// `artifact_id` is the contract-owned semantic identity. The store derives and
/// separately persists the digest of the complete canonical bytes.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DiagnosticArtifactCommitInput {
    pub artifact_id: Sha256Digest,
    pub contract_schema: String,
    pub canonical_bytes: CanonicalDocument,
    pub local_origin: DiagnosticArtifactLocalOriginInput,
}

/// Opaque canonical diagnostic artifact entering this store through import.
///
/// Import establishes custody only. It does not authenticate the producer,
/// admit the artifact as local testimony, or grant reliance or authority.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DiagnosticArtifactImportInput {
    pub import_id: String,
    pub artifact_id: Sha256Digest,
    pub contract_schema: String,
    pub canonical_bytes: CanonicalDocument,
    pub imported_at: String,
}

/// Imported custody commitment whose exact bytes are currently unavailable.
///
/// This can never be used as a local execution origin. A later exact import may
/// rematerialize it only when length and complete-byte digest match.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UnavailableDiagnosticArtifactImportInput {
    pub import_id: String,
    pub artifact_id: Sha256Digest,
    pub contract_schema: String,
    pub canonical_bytes_sha256: Sha256Digest,
    pub canonical_bytes_length: u64,
    pub imported_at: String,
}

/// Immutable origin of one diagnostic-artifact commitment.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DiagnosticArtifactOrigin {
    Local {
        run_id: String,
        evaluation_id: Option<String>,
        completed_at: String,
    },
    Imported {
        import_id: String,
        imported_at: String,
    },
}

/// Immutable storage commitment independent of current byte availability.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DiagnosticArtifactCommitment {
    pub artifact_sequence: u64,
    pub artifact_id: Sha256Digest,
    pub contract_schema: String,
    pub canonical_bytes_sha256: Sha256Digest,
    pub canonical_bytes_length: u64,
    pub committed_at: String,
    pub origin: DiagnosticArtifactOrigin,
}

/// Whether the caller declared support for the committed contract schema.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DiagnosticArtifactSchemaSupport {
    Supported,
    Unsupported { contract_schema: String },
}

/// Current materialization and verification state of committed artifact bytes.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DiagnosticArtifactByteState {
    VerifiedAvailable { canonical_bytes: CanonicalDocument },
    CommittedUnavailable,
    Corrupt { reason: String },
}

/// Orthogonal schema-support and byte-access result for one commitment.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DiagnosticArtifactAccess {
    pub commitment: DiagnosticArtifactCommitment,
    pub schema_support: DiagnosticArtifactSchemaSupport,
    pub byte_state: DiagnosticArtifactByteState,
}

/// Exact artifact lookup result. A missing commitment is never reported as
/// committed-but-unavailable.
#[derive(Clone, Debug, Eq, PartialEq)]
#[allow(clippy::large_enum_variant)]
pub enum DiagnosticArtifactLookup {
    NotFound,
    Found(DiagnosticArtifactAccess),
}

/// Result of a verified opaque artifact import.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DiagnosticArtifactImportDisposition {
    Committed,
    CommittedUnavailable,
    Existing,
    Rematerialized,
}

/// Receipt returned after the import transaction commits.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DiagnosticArtifactImportReceipt {
    pub import_id: String,
    pub artifact_id: Sha256Digest,
    pub contract_schema: String,
    pub canonical_bytes_sha256: Sha256Digest,
    pub canonical_bytes_length: u64,
    pub disposition: DiagnosticArtifactImportDisposition,
    pub imported_at: String,
}

/// A compiled profile descriptor snapshot.
#[derive(Clone, Debug)]
pub struct ProfileDescriptorInput {
    pub profile_id: String,
    pub profile_version: String,
    pub descriptor: CanonicalDocument,
    pub recorded_at: String,
}

/// The typed, identity-bearing constituents of an admission context, plus
/// inspectable receipt metadata.
///
/// The seven identity fields (the six digests and `protocol_version`) are the
/// exact preimage of `admission_context_digest`, which the store derives — never
/// a caller outside tests. The digest fields are [`Sha256Digest`] so an
/// arbitrary configuration string cannot be threaded in where an identity is
/// required. `target_triple`, `artifact_identity_method`, and
/// `platform_runtime_version` are retained as receipt metadata and are
/// deliberately excluded from the digest: the artifact digest already fixes the
/// compiled result.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AdmissionIdentity {
    pub profile_semantic_id: Sha256Digest,
    pub detector_identity_digest: Sha256Digest,
    pub evaluator_source_digest: Sha256Digest,
    pub evaluator_artifact_digest: Sha256Digest,
    pub helper_artifact_digest: Sha256Digest,
    pub config_digest: Sha256Digest,
    pub protocol_version: String,
    pub target_triple: String,
    pub artifact_identity_method: String,
    pub platform_runtime_version: String,
}

/// A machine-produced admission lock and its independently captured identities.
#[derive(Clone, Debug)]
pub struct AdmissionInput {
    pub admission_id: String,
    pub instance_id: String,
    pub identity: AdmissionIdentity,
    pub execution_chain: CanonicalDocument,
    pub profile_id: String,
    pub profile_version: String,
    pub profile_digest: String,
    pub capability_grant: CanonicalDocument,
    pub conformance: CanonicalDocument,
    pub lock: CanonicalDocument,
    pub admitted_at: String,
    pub operator_identity: CanonicalDocument,
}

/// Canonical preimage of an admission context. JCS key ordering makes the field
/// order here irrelevant; the schema tag pins the constituent set.
#[derive(Serialize)]
struct AdmissionContextPreimage<'a> {
    admission_context_schema: &'a str,
    config_digest: &'a Sha256Digest,
    detector_identity_digest: &'a Sha256Digest,
    evaluator_artifact_digest: &'a Sha256Digest,
    evaluator_source_digest: &'a Sha256Digest,
    helper_artifact_digest: &'a Sha256Digest,
    profile_semantic_id: &'a Sha256Digest,
    protocol_version: &'a str,
}

/// Preimage binding a persisted judgment to its schema version and admission
/// context. The report bytes are bound through their own digest.
#[derive(Serialize)]
struct JudgmentPreimage<'a> {
    judgment_schema_version: &'a str,
    admission_context_digest: &'a str,
    validated_report_digest: &'a str,
}

#[derive(Serialize)]
struct ProviderReplayPreimage<'a> {
    schema: &'static str,
    idempotency_key: &'a str,
    attempt_id: &'a str,
    request_id: &'a str,
    provider_admission_id: &'a str,
    source_admission_id: &'a str,
    provider_sequence: &'a Option<String>,
    origin_carrier: &'a str,
    deadline_at: &'a str,
    checkpoint_contract_digest: &'a str,
    execution_identity_digest: &'a Sha256Digest,
    admission_context_digest: &'a Sha256Digest,
    provider_semantic_id: &'a Sha256Digest,
    provider_artifact_digest: &'a Sha256Digest,
    provider_protocol_identity: &'a str,
    provider_config_digest: &'a Sha256Digest,
    binding_digest: &'a str,
    instance_id: &'a str,
    profile_id: &'a str,
    profile_version: &'a str,
    profile_digest: &'a str,
    profile_semantic_id: &'a Sha256Digest,
    evaluator_artifact_digest: &'a Sha256Digest,
    context_digest: &'a str,
    interpretation_kind: &'a str,
    interpretation_digest: &'a str,
    native_outcome_kind: &'a str,
    native_outcome_digest: &'a str,
    raw_sha256: &'a str,
    started_at: &'a str,
    finished_at: &'a str,
}

#[derive(Serialize)]
struct ProviderIdempotencyPreimage<'a> {
    schema: &'static str,
    provider_admission_id: &'a str,
    attempt_id: &'a str,
}

#[derive(Serialize)]
struct LocalProviderSemanticPreimage<'a> {
    schema: &'static str,
    protocol_identity: &'a str,
    conformance: &'a Value,
}

#[derive(Serialize)]
struct LocalProviderAdmissionContract<'a> {
    schema: &'static str,
    source_admission_id: &'a str,
    instance_id: &'a str,
    provider_semantic_id: &'a str,
    provider_artifact_digest: &'a str,
    provider_protocol_identity: &'a str,
    provider_config_digest: &'a str,
    admission_context_digest: &'a str,
    profile_id: &'a str,
    profile_version: &'a str,
    profile_digest: &'a str,
    profile_semantic_id: &'a str,
    evaluator_artifact_digest: &'a str,
    capability_grant_digest: &'a str,
    conformance_digest: &'a str,
    lock_digest: &'a str,
}

#[derive(Serialize)]
struct ProviderIntakeDigestPreimage<'a> {
    schema: &'static str,
    intake_id: &'a str,
    replay_digest: &'a str,
    received_at: &'a str,
}

#[derive(Serialize)]
struct ProviderAcknowledgmentDocument<'a> {
    schema: &'static str,
    acknowledgment_id: &'a str,
    intake_id: &'a str,
    attempt_id: &'a str,
    run_id: &'a str,
    provider_admission_id: &'a str,
    intake_digest: &'a str,
    raw_sha256: &'a str,
    status_event_id: &'a str,
    canonical_result_digest: &'a str,
    committed_at: &'a str,
    establishes: &'static str,
    does_not_establish: [&'static str; 6],
}

struct ProviderIntakeDigests {
    context_digest: String,
    interpretation_digest: String,
    native_outcome_digest: String,
    raw_sha256: String,
    replay_digest: String,
    intake_digest: String,
}

impl AdmissionIdentity {
    /// Derive the algorithm-qualified `admission_context_digest` over exactly the
    /// seven identity-bearing constituents. This is the single implementation of
    /// the preimage law; callers never supply the digest.
    fn context_digest(&self) -> Result<String, StoreError> {
        let preimage = AdmissionContextPreimage {
            admission_context_schema: ADMISSION_CONTEXT_SCHEMA,
            config_digest: &self.config_digest,
            detector_identity_digest: &self.detector_identity_digest,
            evaluator_artifact_digest: &self.evaluator_artifact_digest,
            evaluator_source_digest: &self.evaluator_source_digest,
            helper_artifact_digest: &self.helper_artifact_digest,
            profile_semantic_id: &self.profile_semantic_id,
            protocol_version: &self.protocol_version,
        };
        let bytes = nq_protocol::canonical_json_bytes(&preimage)
            .map_err(|error| StoreError::CanonicalJson(error.to_string()))?;
        Ok(sha256_digest(&bytes))
    }
}

/// Derive the admission identity of an exact detector suite from its detector
/// descriptor digests. Ordering is not semantic, while duplicate executions
/// are rejected separately at the run boundary.
pub fn detector_suite_identity_digest<I, S>(detector_digests: I) -> Result<Sha256Digest, StoreError>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut digests = detector_digests
        .into_iter()
        .map(|digest| digest.as_ref().to_owned())
        .collect::<Vec<_>>();
    for digest in &digests {
        validate_digest("detector_digest", digest)?;
    }
    digests.sort();
    digests.dedup();
    nq_protocol::semantic_digest(&digests)
        .map_err(|error| StoreError::CanonicalJson(error.to_string()))
}

/// Bind a persisted judgment to its schema version and admission context.
fn judgment_digest(
    admission_context_digest: &str,
    validated_report_digest: &str,
) -> Result<String, StoreError> {
    let preimage = JudgmentPreimage {
        judgment_schema_version: JUDGMENT_SCHEMA_VERSION,
        admission_context_digest,
        validated_report_digest,
    };
    let bytes = nq_protocol::canonical_json_bytes(&preimage)
        .map_err(|error| StoreError::CanonicalJson(error.to_string()))?;
    Ok(sha256_digest(&bytes))
}

fn provider_intake_digests(
    intake: &ProviderIntakeInput,
) -> Result<ProviderIntakeDigests, StoreError> {
    let context_digest = intake.context.digest().to_owned();
    let interpretation_digest = intake.interpretation.digest().to_owned();
    let native_outcome_digest = intake.native_outcome.digest().to_owned();
    let raw_sha256 = sha256_digest(&intake.raw_bytes);
    let replay = ProviderReplayPreimage {
        schema: "nq.provider_intake_replay.v1",
        idempotency_key: &intake.idempotency_key,
        attempt_id: &intake.attempt_id,
        request_id: &intake.request_id,
        provider_admission_id: &intake.provider_admission_id,
        source_admission_id: &intake.source_admission_id,
        provider_sequence: &intake.provider_sequence,
        origin_carrier: &intake.origin_carrier,
        deadline_at: &intake.deadline_at,
        checkpoint_contract_digest: &intake.checkpoint_contract_digest,
        execution_identity_digest: &intake.execution_identity_digest,
        admission_context_digest: &intake.admission_context_digest,
        provider_semantic_id: &intake.provider_semantic_id,
        provider_artifact_digest: &intake.provider_artifact_digest,
        provider_protocol_identity: &intake.provider_protocol_identity,
        provider_config_digest: &intake.provider_config_digest,
        binding_digest: &intake.binding_digest,
        instance_id: &intake.instance_id,
        profile_id: &intake.profile_id,
        profile_version: &intake.profile_version,
        profile_digest: &intake.profile_digest,
        profile_semantic_id: &intake.profile_semantic_id,
        evaluator_artifact_digest: &intake.evaluator_artifact_digest,
        context_digest: &context_digest,
        interpretation_kind: &intake.interpretation_kind,
        interpretation_digest: &interpretation_digest,
        native_outcome_kind: &intake.native_outcome_kind,
        native_outcome_digest: &native_outcome_digest,
        raw_sha256: &raw_sha256,
        started_at: &intake.started_at,
        finished_at: &intake.finished_at,
    };
    let replay_bytes = nq_protocol::canonical_json_bytes(&replay)
        .map_err(|error| StoreError::CanonicalJson(error.to_string()))?;
    let replay_digest = sha256_digest(&replay_bytes);
    let full = ProviderIntakeDigestPreimage {
        schema: PROVIDER_INTAKE_SCHEMA,
        intake_id: &intake.intake_id,
        replay_digest: &replay_digest,
        received_at: &intake.received_at,
    };
    let full_bytes = nq_protocol::canonical_json_bytes(&full)
        .map_err(|error| StoreError::CanonicalJson(error.to_string()))?;
    Ok(ProviderIntakeDigests {
        context_digest,
        interpretation_digest,
        native_outcome_digest,
        raw_sha256,
        replay_digest,
        intake_digest: sha256_digest(&full_bytes),
    })
}

/// Derive the local provider's semantic identity from NQ-owned admission facts.
///
/// The executable artifact remains a separate identity. This digest binds the
/// closed helper protocol and the exact canonical conformance receipt under
/// which NQ admitted that implementation; a provider cannot mint the value by
/// placing an identity-shaped field in its response.
pub fn local_provider_semantic_id(
    protocol_identity: &str,
    conformance: &CanonicalDocument,
) -> Result<Sha256Digest, StoreError> {
    if protocol_identity.is_empty() || protocol_identity.len() > 128 {
        return Err(StoreError::Invariant(
            "provider protocol identity must be nonempty and bounded".into(),
        ));
    }
    let conformance_value: Value = serde_json::from_slice(conformance.as_bytes())
        .map_err(|error| StoreError::CanonicalJson(error.to_string()))?;
    nq_protocol::semantic_digest(&LocalProviderSemanticPreimage {
        schema: LOCAL_PROVIDER_SEMANTIC_SCHEMA,
        protocol_identity,
        conformance: &conformance_value,
    })
    .map_err(|error| StoreError::CanonicalJson(error.to_string()))
}

/// Derive the only accepted replay key for one admitted provider and attempt.
pub fn provider_idempotency_key(
    provider_admission_id: &str,
    attempt_id: &str,
) -> Result<String, StoreError> {
    validate_digest("provider_admission_id", provider_admission_id)?;
    if attempt_id.is_empty() || attempt_id.len() > 256 || attempt_id.chars().any(char::is_control) {
        return Err(StoreError::Invariant(
            "provider attempt identity must be nonempty, bounded, and printable".into(),
        ));
    }
    nq_protocol::semantic_digest(&ProviderIdempotencyPreimage {
        schema: PROVIDER_INTAKE_SCHEMA,
        provider_admission_id,
        attempt_id,
    })
    .map(Sha256Digest::into_string)
    .map_err(|error| StoreError::CanonicalJson(error.to_string()))
}

fn local_provider_admission_contract(
    admission: &AdmissionInput,
    admission_context_digest: &str,
) -> Result<(Sha256Digest, CanonicalDocument), StoreError> {
    let provider_semantic_id =
        local_provider_semantic_id(&admission.identity.protocol_version, &admission.conformance)?;
    let contract = CanonicalDocument::from_serializable(&LocalProviderAdmissionContract {
        schema: LOCAL_PROVIDER_ADMISSION_SCHEMA,
        source_admission_id: &admission.admission_id,
        instance_id: &admission.instance_id,
        provider_semantic_id: provider_semantic_id.as_str(),
        provider_artifact_digest: admission.identity.helper_artifact_digest.as_str(),
        provider_protocol_identity: &admission.identity.protocol_version,
        provider_config_digest: admission.identity.config_digest.as_str(),
        admission_context_digest,
        profile_id: &admission.profile_id,
        profile_version: &admission.profile_version,
        profile_digest: &admission.profile_digest,
        profile_semantic_id: admission.identity.profile_semantic_id.as_str(),
        evaluator_artifact_digest: admission.identity.evaluator_artifact_digest.as_str(),
        capability_grant_digest: admission.capability_grant.digest(),
        conformance_digest: admission.conformance.digest(),
        lock_digest: admission.lock.digest(),
    })?;
    Ok((provider_semantic_id, contract))
}

fn insert_local_provider_admission(
    transaction: &Transaction<'_>,
    admission: &AdmissionInput,
    admission_context_digest: &str,
    derived_at: &str,
    derivation_kind: &str,
) -> Result<LocalProviderAdmissionRow, StoreError> {
    if !matches!(derivation_kind, "admission_append" | "schema_v3_migration")
        || chrono::DateTime::parse_from_rfc3339(derived_at).is_err()
    {
        return Err(StoreError::Invariant(
            "local-provider admission derivation provenance is invalid".into(),
        ));
    }
    let (provider_semantic_id, contract) =
        local_provider_admission_contract(admission, admission_context_digest)?;
    let provider_admission_id = contract.digest().to_owned();
    transaction.execute(
        "INSERT INTO local_provider_admissions (
            provider_admission_id, schema_id, source_admission_id,
            provider_semantic_id, provider_artifact_digest,
            provider_protocol_identity, provider_config_digest,
            contract_json, contract_digest, source_admitted_at, derived_at,
            derivation_kind
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
        params![
            provider_admission_id,
            LOCAL_PROVIDER_ADMISSION_SCHEMA,
            admission.admission_id,
            provider_semantic_id.as_str(),
            admission.identity.helper_artifact_digest.as_str(),
            admission.identity.protocol_version,
            admission.identity.config_digest.as_str(),
            contract.as_bytes(),
            contract.digest(),
            admission.admitted_at,
            derived_at,
            derivation_kind,
        ],
    )?;
    Ok(LocalProviderAdmissionRow {
        provider_admission_id,
        source_admission_id: admission.admission_id.clone(),
        provider_semantic_id: provider_semantic_id.into_string(),
        provider_artifact_digest: admission
            .identity
            .helper_artifact_digest
            .as_str()
            .to_owned(),
        provider_protocol_identity: admission.identity.protocol_version.clone(),
        provider_config_digest: admission.identity.config_digest.as_str().to_owned(),
        contract_json: contract.as_bytes().to_vec(),
        contract_digest: contract.digest().to_owned(),
        source_admitted_at: admission.admitted_at.clone(),
        derived_at: derived_at.to_owned(),
        derivation_kind: derivation_kind.to_owned(),
    })
}

fn migrate_local_provider_admissions(
    transaction: &Transaction<'_>,
    derived_at: &str,
) -> Result<(), StoreError> {
    let admissions = {
        let mut statement = transaction.prepare(
            "SELECT admission_id, instance_id, config_digest,
                    helper_artifact_digest, profile_semantic_id,
                    detector_identity_digest, evaluator_source_digest,
                    evaluator_artifact_digest, execution_chain_json,
                    profile_id, profile_version, profile_digest,
                    protocol_version, target_triple, artifact_identity_method,
                    platform_runtime_version, capability_grant_json,
                    conformance_json, lock_json, admitted_at,
                    operator_identity_json
             FROM admission_records ORDER BY admission_id",
        )?;
        statement
            .query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, String>(4)?,
                    row.get::<_, String>(5)?,
                    row.get::<_, String>(6)?,
                    row.get::<_, String>(7)?,
                    row.get::<_, Vec<u8>>(8)?,
                    row.get::<_, String>(9)?,
                    row.get::<_, String>(10)?,
                    row.get::<_, String>(11)?,
                    row.get::<_, String>(12)?,
                    row.get::<_, String>(13)?,
                    row.get::<_, String>(14)?,
                    row.get::<_, String>(15)?,
                    row.get::<_, Vec<u8>>(16)?,
                    row.get::<_, Vec<u8>>(17)?,
                    row.get::<_, Vec<u8>>(18)?,
                    row.get::<_, String>(19)?,
                    row.get::<_, Vec<u8>>(20)?,
                ))
            })?
            .collect::<Result<Vec<_>, _>>()?
    };
    for row in admissions {
        let parse_digest = |name: &str, value: String| {
            Sha256Digest::parse(value).map_err(|error| {
                StoreError::Integrity(format!("schema-v3 admission has invalid {name}: {error}"))
            })
        };
        let admission = AdmissionInput {
            admission_id: row.0,
            instance_id: row.1,
            identity: AdmissionIdentity {
                config_digest: parse_digest("configuration digest", row.2)?,
                helper_artifact_digest: parse_digest("helper artifact digest", row.3)?,
                profile_semantic_id: parse_digest("profile semantic identity", row.4)?,
                detector_identity_digest: parse_digest("detector identity digest", row.5)?,
                evaluator_source_digest: parse_digest("evaluator source digest", row.6)?,
                evaluator_artifact_digest: parse_digest("evaluator artifact digest", row.7)?,
                protocol_version: row.12,
                target_triple: row.13,
                artifact_identity_method: row.14,
                platform_runtime_version: row.15,
            },
            execution_chain: CanonicalDocument::from_canonical_bytes(row.8)?,
            profile_id: row.9,
            profile_version: row.10,
            profile_digest: row.11,
            capability_grant: CanonicalDocument::from_canonical_bytes(row.16)?,
            conformance: CanonicalDocument::from_canonical_bytes(row.17)?,
            lock: CanonicalDocument::from_canonical_bytes(row.18)?,
            admitted_at: row.19,
            operator_identity: CanonicalDocument::from_canonical_bytes(row.20)?,
        };
        let context_digest = admission.identity.context_digest()?;
        insert_local_provider_admission(
            transaction,
            &admission,
            &context_digest,
            derived_at,
            "schema_v3_migration",
        )?;
    }
    Ok(())
}

/// An immutable transition in an instance's admission binding.
#[derive(Clone, Debug)]
pub struct BindingEventInput {
    pub binding_event_id: String,
    pub instance_id: String,
    pub event_kind: String,
    pub admission_id: Option<String>,
    pub binding_digest: String,
    pub occurred_at: String,
    pub reason_code: Option<String>,
    pub detail: CanonicalDocument,
}

/// One append-only phase of active-lock materialization. An `intent` is
/// committed atomically with its authoritative binding event; `completed` is
/// appended only after the filesystem state and containing directory are
/// durable.
#[derive(Clone, Debug)]
pub struct BindingMaterializationInput {
    pub materialization_event_id: String,
    pub operation_id: String,
    pub instance_id: String,
    pub binding_event_id: String,
    pub phase: String,
    pub occurred_at: String,
    pub detail: CanonicalDocument,
}

/// One completed acquisition attempt. Transport failures have no submission.
#[derive(Clone, Debug)]
pub struct RunInput {
    pub run_id: String,
    pub request_id: String,
    pub instance_id: String,
    pub admission_id: Option<String>,
    pub binding_digest: String,
    pub checkpoint_contract_digest: String,
    pub profile_id: String,
    pub profile_version: String,
    pub profile_digest: String,
    pub carrier: String,
    pub started_at: String,
    pub deadline_at: String,
    pub finished_at: String,
    pub acquisition_outcome: String,
    pub execution_identity: CanonicalDocument,
    pub resource_outcome: CanonicalDocument,
}

/// One NQ-constructed provider intake before report admission or evaluation.
///
/// Identity fields are checked against the referenced NQ-owned admission and
/// active binding. They are never trusted merely because a provider supplied
/// similarly named fields in its raw payload. `raw_bytes` is the exact outer
/// capture, including empty or partial bytes for attempts that never become a
/// protocol submission.
#[derive(Clone, Debug)]
pub struct ProviderIntakeInput {
    pub intake_id: String,
    pub attempt_id: String,
    pub idempotency_key: String,
    pub request_id: String,
    pub provider_admission_id: String,
    pub source_admission_id: String,
    pub provider_sequence: Option<String>,
    pub origin_carrier: String,
    pub deadline_at: String,
    pub checkpoint_contract_digest: String,
    pub execution_identity_digest: Sha256Digest,
    pub admission_context_digest: Sha256Digest,
    pub provider_semantic_id: Sha256Digest,
    pub provider_artifact_digest: Sha256Digest,
    pub provider_protocol_identity: String,
    pub provider_config_digest: Sha256Digest,
    pub binding_digest: String,
    pub instance_id: String,
    pub profile_id: String,
    pub profile_version: String,
    pub profile_digest: String,
    pub profile_semantic_id: Sha256Digest,
    pub evaluator_artifact_digest: Sha256Digest,
    pub context: CanonicalDocument,
    pub interpretation_kind: String,
    pub interpretation: CanonicalDocument,
    pub native_outcome_kind: String,
    pub native_outcome: CanonicalDocument,
    pub raw_bytes: Vec<u8>,
    pub started_at: String,
    pub finished_at: String,
    pub received_at: String,
}

/// A typed refusal retained at its exact boundary and responsible instance.
#[derive(Clone, Debug)]
pub struct RefusalInput {
    pub refusal_id: String,
    pub source_kind: String,
    pub responsible_instance_id: String,
    pub boundary: String,
    pub code: String,
    /// Exact compiled profile semantic identity for profile-origin refusals.
    pub profile_semantic_id: Option<String>,
    pub detail: CanonicalDocument,
    pub created_at: String,
}

/// A profile-validated observation; its payload is never flattened into EAV rows.
#[derive(Clone, Debug)]
pub struct ObservationInput {
    pub ordinal: u32,
    pub kind: String,
    pub subject: CanonicalDocument,
    pub observed_at: String,
    pub payload: CanonicalDocument,
    pub coverage: Vec<CoverageInput>,
}

/// One profile-controlled coverage declaration.
#[derive(Clone, Debug)]
pub struct CoverageInput {
    pub ordinal: u32,
    pub coverage_kind: String,
    pub coverage_state: String,
    pub detail: CanonicalDocument,
}

/// One ordered structured report error.
#[derive(Clone, Debug)]
pub struct ReportErrorInput {
    pub ordinal: u32,
    pub code: String,
    pub detail: CanonicalDocument,
}

/// An admitted canonical evidence report, including valid `failed` reports.
#[derive(Clone, Debug)]
pub struct ReportInput {
    pub report_id: String,
    pub instance_id: String,
    pub profile_id: String,
    pub profile_version: String,
    pub profile_digest: String,
    pub observed_at: String,
    pub received_at: String,
    pub report_status: String,
    /// The source protocol JSON as received; retained as watcher material.
    pub canonical_report: CanonicalDocument,
    /// The canonical admitted judgment (`ValidatedReport`). Persisted losslessly;
    /// 3B verification checks this snapshot rather than re-deriving one. The
    /// store binds it to the admission context reached through the run.
    pub validated_report: CanonicalDocument,
    pub next_checkpoint: Option<CanonicalDocument>,
    pub admitted_at: String,
    pub observations: Vec<ObservationInput>,
    pub coverage: Vec<CoverageInput>,
    pub errors: Vec<ReportErrorInput>,
}

/// The result of protocol validation and profile admission for retained raw bytes.
// The admitted variant carries the full report and is the dominant case; boxing
// it to shrink the delta against the rare rejected variant would add a heap
// allocation on the common admission path for no correctness gain.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug)]
pub enum SubmissionDisposition {
    /// The bytes remain a rejected custody artifact and never reach detectors.
    Rejected {
        /// Mandatory typed testimony justifying rejected custody. The coarse
        /// `raw_submissions.rejection_code` projection is derived from this
        /// object's code; callers cannot supply an independent value.
        refusal: RefusalInput,
    },
    /// The bytes produced a strictly validated report.
    Admitted(ReportInput),
}

/// Exact helper output paired with its admission disposition.
#[derive(Clone, Debug)]
pub struct SubmissionInput {
    pub submission_id: String,
    pub raw_bytes: Vec<u8>,
    pub received_at: String,
    pub protocol_outcome: String,
    pub disposition: SubmissionDisposition,
}

/// An atomic run/submission/report commit.
#[derive(Clone, Debug)]
pub struct CollectionInput {
    /// Mandatory provider-intake custody for every schema-v4 write.
    pub intake: ProviderIntakeInput,
    pub run: RunInput,
    pub submission: Option<SubmissionInput>,
}

/// Stable identities assigned during a successful collection commit.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CollectionReceipt {
    pub raw_sha256: Option<String>,
    pub semantic_digest: Option<String>,
    pub report_sequence: Option<i64>,
    /// Stable identity of the typed refusal linked to rejected custody.
    pub refusal_id: Option<String>,
}

/// Exact acknowledgment returned only after the whole intake transaction is
/// durable. Its meaning is limited to custody and canonical processing.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DurableIntakeAcknowledgment {
    pub acknowledgment_id: String,
    pub intake_id: String,
    pub attempt_id: String,
    pub run_id: String,
    pub provider_admission_id: String,
    pub intake_digest: String,
    pub raw_sha256: String,
    pub status_event_id: String,
    pub canonical_result_digest: String,
    pub committed_at: String,
    pub detail_json: Vec<u8>,
}

/// Read-only idempotency decision made before semantic processing.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ProviderIntakePreflight {
    /// No durable attempt owns this idempotency identity.
    New,
    /// The exact attempt was already durably processed. The canonical result is
    /// returned from history and must not be re-evaluated under current state.
    Existing {
        acknowledgment: DurableIntakeAcknowledgment,
        canonical_result: CanonicalDocument,
    },
}

/// Atomic provider-intake completion, including the race-closing replay case.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ProviderIntakeCommit<T> {
    /// This call committed the intake and may return its freshly built value.
    Committed {
        receipt: CollectionReceipt,
        acknowledgment: DurableIntakeAcknowledgment,
        value: T,
    },
    /// A concurrent or retried call had already committed the exact attempt.
    /// No completion builder ran and the stored canonical result is returned.
    Replayed {
        receipt: CollectionReceipt,
        acknowledgment: DurableIntakeAcknowledgment,
        canonical_result: CanonicalDocument,
    },
}

/// Atomic run-bearing non-success completion plus its exact historical
/// diagnostic-artifact identity, when the original attempt committed one.
///
/// On replay, `diagnostic_artifact_id` is reopened from the original run
/// origin. The store never creates a missing artifact for a completed attempt.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NonSuccessCollectionArtifactCommit {
    /// Existing provider-intake commit/replay result.
    pub intake: ProviderIntakeCommit<()>,
    /// Exact artifact bound to the run, or `None` when the original attempt did
    /// not commit an artifact.
    pub diagnostic_artifact_id: Option<Sha256Digest>,
}

#[cfg(test)]
thread_local! {
    static FAIL_NON_SUCCESS_AFTER_ARTIFACT_INSERT: std::cell::Cell<bool> =
        const { std::cell::Cell::new(false) };
}

/// One NQ-derived admission of the local helper as a candidate-evidence
/// provider. `source_admission_id` names the existing AdmissionLock record;
/// this identity never represents admission of an individual report.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LocalProviderAdmissionRow {
    pub provider_admission_id: String,
    pub source_admission_id: String,
    pub provider_semantic_id: String,
    pub provider_artifact_digest: String,
    pub provider_protocol_identity: String,
    pub provider_config_digest: String,
    pub contract_json: Vec<u8>,
    pub contract_digest: String,
    pub source_admitted_at: String,
    pub derived_at: String,
    pub derivation_kind: String,
}

/// One exhaustively reopenable provider-intake identity and its local origin.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProviderIntakeRow {
    pub intake_id: String,
    pub attempt_id: String,
    pub idempotency_key: String,
    pub request_id: String,
    pub provider_admission_id: String,
    pub source_admission_id: String,
    pub provider_sequence: Option<String>,
    pub origin_carrier: String,
    pub deadline_at: String,
    pub checkpoint_contract_digest: String,
    pub execution_identity_digest: String,
    pub admission_context_digest: String,
    pub provider_semantic_id: String,
    pub provider_artifact_digest: String,
    pub provider_protocol_identity: String,
    pub provider_config_digest: String,
    pub binding_digest: String,
    pub instance_id: String,
    pub profile_id: String,
    pub profile_version: String,
    pub profile_digest: String,
    pub profile_semantic_id: String,
    pub evaluator_artifact_digest: String,
    pub context_json: Vec<u8>,
    pub context_digest: String,
    pub interpretation_kind: String,
    pub interpretation_json: Vec<u8>,
    pub interpretation_digest: String,
    pub native_outcome_kind: String,
    pub native_outcome_json: Vec<u8>,
    pub native_outcome_digest: String,
    pub raw_sha256: String,
    pub started_at: String,
    pub finished_at: String,
    pub received_at: String,
    pub replay_digest: String,
    pub intake_digest: String,
    pub run_id: String,
    /// Exact capability grant from the source admission. Typed historical
    /// reopening uses this independently stored NQ decision to prove that a
    /// resealed request did not acquire provider capabilities retroactively.
    pub source_capability_grant_json: Vec<u8>,
    /// Exact source AdmissionLock bytes from which NQ derived the local
    /// provider admission. Historical reopening authenticates the provider
    /// context against this decision without reactivating it.
    pub source_lock_json: Vec<u8>,
    pub acknowledgment: DurableIntakeAcknowledgment,
}

/// Explicit limitation retained for one schema-v3 run during migration.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LegacyProviderIntakeGapRow {
    pub run_id: String,
    pub source_schema_version: i64,
    pub source_schema_artifact_digest: String,
    pub limitation_code: String,
    pub detail_json: Vec<u8>,
    pub migrated_at: String,
}

/// One rejected custody artifact with its exact, mandatory typed refusal.
///
/// Raw bytes remain available through [`Store::raw_submission_bytes`]; this
/// bounded row carries their digest and the semantic linkage needed to enumerate
/// and historically reopen rejected custody without reconstructing testimony.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RejectedCustodyRow {
    pub submission_id: String,
    pub run_id: String,
    pub request_id: String,
    pub instance_id: String,
    pub profile_id: String,
    pub profile_version: String,
    pub profile_digest: String,
    /// Admission governing the originating run. A profile-origin refusal must
    /// have one; historical unbound runs retain `None` and cannot be upgraded.
    pub admission_id: Option<String>,
    /// Exact compiled profile semantic identity from that admission.
    pub profile_semantic_id: Option<String>,
    pub raw_sha256: String,
    pub received_at: String,
    pub protocol_outcome: String,
    pub refusal_id: String,
    pub source_kind: String,
    pub responsible_instance_id: String,
    pub boundary: String,
    pub code: String,
    /// Exact canonical refusal document persisted in `refusals.detail_json`.
    pub detail_json: Vec<u8>,
    pub created_at: String,
}

/// Authoritative persisted acquisition testimony and profile binding for one
/// watcher run. The resource document remains exact canonical bytes so core can
/// reopen it under the versioned product schema without store-level guessing.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WatcherRunOutcomeRow {
    pub run_id: String,
    pub request_id: String,
    pub instance_id: String,
    pub admission_id: Option<String>,
    pub profile_id: String,
    pub profile_version: String,
    pub profile_digest: String,
    /// Instance identity carried by the exact joined admission record.
    pub admission_instance_id: Option<String>,
    /// Profile identity carried by the exact joined admission record.
    pub admission_profile_id: Option<String>,
    pub admission_profile_version: Option<String>,
    pub admission_profile_digest: Option<String>,
    pub profile_semantic_id: Option<String>,
    /// Exact detector-suite identity recorded by the joined admission.
    pub admission_detector_identity_digest: Option<String>,
    /// Exact evaluator artifact identity recorded by the joined admission.
    pub admission_evaluator_artifact_digest: Option<String>,
    pub acquisition_outcome: String,
    pub resource_outcome_json: Vec<u8>,
}

/// Stored profile descriptor identity and exact canonical descriptor bytes.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProfileDescriptorRow {
    pub profile_id: String,
    pub profile_version: String,
    pub profile_digest: String,
    pub descriptor_json: Vec<u8>,
    pub recorded_at: String,
}

/// Stored admission identity sufficient to re-check an active binding.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AdmissionRow {
    pub admission_id: String,
    pub instance_id: String,
    pub config_digest: String,
    pub helper_artifact_digest: String,
    pub profile_semantic_id: String,
    pub detector_identity_digest: String,
    pub evaluator_source_digest: String,
    pub evaluator_artifact_digest: String,
    pub admission_context_digest: String,
    pub profile_id: String,
    pub profile_version: String,
    pub profile_digest: String,
    pub protocol_version: String,
    pub target_triple: String,
    pub artifact_identity_method: String,
    pub platform_runtime_version: String,
    pub lock_json: Vec<u8>,
    pub admitted_at: String,
}

/// An authenticated historical admission snapshot for an admitted report.
///
/// Returned only when the persisted admission context recomputes to its stored
/// digest, the report is bound to exactly that context through its own run and
/// instance, and the stored judgment digest recomputes over the persisted
/// judgment bytes. It carries the *stored* evaluator identity so a caller can
/// compare it against a freshly observed one — the store authenticates the past;
/// it does not observe the present.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AdmittedSnapshot {
    pub report_id: String,
    pub admission_id: String,
    pub instance_id: String,
    pub admission_context_digest: String,
    pub judgment_schema_version: String,
    pub judgment_digest: String,
    pub validated_report_json: Vec<u8>,
    /// Evaluator identity as it was recorded at admission time.
    pub evaluator_artifact_digest: String,
    pub artifact_identity_method: String,
    pub platform_runtime_version: String,
}

/// Why an admitted report's stored snapshot failed authentication. Each variant
/// preserves the reason instead of flattening every mismatch into "digest
/// changed". None of these consult present runtime state.
#[derive(Debug, Error)]
pub enum SnapshotVerificationError {
    /// No admitted report with this id exists.
    #[error("no admitted report {0}")]
    ReportNotFound(String),
    /// An opaque missing identity cannot be proven never recorded after expiry.
    #[error(
        "admitted report {0} is unavailable; bounded history cannot establish prior membership"
    )]
    ReportUnavailable(String),
    #[error("admitted report {0} expired; original identity commitment remains recorded")]
    ReportExpired(String),
    /// The report's run/instance/context chain is broken or substituted.
    #[error("admitted report binding is broken: {0}")]
    BindingBroken(String),
    /// The persisted admission context does not recompute to its stored digest.
    #[error("admission context is corrupt: {0}")]
    AdmissionContextCorrupt(String),
    /// The persisted judgment does not recompute to its stored digest.
    #[error("stored judgment is corrupt: {0}")]
    JudgmentCorrupt(String),
    /// The judgment was written under a schema version this binary does not
    /// understand, so its digest preimage cannot be honestly recomputed. This is
    /// not corruption — it is an incompatibility to be surfaced, not reinterpreted.
    #[error("judgment schema {stored} is not supported by this binary ({supported})")]
    UnsupportedJudgmentSchema { stored: String, supported: String },
}

/// The persisted admission constituents reached through one report's run, used
/// to recompute the admission context digest with the single store-owned
/// preimage law.
struct StoredAdmissionConstituents {
    submission_outcome: String,
    submission_received_at: String,
    run_instance_id: String,
    run_profile_id: String,
    run_profile_version: String,
    run_profile_digest: String,
    admission_instance_id: String,
    admission_profile_id: String,
    admission_profile_version: String,
    admission_profile_digest: String,
    admission_id: String,
    admission_context_digest: String,
    config_digest: String,
    helper_artifact_digest: String,
    profile_semantic_id: String,
    detector_identity_digest: String,
    evaluator_source_digest: String,
    evaluator_artifact_digest: String,
    protocol_version: String,
    artifact_identity_method: String,
    platform_runtime_version: String,
}

struct StoredAdmittedReport {
    submission_id: String,
    instance_id: String,
    profile_id: String,
    profile_version: String,
    profile_digest: String,
    observed_at: String,
    received_at: String,
    report_status: String,
    semantic_digest: String,
    canonical_json: Vec<u8>,
    next_checkpoint_json: Option<Vec<u8>>,
    validated_report_json: Vec<u8>,
    judgment_schema_version: String,
    judgment_digest: String,
    admission_context_digest: String,
}

struct StoredProviderIntake {
    intake_id: String,
    attempt_id: String,
    idempotency_key: String,
    request_id: String,
    provider_admission_id: String,
    source_admission_id: String,
    provider_sequence: Option<String>,
    origin_carrier: String,
    deadline_at: String,
    checkpoint_contract_digest: String,
    execution_identity_digest: String,
    admission_context_digest: String,
    provider_semantic_id: String,
    provider_artifact_digest: String,
    provider_protocol_identity: String,
    provider_config_digest: String,
    binding_digest: String,
    instance_id: String,
    profile_id: String,
    profile_version: String,
    profile_digest: String,
    profile_semantic_id: String,
    evaluator_artifact_digest: String,
    context_json: Vec<u8>,
    context_digest: String,
    interpretation_kind: String,
    interpretation_json: Vec<u8>,
    interpretation_digest: String,
    native_outcome_kind: String,
    native_outcome_json: Vec<u8>,
    native_outcome_digest: String,
    raw_bytes: Vec<u8>,
    raw_sha256: String,
    started_at: String,
    finished_at: String,
    received_at: String,
    replay_digest: String,
    intake_digest: String,
    run_id: String,
    source_capability_grant_json: Vec<u8>,
    source_lock_json: Vec<u8>,
}

fn canonical_materialized<T: Serialize>(value: &T) -> Result<Vec<u8>, SnapshotVerificationError> {
    nq_protocol::canonical_json_bytes(value)
        .map_err(|error| SnapshotVerificationError::JudgmentCorrupt(error.to_string()))
}

#[allow(clippy::too_many_lines)]
fn verify_admitted_report_materialization(
    connection: &Connection,
    report_id: &str,
    stored: &StoredAdmittedReport,
) -> Result<(), SnapshotVerificationError> {
    let document = CanonicalDocument::from_canonical_bytes(stored.canonical_json.clone())
        .map_err(|error| SnapshotVerificationError::JudgmentCorrupt(error.to_string()))?;
    if document.digest() != stored.semantic_digest {
        return Err(SnapshotVerificationError::JudgmentCorrupt(format!(
            "report {report_id} canonical digest {} does not match stored {}",
            document.digest(),
            stored.semantic_digest
        )));
    }
    let report: nq_protocol::EvidenceReport =
        serde_json::from_slice(document.as_bytes()).map_err(|error| {
            SnapshotVerificationError::JudgmentCorrupt(format!(
                "report {report_id} does not decode as an evidence report: {error}"
            ))
        })?;
    nq_protocol::validate_report(&report).map_err(|error| {
        SnapshotVerificationError::JudgmentCorrupt(format!(
            "report {report_id} violates the protocol contract: {error}"
        ))
    })?;
    let fail = |what: &str| {
        SnapshotVerificationError::BindingBroken(format!(
            "report {report_id} persisted {what} is not an exact materialization of canonical_json"
        ))
    };
    let sql = |error: rusqlite::Error| SnapshotVerificationError::BindingBroken(error.to_string());
    let observations = connection
        .prepare(
            "SELECT ordinal, kind, subject_json, observed_at, payload_json
             FROM observations WHERE report_id = ?1 ORDER BY ordinal",
        )
        .map_err(sql)?
        .query_map([report_id], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, Vec<u8>>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, Vec<u8>>(4)?,
            ))
        })
        .map_err(sql)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(sql)?;
    if observations.len() != report.observations.len() {
        return Err(fail("observations"));
    }
    for (persisted, expected) in observations.iter().zip(&report.observations) {
        if persisted.0 != i64::from(expected.ordinal)
            || persisted.1 != expected.kind.to_string()
            || persisted.2 != canonical_materialized(&expected.subject.to_string())?
            || persisted.3
                != expected
                    .observed_at
                    .to_rfc3339_opts(SecondsFormat::Millis, true)
            || persisted.4 != canonical_materialized(&expected.payload)?
        {
            return Err(fail("observations"));
        }
    }

    let coverage = connection
        .prepare(
            "SELECT ordinal, coverage_kind, coverage_state, detail_json
             FROM report_coverage WHERE report_id = ?1 ORDER BY ordinal",
        )
        .map_err(sql)?
        .query_map([report_id], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, Vec<u8>>(3)?,
            ))
        })
        .map_err(sql)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(sql)?;
    if coverage.len() != report.coverage.len() {
        return Err(fail("report coverage"));
    }
    for (ordinal, (persisted, expected)) in coverage.iter().zip(&report.coverage).enumerate() {
        let state = serde_json::to_value(expected.state)
            .ok()
            .and_then(|value| value.as_str().map(str::to_owned));
        if persisted.0 != i64::try_from(ordinal).unwrap_or(i64::MAX)
            || persisted.1 != expected.kind.to_string()
            || Some(persisted.2.as_str()) != state.as_deref()
            || persisted.3
                != canonical_materialized(&serde_json::json!({
                    "subject": expected.subject,
                    "detail": expected.detail,
                }))?
        {
            return Err(fail("report coverage"));
        }
    }

    for observation in &report.observations {
        let expected: Vec<_> = report
            .coverage
            .iter()
            .filter(|entry| {
                entry
                    .subject
                    .as_ref()
                    .is_none_or(|subject| subject.as_str() == observation.subject.as_str())
            })
            .collect();
        let persisted = connection
            .prepare(
                "SELECT ordinal, coverage_kind, coverage_state, detail_json
                 FROM observation_coverage
                 WHERE report_id = ?1 AND observation_ordinal = ?2 ORDER BY ordinal",
            )
            .map_err(sql)?
            .query_map(params![report_id, observation.ordinal], |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, Vec<u8>>(3)?,
                ))
            })
            .map_err(sql)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(sql)?;
        if persisted.len() != expected.len() {
            return Err(fail("observation coverage"));
        }
        for (ordinal, (persisted, expected)) in persisted.iter().zip(expected).enumerate() {
            let state = serde_json::to_value(expected.state)
                .ok()
                .and_then(|value| value.as_str().map(str::to_owned));
            if persisted.0 != i64::try_from(ordinal).unwrap_or(i64::MAX)
                || persisted.1 != expected.kind.to_string()
                || Some(persisted.2.as_str()) != state.as_deref()
                || persisted.3 != canonical_materialized(&expected.detail)?
            {
                return Err(fail("observation coverage"));
            }
        }
    }

    let errors = connection
        .prepare(
            "SELECT ordinal, code, detail_json FROM report_errors
             WHERE report_id = ?1 ORDER BY ordinal",
        )
        .map_err(sql)?
        .query_map([report_id], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, Vec<u8>>(2)?,
            ))
        })
        .map_err(sql)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(sql)?;
    if errors.len() != report.errors.len() {
        return Err(fail("report errors"));
    }
    for (ordinal, (persisted, expected)) in errors.iter().zip(&report.errors).enumerate() {
        if persisted.0 != i64::try_from(ordinal).unwrap_or(i64::MAX)
            || persisted.1 != expected.code.to_string()
            || persisted.2 != canonical_materialized(expected)?
        {
            return Err(fail("report errors"));
        }
    }
    let expected_checkpoint = report
        .next_checkpoint
        .as_ref()
        .map(|checkpoint| canonical_materialized(&checkpoint.value))
        .transpose()?;
    if stored.next_checkpoint_json != expected_checkpoint {
        return Err(fail("next checkpoint"));
    }
    Ok(())
}

impl StoredAdmissionConstituents {
    /// Recompute `admission_context_digest` from the persisted constituents via
    /// the same [`AdmissionIdentity::context_digest`] used to write it. Metadata
    /// (target triple, method, platform) is deliberately absent from the
    /// preimage, so it is left empty here.
    fn recompute_context_digest(&self) -> Result<String, String> {
        let parse = |field: &str, value: &str| {
            Sha256Digest::parse(value).map_err(|_| format!("{field} is not a valid digest"))
        };
        let identity = AdmissionIdentity {
            profile_semantic_id: parse("profile_semantic_id", &self.profile_semantic_id)?,
            detector_identity_digest: parse(
                "detector_identity_digest",
                &self.detector_identity_digest,
            )?,
            evaluator_source_digest: parse(
                "evaluator_source_digest",
                &self.evaluator_source_digest,
            )?,
            evaluator_artifact_digest: parse(
                "evaluator_artifact_digest",
                &self.evaluator_artifact_digest,
            )?,
            helper_artifact_digest: parse("helper_artifact_digest", &self.helper_artifact_digest)?,
            config_digest: parse("config_digest", &self.config_digest)?,
            protocol_version: self.protocol_version.clone(),
            target_triple: String::new(),
            artifact_identity_method: String::new(),
            platform_runtime_version: String::new(),
        };
        identity.context_digest().map_err(|error| error.to_string())
    }
}

/// Latest immutable binding transition for an instance.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BindingEventRow {
    pub binding_event_id: String,
    pub instance_id: String,
    pub event_kind: String,
    pub admission_id: Option<String>,
    pub binding_digest: String,
    pub occurred_at: String,
    pub reason_code: Option<String>,
    pub detail_json: Vec<u8>,
}

/// An uncompleted active-lock materialization intent. Its canonical detail is
/// interpreted by the core binding reconciler, not by the generic store.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PendingBindingMaterializationRow {
    pub materialization_event_id: String,
    pub operation_id: String,
    pub instance_id: String,
    pub binding_event_id: String,
    pub occurred_at: String,
    pub detail_json: Vec<u8>,
}

/// The version-gated SQLite store.
pub struct Store {
    capacity: Option<capacity::OperatingEnvelope>,
    connection: Connection,
    path: Option<PathBuf>,
    schema_mode: StoreSchemaMode,
    validation: ValidationState,
}

/// What this handle has proven about history, and through which frontier.
#[derive(Debug)]
struct ValidationState {
    /// How history was validated when the handle opened.
    opened: OpenValidation,
    /// Append frontier captured before open validation began. Every history
    /// row at or below it passed the open's store-level validation.
    open_frontier: Option<HistoryFrontier>,
    /// Frontier through which store-level invariants are proven for this
    /// handle. Writers validate only rows beyond it inside their transaction
    /// and advance it on commit. `None` means writers validate in full.
    store_validated: Option<HistoryFrontier>,
    /// Whether the handle may record a validation watermark.
    may_record: bool,
    /// The full-validation callback is reading the same snapshot whose
    /// provider-intake laws were already proven by the store-level pass.
    provider_intakes_validated_in_snapshot: bool,
    /// An applicable watermark of this store that an explicit full
    /// validation must not contradict.
    prior: Option<Box<ValidationWatermark>>,
    /// A full validation found a watermark of this store certified under an
    /// earlier retention boundary: an expiry superseded that certification.
    prior_superseded: bool,
    /// The retention boundary this handle validated under (at open, or as
    /// carried forward by its own expiry). A watermark is recorded only while
    /// the store still has this boundary.
    open_retention: Option<RetentionWitness>,
    /// The retention boundary this handle's frontiers were last anchored
    /// under. Another handle's expiry may delete the highest rows of a table
    /// whose rowids SQLite then reuses; when the boundary differs, the
    /// frontiers are re-anchored before they scope any validation.
    observed_retention: Option<RetentionWitness>,
    /// The watermark this handle verified at open or recorded itself: the
    /// only certification its incremental paths and its expiry rely on.
    certified: std::cell::RefCell<Option<Box<ValidationWatermark>>>,
    /// Lazily built index of covered evaluations by run.
    run_evaluations: std::cell::RefCell<Option<history_scope::RunEvaluations>>,
    /// Lazily built index, by run, of the evaluations beyond one reference
    /// frontier (the rowid bound it starts after, and the index).
    run_evaluations_beyond: std::cell::RefCell<Option<(i64, history_scope::RunEvaluations)>>,
}

impl Default for ValidationState {
    fn default() -> Self {
        Self {
            opened: OpenValidation::Full(FullValidationReason::Requested),
            open_frontier: None,
            store_validated: None,
            may_record: false,
            provider_intakes_validated_in_snapshot: false,
            prior: None,
            prior_superseded: false,
            open_retention: None,
            observed_retention: None,
            certified: std::cell::RefCell::new(None),
            run_evaluations: std::cell::RefCell::new(None),
            run_evaluations_beyond: std::cell::RefCell::new(None),
        }
    }
}

/// A handle's schema contract. Legacy-v12 handles exist solely as the return
/// value of the historical v5-to-v12 upgrade endpoint; they cannot perform
/// ordinary writes or be created by an ordinary open.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum StoreSchemaMode {
    Current,
    LegacyUpgradeV12,
    LegacyUpgradeV13,
    LegacyUpgradeV14,
}

impl Store {
    /// Read an nq-ng database's declared schema version without accepting or
    /// mutating its contents.
    pub fn database_schema_version(path: impl AsRef<Path>) -> Result<i64, StoreError> {
        let path = path.as_ref();
        if !path.is_file() || std::fs::metadata(path)?.len() == 0 {
            return Err(StoreError::NotInitialized(path.to_path_buf()));
        }
        capacity::bootstrap_preflight(path)?;
        let connection = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        pragma_i64(&connection, "user_version")
    }

    /// Explicitly create a current schema-v4 store. Existing schemas are never overwritten.
    pub fn initialize(path: impl AsRef<Path>) -> Result<Self, StoreError> {
        Self::initialize_with_capacity(path, capacity::DEFAULT_HORIZON_SECONDS, None, None, None)
    }

    /// Initialize with an explicitly admitted retention/capacity policy.
    pub fn initialize_with_capacity(
        path: impl AsRef<Path>,
        horizon_seconds: u64,
        byte_ceiling: Option<u64>,
        reserve_bytes: Option<u64>,
        auxiliary_bytes: Option<u64>,
    ) -> Result<Self, StoreError> {
        let path = path.as_ref();
        let observed = capacity::observe(path)?;
        let policy = capacity::resolve_policy(
            horizon_seconds,
            byte_ceiling,
            reserve_bytes,
            auxiliary_bytes,
            &observed,
        )?;
        let envelope = capacity::OperatingEnvelope::derive(policy, observed, 4096, 0)?;
        envelope.preflight(path)?;
        let _guard = capacity::operation_guard(path)?;
        let existed = path.exists();
        let existing_len = if existed {
            std::fs::metadata(path)?.len()
        } else {
            0
        };
        let mut connection = Connection::open(path)?;
        capacity::configure(&connection, &envelope)?;
        let object_count: i64 = connection.query_row(
            "SELECT COUNT(*) FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%'",
            [],
            |row| row.get(0),
        )?;
        if object_count != 0 {
            return Err(StoreError::AlreadyInitialized {
                found_version: pragma_i64(&connection, "user_version")?,
            });
        }
        if existed && existing_len != 0 {
            return Err(StoreError::AlreadyInitialized { found_version: 0 });
        }
        configure_connection(&connection, true)?;
        initialize_connection(&mut connection)?;
        capacity::checkpoint_before_write(&connection, path, &envelope)?;
        let document = CanonicalDocument::from_serializable(&envelope)?;
        connection.execute(
            "UPDATE retention_state SET capacity_json=?1 WHERE singleton=1",
            [document.as_bytes()],
        )?;
        let store = Self {
            connection,
            path: Some(path.to_path_buf()),
            schema_mode: StoreSchemaMode::Current,
            validation: ValidationState::default(),
            capacity: Some(envelope),
        };
        store.validate()?;
        Ok(store)
    }

    /// Open a store under its original, persisted operating envelope.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, StoreError> {
        Self::open_writable(path.as_ref(), false)
    }

    /// Open and require full history verification.
    pub fn open_validating_fully(path: impl AsRef<Path>) -> Result<Self, StoreError> {
        Self::open_writable(path.as_ref(), true)
    }

    /// Open and match configuration before permitting any application mutation.
    pub fn open_with_capacity(
        path: impl AsRef<Path>,
        horizon_seconds: u64,
        byte_ceiling: Option<u64>,
        reserve_bytes: Option<u64>,
        auxiliary_bytes: Option<u64>,
    ) -> Result<Self, StoreError> {
        let store = Self::open(path)?;
        store.match_capacity_policy(
            horizon_seconds,
            byte_ceiling,
            reserve_bytes,
            auxiliary_bytes,
        )?;
        Ok(store)
    }

    /// Match original policy without resizing a persisted envelope.
    pub fn match_capacity_policy(
        &self,
        horizon_seconds: u64,
        byte_ceiling: Option<u64>,
        reserve_bytes: Option<u64>,
        auxiliary_bytes: Option<u64>,
    ) -> Result<(), StoreError> {
        let Some(envelope) = &self.capacity else {
            return Err(StoreError::Invariant(
                "capacity envelope unavailable".into(),
            ));
        };
        let policy = capacity::resolve_policy(
            horizon_seconds,
            byte_ceiling,
            reserve_bytes,
            auxiliary_bytes,
            &envelope.observed,
        )?;
        if policy != envelope.policy {
            return Err(StoreError::Invariant("capacity policy differs from persisted operating envelope; explicit re-admission required".into()));
        }
        Ok(())
    }

    /// Match an already admitted migration envelope; this never resizes it.
    pub fn admit_capacity_policy(
        &mut self,
        horizon_seconds: u64,
        byte_ceiling: Option<u64>,
        reserve_bytes: Option<u64>,
        auxiliary_bytes: Option<u64>,
    ) -> Result<(), StoreError> {
        self.match_capacity_policy(
            horizon_seconds,
            byte_ceiling,
            reserve_bytes,
            auxiliary_bytes,
        )
    }

    fn open_writable(path: &Path, require_full: bool) -> Result<Self, StoreError> {
        Self::prepare_writable(path, Some(require_full)).map(|(store, _)| store)
    }

    // None is private to the owned full-snapshot operation: no unvalidated
    // handle escapes. Existing open paths retain their validation order.
    fn prepare_writable(
        path: &Path,
        require_full: Option<bool>,
    ) -> Result<(Self, (u64, u64)), StoreError> {
        if !path.is_file() || std::fs::metadata(path)?.len() == 0 {
            return Err(StoreError::NotInitialized(path.to_path_buf()));
        }
        let observed = capacity::observe(path)?;
        // Read-only policy inspection precedes writable SQLite recovery. Capacity
        // is not re-derived from reduced free space on an established store.
        if observed.available_inodes < 8
            || observed.available_bytes < 4096
            || observed.file_limit_bytes.is_some_and(|limit| limit < 8192)
        {
            return Err(StoreError::Refused(Refusal::Capacity("before policy inspection: filesystem or per-file limit unavailable".into())));
        }
        let _guard = capacity::operation_guard(path)?;
        capacity::bootstrap_preflight(path)?;
        capacity::recover_hot_journal(path)?;
        let read = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        read.set_db_config(
            rusqlite::config::DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE,
            true,
        )?;
        // Preserve schema/application refusal before consulting operational
        // metadata introduced by the current schema. This inspection is
        // read-only and cannot initialize a missing capacity envelope.
        let inspection = Self {
            connection: read,
            path: Some(path.to_path_buf()),
            schema_mode: StoreSchemaMode::Current,
            validation: ValidationState::default(),
            capacity: None,
        };
        inspection.validate_identity()?;
        inspection.validate_shape()?;
        let read = inspection.connection;
        let bytes: Vec<u8> = read.query_row(
            "SELECT capacity_json FROM retention_state WHERE singleton=1",
            [],
            |row| row.get(0),
        )?;
        let envelope: capacity::OperatingEnvelope =
            serde_json::from_slice(&bytes).map_err(|error| {
                StoreError::Invariant(format!("persisted capacity envelope invalid: {error}"))
            })?;
        envelope.preflight(path)?;
        drop(read);
        let connection = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        capacity::configure(&connection, &envelope)?;
        configure_connection(&connection, false)?;
        let mut store = Self {
            connection,
            path: Some(path.to_path_buf()),
            schema_mode: StoreSchemaMode::Current,
            validation: ValidationState::default(),
            capacity: Some(envelope),
        };
        if let Some(full) = require_full {
            store.validate_on_open(full)?;
            store.validation.may_record = true;
        } else {
            let journal: String = store.connection.query_row(
                "PRAGMA journal_mode", [], |row| row.get(0),
            )?;
            // A non-WAL store retains the original full refusal checks before
            // converting its journal. The concurrent read path is for WAL.
            if !journal.eq_ignore_ascii_case("wal") {
                store.validate_on_open(true)?;
            }
        }
        configure_connection(&store.connection, true)?;
        let metadata = std::fs::metadata(path)?;
        Ok((store, (metadata.dev(), metadata.ino())))
    }

    /// Open an exactly compatible store for verification without permitting
    /// SQLite to rewrite main database bytes. WAL reads may rebuild SHM after
    /// bootstrap allocation admission.
    pub fn open_read_only(path: impl AsRef<Path>) -> Result<Self, StoreError> {
        let path = path.as_ref();
        if !path.is_file() || std::fs::metadata(path)?.len() == 0 {
            return Err(StoreError::NotInitialized(path.to_path_buf()));
        }
        capacity::bootstrap_preflight(path)?;
        let connection = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        connection.busy_timeout(std::time::Duration::from_secs(5))?;
        connection.pragma_update(None, "query_only", "ON")?;
        let mut store = Self {
            connection,
            path: Some(path.to_path_buf()),
            schema_mode: StoreSchemaMode::Current,
            validation: ValidationState::default(),
            capacity: None,
        };
        store.validate_on_open(false)?;
        Ok(store)
    }

    /// Open a sealed archive database through SQLite's immutable URI mode.
    /// SQLite neither consults nor creates journal/WAL sidecars for this handle.
    pub fn open_immutable(path: impl AsRef<Path>) -> Result<Self, StoreError> {
        const HEX: &[u8; 16] = b"0123456789ABCDEF";

        let path = path.as_ref();
        if !path.is_file() || std::fs::metadata(path)?.len() == 0 {
            return Err(StoreError::NotInitialized(path.to_path_buf()));
        }
        let canonical_path = std::fs::canonicalize(path)?;
        let mut uri = String::from("file:");
        for byte in canonical_path.as_os_str().as_bytes() {
            if byte.is_ascii_alphanumeric() || matches!(byte, b'/' | b'.' | b'_' | b'-' | b'~') {
                uri.push(char::from(*byte));
            } else {
                uri.push('%');
                uri.push(char::from(HEX[usize::from(byte >> 4)]));
                uri.push(char::from(HEX[usize::from(byte & 0x0f)]));
            }
        }
        uri.push_str("?immutable=1&mode=ro");
        let connection = Connection::open_with_flags(
            uri,
            OpenFlags::SQLITE_OPEN_READ_ONLY
                | OpenFlags::SQLITE_OPEN_NO_MUTEX
                | OpenFlags::SQLITE_OPEN_URI,
        )?;
        connection.busy_timeout(std::time::Duration::from_secs(5))?;
        let store = Self {
            connection,
            path: Some(canonical_path),
            schema_mode: StoreSchemaMode::Current,
            validation: ValidationState::default(),
            capacity: None,
        };
        store.validate()?;
        Ok(store)
    }

    /// Open the exact qualified v0.1.0 schema-v3 store read-only so the
    /// application can run its typed semantic history verifiers before the
    /// separately authorized v3-to-v4 migration. This is not a compatibility
    /// opener: every v3 schema, identity, custody, and store invariant is
    /// validated, and the returned handle cannot write.
    pub fn open_v3_upgrade_source_read_only(path: impl AsRef<Path>) -> Result<Self, StoreError> {
        let path = path.as_ref();
        if !path.is_file() || std::fs::metadata(path)?.len() == 0 {
            return Err(StoreError::NotInitialized(path.to_path_buf()));
        }
        capacity::bootstrap_preflight(path)?;
        let connection = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        connection.busy_timeout(std::time::Duration::from_secs(5))?;
        connection.pragma_update(None, "query_only", "ON")?;
        let store = Self {
            connection,
            path: Some(path.to_path_buf()),
            schema_mode: StoreSchemaMode::Current,
            validation: ValidationState::default(),
            capacity: None,
        };
        store.validate_v3_upgrade_source()?;
        Ok(store)
    }

    fn validate_v3_upgrade_source(&self) -> Result<(), StoreError> {
        validate_v3_upgrade_source_connection(&self.connection)
    }

    /// Open the exact qualified schema-v4 store read-only for the separately
    /// authorized v4-to-v5 migration.
    pub fn open_v4_upgrade_source_read_only(path: impl AsRef<Path>) -> Result<Self, StoreError> {
        let path = path.as_ref();
        if !path.is_file() || std::fs::metadata(path)?.len() == 0 {
            return Err(StoreError::NotInitialized(path.to_path_buf()));
        }
        capacity::bootstrap_preflight(path)?;
        let connection = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        connection.busy_timeout(std::time::Duration::from_secs(5))?;
        connection.pragma_update(None, "query_only", "ON")?;
        let store = Self {
            connection,
            path: Some(path.to_path_buf()),
            schema_mode: StoreSchemaMode::Current,
            validation: ValidationState::default(),
            capacity: None,
        };
        validate_v4_upgrade_source_connection(&store.connection)?;
        Ok(store)
    }

    /// Checkpoint a writable backup copy and leave it in rollback-journal mode
    /// before archive inventory and sealing.
    pub fn prepare_archive_copy(&self) -> Result<(), StoreError> {
        self.require_current_schema()?;
        let _guard = self.truncating_guard()?;
        let checkpoint: (i64, i64, i64) =
            self.connection
                .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |row| {
                    Ok((row.get(0)?, row.get(1)?, row.get(2)?))
                })?;
        if checkpoint.0 != 0 || checkpoint.1 != checkpoint.2 {
            return Err(StoreError::Integrity(format!(
                "archive checkpoint did not complete: busy={}, log={}, checkpointed={}",
                checkpoint.0, checkpoint.1, checkpoint.2
            )));
        }
        let journal_mode: String =
            self.connection
                .pragma_update_and_check(None, "journal_mode", "DELETE", |row| row.get(0))?;
        if !journal_mode.eq_ignore_ascii_case("delete") {
            return Err(StoreError::Integrity(format!(
                "archive copy remained in journal mode {journal_mode}"
            )));
        }
        self.validate()
    }

    /// Construct an initialized in-memory store, primarily for conformance tests.
    pub fn initialize_in_memory() -> Result<Self, StoreError> {
        let mut connection = Connection::open_in_memory()?;
        configure_connection(&connection, false)?;
        initialize_connection(&mut connection)?;
        let store = Self {
            connection,
            path: None,
            schema_mode: StoreSchemaMode::Current,
            validation: ValidationState::default(),
            capacity: None,
        };
        store.validate()?;
        Ok(store)
    }

    /// Return the backing path, or `None` for an in-memory store.
    #[must_use]
    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    /// Verify SQLite integrity, foreign keys, application identity, schema
    /// shape, and every history row (full validation; ignores any watermark).
    pub fn validate(&self) -> Result<(), StoreError> {
        self.validate_scoped(Scope::FULL)
    }

    /// How history was validated when this handle opened.
    #[must_use]
    pub fn open_validation(&self) -> &OpenValidation {
        &self.validation.opened
    }

    /// Validate structure, then history: in full when no applicable watermark
    /// exists (or `require_full`), otherwise only rows beyond the watermark
    /// frontier after proving the covered prefix still ends where it was
    /// certified. A watermark written for another store refuses the open.
    fn validate_on_open(&mut self, require_full: bool) -> Result<(), StoreError> {
        let path = self.path.as_deref().ok_or_else(|| {
            StoreError::Invariant("an opened store has a backing path".into())
        })?;
        self.validation = self.inspect_open_validation(
            require_full, history_scope::read_sidecar(path),
        )?;
        Ok(())
    }

    fn inspect_open_validation(
        &self,
        require_full: bool,
        sidecar: history_scope::SidecarState,
    ) -> Result<ValidationState, StoreError> {
        history_scope::install_sql_work_counter(&self.connection);
        let path = self.path.as_deref().ok_or_else(|| {
            StoreError::Invariant("an opened store has a backing path".into())
        })?;
        // Version, application, and schema refusal precede reading any
        // history table.
        self.validate_identity()?;
        let identity = self.store_identity()?;
        let mut prior = None;
        let mut prior_superseded = false;
        let candidate = match sidecar {
            history_scope::SidecarState::Absent => Err(FullValidationReason::NoWatermark),
            history_scope::SidecarState::Unreadable => {
                Err(FullValidationReason::UnreadableWatermark)
            }
            history_scope::SidecarState::Present(watermark) => {
                history_scope::refuse_foreign(path, &watermark, identity.as_ref())?;
                if identity
                    .as_ref()
                    .is_some_and(|identity| history_scope::applies(&watermark, identity))
                {
                    if require_full {
                        prior = Some(watermark);
                        Err(FullValidationReason::Requested)
                    } else {
                        Ok(watermark)
                    }
                } else {
                    prior_superseded = identity.as_ref().is_some_and(|identity| {
                        history_scope::applies_except_retention(&watermark, identity)
                    });
                    Err(FullValidationReason::InapplicableWatermark)
                }
            }
        };
        let candidate = if require_full {
            Err(FullValidationReason::Requested)
        } else {
            candidate
        };
        if candidate.is_err() {
            self.validate_pages_and_foreign_keys()?;
        }
        self.validate_shape()?;
        let frontier = HistoryFrontier::capture_bounds(&self.connection)?;
        let opened = match candidate {
            Err(reason) => OpenValidation::Full(reason),
            Ok(watermark) => {
                history_scope::verify_watermark(&self.connection, &watermark)?;
                OpenValidation::SinceWatermark(watermark)
            }
        };
        match &opened {
            OpenValidation::Full(_) => self.validate_history(Scope::FULL)?,
            OpenValidation::SinceWatermark(watermark) => {
                self.validate_history(Scope::after(&watermark.frontier))?;
            }
        }
        let certified = match &opened {
            OpenValidation::SinceWatermark(watermark) => Some(watermark.clone()),
            OpenValidation::Full(_) => None,
        };
        Ok(ValidationState {
            opened,
            open_frontier: Some(frontier.clone()),
            store_validated: Some(frontier),
            may_record: false,
            provider_intakes_validated_in_snapshot: false,
            prior,
            prior_superseded,
            open_retention: Some(match identity {
                Some(identity) => identity.retention,
                None => retention::witness(&self.connection)?,
            }),
            observed_retention: None,
            certified: std::cell::RefCell::new(certified),
            run_evaluations: std::cell::RefCell::new(None),
            run_evaluations_beyond: std::cell::RefCell::new(None),
        })
    }

    /// Re-anchor this handle's frontiers after another handle's expiry
    /// changed the retention boundary: each bound moves to the highest
    /// surviving rowid at or below it, so a rowid SQLite reuses after the
    /// expiry deleted a table's highest rows is never inside a range this
    /// handle treats as validated (from this observation on). Its own
    /// expiries re-anchor inside their transaction.
    pub(crate) fn observe_retention_boundary(&mut self) -> Result<(), StoreError> {
        if self.validation.store_validated.is_none() && self.validation.open_frontier.is_none() {
            return Ok(());
        }
        let current = retention::witness(&self.connection)?;
        let anchored = self
            .validation
            .observed_retention
            .as_ref()
            .or(self.validation.open_retention.as_ref());
        if anchored == Some(&current) {
            return Ok(());
        }
        if let Some(frontier) = &self.validation.store_validated {
            self.validation.store_validated =
                Some(history_scope::reanchor_bounds(&self.connection, frontier)?);
        }
        if let Some(frontier) = &self.validation.open_frontier {
            self.validation.open_frontier =
                Some(history_scope::reanchor_bounds(&self.connection, frontier)?);
        }
        self.validation.observed_retention = Some(current);
        Ok(())
    }

    /// The watermark this handle verified at open or recorded itself, if
    /// any: what incremental validation on this handle may rely on.
    ///
    /// When another handle's expiry changed the retention boundary since,
    /// this handle adopts the watermark that expiry carried forward, but only
    /// after proving it: it belongs to this store under the current schema,
    /// rules and boundary, its commitment is intact, its bounding rows are
    /// present, and its frontier lies within what this handle validated.
    #[must_use]
    pub fn certified_watermark(&self) -> Option<ValidationWatermark> {
        let current = self.validation.certified.borrow().as_deref().cloned()?;
        let witness = retention::witness(&self.connection).ok()?;
        if current.retention == witness {
            return Some(current);
        }
        let adopted = self.adopt_carried_watermark(&current, &witness)?;
        *self.validation.certified.borrow_mut() = Some(Box::new(adopted.clone()));
        Some(adopted)
    }

    /// `frontier` (append positions) re-anchored after an expiry: each bound
    /// whose row was deleted moves to the highest surviving rowid below it,
    /// so a reused rowid can never fall inside a range treated as validated.
    pub fn reanchor_frontier(&self, frontier: &HistoryFrontier) -> Result<HistoryFrontier, StoreError> {
        history_scope::reanchor_bounds(&self.connection, frontier)
    }

    fn adopt_carried_watermark(
        &self,
        previous: &ValidationWatermark,
        witness: &RetentionWitness,
    ) -> Option<ValidationWatermark> {
        let path = self.path.as_deref()?;
        let history_scope::SidecarState::Present(carried) = history_scope::read_sidecar(path) else {
            return None;
        };
        let identity = self.store_identity().ok()??;
        let validated = self.validation.store_validated.as_ref()?;
        let within = carried.frontier.tables.iter().all(|(table, frontier)| {
            frontier.max_rowid <= validated.max_rowid(table)
        });
        (history_scope::applies(&carried, &identity)
            && &carried.retention == witness
            && carried.engine_rules == previous.engine_rules
            && within
            && history_scope::verify_watermark(&self.connection, &carried).is_ok())
        .then_some(*carried)
    }

    /// How a full validation related to an earlier certification of this
    /// store: `compared` (it must not contradict it), `superseded_by_generation`
    /// (an expiry changed the retention boundary since), or `none`.
    #[must_use]
    pub fn prior_certification(&self) -> &'static str {
        if self.validation.prior.is_some() {
            "compared"
        } else if self.validation.prior_superseded {
            "superseded_by_generation"
        } else {
            "none"
        }
    }

    /// Rows this handle has not yet validated: those beyond the frontier its
    /// open (or its own commits) proved, or every row for a handle that
    /// validated nothing incrementally. Read paths that guard against rows
    /// acquired since open use this scope.
    fn since_open(&self) -> Scope<'_> {
        self.validation
            .store_validated
            .as_ref()
            .map_or(Scope::FULL, Scope::after)
    }

    fn store_identity(&self) -> Result<Option<StoreIdentity>, StoreError> {
        let genesis: Vec<String> = self
            .connection
            .prepare("SELECT genesis_id FROM genesis_records ORDER BY genesis_id LIMIT 2")?
            .query_map([], |row| row.get(0))?
            .collect::<Result<_, _>>()?;
        let [genesis_id] = genesis.as_slice() else {
            return Ok(None);
        };
        Ok(Some(StoreIdentity {
            genesis_id: genesis_id.clone(),
            schema_version: SCHEMA_VERSION,
            schema_artifact_digest: schema_artifact_digest(),
            retention: retention::witness(&self.connection)?,
        }))
    }

    /// Record that validation is proven through the frontier captured when
    /// this handle opened, extending the applied watermark's content chains
    /// over the newly validated rows (or chaining every row after a full
    /// validation, refusing if rows certified by an earlier watermark of this
    /// store changed).
    ///
    /// The caller asserts that it has validated the provider-intake and
    /// diagnostic-artifact history beyond [`Self::validated_history_frontier`]
    /// (or in full) under `engine_rules`, and, for
    /// [`SemanticCertification::Established`], every other semantic plane
    /// beyond [`Self::validated_semantic_state`] (or in full). Only writable
    /// handles from [`Self::open`] or [`Self::open_validating_fully`] record,
    /// and only for a store with exactly one genesis identity; otherwise this
    /// returns `None`. A watermark of another store is never overwritten.
    pub fn record_validation_watermark(
        &self,
        semantic: SemanticCertification,
        engine_rules: &str,
    ) -> Result<Option<ValidationWatermark>, StoreError> {
        let (true, Some(bounds), Some(path)) = (
            self.validation.may_record,
            self.validation.open_frontier.as_ref(),
            self.path.as_deref(),
        ) else {
            return Ok(None);
        };
        // This publishes a separately budgeted sidecar, not a SQLite
        // transaction. Keep writer serialization and the admitted policy,
        // but do not require readers to release the database's WAL.
        // persist_watermark performs the existing sidecar capacity preflight.
        let _guard = self.serialization_guard().map_err(|error| match error {
            error @ StoreError::Refused(Refusal::Contention(_)) => {
                StoreError::WatermarkWrite(error.to_string())
            }
            other => other,
        })?;
        let Some(identity) = self.store_identity()? else {
            return Ok(None);
        };
        // An expiry by another handle since this one validated changed what
        // its open certified; that handle carried the watermark forward, and
        // this one must not overwrite it with a certification of an older
        // boundary.
        if self.validation.open_retention.as_ref() != Some(&identity.retention) {
            return Ok(None);
        }
        if let history_scope::SidecarState::Present(current) = history_scope::read_sidecar(path) {
            history_scope::refuse_foreign(path, &current, Some(&identity))?;
        }
        let certified = match &self.validation.opened {
            OpenValidation::SinceWatermark(applied) => {
                HistoryFrontier::certify(&self.connection, Some(&applied.frontier), bounds, None)?
            }
            OpenValidation::Full(_) => HistoryFrontier::certify(
                &self.connection,
                None,
                bounds,
                self.validation.prior.as_deref(),
            )?,
        };
        let written = history_scope::write_watermark(
            path,
            &identity,
            engine_rules,
            certified,
            semantic,
            now_utc(),
        )?;
        *self.validation.certified.borrow_mut() = Some(Box::new(written.clone()));
        Ok(Some(written))
    }

    fn validate_scoped(&self, scope: Scope<'_>) -> Result<(), StoreError> {
        if self.schema_mode == StoreSchemaMode::LegacyUpgradeV13 {
            return validate_v13_upgrade_source_connection(&self.connection);
        }
        if self.schema_mode == StoreSchemaMode::LegacyUpgradeV14 {
            return validate_v14_upgrade_source_connection(&self.connection);
        }
        if self.schema_mode == StoreSchemaMode::LegacyUpgradeV12 {
            return validate_v12_upgrade_source_connection(&self.connection);
        }
        self.validate_identity()?;
        if scope.is_full() {
            self.validate_pages_and_foreign_keys()?;
        }
        self.validate_shape()?;
        self.validate_history(scope)
    }

    /// Version, application, schema metadata, and schema artifact digest.
    fn validate_identity(&self) -> Result<(), StoreError> {
        let version = pragma_i64(&self.connection, "user_version")?;
        if version != SCHEMA_VERSION {
            return Err(StoreError::SchemaVersionMismatch {
                found: version,
                supported: SCHEMA_VERSION,
            });
        }
        let application_id = pragma_i64(&self.connection, "application_id")?;
        if application_id != APPLICATION_ID {
            return Err(StoreError::ApplicationIdMismatch {
                found: application_id,
                expected: APPLICATION_ID,
            });
        }
        let metadata_version: i64 = self
            .connection
            .query_row(
                "SELECT schema_version FROM schema_metadata WHERE singleton = 1",
                [],
                |row| row.get(0),
            )
            .map_err(|error| StoreError::Integrity(format!("schema metadata: {error}")))?;
        if metadata_version != SCHEMA_VERSION {
            return Err(StoreError::Integrity(format!(
                "metadata version {metadata_version} disagrees with user_version {version}"
            )));
        }
        let expected_artifact_digest = schema_artifact_digest();
        // A database written by an earlier provisional schema may lack this
        // column entirely; that is the canonical stale candidate this check
        // exists to catch, so a missing column must yield the same actionable
        // recreation error as a mismatched value, not a raw "no such column".
        let stored_artifact_digest: String = self
            .connection
            .query_row(
                "SELECT schema_artifact_digest FROM schema_metadata WHERE singleton = 1",
                [],
                |row| row.get(0),
            )
            .map_err(|_| {
                StoreError::Integrity(format!(
                    "database predates the schema artifact digest recorded by this binary \
                     ({expected_artifact_digest}); it is a stale candidate and must be recreated"
                ))
            })?;
        if stored_artifact_digest != expected_artifact_digest {
            return Err(StoreError::Integrity(format!(
                "schema artifact digest {stored_artifact_digest} was written by a different \
                 schema.sql revision than this binary's {expected_artifact_digest}; this database \
                 is a stale candidate and must be recreated"
            )));
        }
        Ok(())
    }

    /// SQLite page integrity and foreign keys: O(database size), so they run
    /// only in full validation.
    fn validate_pages_and_foreign_keys(&self) -> Result<(), StoreError> {
        let quick_check: String =
            self.connection
                .query_row("PRAGMA quick_check(1)", [], |row| row.get(0))?;
        if quick_check != "ok" {
            return Err(StoreError::Integrity(quick_check));
        }
        let foreign_key_failures: i64 = self.connection.query_row(
            "SELECT COUNT(*) FROM pragma_foreign_key_check",
            [],
            |row| row.get(0),
        )?;
        if foreign_key_failures != 0 {
            return Err(StoreError::Integrity(format!(
                "{foreign_key_failures} foreign-key violations"
            )));
        }
        Ok(())
    }

    /// Required objects and the exact schema fingerprint (which also proves
    /// every append-only trigger is present): O(schema).
    fn validate_shape(&self) -> Result<(), StoreError> {
        validate_required_objects(&self.connection)?;
        let expected = EXPECTED_SCHEMA_FINGERPRINT.as_ref().map_err(|error| {
            StoreError::Integrity(format!("compiled schema cannot be fingerprinted: {error}"))
        })?;
        let actual = schema_fingerprint(&self.connection)?;
        if &actual != expected {
            return Err(StoreError::Integrity(format!(
                "schema definition fingerprint {actual} differs from compiled {expected}"
            )));
        }
        Ok(())
    }

    /// History invariants for the rows `scope` covers. Configuration-scale
    /// tables (descriptors, upgrade receipts, admissions, bindings) are
    /// always validated in full; they grow with administration, not history.
    /// Store-level history laws for the rows beyond `frontier`, exactly as
    /// an open that applied a watermark at `frontier` validates them.
    pub(crate) fn validate_history_since(&self, frontier: &HistoryFrontier) -> Result<(), StoreError> {
        self.validate_history(Scope::after(frontier))
    }

    fn validate_history(&self, scope: Scope<'_>) -> Result<(), StoreError> {
        retention::validate_boundary_scoped(&self.connection, scope)?;
        retention::validate_cited_report_sequences(&self.connection, scope)?;
        validate_stored_digests(&self.connection, scope)?;
        validate_upgrade_receipts(&self.connection)?;
        validate_all_admission_context_digests(&self.connection)?;
        validate_local_provider_admissions(&self.connection)?;
        validate_provider_intake_invariants(&self.connection, scope)?;
        validate_local_successor_acquisition_invariants(&self.connection, scope)?;
        validate_refusal_invariants(&self.connection, scope)?;
        validate_run_results(&self.connection, scope)?;
        validate_evaluation_refusal_invariants(&self.connection, scope)?;
        validate_diagnostic_artifact_invariants(&self.connection, scope)?;
        validate_admitted_report_associations_connection(&self.connection, scope)?;
        validate_status_sequence_lower_bound(&self.connection, scope)?;
        validate_projection_invariants(&self.connection, scope)
    }

    /// Append a compiled descriptor snapshot. Its digest is over canonical bytes.
    pub fn append_profile_descriptor(
        &mut self,
        descriptor: &ProfileDescriptorInput,
    ) -> Result<(), StoreError> {
        let transaction = self.immediate_transaction()?;
        transaction.execute(
            "INSERT INTO profile_descriptor_snapshots (
                profile_id, profile_version, profile_digest, descriptor_json, recorded_at
             ) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                descriptor.profile_id,
                descriptor.profile_version,
                descriptor.descriptor.digest(),
                descriptor.descriptor.as_bytes(),
                descriptor.recorded_at,
            ],
        )?;
        transaction.commit()?;
        Ok(())
    }

    /// Read one exact compiled profile descriptor snapshot.
    pub fn profile_descriptor(
        &self,
        profile_id: &str,
        profile_version: &str,
        profile_digest: &str,
    ) -> Result<Option<ProfileDescriptorRow>, StoreError> {
        self.connection
            .query_row(
                "SELECT profile_id, profile_version, profile_digest, descriptor_json, recorded_at
                 FROM profile_descriptor_snapshots
                 WHERE profile_id = ?1 AND profile_version = ?2 AND profile_digest = ?3",
                params![profile_id, profile_version, profile_digest],
                |row| {
                    Ok(ProfileDescriptorRow {
                        profile_id: row.get(0)?,
                        profile_version: row.get(1)?,
                        profile_digest: row.get(2)?,
                        descriptor_json: row.get(3)?,
                        recorded_at: row.get(4)?,
                    })
                },
            )
            .optional()
            .map_err(StoreError::from)
    }

    /// Append a fully validated admission record. The store derives
    /// `admission_context_digest` from the typed identity; it is never supplied.
    pub fn append_admission(&mut self, admission: &AdmissionInput) -> Result<(), StoreError> {
        validate_digest("profile_digest", &admission.profile_digest)?;
        let identity = &admission.identity;
        let context_digest = identity.context_digest()?;
        let derived_at = now_utc();
        let transaction = self.immediate_transaction()?;
        transaction.execute(
            "INSERT INTO admission_records (
                admission_id, instance_id, config_digest, helper_artifact_digest,
                profile_semantic_id, detector_identity_digest, evaluator_source_digest,
                evaluator_artifact_digest, admission_context_digest,
                execution_chain_json, profile_id, profile_version, profile_digest,
                protocol_version, target_triple, artifact_identity_method,
                platform_runtime_version, capability_grant_json, conformance_json,
                lock_json, admitted_at, operator_identity_json
             ) VALUES (
                ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14,
                ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22
             )",
            params![
                admission.admission_id,
                admission.instance_id,
                identity.config_digest.as_str(),
                identity.helper_artifact_digest.as_str(),
                identity.profile_semantic_id.as_str(),
                identity.detector_identity_digest.as_str(),
                identity.evaluator_source_digest.as_str(),
                identity.evaluator_artifact_digest.as_str(),
                context_digest,
                admission.execution_chain.as_bytes(),
                admission.profile_id,
                admission.profile_version,
                admission.profile_digest,
                identity.protocol_version,
                identity.target_triple,
                identity.artifact_identity_method,
                identity.platform_runtime_version,
                admission.capability_grant.as_bytes(),
                admission.conformance.as_bytes(),
                admission.lock.as_bytes(),
                admission.admitted_at,
                admission.operator_identity.as_bytes(),
            ],
        )?;
        insert_local_provider_admission(
            &transaction,
            admission,
            &context_digest,
            &derived_at,
            "admission_append",
        )?;
        transaction.commit()?;
        Ok(())
    }

    /// Read the exact local-provider admission NQ derived from one existing
    /// AdmissionLock record. This is provider admission, not report admission.
    pub fn provider_admission_for_source(
        &self,
        source_admission_id: &str,
    ) -> Result<Option<LocalProviderAdmissionRow>, StoreError> {
        self.connection
            .query_row(
                "SELECT provider_admission_id, source_admission_id,
                        provider_semantic_id, provider_artifact_digest,
                        provider_protocol_identity, provider_config_digest,
                        contract_json, contract_digest, source_admitted_at,
                        derived_at, derivation_kind
                 FROM local_provider_admissions WHERE source_admission_id = ?1",
                [source_admission_id],
                |row| {
                    Ok(LocalProviderAdmissionRow {
                        provider_admission_id: row.get(0)?,
                        source_admission_id: row.get(1)?,
                        provider_semantic_id: row.get(2)?,
                        provider_artifact_digest: row.get(3)?,
                        provider_protocol_identity: row.get(4)?,
                        provider_config_digest: row.get(5)?,
                        contract_json: row.get(6)?,
                        contract_digest: row.get(7)?,
                        source_admitted_at: row.get(8)?,
                        derived_at: row.get(9)?,
                        derivation_kind: row.get(10)?,
                    })
                },
            )
            .optional()
            .map_err(StoreError::from)
    }

    /// Read one admission lock and its independently captured identities.
    pub fn admission(&self, admission_id: &str) -> Result<Option<AdmissionRow>, StoreError> {
        self.connection
            .query_row(
                "SELECT admission_id, instance_id, config_digest, helper_artifact_digest,
                        profile_semantic_id, detector_identity_digest, evaluator_source_digest,
                        evaluator_artifact_digest, admission_context_digest,
                        profile_id, profile_version, profile_digest, protocol_version,
                        target_triple, artifact_identity_method, platform_runtime_version,
                        lock_json, admitted_at
                 FROM admission_records WHERE admission_id = ?1",
                [admission_id],
                |row| {
                    Ok(AdmissionRow {
                        admission_id: row.get(0)?,
                        instance_id: row.get(1)?,
                        config_digest: row.get(2)?,
                        helper_artifact_digest: row.get(3)?,
                        profile_semantic_id: row.get(4)?,
                        detector_identity_digest: row.get(5)?,
                        evaluator_source_digest: row.get(6)?,
                        evaluator_artifact_digest: row.get(7)?,
                        admission_context_digest: row.get(8)?,
                        profile_id: row.get(9)?,
                        profile_version: row.get(10)?,
                        profile_digest: row.get(11)?,
                        protocol_version: row.get(12)?,
                        target_triple: row.get(13)?,
                        artifact_identity_method: row.get(14)?,
                        platform_runtime_version: row.get(15)?,
                        lock_json: row.get(16)?,
                        admitted_at: row.get(17)?,
                    })
                },
            )
            .optional()
            .map_err(StoreError::from)
    }

    /// Authenticate the stored snapshot of an admitted report (read-only).
    ///
    /// Recomputes the admission context from its persisted constituents, verifies
    /// the report is bound to exactly that context through its own run and
    /// instance, and recomputes the judgment digest over the persisted judgment
    /// bytes. It never invokes an evaluator, never consults present runtime
    /// state, and never mutates the store; it only confirms or rejects that the
    /// historical admission was validly recorded and is intact.
    #[allow(clippy::too_many_lines)]
    pub fn verify_admitted_snapshot(
        &self,
        report_id: &str,
    ) -> Result<AdmittedSnapshot, SnapshotVerificationError> {
        let report = self
            .connection
            .query_row(
                &format!(
                "SELECT submission_id, instance_id, profile_id, profile_version,
                        profile_digest, observed_at, received_at, report_status,
                        semantic_digest, canonical_json, next_checkpoint_json,
                        validated_report_json,
                        judgment_schema_version, judgment_digest,
                        admission_context_digest
                 FROM admitted_reports AS report WHERE report_id = ?1 AND {}",
                    retention::full_source_condition(&self.connection, "report")
                        .map_err(|error| SnapshotVerificationError::BindingBroken(error.to_string()))?
                ),
                [report_id],
                |row| {
                    Ok(StoredAdmittedReport {
                        submission_id: row.get(0)?,
                        instance_id: row.get(1)?,
                        profile_id: row.get(2)?,
                        profile_version: row.get(3)?,
                        profile_digest: row.get(4)?,
                        observed_at: row.get(5)?,
                        received_at: row.get(6)?,
                        report_status: row.get(7)?,
                        semantic_digest: row.get(8)?,
                        canonical_json: row.get(9)?,
                        next_checkpoint_json: row.get(10)?,
                        validated_report_json: row.get(11)?,
                        judgment_schema_version: row.get(12)?,
                        judgment_digest: row.get(13)?,
                        admission_context_digest: row.get(14)?,
                    })
                },
            )
            .optional()
            .map_err(|error| SnapshotVerificationError::BindingBroken(error.to_string()))?
            .ok_or_else(|| {
                if self.retention_generation().unwrap_or(1) > 0 {
                    if self.report_source_expired(report_id).unwrap_or(false) || self.connection.query_row("SELECT EXISTS(SELECT 1 FROM provider_intake_attempts WHERE history_expired=1 AND retired_report_id=?1)",[report_id],|r|r.get::<_,bool>(0)).unwrap_or(false) {SnapshotVerificationError::ReportExpired(report_id.to_owned())} else {SnapshotVerificationError::ReportUnavailable(report_id.to_owned())}
                } else {
                    SnapshotVerificationError::ReportNotFound(report_id.to_owned())
                }
            })?;
        // Reach the admission through the report's own run. A null admission_id
        // or missing row yields no result: an admitted report whose run has no
        // recorded admission is a broken binding, never a silent pass.
        let admission = self
            .connection
            .query_row(
                "SELECT s.admission_outcome, s.received_at,
                        run.instance_id, run.profile_id, run.profile_version,
                        run.profile_digest, a.instance_id, a.profile_id,
                        a.profile_version, a.profile_digest, a.admission_id,
                        a.admission_context_digest,
                        a.config_digest, a.helper_artifact_digest, a.profile_semantic_id,
                        a.detector_identity_digest, a.evaluator_source_digest,
                        a.evaluator_artifact_digest, a.protocol_version,
                        a.artifact_identity_method, a.platform_runtime_version
                 FROM raw_submissions AS s
                 JOIN watcher_runs AS run ON run.run_id = s.run_id
                 JOIN admission_records AS a ON a.admission_id = run.admission_id
                 WHERE s.submission_id = ?1",
                [&report.submission_id],
                |row| {
                    Ok(StoredAdmissionConstituents {
                        submission_outcome: row.get(0)?,
                        submission_received_at: row.get(1)?,
                        run_instance_id: row.get(2)?,
                        run_profile_id: row.get(3)?,
                        run_profile_version: row.get(4)?,
                        run_profile_digest: row.get(5)?,
                        admission_instance_id: row.get(6)?,
                        admission_profile_id: row.get(7)?,
                        admission_profile_version: row.get(8)?,
                        admission_profile_digest: row.get(9)?,
                        admission_id: row.get(10)?,
                        admission_context_digest: row.get(11)?,
                        config_digest: row.get(12)?,
                        helper_artifact_digest: row.get(13)?,
                        profile_semantic_id: row.get(14)?,
                        detector_identity_digest: row.get(15)?,
                        evaluator_source_digest: row.get(16)?,
                        evaluator_artifact_digest: row.get(17)?,
                        protocol_version: row.get(18)?,
                        artifact_identity_method: row.get(19)?,
                        platform_runtime_version: row.get(20)?,
                    })
                },
            )
            .optional()
            .map_err(|error| SnapshotVerificationError::BindingBroken(error.to_string()))?
            .ok_or_else(|| {
                SnapshotVerificationError::BindingBroken(
                    "the report's run is not bound to a recorded admission".to_owned(),
                )
            })?;

        // The persisted admission context must recompute to its stored digest:
        // a tampered constituent column is corruption, caught before any
        // comparison to the present.
        let recomputed_context = admission.recompute_context_digest().map_err(|error| {
            SnapshotVerificationError::AdmissionContextCorrupt(format!(
                "a persisted constituent is not a valid digest: {error}"
            ))
        })?;
        if recomputed_context != admission.admission_context_digest {
            return Err(SnapshotVerificationError::AdmissionContextCorrupt(format!(
                "recomputed {recomputed_context} does not match stored {}",
                admission.admission_context_digest
            )));
        }

        // The report must bind exactly this admission's context and share its
        // instance the whole way down; another admission's intact context cannot
        // be substituted for this report's.
        if report.admission_context_digest != admission.admission_context_digest {
            return Err(SnapshotVerificationError::BindingBroken(format!(
                "report context {} is not the run's admission context {}",
                report.admission_context_digest, admission.admission_context_digest
            )));
        }
        if admission.submission_outcome != "admitted"
            || report.received_at != admission.submission_received_at
            || report.instance_id != admission.run_instance_id
            || report.instance_id != admission.admission_instance_id
            || report.profile_id != admission.run_profile_id
            || report.profile_version != admission.run_profile_version
            || report.profile_digest != admission.run_profile_digest
            || report.profile_id != admission.admission_profile_id
            || report.profile_version != admission.admission_profile_version
            || report.profile_digest != admission.admission_profile_digest
        {
            return Err(SnapshotVerificationError::BindingBroken(format!(
                "report instance/profile/receipt does not match run {} / admission {}",
                admission.run_instance_id, admission.admission_instance_id
            )));
        }

        // Only recompute a judgment whose schema this binary owns; a foreign
        // schema version is surfaced, never recomputed under the wrong preimage.
        if report.judgment_schema_version != JUDGMENT_SCHEMA_VERSION {
            return Err(SnapshotVerificationError::UnsupportedJudgmentSchema {
                stored: report.judgment_schema_version,
                supported: JUDGMENT_SCHEMA_VERSION.to_owned(),
            });
        }

        // The stored judgment must recompute to its stored digest over exactly
        // the persisted judgment bytes and context — no re-evaluation.
        let validated = CanonicalDocument::from_canonical_bytes(
            report.validated_report_json.clone(),
        )
        .map_err(|error| {
            SnapshotVerificationError::JudgmentCorrupt(format!(
                "persisted judgment is not canonical: {error}"
            ))
        })?;
        let validated_value: Value =
            serde_json::from_slice(validated.as_bytes()).map_err(|error| {
                SnapshotVerificationError::JudgmentCorrupt(format!(
                    "persisted judgment cannot decode: {error}"
                ))
            })?;
        let recomputed_judgment =
            judgment_digest(&report.admission_context_digest, validated.digest())
                .map_err(|error| SnapshotVerificationError::JudgmentCorrupt(error.to_string()))?;
        if recomputed_judgment != report.judgment_digest {
            return Err(SnapshotVerificationError::JudgmentCorrupt(format!(
                "recomputed {recomputed_judgment} does not match stored {}",
                report.judgment_digest
            )));
        }
        let validated_version = validated_value
            .pointer("/profile/version")
            .and_then(|value| {
                value
                    .as_str()
                    .map(str::to_owned)
                    .or_else(|| value.as_u64().map(|version| version.to_string()))
            });
        let same_timestamp = |value: Option<&Value>, stored: &str| {
            value
                .and_then(Value::as_str)
                .and_then(|timestamp| chrono::DateTime::parse_from_rfc3339(timestamp).ok())
                .is_some_and(|timestamp| {
                    timestamp.to_rfc3339_opts(SecondsFormat::Millis, true) == stored
                })
        };
        let mut projection_mismatches = Vec::new();
        if validated_value.get("instance_id").and_then(Value::as_str)
            != Some(report.instance_id.as_str())
        {
            projection_mismatches.push("instance_id");
        }
        if validated_value.get("report_digest").and_then(Value::as_str)
            != Some(report.semantic_digest.as_str())
        {
            projection_mismatches.push("report_digest");
        }
        if validated_value
            .pointer("/profile/id")
            .and_then(Value::as_str)
            != Some(report.profile_id.as_str())
        {
            projection_mismatches.push("profile_id");
        }
        if validated_version.as_deref() != Some(report.profile_version.as_str()) {
            projection_mismatches.push("profile_version");
        }
        if validated_value
            .get("profile_digest")
            .and_then(Value::as_str)
            != Some(report.profile_digest.as_str())
        {
            projection_mismatches.push("profile_digest");
        }
        if validated_value.get("status").and_then(Value::as_str)
            != Some(report.report_status.as_str())
        {
            projection_mismatches.push("status");
        }
        if !same_timestamp(validated_value.get("observed_at"), &report.observed_at) {
            projection_mismatches.push("observed_at");
        }
        if !same_timestamp(validated_value.get("received_at"), &report.received_at) {
            projection_mismatches.push("received_at");
        }
        if !projection_mismatches.is_empty() {
            return Err(SnapshotVerificationError::BindingBroken(format!(
                "persisted report projections disagree with its canonical validated judgment: {}",
                projection_mismatches.join(", ")
            )));
        }
        verify_admitted_report_materialization(&self.connection, report_id, &report)?;

        Ok(AdmittedSnapshot {
            report_id: report_id.to_owned(),
            admission_id: admission.admission_id,
            instance_id: report.instance_id,
            admission_context_digest: admission.admission_context_digest,
            judgment_schema_version: JUDGMENT_SCHEMA_VERSION.to_owned(),
            judgment_digest: report.judgment_digest,
            validated_report_json: report.validated_report_json,
            evaluator_artifact_digest: admission.evaluator_artifact_digest,
            artifact_identity_method: admission.artifact_identity_method,
            platform_runtime_version: admission.platform_runtime_version,
        })
    }

    /// Atomically append the authoritative binding transition and the intent
    /// needed to materialize its active-lock filesystem projection.
    ///
    /// A process crash can therefore leave either no transition at all or a
    /// queryable pending intent; it cannot commit a binding event that has no
    /// recovery description.
    pub fn begin_binding_transition(
        &mut self,
        event: &BindingEventInput,
        intent: &BindingMaterializationInput,
    ) -> Result<(), StoreError> {
        validate_binding_event(event)?;
        validate_materialization(intent, "intent")?;
        if intent.instance_id != event.instance_id
            || intent.binding_event_id != event.binding_event_id
        {
            return Err(StoreError::Invariant(
                "binding materialization intent must identify its binding event and instance"
                    .to_owned(),
            ));
        }
        let transaction = self.immediate_transaction()?;
        let pending: i64 = transaction.query_row(
            "SELECT COUNT(*)
             FROM binding_materialization_events AS intent
             WHERE intent.instance_id = ?1 AND intent.phase = 'intent'
               AND NOT EXISTS (
                   SELECT 1 FROM binding_materialization_events AS completed
                   WHERE completed.operation_id = intent.operation_id
                     AND completed.phase = 'completed'
               )",
            [&intent.instance_id],
            |row| row.get(0),
        )?;
        if pending != 0 {
            return Err(StoreError::Invariant(format!(
                "instance {} already has a pending binding materialization",
                intent.instance_id
            )));
        }
        insert_binding_event(&transaction, event)?;
        insert_materialization_event(&transaction, intent)?;
        transaction.commit()?;
        Ok(())
    }

    /// Append proof that one pending active-lock materialization reached
    /// durable filesystem state.
    pub fn complete_binding_materialization(
        &mut self,
        completion: &BindingMaterializationInput,
    ) -> Result<(), StoreError> {
        validate_materialization(completion, "completed")?;
        let transaction = self.immediate_transaction()?;
        let intent_matches: i64 = transaction.query_row(
            "SELECT COUNT(*) FROM binding_materialization_events
             WHERE operation_id = ?1 AND instance_id = ?2
               AND binding_event_id = ?3 AND phase = 'intent'",
            params![
                completion.operation_id,
                completion.instance_id,
                completion.binding_event_id
            ],
            |row| row.get(0),
        )?;
        if intent_matches != 1 {
            return Err(StoreError::Invariant(format!(
                "binding materialization completion {} has no exact intent",
                completion.operation_id
            )));
        }
        insert_materialization_event(&transaction, completion)?;
        transaction.commit()?;
        Ok(())
    }

    /// Return the oldest uncompleted binding materialization for an instance.
    /// Under the per-instance process lock there can be at most one.
    pub fn pending_binding_materialization(
        &self,
        instance_id: &str,
    ) -> Result<Option<PendingBindingMaterializationRow>, StoreError> {
        self.connection
            .query_row(
                "SELECT intent.materialization_event_id, intent.operation_id,
                        intent.instance_id, intent.binding_event_id,
                        intent.occurred_at, intent.detail_json
                 FROM binding_materialization_events AS intent
                 WHERE intent.instance_id = ?1 AND intent.phase = 'intent'
                   AND NOT EXISTS (
                       SELECT 1 FROM binding_materialization_events AS completed
                       WHERE completed.operation_id = intent.operation_id
                         AND completed.phase = 'completed'
                   )
                 ORDER BY intent.materialization_sequence ASC LIMIT 1",
                [instance_id],
                |row| {
                    Ok(PendingBindingMaterializationRow {
                        materialization_event_id: row.get(0)?,
                        operation_id: row.get(1)?,
                        instance_id: row.get(2)?,
                        binding_event_id: row.get(3)?,
                        occurred_at: row.get(4)?,
                        detail_json: row.get(5)?,
                    })
                },
            )
            .optional()
            .map_err(StoreError::from)
    }

    /// Read the latest binding transition; callers interpret revoke/quiesce as inactive.
    pub fn latest_binding(&self, instance_id: &str) -> Result<Option<BindingEventRow>, StoreError> {
        self.connection
            .query_row(
                "SELECT binding_event_id, instance_id, event_kind, admission_id,
                        binding_digest, occurred_at, reason_code, detail_json
                 FROM instance_binding_events
                 WHERE instance_id = ?1
                 ORDER BY binding_sequence DESC LIMIT 1",
                [instance_id],
                |row| {
                    Ok(BindingEventRow {
                        binding_event_id: row.get(0)?,
                        instance_id: row.get(1)?,
                        event_kind: row.get(2)?,
                        admission_id: row.get(3)?,
                        binding_digest: row.get(4)?,
                        occurred_at: row.get(5)?,
                        reason_code: row.get(6)?,
                        detail_json: row.get(7)?,
                    })
                },
            )
            .optional()
            .map_err(StoreError::from)
    }

    /// Refuse an incomplete response-only collection.
    ///
    /// Completed non-success and admitted collections must use their atomic
    /// APIs so a watcher run can never become durable without one canonical
    /// result.
    pub fn commit_collection(
        &mut self,
        collection: &CollectionInput,
    ) -> Result<CollectionReceipt, StoreError> {
        validate_collection(collection)?;
        if is_non_success_collection(collection) {
            return Err(StoreError::Invariant(
                "run-bearing non-success collection requires commit_non_success_collection".into(),
            ));
        }
        if is_admitted_collection(collection) {
            return Err(StoreError::Invariant(
                "admitted collection requires atomic evaluations and canonical result".into(),
            ));
        }
        Err(StoreError::Invariant(
            "response collection without a submission cannot prove a canonical completed-run result"
                .into(),
        ))
    }

    /// Return one diagnostic artifact commitment and its current exact-byte
    /// access state.
    ///
    /// `supported_contract_schemas` is consumer capability, not producer
    /// standing. An unsupported schema remains orthogonal to whether its bytes
    /// are available and intact.
    pub fn diagnostic_artifact(
        &self,
        artifact_id: &Sha256Digest,
        supported_contract_schemas: &[&str],
    ) -> Result<DiagnosticArtifactLookup, StoreError> {
        diagnostic_artifact_on_connection(&self.connection, artifact_id, supported_contract_schemas)
    }

    /// Locate the immutable artifact identity committed for one local run.
    pub fn diagnostic_artifact_id_for_run(
        &self,
        run_id: &str,
    ) -> Result<Option<Sha256Digest>, StoreError> {
        diagnostic_artifact_id_for_run_on_connection(&self.connection, run_id)
    }

    /// Reopen a caller-named local successor acquisition without treating an
    /// incomplete fence as a retryable absence.
    pub fn local_successor_acquisition(
        &self,
        acquisition_id: &str,
    ) -> Result<Option<LocalSuccessorAcquisitionIntentRow>, StoreError> {
        self.connection
            .query_row(
                "SELECT acquisition_id, watcher_instance_id, watcher_semantic_digest,
                        selection_digest, run_id, intake_id, intent_json
                 FROM local_successor_acquisition_intents WHERE acquisition_id = ?1",
                [acquisition_id],
                |row| {
                    let bytes: Vec<u8> = row.get(6)?;
                    let intent =
                        CanonicalDocument::from_canonical_bytes(bytes).map_err(|error| {
                            rusqlite::Error::ToSqlConversionFailure(Box::new(error))
                        })?;
                    Ok(LocalSuccessorAcquisitionIntentRow {
                        acquisition_id: row.get(0)?,
                        watcher_instance_id: row.get(1)?,
                        watcher_semantic_digest: row.get(2)?,
                        selection_digest: row.get(3)?,
                        run_id: row.get(4)?,
                        intake_id: row.get(5)?,
                        intent,
                    })
                },
            )
            .optional()
            .map_err(StoreError::from)
    }

    /// Locate the one successor fence bound to an immutable local run.
    /// `run_id` is unique in the fence table, so this is a bounded point read
    /// suitable for historical artifact reopening.
    pub fn local_successor_acquisition_for_run(
        &self,
        run_id: &str,
    ) -> Result<Option<LocalSuccessorAcquisitionIntentRow>, StoreError> {
        self.connection
            .query_row(
                "SELECT acquisition_id, watcher_instance_id, watcher_semantic_digest,
                        selection_digest, run_id, intake_id, intent_json
                 FROM local_successor_acquisition_intents WHERE run_id = ?1",
                [run_id],
                |row| {
                    let bytes: Vec<u8> = row.get(6)?;
                    let intent =
                        CanonicalDocument::from_canonical_bytes(bytes).map_err(|error| {
                            rusqlite::Error::ToSqlConversionFailure(Box::new(error))
                        })?;
                    Ok(LocalSuccessorAcquisitionIntentRow {
                        acquisition_id: row.get(0)?,
                        watcher_instance_id: row.get(1)?,
                        watcher_semantic_digest: row.get(2)?,
                        selection_digest: row.get(3)?,
                        run_id: row.get(4)?,
                        intake_id: row.get(5)?,
                        intent,
                    })
                },
            )
            .optional()
            .map_err(StoreError::from)
    }

    /// Return the append-only phases for a named local successor occurrence.
    pub fn local_successor_acquisition_phases(
        &self,
        acquisition_id: &str,
    ) -> Result<Vec<String>, StoreError> {
        let mut statement = self.connection.prepare(
            "SELECT phase FROM local_successor_acquisition_events
             WHERE acquisition_id = ?1 ORDER BY event_number",
        )?;
        statement
            .query_map([acquisition_id], |row| row.get(0))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    /// Page local successor fences without materializing an unbounded history.
    pub fn local_successor_acquisitions_bounded(
        &self,
        limit: u32,
        after: Option<&str>,
    ) -> Result<Vec<LocalSuccessorAcquisitionIntentRow>, StoreError> {
        validate_public_query_limit(limit)?;
        let mut statement = self.connection.prepare(
            "SELECT acquisition_id, watcher_instance_id, watcher_semantic_digest, selection_digest, run_id, intake_id, intent_json
             FROM local_successor_acquisition_intents WHERE acquisition_id > ?1 ORDER BY acquisition_id LIMIT ?2",
        )?;
        statement
            .query_map(params![after.unwrap_or(""), limit], |row| {
                let bytes: Vec<u8> = row.get(6)?;
                let intent = CanonicalDocument::from_canonical_bytes(bytes)
                    .map_err(|error| rusqlite::Error::ToSqlConversionFailure(Box::new(error)))?;
                Ok(LocalSuccessorAcquisitionIntentRow {
                    acquisition_id: row.get(0)?,
                    watcher_instance_id: row.get(1)?,
                    watcher_semantic_digest: row.get(2)?,
                    selection_digest: row.get(3)?,
                    run_id: row.get(4)?,
                    intake_id: row.get(5)?,
                    intent,
                })
            })?
            .collect::<Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    /// Atomically retain the exact invocation fence before dispatch. Exact
    /// redelivery converges; changed bytes for the same acquisition refuse.
    pub fn commit_local_successor_dispatch(
        &mut self,
        input: &LocalSuccessorAcquisitionIntentInput,
    ) -> Result<(), StoreError> {
        for (name, value) in [
            ("local successor acquisition", &input.acquisition_id),
            ("local successor watcher", &input.watcher_instance_id),
            ("local successor run", &input.run_id),
            ("local successor intake", &input.intake_id),
        ] {
            validate_bounded_identity(name, value)?;
        }
        validate_digest(
            "local successor watcher semantic",
            &input.watcher_semantic_digest,
        )?;
        validate_digest("local successor selection", &input.selection_digest)?;
        let transaction = self.immediate_transaction()?;
        let existing: Option<(String,String,String,String,String,Vec<u8>,String)> = transaction.query_row(
            "SELECT watcher_instance_id, watcher_semantic_digest, selection_digest, run_id, intake_id, intent_json, intent_digest FROM local_successor_acquisition_intents WHERE acquisition_id = ?1",
            [&input.acquisition_id], |row| Ok((row.get(0)?,row.get(1)?,row.get(2)?,row.get(3)?,row.get(4)?,row.get(5)?,row.get(6)?))
        ).optional()?;
        if let Some((watcher, semantic, selection, run, intake, bytes, digest)) = existing {
            if watcher != input.watcher_instance_id
                || semantic != input.watcher_semantic_digest
                || selection != input.selection_digest
                || run != input.run_id
                || intake != input.intake_id
                || bytes != input.intent.as_bytes()
                || digest != input.intent.digest()
            {
                return Err(StoreError::ReplayConflict(
                    "local successor acquisition identity was reused for different bytes".into(),
                ));
            }
            return Ok(());
        }
        transaction.execute(
            "INSERT INTO local_successor_acquisition_intents (acquisition_id, watcher_instance_id, watcher_semantic_digest, selection_digest, run_id, intake_id, intent_json, intent_digest, committed_at) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9)",
            params![input.acquisition_id, input.watcher_instance_id, input.watcher_semantic_digest, input.selection_digest, input.run_id, input.intake_id, input.intent.as_bytes(), input.intent.digest(), now_utc()])?;
        let event = CanonicalDocument::from_serializable(
            &serde_json::json!({"schema":"nq.local_successor_acquisition_event.v1","acquisition_id":input.acquisition_id,"phase":"provider_invocation_started","run_id":input.run_id,"intake_id":input.intake_id}),
        )?;
        transaction.execute("INSERT INTO local_successor_acquisition_events (acquisition_id,event_number,phase,event_json,event_digest,occurred_at) VALUES (?1,1,'provider_invocation_started',?2,?3,?4)", params![input.acquisition_id,event.as_bytes(),event.digest(),now_utc()])?;
        transaction.commit()?;
        Ok(())
    }

    /// The artifact an acquisition committed before its completion was
    /// recorded: when the fence holds exactly `provider_invocation_started`,
    /// its run has a committed local diagnostic artifact, and the fence's
    /// exact provider intake/run link is retained, this returns that artifact,
    /// which is the one value the completion event carries. `None` for every
    /// other fence (completed, unknown, or without a committed artifact).
    pub fn local_successor_artifact_without_completion(
        &self,
        acquisition_id: &str,
    ) -> Result<Option<Sha256Digest>, StoreError> {
        let Some((run_id, intake_id)) = self
            .connection
            .query_row(
                "SELECT run_id, intake_id FROM local_successor_acquisition_intents WHERE acquisition_id = ?1",
                [acquisition_id],
                |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)),
            )
            .optional()?
        else {
            return Ok(None);
        };
        if self.local_successor_acquisition_phases(acquisition_id)?
            != ["provider_invocation_started"]
        {
            return Ok(None);
        }
        let Some(artifact) =
            diagnostic_artifact_id_for_run_on_connection(&self.connection, &run_id)?
        else {
            return Ok(None);
        };
        let intake_matches: i64 = self.connection.query_row(
            "SELECT COUNT(*) FROM local_watcher_provider_intakes WHERE intake_id = ?1 AND run_id = ?2",
            params![intake_id, run_id],
            |row| row.get(0),
        )?;
        Ok((intake_matches == 1).then_some(artifact))
    }

    /// Every retained row that names the run or intake a local successor
    /// fence dispatched, or `None` for an unknown acquisition. A fence whose
    /// residue is empty was interrupted before any provider intake, run,
    /// refusal, status or artifact row committed: nothing in history depends
    /// on it, and once the dispatching process is gone nothing can complete
    /// it, because the provider's capture was never retained and an existing
    /// acquisition never re-invokes the provider.
    pub fn local_successor_dispatch_residue(
        &self,
        acquisition_id: &str,
    ) -> Result<Option<LocalSuccessorDispatchResidue>, StoreError> {
        let Some((run_id, intake_id)) = self
            .connection
            .query_row(
                "SELECT run_id, intake_id FROM local_successor_acquisition_intents WHERE acquisition_id = ?1",
                [acquisition_id],
                |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)),
            )
            .optional()?
        else {
            return Ok(None);
        };
        let (run_rows, intake_rows): (i64, i64) = self.connection.query_row(
            "SELECT
               (SELECT COUNT(*) FROM watcher_runs WHERE run_id = ?1)
             + (SELECT COUNT(*) FROM local_diagnostic_artifact_origins WHERE run_id = ?1)
             + (SELECT COUNT(*) FROM local_watcher_provider_intakes WHERE run_id = ?1)
             + (SELECT COUNT(*) FROM provider_intake_acknowledgments WHERE run_id = ?1)
             + (SELECT COUNT(*) FROM raw_submissions WHERE run_id = ?1)
             + (SELECT COUNT(*) FROM refusals WHERE run_id = ?1)
             + (SELECT COUNT(*) FROM status_events WHERE run_id = ?1)
             + (SELECT COUNT(*) FROM evaluation_runs WHERE trigger_run_id = ?1)
             + (SELECT COUNT(*) FROM legacy_v3_watcher_run_intake_gaps WHERE run_id = ?1)
             + (SELECT COUNT(*) FROM provider_intake_attempts WHERE retired_run_id = ?1),
               (SELECT COUNT(*) FROM provider_intake_attempts WHERE intake_id = ?2)
             + (SELECT COUNT(*) FROM local_watcher_provider_intakes WHERE intake_id = ?2)
             + (SELECT COUNT(*) FROM provider_intake_acknowledgments WHERE intake_id = ?2)",
            params![run_id, intake_id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        Ok(Some(LocalSuccessorDispatchResidue {
            run_rows: u64::try_from(run_rows).unwrap_or(u64::MAX),
            intake_rows: u64::try_from(intake_rows).unwrap_or(u64::MAX),
        }))
    }

    /// The recorded non-success outcome of the run a local successor fence
    /// dispatched, when retained history settles it (NQ #29): the fence
    /// holds only `provider_invocation_started`, its exact intake/run link
    /// is retained, the run belongs to the fence's watcher and committed
    /// with exactly one status row (an instance status for that watcher),
    /// that status agrees with the run's acquisition outcome, and no
    /// diagnostic artifact exists for the run. The failure and its
    /// provenance are returned as retained; nothing is manufactured. `None`
    /// for an unknown acquisition and for every other shape, including
    /// contradictory evidence (a status that disagrees with the outcome,
    /// more or fewer than one status, or a response outcome without a
    /// retained refusal), which stays outcome-unknown.
    pub fn local_successor_recorded_failure(
        &self,
        acquisition_id: &str,
    ) -> Result<Option<LocalSuccessorRecordedFailure>, StoreError> {
        let Some((watcher_instance_id, run_id, intake_id)) = self
            .connection
            .query_row(
                "SELECT watcher_instance_id, run_id, intake_id FROM local_successor_acquisition_intents WHERE acquisition_id = ?1",
                [acquisition_id],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                    ))
                },
            )
            .optional()?
        else {
            return Ok(None);
        };
        if self.local_successor_acquisition_phases(acquisition_id)?
            != ["provider_invocation_started"]
        {
            return Ok(None);
        }
        let Some(run) = self
            .connection
            .query_row(
                "SELECT run.acquisition_outcome, run.instance_id,
                        (SELECT COUNT(*) FROM local_watcher_provider_intakes
                          WHERE intake_id = ?2 AND run_id = ?1),
                        (SELECT COUNT(*) FROM local_diagnostic_artifact_origins WHERE run_id = ?1),
                        (SELECT COUNT(*) FROM status_events WHERE run_id = ?1),
                        (SELECT COUNT(*) FROM refusals WHERE run_id = ?1)
                 FROM watcher_runs AS run
                 WHERE run.run_id = ?1",
                params![run_id, intake_id],
                |row| {
                    Ok(RecordedFailureEvidence {
                        acquisition_outcome: row.get(0)?,
                        instance_id: row.get(1)?,
                        intake_links: row.get(2)?,
                        artifacts: row.get(3)?,
                        statuses: row.get(4)?,
                        refusals: row.get(5)?,
                    })
                },
            )
            .optional()?
        else {
            return Ok(None);
        };
        if run.instance_id != watcher_instance_id
            || run.intake_links != 1
            || run.artifacts != 0
            || run.statuses != 1
        {
            return Ok(None);
        }
        let Some((status_event_id, state, code)) = self
            .connection
            .query_row(
                "SELECT status_event_id, state, code FROM status_events
                 WHERE run_id = ?1 AND component_kind = 'instance' AND component_id = ?2",
                params![run_id, run.instance_id],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                    ))
                },
            )
            .optional()?
        else {
            return Ok(None);
        };
        let agrees = if run.acquisition_outcome == "response" {
            run.refusals >= 1
                && ((state == "degraded" && code == "helper_refused")
                    || (state == "failed" && code == "report_rejected"))
        } else {
            state == "failed" && code == "collection_failed"
        };
        Ok(agrees.then_some(LocalSuccessorRecordedFailure {
            run_id,
            acquisition_outcome: run.acquisition_outcome,
            status_event_id,
            state,
            code,
        }))
    }

    /// Whether this handle may write: a writable file-backed open, or an
    /// in-memory store. Read-only opens may not.
    #[must_use]
    pub fn admits_writes(&self) -> bool {
        self.path.is_none() || self.capacity.is_some()
    }

    /// Append the only terminal fence after the existing provider/intake and
    /// artifact transaction has committed. Returns `true` when this call
    /// appended it and `false` when the identical completion was already
    /// recorded.
    pub fn complete_local_successor_acquisition(
        &self,
        acquisition_id: &str,
        artifact_id: &Sha256Digest,
    ) -> Result<bool, StoreError> {
        let transaction = self.shared_immediate_transaction()?;
        let (run_id, intake_id): (String, String) = transaction.query_row(
            "SELECT run_id, intake_id FROM local_successor_acquisition_intents WHERE acquisition_id = ?1",
            [acquisition_id], |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        if diagnostic_artifact_id_for_run_on_connection(&transaction, &run_id)?.as_ref()
            != Some(artifact_id)
        {
            return Err(StoreError::Invariant(
                "local successor completion artifact differs from its exact run".into(),
            ));
        }
        let intake_matches: i64 = transaction.query_row(
            "SELECT COUNT(*) FROM local_watcher_provider_intakes WHERE intake_id = ?1 AND run_id = ?2",
            params![intake_id, run_id], |row| row.get(0),
        )?;
        if intake_matches != 1 {
            return Err(StoreError::Invariant(
                "local successor completion lacks its exact provider intake/run link".into(),
            ));
        }
        let event = CanonicalDocument::from_serializable(
            &serde_json::json!({"schema":"nq.local_successor_acquisition_event.v1","acquisition_id":acquisition_id,"phase":"provider_intake_completed","artifact_id":artifact_id}),
        )?;
        let existing: Option<(Vec<u8>,String)> = transaction.query_row("SELECT event_json,event_digest FROM local_successor_acquisition_events WHERE acquisition_id=?1 AND phase='provider_intake_completed'", [acquisition_id], |row| Ok((row.get(0)?,row.get(1)?))).optional()?;
        if let Some((bytes, digest)) = existing {
            if bytes == event.as_bytes() && digest == event.digest() {
                return Ok(false);
            }
            return Err(StoreError::ReplayConflict(
                "local successor completion was reused for different bytes".into(),
            ));
        }
        transaction.execute("INSERT INTO local_successor_acquisition_events (acquisition_id,event_number,phase,event_json,event_digest,occurred_at) VALUES (?1,2,'provider_intake_completed',?2,?3,?4)", params![acquisition_id,event.as_bytes(),event.digest(),now_utc()])?;
        transaction.commit()?;
        Ok(true)
    }

    /// Reopen the exact canonical collection result bound to one completed run.
    ///
    /// This is historical status testimony only. It does not re-evaluate the
    /// run or infer diagnostic truth from its local artifact origin.
    pub fn collection_result_for_run(
        &self,
        run_id: &str,
    ) -> Result<Option<CanonicalDocument>, StoreError> {
        let detail = self
            .connection
            .query_row(
                "SELECT detail_json FROM status_events
                 WHERE run_id = ?1
                   AND component_kind = 'instance'",
                [run_id],
                |row| row.get::<_, Vec<u8>>(0),
            )
            .optional()?;
        detail
            .map(|bytes| {
                CanonicalDocument::from_canonical_bytes(bytes).map_err(|error| {
                    StoreError::Integrity(format!(
                        "collection result for run {run_id} is not canonical: {error}"
                    ))
                })
            })
            .transpose()
    }

    /// Enumerate immutable artifact commitments in append order.
    ///
    /// The sequence is only a bounded query cursor. It never participates in
    /// artifact identity or changes the meaning of returned commitments.
    pub fn diagnostic_artifact_commitments_bounded(
        &self,
        limit: u32,
        after_artifact_sequence: Option<u64>,
    ) -> Result<Vec<DiagnosticArtifactCommitment>, StoreError> {
        validate_public_limit(limit)?;
        let after_sequence = after_artifact_sequence
            .map(i64::try_from)
            .transpose()
            .map_err(|_| StoreError::Invariant("artifact sequence cursor overflowed".into()))?;
        let mut statement = self.connection.prepare(
            "SELECT artifact_id FROM diagnostic_artifact_commitments
             WHERE ?1 IS NULL OR artifact_sequence > ?1
             ORDER BY artifact_sequence LIMIT ?2",
        )?;
        let artifact_ids = statement
            .query_map(params![after_sequence, limit], |row| {
                row.get::<_, String>(0)
            })?
            .collect::<Result<Vec<_>, _>>()?;
        artifact_ids
            .into_iter()
            .map(|artifact_id| {
                let artifact_id = Sha256Digest::parse(artifact_id).map_err(|error| {
                    StoreError::Integrity(format!(
                        "diagnostic artifact index contains an invalid identity: {error}"
                    ))
                })?;
                diagnostic_artifact_commitment_on_connection(&self.connection, &artifact_id)?
                    .ok_or_else(|| {
                        StoreError::Integrity(format!(
                            "diagnostic artifact index lost commitment {artifact_id}"
                        ))
                    })
            })
            .collect()
    }

    /// Commit an imported artifact identity whose exact bytes are currently
    /// unavailable.
    ///
    /// This is a custody-only origin and cannot satisfy a local execution
    /// commit. A later exact import must match the committed full-byte digest
    /// and length before the payload can be materialized.
    #[allow(clippy::too_many_lines)]
    pub fn import_unavailable_diagnostic_artifact(
        &mut self,
        input: &UnavailableDiagnosticArtifactImportInput,
    ) -> Result<DiagnosticArtifactImportReceipt, StoreError> {
        validate_bounded_identity("diagnostic artifact import_id", &input.import_id)?;
        validate_bounded_identity(
            "diagnostic artifact contract_schema",
            &input.contract_schema,
        )?;
        let maximum_length = u64::try_from(MAX_STORED_JSON_BYTES).map_err(|_| {
            StoreError::Invariant("diagnostic artifact storage bound overflowed".into())
        })?;
        if input.canonical_bytes_length == 0 || input.canonical_bytes_length > maximum_length {
            return Err(StoreError::Invariant(
                "diagnostic artifact committed byte length is outside storage bounds".into(),
            ));
        }
        if chrono::DateTime::parse_from_rfc3339(&input.imported_at).is_err() {
            return Err(StoreError::Invariant(
                "diagnostic artifact imported_at is not RFC 3339".into(),
            ));
        }
        let transaction = self.immediate_transaction()?;
        if let Some(receipt) = diagnostic_artifact_import_preflight(
            &transaction,
            &input.import_id,
            &input.artifact_id,
            &input.contract_schema,
            &input.canonical_bytes_sha256,
            input.canonical_bytes_length,
            &input.imported_at,
        )? {
            let commitment =
                diagnostic_artifact_commitment_on_connection(&transaction, &input.artifact_id)?
                    .ok_or_else(|| {
                        StoreError::Integrity(
                            "diagnostic artifact import references a missing commitment".into(),
                        )
                    })?;
            if commitment.contract_schema != input.contract_schema
                || commitment.canonical_bytes_sha256 != input.canonical_bytes_sha256
                || commitment.canonical_bytes_length != input.canonical_bytes_length
            {
                return Err(StoreError::ReplayConflict(format!(
                    "diagnostic artifact {} was reused for different schema or exact bytes",
                    input.artifact_id
                )));
            }
            return Ok(receipt);
        }
        let mut created_import_origin = false;
        let disposition = if let Some(commitment) =
            diagnostic_artifact_commitment_on_connection(&transaction, &input.artifact_id)?
        {
            if commitment.contract_schema != input.contract_schema
                || commitment.canonical_bytes_sha256 != input.canonical_bytes_sha256
                || commitment.canonical_bytes_length != input.canonical_bytes_length
            {
                return Err(StoreError::ReplayConflict(format!(
                    "diagnostic artifact {} was reused for different schema or exact bytes",
                    input.artifact_id
                )));
            }
            DiagnosticArtifactImportDisposition::Existing
        } else {
            let byte_length = i64::try_from(input.canonical_bytes_length).map_err(|_| {
                StoreError::Invariant("diagnostic artifact length overflowed".into())
            })?;
            transaction.execute(
                "INSERT INTO diagnostic_artifact_commitments (
                    artifact_id, contract_schema, canonical_bytes_sha256,
                    canonical_bytes_length, committed_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5)",
                params![
                    input.artifact_id.as_str(),
                    input.contract_schema,
                    input.canonical_bytes_sha256.as_str(),
                    byte_length,
                    input.imported_at,
                ],
            )?;
            created_import_origin = true;
            DiagnosticArtifactImportDisposition::CommittedUnavailable
        };
        insert_diagnostic_artifact_import_event(
            &transaction,
            &input.import_id,
            &input.artifact_id,
            &input.contract_schema,
            &input.canonical_bytes_sha256,
            input.canonical_bytes_length,
            disposition,
            &input.imported_at,
        )?;
        if created_import_origin {
            transaction.execute(
                "INSERT INTO imported_diagnostic_artifact_origins (
                    artifact_id, import_id, imported_at, initial_outcome
                 ) VALUES (?1, ?2, ?3, ?4)",
                params![
                    input.artifact_id.as_str(),
                    input.import_id,
                    input.imported_at,
                    diagnostic_artifact_import_disposition_name(disposition),
                ],
            )?;
        }
        validate_diagnostic_artifact_invariants(&transaction, Scope::FULL)?;
        transaction.commit()?;
        Ok(DiagnosticArtifactImportReceipt {
            import_id: input.import_id.clone(),
            artifact_id: input.artifact_id.clone(),
            contract_schema: input.contract_schema.clone(),
            canonical_bytes_sha256: input.canonical_bytes_sha256.clone(),
            canonical_bytes_length: input.canonical_bytes_length,
            disposition,
            imported_at: input.imported_at.clone(),
        })
    }

    /// Verify and commit an opaque canonical artifact received through an
    /// explicit import operation.
    ///
    /// Import establishes custody only. An exact duplicate is idempotent. A
    /// commitment whose bytes became unavailable may be rematerialized only by
    /// bytes matching its original length and complete-byte digest.
    #[allow(clippy::too_many_lines)]
    pub fn import_diagnostic_artifact(
        &mut self,
        input: &DiagnosticArtifactImportInput,
    ) -> Result<DiagnosticArtifactImportReceipt, StoreError> {
        validate_diagnostic_artifact_document(
            &input.artifact_id,
            &input.contract_schema,
            &input.canonical_bytes,
        )?;
        validate_bounded_identity("diagnostic artifact import_id", &input.import_id)?;
        if chrono::DateTime::parse_from_rfc3339(&input.imported_at).is_err() {
            return Err(StoreError::Invariant(
                "diagnostic artifact imported_at is not RFC 3339".into(),
            ));
        }

        let transaction = self.immediate_transaction()?;
        let expected_digest = Sha256Digest::parse(input.canonical_bytes.digest().to_owned())
            .map_err(|error| StoreError::Invariant(error.to_string()))?;
        let expected_length = u64::try_from(input.canonical_bytes.as_bytes().len())
            .map_err(|_| StoreError::Invariant("diagnostic artifact length overflowed".into()))?;

        if let Some(receipt) = diagnostic_artifact_import_preflight(
            &transaction,
            &input.import_id,
            &input.artifact_id,
            &input.contract_schema,
            &expected_digest,
            expected_length,
            &input.imported_at,
        )? {
            let commitment =
                diagnostic_artifact_commitment_on_connection(&transaction, &input.artifact_id)?
                    .ok_or_else(|| {
                        StoreError::Integrity(
                            "diagnostic artifact import references a missing commitment".into(),
                        )
                    })?;
            if commitment.contract_schema != input.contract_schema
                || commitment.canonical_bytes_sha256 != expected_digest
                || commitment.canonical_bytes_length != expected_length
            {
                return Err(StoreError::ReplayConflict(format!(
                    "diagnostic artifact {} was reused for different schema or exact bytes",
                    input.artifact_id
                )));
            }
            return Ok(receipt);
        }
        let existing =
            diagnostic_artifact_commitment_on_connection(&transaction, &input.artifact_id)?;
        let mut created_import_origin = false;
        let disposition = if let Some(commitment) = existing {
            if commitment.contract_schema != input.contract_schema
                || commitment.canonical_bytes_sha256 != expected_digest
                || commitment.canonical_bytes_length != expected_length
            {
                return Err(StoreError::ReplayConflict(format!(
                    "diagnostic artifact {} was reused for different schema or exact bytes",
                    input.artifact_id
                )));
            }
            let stored_bytes = transaction
                .query_row(
                    "SELECT canonical_bytes FROM diagnostic_artifact_payloads
                     WHERE artifact_id = ?1",
                    [input.artifact_id.as_str()],
                    |row| row.get::<_, Vec<u8>>(0),
                )
                .optional()?;
            match stored_bytes {
                Some(bytes) if bytes == input.canonical_bytes.as_bytes() => {
                    DiagnosticArtifactImportDisposition::Existing
                }
                Some(_) => {
                    return Err(StoreError::Integrity(format!(
                        "diagnostic artifact {} payload conflicts with its immutable commitment",
                        input.artifact_id
                    )));
                }
                None => {
                    transaction.execute(
                        "INSERT INTO diagnostic_artifact_payloads (
                            artifact_id, canonical_bytes
                         ) VALUES (?1, ?2)",
                        params![input.artifact_id.as_str(), input.canonical_bytes.as_bytes()],
                    )?;
                    DiagnosticArtifactImportDisposition::Rematerialized
                }
            }
        } else {
            insert_diagnostic_artifact_commitment(
                &transaction,
                &input.artifact_id,
                &input.contract_schema,
                &input.canonical_bytes,
                &input.imported_at,
            )?;
            created_import_origin = true;
            DiagnosticArtifactImportDisposition::Committed
        };
        insert_diagnostic_artifact_import_event(
            &transaction,
            &input.import_id,
            &input.artifact_id,
            &input.contract_schema,
            &expected_digest,
            expected_length,
            disposition,
            &input.imported_at,
        )?;
        if created_import_origin {
            transaction.execute(
                "INSERT INTO imported_diagnostic_artifact_origins (
                    artifact_id, import_id, imported_at, initial_outcome
                 ) VALUES (?1, ?2, ?3, ?4)",
                params![
                    input.artifact_id.as_str(),
                    input.import_id,
                    input.imported_at,
                    diagnostic_artifact_import_disposition_name(disposition),
                ],
            )?;
        }
        validate_diagnostic_artifact_invariants(&transaction, Scope::FULL)?;
        transaction.commit()?;
        Ok(DiagnosticArtifactImportReceipt {
            import_id: input.import_id.clone(),
            artifact_id: input.artifact_id.clone(),
            contract_schema: input.contract_schema.clone(),
            canonical_bytes_sha256: expected_digest,
            canonical_bytes_length: expected_length,
            disposition,
            imported_at: input.imported_at.clone(),
        })
    }

    /// Atomically append an admitted run, custody, report, detector results,
    /// finding events, and its exact canonical instance result.
    ///
    /// The builder runs after the report sequence is allocated inside the
    /// transaction, so evaluation watermarks can name that exact occurrence.
    /// Any builder or insertion failure rolls the entire collection back.
    pub fn commit_admitted_collection<T, E, F>(
        &mut self,
        collection: &CollectionInput,
        build: F,
    ) -> Result<ProviderIntakeCommit<T>, E>
    where
        E: From<StoreError>,
        F: FnOnce(
            &AdmittedCollectionView<'_, '_>,
            &CollectionReceipt,
        ) -> Result<AdmittedCollectionCompletion<T>, E>,
    {
        self.commit_admitted_collection_validated(collection, |_, _| Ok(()), build)
    }

    /// [`Self::commit_admitted_collection`], first running `validate` inside
    /// the same IMMEDIATE transaction, before anything of the collection is
    /// inserted. `validate` reads this handle, whose every read then sees
    /// exactly the committed history the collection will build on (no other
    /// writer can commit until this transaction ends), and receives the
    /// append bounds of that history captured in the transaction. A
    /// `validate` failure rolls the transaction back; an exact provider retry
    /// returns its original commitment without calling either closure.
    pub fn commit_admitted_collection_validated<T, E, P, F>(
        &mut self,
        collection: &CollectionInput,
        validate: P,
        build: F,
    ) -> Result<ProviderIntakeCommit<T>, E>
    where
        E: From<StoreError>,
        P: FnOnce(&Self, &HistoryFrontier) -> Result<(), E>,
        F: FnOnce(
            &AdmittedCollectionView<'_, '_>,
            &CollectionReceipt,
        ) -> Result<AdmittedCollectionCompletion<T>, E>,
    {
        let _timing = operation_timing::PhaseTiming::start("store.admitted_commit");
        validate_collection(collection).map_err(E::from)?;
        if !is_admitted_collection(collection) {
            return Err(E::from(StoreError::Invariant(
                "atomic admitted completion requires one admitted custody report".into(),
            )));
        }
        self.observe_retention_boundary().map_err(E::from)?;
        let validated = self.validation.store_validated.clone();
        let scope = validated.as_ref().map_or(Scope::FULL, Scope::after);
        let transaction = self.shared_immediate_transaction().map_err(E::from)?;
        if let ProviderIntakePreflight::Existing {
            acknowledgment,
            canonical_result,
        } = provider_intake_preflight_on_connection(&transaction, &collection.intake, true)
            .map_err(E::from)?
        {
            let receipt = collection_receipt_for_run(&transaction, &acknowledgment.run_id)
                .map_err(E::from)?;
            return Ok(ProviderIntakeCommit::Replayed {
                receipt,
                acknowledgment,
                canonical_result,
            });
        }
        let bounds = HistoryFrontier::capture_bounds(&transaction).map_err(E::from)?;
        let prevalidation_timing = operation_timing::PhaseTiming::start("store.admitted_prevalidation");
        validate(self, &bounds)?;
        drop(prevalidation_timing);
        let insertion_timing = operation_timing::PhaseTiming::start("store.collection_insert");
        let receipt = insert_collection(&transaction, collection).map_err(E::from)?;
        if receipt.report_sequence.is_none() || receipt.semantic_digest.is_none() {
            return Err(E::from(StoreError::Invariant(
                "admitted collection did not allocate its report identity".into(),
            )));
        }
        drop(insertion_timing);
        let build_timing = operation_timing::PhaseTiming::start("store.admitted_build");
        let completion = {
            let view = AdmittedCollectionView {
                transaction: &transaction,
            };
            build(&view, &receipt)?
        };
        drop(build_timing);
        let validation_timing = operation_timing::PhaseTiming::start("store.admitted_insert_validate");
        validate_admitted_completion(collection, &receipt, &completion).map_err(E::from)?;
        for input in &completion.evaluations {
            insert_evaluation(&transaction, &input.evaluation, input.finding.as_ref())
                .map_err(E::from)?;
        }
        if let Some(artifact) = &completion.diagnostic_artifact {
            insert_local_diagnostic_artifact(&transaction, collection, &completion, artifact)
                .map_err(E::from)?;
        }
        insert_status_event(
            &transaction,
            &completion.status,
            Some(&collection.run.run_id),
        )
        .map_err(E::from)?;
        let acknowledgment = insert_provider_acknowledgment(
            &transaction,
            &collection.intake,
            &collection.run.run_id,
            &completion.status,
        )
        .map_err(E::from)?;
        validate_provider_intake_invariants(&transaction, scope).map_err(E::from)?;
        validate_refusal_invariants(&transaction, scope).map_err(E::from)?;
        validate_run_results(&transaction, scope).map_err(E::from)?;
        validate_evaluation_refusal_invariants(&transaction, scope).map_err(E::from)?;
        validate_diagnostic_artifact_invariants(&transaction, scope).map_err(E::from)?;
        let committed = validated
            .is_some()
            .then(|| HistoryFrontier::capture_bounds(&transaction))
            .transpose()
            .map_err(E::from)?;
        drop(validation_timing);
        let commit_timing = operation_timing::PhaseTiming::start("store.admitted_sql_commit");
        transaction
            .commit()
            .map_err(StoreError::from)
            .map_err(E::from)?;
        drop(commit_timing);
        if committed.is_some() {
            self.validation.store_validated = committed;
        }
        Ok(ProviderIntakeCommit::Committed {
            receipt,
            acknowledgment,
            value: completion.value,
        })
    }

    /// Atomically append one run-bearing non-success collection and its exact
    /// canonical instance result. A process interruption can expose neither
    /// half without the other.
    pub fn commit_non_success_collection(
        &mut self,
        collection: &CollectionInput,
        result: &RunResultStatusInput,
    ) -> Result<ProviderIntakeCommit<()>, StoreError> {
        self.commit_non_success_collection_with_artifact(collection, result, None)
            .map(|completion| completion.intake)
    }

    /// Atomically append one run-bearing non-success collection, its optional
    /// exact diagnostic artifact, and its canonical result.
    ///
    /// A replay returns the artifact identity already bound to the original
    /// run. It never invokes evaluation and never adds an artifact to a
    /// previously completed attempt.
    pub fn commit_non_success_collection_with_artifact(
        &mut self,
        collection: &CollectionInput,
        result: &RunResultStatusInput,
        diagnostic_artifact: Option<&DiagnosticArtifactCommitInput>,
    ) -> Result<NonSuccessCollectionArtifactCommit, StoreError> {
        validate_collection(collection)?;
        validate_non_success_input(collection, result)?;
        if let Some(artifact) = diagnostic_artifact {
            validate_run_only_diagnostic_artifact(collection, artifact)?;
        }
        self.observe_retention_boundary()?;
        let validated = self.validation.store_validated.clone();
        let scope = validated.as_ref().map_or(Scope::FULL, Scope::after);
        let transaction = self.immediate_transaction()?;
        if let ProviderIntakePreflight::Existing {
            acknowledgment,
            canonical_result,
        } = provider_intake_preflight_on_connection(&transaction, &collection.intake, true)?
        {
            let receipt = collection_receipt_for_run(&transaction, &acknowledgment.run_id)?;
            let diagnostic_artifact_id =
                diagnostic_artifact_id_for_run_on_connection(&transaction, &acknowledgment.run_id)?;
            return Ok(NonSuccessCollectionArtifactCommit {
                intake: ProviderIntakeCommit::Replayed {
                    receipt,
                    acknowledgment,
                    canonical_result,
                },
                diagnostic_artifact_id,
            });
        }
        let receipt = insert_collection(&transaction, collection)?;
        validate_refusal_invariants(&transaction, scope)?;
        if let Some(artifact) = diagnostic_artifact {
            insert_run_only_diagnostic_artifact(&transaction, collection, artifact)?;
            if fail_non_success_after_artifact_insert_for_test() {
                return Err(StoreError::Invariant(
                    "injected failure after non-success diagnostic artifact insertion".into(),
                ));
            }
        }
        insert_status_event(&transaction, &result.status, Some(&result.run_id))?;
        let acknowledgment = insert_provider_acknowledgment(
            &transaction,
            &collection.intake,
            &collection.run.run_id,
            &result.status,
        )?;
        validate_provider_intake_invariants(&transaction, scope)?;
        validate_run_results(&transaction, scope)?;
        // The frontier advances past every row in scope, including other
        // writers' evaluations, so their laws are checked here as well.
        validate_evaluation_refusal_invariants(&transaction, scope)?;
        validate_diagnostic_artifact_invariants(&transaction, scope)?;
        let committed = validated
            .is_some()
            .then(|| HistoryFrontier::capture_bounds(&transaction))
            .transpose()?;
        transaction.commit()?;
        if committed.is_some() {
            self.validation.store_validated = committed;
        }
        Ok(NonSuccessCollectionArtifactCommit {
            intake: ProviderIntakeCommit::Committed {
                receipt,
                acknowledgment,
                value: (),
            },
            diagnostic_artifact_id: diagnostic_artifact
                .map(|artifact| artifact.artifact_id.clone()),
        })
    }

    /// Check an exact provider retry before protocol/profile/evaluator work.
    ///
    /// Current provider admission is required even for a byte-identical retry;
    /// historical acknowledgment reopening is available separately and never
    /// changes a stored decision.
    pub fn preflight_provider_intake(
        &self,
        intake: &ProviderIntakeInput,
    ) -> Result<ProviderIntakePreflight, StoreError> {
        provider_intake_preflight_on_connection(&self.connection, intake, true)
    }

    /// Reopen a durable provider acknowledgment without requiring that its
    /// historical provider admission remains current.
    pub fn provider_intake_acknowledgment(
        &self,
        idempotency_key: &str,
    ) -> Result<Option<(DurableIntakeAcknowledgment, CanonicalDocument)>, StoreError> {
        validate_digest("idempotency_key", idempotency_key)?;
        let intake_id: Option<String> = self
            .connection
            .query_row(
                "SELECT intake_id FROM provider_intake_attempts WHERE idempotency_key = ?1",
                [idempotency_key],
                |row| row.get(0),
            )
            .optional()?;
        if let Some(id) = intake_id.as_ref() {
            if self.retention_generation()? > 0
                && self.connection.query_row(
                    "SELECT history_expired FROM provider_intake_attempts WHERE intake_id=?1",
                    [id],
                    |r| r.get::<_, bool>(0),
                )?
            {
                return Err(StoreError::HistoricalEvidenceExpired(id.clone()));
            }
        } else if self.retention_generation()? > 0 {
            return Err(StoreError::HistoryIdentityUnavailable(
                idempotency_key.to_owned(),
            ));
        }
        intake_id
            .map(|intake_id| provider_acknowledgment_for_intake(&self.connection, &intake_id))
            .transpose()
            .map(Option::flatten)
    }

    /// Reopen one exact provider intake and its durable acknowledgment.
    pub fn provider_intake(
        &self,
        intake_id: &str,
    ) -> Result<Option<ProviderIntakeRow>, StoreError> {
        // The laws of this one intake, its run, and its acknowledgment; the
        // rest of history was validated when the handle opened.
        if !self.validation.provider_intakes_validated_in_snapshot {
            validate_provider_intake_selection(&self.connection, IntakeSelection::One(intake_id))?;
        }
        if self.retention_generation()? > 0
            && self
                .connection
                .query_row(
                    "SELECT history_expired FROM provider_intake_attempts WHERE intake_id=?1",
                    [intake_id],
                    |r| r.get::<_, bool>(0),
                )
                .optional()?
                .unwrap_or(false)
        {
            return Err(StoreError::HistoricalEvidenceExpired(intake_id.to_owned()));
        }
        let mut rows = self.provider_intake_rows(1, Some(intake_id), true)?;
        Ok(rows.pop().filter(|row| row.intake_id == intake_id))
    }

    /// Prove the store-wide exact-one-origin, exact-one-acknowledgment, digest,
    /// replay, native-outcome, raw-custody, and v3-gap laws once before an
    /// exhaustive history traversal.
    pub fn validate_provider_intake_history_invariants(&self) -> Result<(), StoreError> {
        if self.validation.provider_intakes_validated_in_snapshot {
            Ok(())
        } else {
            validate_provider_intake_invariants(&self.connection, Scope::FULL)
        }
    }

    /// Page real v4 provider intakes in lexical identity order. Exhaustive
    /// semantic consumers must first call
    /// [`Self::validate_provider_intake_history_invariants`] once for the
    /// traversal rather than rescanning all append-only history per page.
    pub fn provider_intakes_bounded(
        &self,
        limit: u32,
        after_intake_id: Option<&str>,
    ) -> Result<Vec<ProviderIntakeRow>, StoreError> {
        validate_public_limit(limit)?;
        self.provider_intake_rows(limit, after_intake_id, false)
    }

    fn provider_intake_rows(
        &self,
        limit: u32,
        cursor: Option<&str>,
        inclusive: bool,
    ) -> Result<Vec<ProviderIntakeRow>, StoreError> {
        let comparison = if inclusive { ">=" } else { ">" };
        // A cursor bounds the identity index range; `?1 IS NULL OR …` would
        // make SQLite walk the index from its start.
        let range = if cursor.is_some() {
            format!("intake.intake_id {comparison} ?1")
        } else {
            "?1 IS NULL".to_owned()
        };
        // Public metadata has no raw capture field. Keep the shared stored-row
        // mapper's column positions with an empty literal, so SQLite never reads
        // intake.raw_bytes and a page cannot own its captures simultaneously.
        // Invariant validation still selects the actual raw column independently.
        let sql = format!(
            "SELECT intake.intake_id, intake.attempt_id, intake.idempotency_key,
                    intake.request_id, intake.provider_admission_id,
                    intake.admission_context_digest, intake.provider_semantic_id,
                    intake.provider_artifact_digest, intake.provider_protocol_identity,
                    intake.provider_config_digest, intake.binding_digest,
                    intake.instance_id, intake.profile_id, intake.profile_version,
                    intake.profile_digest, intake.profile_semantic_id,
                    intake.evaluator_artifact_digest, intake.context_json,
                    intake.context_digest, intake.interpretation_kind,
                    intake.interpretation_json, intake.interpretation_digest,
                    intake.native_outcome_kind, intake.native_outcome_json,
                    intake.native_outcome_digest, X'', intake.raw_sha256,
                    intake.started_at, intake.finished_at, intake.received_at,
                    intake.replay_digest, intake.intake_digest,
                    intake.source_admission_id, intake.provider_sequence,
                    intake.origin_carrier, intake.deadline_at,
                    intake.checkpoint_contract_digest,
                    intake.execution_identity_digest, local.run_id,
                    source.capability_grant_json, source.lock_json
             FROM provider_intake_attempts AS intake
             JOIN local_watcher_provider_intakes AS local ON local.intake_id = intake.intake_id
             JOIN admission_records AS source
               ON source.admission_id = intake.source_admission_id
             WHERE {range}
             ORDER BY intake.intake_id LIMIT ?2"
        );
        let mut statement = self.connection.prepare(&sql)?;
        let stored = statement
            .query_map(params![cursor, limit], stored_provider_intake_row)?
            .collect::<Result<Vec<_>, _>>()?;
        stored
            .into_iter()
            .map(|stored| {
                let (acknowledgment, _) =
                    provider_acknowledgment_for_intake(&self.connection, &stored.intake_id)?
                        .ok_or_else(|| {
                            StoreError::Integrity(format!(
                                "provider intake {} lacks its acknowledgment",
                                stored.intake_id
                            ))
                        })?;
                Ok(ProviderIntakeRow {
                    intake_id: stored.intake_id,
                    attempt_id: stored.attempt_id,
                    idempotency_key: stored.idempotency_key,
                    request_id: stored.request_id,
                    provider_admission_id: stored.provider_admission_id,
                    source_admission_id: stored.source_admission_id,
                    provider_sequence: stored.provider_sequence,
                    origin_carrier: stored.origin_carrier,
                    deadline_at: stored.deadline_at,
                    checkpoint_contract_digest: stored.checkpoint_contract_digest,
                    execution_identity_digest: stored.execution_identity_digest,
                    admission_context_digest: stored.admission_context_digest,
                    provider_semantic_id: stored.provider_semantic_id,
                    provider_artifact_digest: stored.provider_artifact_digest,
                    provider_protocol_identity: stored.provider_protocol_identity,
                    provider_config_digest: stored.provider_config_digest,
                    binding_digest: stored.binding_digest,
                    instance_id: stored.instance_id,
                    profile_id: stored.profile_id,
                    profile_version: stored.profile_version,
                    profile_digest: stored.profile_digest,
                    profile_semantic_id: stored.profile_semantic_id,
                    evaluator_artifact_digest: stored.evaluator_artifact_digest,
                    context_json: stored.context_json,
                    context_digest: stored.context_digest,
                    interpretation_kind: stored.interpretation_kind,
                    interpretation_json: stored.interpretation_json,
                    interpretation_digest: stored.interpretation_digest,
                    native_outcome_kind: stored.native_outcome_kind,
                    native_outcome_json: stored.native_outcome_json,
                    native_outcome_digest: stored.native_outcome_digest,
                    raw_sha256: stored.raw_sha256,
                    started_at: stored.started_at,
                    finished_at: stored.finished_at,
                    received_at: stored.received_at,
                    replay_digest: stored.replay_digest,
                    intake_digest: stored.intake_digest,
                    run_id: stored.run_id,
                    source_capability_grant_json: stored.source_capability_grant_json,
                    source_lock_json: stored.source_lock_json,
                    acknowledgment,
                })
            })
            .collect()
    }

    /// Fetch the byte-exact outer provider capture, including partial failures.
    pub fn provider_intake_raw_bytes(
        &self,
        intake_id: &str,
    ) -> Result<Option<Vec<u8>>, StoreError> {
        if self.retention_generation()? > 0
            && self
                .connection
                .query_row(
                    "SELECT history_expired FROM provider_intake_attempts WHERE intake_id=?1",
                    [intake_id],
                    |r| r.get::<_, bool>(0),
                )
                .optional()?
                .unwrap_or(false)
        {
            return Err(StoreError::HistoricalEvidenceExpired(intake_id.to_owned()));
        }
        let result = self
            .connection
            .query_row(
                "SELECT raw_bytes FROM provider_intake_attempts WHERE intake_id = ?1",
                [intake_id],
                |row| row.get(0),
            )
            .optional()
            .map_err(StoreError::from)?;
        if result.is_none() && self.retention_generation()? > 0 {
            return Err(StoreError::HistoryIdentityUnavailable(intake_id.to_owned()));
        }
        Ok(result)
    }

    /// Page explicit schema-v3 provider-intake limitations without upgrading
    /// them into evidence that was never recorded.
    pub fn legacy_provider_intake_gaps_bounded(
        &self,
        limit: u32,
        after_run_id: Option<&str>,
    ) -> Result<Vec<LegacyProviderIntakeGapRow>, StoreError> {
        validate_public_limit(limit)?;
        let mut statement = self.connection.prepare(
            "SELECT run_id, source_schema_version, source_schema_artifact_digest,
                    limitation_code, detail_json, migrated_at
             FROM legacy_v3_watcher_run_intake_gaps
             WHERE ?1 IS NULL OR run_id > ?1
             ORDER BY run_id LIMIT ?2",
        )?;
        statement
            .query_map(params![after_run_id, limit], |row| {
                Ok(LegacyProviderIntakeGapRow {
                    run_id: row.get(0)?,
                    source_schema_version: row.get(1)?,
                    source_schema_artifact_digest: row.get(2)?,
                    limitation_code: row.get(3)?,
                    detail_json: row.get(4)?,
                    migrated_at: row.get(5)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    /// Fetch exact raw bytes without a JSON or UTF-8 round trip.
    pub fn raw_submission_bytes(&self, submission_id: &str) -> Result<Option<Vec<u8>>, StoreError> {
        let result = self
            .connection
            .query_row(
                &format!(
                    "SELECT raw_bytes FROM raw_submissions AS submission WHERE submission_id = ?1 AND {}",
                    retention::full_source_condition(&self.connection, "submission")?
                ),
                [submission_id],
                |row| row.get(0),
            )
            .optional()
            .map_err(StoreError::from)?;
        if result.is_none() && self.source_expired_submission(submission_id)? {
            return Err(StoreError::HistoricalEvidenceExpired(submission_id.to_owned()));
        }
        if result.is_none() && self.retention_generation()? > 0 {
            return Err(StoreError::HistoryIdentityUnavailable(
                submission_id.to_owned(),
            ));
        }
        Ok(result)
    }

    /// Reopen the admitted report and exact evaluation count belonging to one
    /// collection run. No time/watermark inference participates in this link.
    pub fn admitted_collection_for_run(
        &self,
        run_id: &str,
    ) -> Result<Option<AdmittedCollectionRow>, StoreError> {
        let row = self
            .connection
            .query_row(
                &format!("SELECT run.run_id, run.instance_id, report.report_id,
                        report.report_sequence, report.report_status, report.semantic_digest,
                        report.canonical_json
                 FROM watcher_runs AS run
                 JOIN raw_submissions AS submission ON submission.run_id = run.run_id
                 JOIN admitted_reports AS report
                   ON report.submission_id = submission.submission_id
                 WHERE run.run_id = ?1 AND submission.admission_outcome = 'admitted' AND {}",
                    retention::full_source_condition(&self.connection, "report")?),
                [run_id],
                |row| {
                    Ok(AdmittedCollectionRow {
                        run_id: row.get(0)?,
                        instance_id: row.get(1)?,
                        report_id: row.get(2)?,
                        report_sequence: row.get(3)?,
                        report_status: row.get(4)?,
                        semantic_digest: row.get(5)?,
                        canonical_json: row.get(6)?,
                        evaluations: 0,
                    })
                },
            )
            .optional()?;
        row.map(|mut row| {
            row.evaluations = i64::try_from(self.run_evaluation_rowids(run_id)?.len())
                .map_err(|_| StoreError::Invariant("evaluation count overflowed".into()))?;
            Ok(row)
        })
        .transpose()
    }

    /// Resolve one canonical detector evidence reference to its exact admitted
    /// report occurrence and optional observation.
    pub fn admitted_evidence_reference(
        &self,
        report_id: &str,
        semantic_digest: &str,
        observation_ordinal: Option<u32>,
    ) -> Result<Option<AdmittedEvidenceReferenceRow>, StoreError> {
        self.connection
            .query_row(
                "SELECT report.instance_id, report.report_sequence,
                        report.observed_at, report.received_at,
                        CASE WHEN ?3 IS NULL THEN 1 ELSE EXISTS (
                            SELECT 1 FROM observations AS observation
                            WHERE observation.report_id = report.report_id
                              AND observation.ordinal = ?3
                        ) END,
                        (SELECT observation.observed_at
                         FROM observations AS observation
                         WHERE observation.report_id = report.report_id
                           AND observation.ordinal = ?3),
                        report.canonical_json
                 FROM admitted_reports AS report
                 WHERE report.report_id = ?1 AND report.semantic_digest = ?2",
                params![report_id, semantic_digest, observation_ordinal],
                |row| {
                    Ok(AdmittedEvidenceReferenceRow {
                        instance_id: row.get(0)?,
                        report_sequence: row.get(1)?,
                        observed_at: row.get(2)?,
                        received_at: row.get(3)?,
                        observation_exists: row.get(4)?,
                        observation_observed_at: row.get(5)?,
                        canonical_json: row.get(6)?,
                    })
                },
            )
            .optional()
            .map_err(StoreError::from)
    }

    /// Enumerate immutable admitted-report identities in bounded lexical order.
    pub fn admitted_report_ids_bounded(
        &self,
        limit: u32,
        after_report_id: Option<&str>,
    ) -> Result<Vec<String>, StoreError> {
        validate_public_limit(limit)?;
        let mut statement = self.connection.prepare(
            &format!(
                "SELECT report_id FROM admitted_reports AS report
             WHERE (?1 IS NULL OR report_id > ?1) AND {}
             ORDER BY report_id LIMIT ?2",
                retention::full_source_condition(&self.connection, "report")?
            ),
        )?;
        statement
            .query_map(params![after_report_id, limit], |row| row.get(0))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    fn source_expired_submission(&self, submission_id: &str) -> Result<bool, StoreError> {
        if !retention::holes_schema(&self.connection)? {
            return Ok(false);
        }
        Ok(self.connection.query_row(
            "SELECT EXISTS(SELECT 1 FROM raw_submissions WHERE submission_id=?1 AND source_expired=1)",
            [submission_id],
            |row| row.get(0),
        )?)
    }

    /// Whether `evaluation_id` survives only as a compact decision record.
    pub fn evaluation_source_expired(&self, evaluation_id: &str) -> Result<bool, StoreError> {
        if !retention::holes_schema(&self.connection)? {
            return Ok(false);
        }
        Ok(self.connection.query_row(
            "SELECT EXISTS(SELECT 1 FROM evaluation_runs WHERE evaluation_id=?1 AND source_expired=1)",
            [evaluation_id],
            |row| row.get(0),
        )?)
    }

    /// Whether `report_id` survives only as a compact evidence record.
    pub fn report_source_expired(&self, report_id: &str) -> Result<bool, StoreError> {
        if !retention::holes_schema(&self.connection)? {
            return Ok(false);
        }
        Ok(self.connection.query_row(
            "SELECT EXISTS(SELECT 1 FROM admitted_reports WHERE report_id=?1 AND source_expired=1)",
            [report_id],
            |row| row.get(0),
        )?)
    }

    /// Prove exact one-to-one admitted submission/report association and its
    /// complete run/admission identity chain.
    pub fn validate_admitted_report_associations(&self) -> Result<(), StoreError> {
        validate_admitted_report_associations_connection(&self.connection, Scope::FULL)
    }

    /// Reopen the authoritative acquisition testimony and admitted profile
    /// binding for one exact watcher run.
    pub fn watcher_run_outcome(
        &self,
        run_id: &str,
    ) -> Result<Option<WatcherRunOutcomeRow>, StoreError> {
        let row = self
            .connection
            .query_row(
                "SELECT run.run_id, run.request_id, run.instance_id, run.admission_id,
                        run.profile_id, run.profile_version, run.profile_digest,
                        admission.instance_id, admission.profile_id,
                        admission.profile_version, admission.profile_digest,
                        admission.profile_semantic_id,
                        admission.detector_identity_digest,
                        admission.evaluator_artifact_digest,
                        run.acquisition_outcome, run.resource_outcome_json
                 FROM watcher_runs AS run
                 LEFT JOIN admission_records AS admission
                   ON admission.admission_id = run.admission_id
                 WHERE run.run_id = ?1",
                [run_id],
                |row| {
                    Ok(WatcherRunOutcomeRow {
                        run_id: row.get(0)?,
                        request_id: row.get(1)?,
                        instance_id: row.get(2)?,
                        admission_id: row.get(3)?,
                        profile_id: row.get(4)?,
                        profile_version: row.get(5)?,
                        profile_digest: row.get(6)?,
                        admission_instance_id: row.get(7)?,
                        admission_profile_id: row.get(8)?,
                        admission_profile_version: row.get(9)?,
                        admission_profile_digest: row.get(10)?,
                        profile_semantic_id: row.get(11)?,
                        admission_detector_identity_digest: row.get(12)?,
                        admission_evaluator_artifact_digest: row.get(13)?,
                        acquisition_outcome: row.get(14)?,
                        resource_outcome_json: row.get(15)?,
                    })
                },
            )
            .optional()?;
        if let Some(row) = &row {
            CanonicalDocument::from_canonical_bytes(row.resource_outcome_json.clone()).map_err(
                |error| {
                    StoreError::Integrity(format!(
                        "watcher run {} resource outcome is not exact canonical JSON: {error}",
                        row.run_id
                    ))
                },
            )?;
        }
        Ok(row)
    }

    /// Exhaustively page authoritative watcher-run acquisition testimony by
    /// stable run identity.
    pub fn watcher_run_outcomes_bounded(
        &self,
        limit: u32,
        after_run_id: Option<&str>,
    ) -> Result<Vec<WatcherRunOutcomeRow>, StoreError> {
        validate_public_limit(limit)?;
        let mut statement = self.connection.prepare(
            "SELECT run.run_id, run.request_id, run.instance_id, run.admission_id,
                    run.profile_id, run.profile_version, run.profile_digest,
                    admission.instance_id, admission.profile_id,
                    admission.profile_version, admission.profile_digest,
                    admission.profile_semantic_id,
                    admission.detector_identity_digest,
                    admission.evaluator_artifact_digest,
                    run.acquisition_outcome, run.resource_outcome_json
             FROM watcher_runs AS run
             LEFT JOIN admission_records AS admission
               ON admission.admission_id = run.admission_id
             WHERE ?1 IS NULL OR run.run_id > ?1
             ORDER BY run.run_id
             LIMIT ?2",
        )?;
        let rows = statement.query_map(params![after_run_id, limit], |row| {
            Ok(WatcherRunOutcomeRow {
                run_id: row.get(0)?,
                request_id: row.get(1)?,
                instance_id: row.get(2)?,
                admission_id: row.get(3)?,
                profile_id: row.get(4)?,
                profile_version: row.get(5)?,
                profile_digest: row.get(6)?,
                admission_instance_id: row.get(7)?,
                admission_profile_id: row.get(8)?,
                admission_profile_version: row.get(9)?,
                admission_profile_digest: row.get(10)?,
                profile_semantic_id: row.get(11)?,
                admission_detector_identity_digest: row.get(12)?,
                admission_evaluator_artifact_digest: row.get(13)?,
                acquisition_outcome: row.get(14)?,
                resource_outcome_json: row.get(15)?,
            })
        })?;
        let rows = rows.collect::<Result<Vec<_>, _>>()?;
        for row in &rows {
            CanonicalDocument::from_canonical_bytes(row.resource_outcome_json.clone()).map_err(
                |error| {
                    StoreError::Integrity(format!(
                        "watcher run {} resource outcome is not exact canonical JSON: {error}",
                        row.run_id
                    ))
                },
            )?;
        }
        Ok(rows)
    }

    /// Enumerate rejected custody with its exact linked typed refusal.
    ///
    /// The result is bounded and ordered by immutable run/submission identity.
    /// Validation guarantees that every returned rejection has exactly one
    /// matching refusal; this method never guesses from a coarse code or log.
    pub fn rejected_custody(&self, limit: u32) -> Result<Vec<RejectedCustodyRow>, StoreError> {
        self.rejected_custody_bounded(limit, None)
    }

    /// Read one bounded page of rejected custody after a submission identity.
    ///
    /// The immutable primary-key cursor lets archive verification exhaust the
    /// entire history without treating a full public-response page as proof
    /// that no later custody row exists.
    pub fn rejected_custody_bounded(
        &self,
        limit: u32,
        after_submission_id: Option<&str>,
    ) -> Result<Vec<RejectedCustodyRow>, StoreError> {
        validate_public_limit(limit)?;
        // Refuse rather than expose a partial or ambiguous history if the live
        // connection has acquired an invalid row since it was opened.
        validate_refusal_invariants(&self.connection, self.since_open())?;
        let mut statement = self.connection.prepare(
            "SELECT submission.submission_id, submission.run_id, run.request_id,
                    run.instance_id, run.profile_id, run.profile_version,
                    run.profile_digest, run.admission_id,
                    admission.profile_semantic_id, submission.raw_sha256,
                    submission.received_at, submission.protocol_outcome,
                    refusal.refusal_id, refusal.source_kind,
                    refusal.responsible_instance_id, refusal.boundary,
                    refusal.code, refusal.detail_json, refusal.created_at
             FROM raw_submissions AS submission
             JOIN watcher_runs AS run ON run.run_id = submission.run_id
             LEFT JOIN admission_records AS admission
               ON admission.admission_id = run.admission_id
             JOIN refusals AS refusal
               ON refusal.submission_id = submission.submission_id
             WHERE submission.admission_outcome = 'rejected'
               AND (?1 IS NULL OR submission.submission_id > ?1)
             ORDER BY submission.submission_id
             LIMIT ?2",
        )?;
        let rows =
            statement.query_map(params![after_submission_id, limit], rejected_custody_row)?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    /// Reopen one rejected custody artifact by its stable refusal identity.
    ///
    /// The same store-wide semantic validation as bounded enumeration runs
    /// before lookup, so an ambiguous or invalid historical association refuses
    /// instead of being selected by accident.
    pub fn rejected_custody_by_refusal_id(
        &self,
        refusal_id: &str,
    ) -> Result<Option<RejectedCustodyRow>, StoreError> {
        validate_refusal_invariants(&self.connection, self.since_open())?;
        self.connection
            .query_row(
                "SELECT submission.submission_id, submission.run_id, run.request_id,
                        run.instance_id, run.profile_id, run.profile_version,
                        run.profile_digest, run.admission_id,
                        admission.profile_semantic_id, submission.raw_sha256,
                        submission.received_at, submission.protocol_outcome,
                        refusal.refusal_id, refusal.source_kind,
                        refusal.responsible_instance_id, refusal.boundary,
                        refusal.code, refusal.detail_json, refusal.created_at
                 FROM raw_submissions AS submission
                 JOIN watcher_runs AS run ON run.run_id = submission.run_id
                 LEFT JOIN admission_records AS admission
                   ON admission.admission_id = run.admission_id
                 JOIN refusals AS refusal
                   ON refusal.submission_id = submission.submission_id
                 WHERE submission.admission_outcome = 'rejected'
                   AND refusal.refusal_id = ?1",
                [refusal_id],
                rejected_custody_row,
            )
            .optional()
            .map_err(StoreError::from)
    }

    /// Return whether a custody artifact was admitted as a report.
    pub fn report_id_for_submission(
        &self,
        submission_id: &str,
    ) -> Result<Option<String>, StoreError> {
        self.connection
            .query_row(
                "SELECT report_id FROM admitted_reports WHERE submission_id = ?1",
                [submission_id],
                |row| row.get(0),
            )
            .optional()
            .map_err(StoreError::from)
    }

    /// Rebuild the two mutable current-state pointers from immutable event history.
    pub fn rebuild_current_projections(&mut self) -> Result<(), StoreError> {
        let transaction = self.immediate_transaction()?;
        transaction.execute("DELETE FROM finding_current", [])?;
        transaction.execute(
            "INSERT INTO finding_current (finding_id, latest_event_id)
             SELECT event.finding_id, event.event_id
             FROM finding_events AS event
             WHERE NOT EXISTS (
                SELECT 1 FROM finding_events AS later
                WHERE later.finding_id = event.finding_id
                  AND later.event_revision > event.event_revision
             )",
            [],
        )?;
        transaction.execute("DELETE FROM status_current", [])?;
        transaction.execute(
            "INSERT INTO status_current (
                component_kind, component_id, latest_status_event_id
             )
             SELECT event.component_kind, event.component_id, event.status_event_id
             FROM status_events AS event
             WHERE NOT EXISTS (
                SELECT 1 FROM status_events AS later
                WHERE later.component_kind = event.component_kind
                  AND later.component_id = event.component_id
                  AND later.status_sequence > event.status_sequence
             )",
            [],
        )?;
        transaction.commit()?;
        validate_projection_invariants(&self.connection, Scope::FULL)
    }

    /// Fold the write-ahead log into the main file through the same guarded,
    /// envelope-checked TRUNCATE checkpoint that precedes every write. Close
    /// never checkpoints; a graceful stop calls this once so the main file
    /// alone holds every commit. A refusal (another reader or writer, or the
    /// envelope) changes nothing and leaves the WAL in place.
    ///
    /// # Errors
    ///
    /// Returns the capacity or contention refusal of the bounded checkpoint.
    pub fn checkpoint_wal(&self) -> Result<(), StoreError> {
        self.require_current_schema()?;
        drop(self.truncating_guard()?);
        Ok(())
    }

    fn serialization_guard(&self) -> Result<Option<capacity::OperationGuard>, StoreError> {
        let Some(path) = &self.path else {
            return Ok(None);
        };
        let envelope = self.capacity.as_ref().ok_or_else(|| {
            StoreError::Invariant("writable operation requires persisted capacity envelope".into())
        })?;
        let guard = capacity::operation_guard(path)?;
        let persisted: Vec<u8> = self.connection.query_row(
            "SELECT capacity_json FROM retention_state WHERE singleton=1",
            [],
            |row| row.get(0),
        )?;
        if persisted != CanonicalDocument::from_serializable(envelope)?.as_bytes() {
            return Err(StoreError::Invariant(
                "persisted capacity policy changed since handle admission".into(),
            ));
        }
        Ok(Some(guard))
    }

    /// Serialization plus the strict TRUNCATE checkpoint, for operations
    /// whose purpose is a truncated WAL.
    fn truncating_guard(&self) -> Result<Option<capacity::OperationGuard>, StoreError> {
        let guard = self.serialization_guard()?;
        if let Some(path) = &self.path {
            let envelope = self.capacity.as_ref().ok_or_else(|| {
                StoreError::Invariant("writable operation requires persisted capacity envelope".into())
            })?;
            capacity::checkpoint_before_write(&self.connection, path, envelope)?;
        }
        Ok(guard)
    }

    /// Serialization plus admission of one ordinary write transaction, which
    /// a concurrent reader refuses only when the write could exceed the
    /// envelope's WAL bound (see `capacity::checkpoint_or_bound_before_write`).
    fn write_guard(&self) -> Result<Option<capacity::OperationGuard>, StoreError> {
        let _timing = operation_timing::PhaseTiming::start("store.write_guard");
        let lock_timing = operation_timing::PhaseTiming::start("store.serialization");
        let guard = self.serialization_guard()?;
        drop(lock_timing);
        if let Some(path) = &self.path {
            let envelope = self.capacity.as_ref().ok_or_else(|| {
                StoreError::Invariant("writable operation requires persisted capacity envelope".into())
            })?;
            let _checkpoint_timing = operation_timing::PhaseTiming::start("store.checkpoint_capacity");
            capacity::checkpoint_or_bound_before_store_write(&self.connection, path, envelope)?;
        }
        Ok(guard)
    }

    fn immediate_transaction(&mut self) -> Result<capacity::GuardedTransaction<'_>, StoreError> {
        let _timing = operation_timing::PhaseTiming::start("store.transaction_acquire");
        self.require_current_schema()?;
        let ceiling = capacity::CeilingScope::begin();
        let guard = self.write_guard()?;
        Ok(capacity::GuardedTransaction {
            transaction: self
                .connection
                .transaction_with_behavior(TransactionBehavior::Immediate)?,
            guard,
            ceiling,
        })
    }

    fn shared_immediate_transaction(&self) -> Result<capacity::GuardedTransaction<'_>, StoreError> {
        let _timing = operation_timing::PhaseTiming::start("store.transaction_acquire");
        self.require_current_schema()?;
        let ceiling = capacity::CeilingScope::begin();
        let guard = self.write_guard()?;
        Ok(capacity::GuardedTransaction {
            transaction: Transaction::new_unchecked(
                &self.connection,
                TransactionBehavior::Immediate,
            )?,
            guard,
            ceiling,
        })
    }

    fn require_current_schema(&self) -> Result<(), StoreError> {
        if self.schema_mode != StoreSchemaMode::Current {
            return Err(StoreError::SchemaVersionMismatch {
                found: 12,
                supported: SCHEMA_VERSION,
            });
        }
        Ok(())
    }
}

/// An instance-specific database watermark captured within an evaluation transaction.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EvaluationWatermark {
    pub instance_id: String,
    pub max_report_sequence: i64,
    pub watermark_received_at: Option<String>,
}

/// One detector evaluation request. Watermarks are captured, not caller supplied.
#[derive(Clone, Debug)]
pub struct EvaluationInput {
    pub evaluation_id: String,
    /// Exact collection run that triggered this evaluation. Freshness-only
    /// reevaluations remain explicitly unbound.
    pub trigger_run_id: Option<String>,
    pub detector_id: String,
    pub detector_version: String,
    pub detector_digest: String,
    /// Artifact digest of the running evaluator (nqd) that produced this
    /// evaluation and its finding events.
    pub evaluator_artifact_digest: String,
    pub started_at: String,
    pub evaluated_at: String,
    pub outcome: String,
    pub detail: CanonicalDocument,
    /// Exact compiled profile identity under which the detector evaluated.
    pub profile: EvaluationProfileBinding,
    /// Exact watermarks returned by [`Store::evidence_snapshot`].
    pub watermarks: Vec<EvaluationWatermark>,
    pub refusal: Option<RefusalInput>,
}

/// One detector result and its optional finding event to append as part of an
/// atomic admitted-collection completion.
#[derive(Clone, Debug)]
pub struct EvaluationCommitInput {
    pub evaluation: EvaluationInput,
    pub finding: Option<FindingEventInput>,
}

/// The authoritative remainder of one admitted collection, constructed after
/// the report has an exact durable sequence but before any part is committed.
#[derive(Clone, Debug)]
pub struct AdmittedCollectionCompletion<T> {
    pub value: T,
    pub evaluations: Vec<EvaluationCommitInput>,
    pub diagnostic_artifact: Option<DiagnosticArtifactCommitInput>,
    pub status: StatusEventInput,
}

/// Required profile identity for every detector evaluation, independent of
/// whether a finding event is emitted.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EvaluationProfileBinding {
    pub profile_id: String,
    pub profile_version: String,
    pub profile_digest: String,
    pub profile_semantic_id: Sha256Digest,
}

/// One exact admitted evidence reference used by a finding event.
#[derive(Clone, Debug)]
pub struct FindingEvidenceInput {
    pub ordinal: u32,
    pub report_id: String,
    pub report_semantic_digest: String,
    pub observation_ordinal: Option<u32>,
    pub observed_at: String,
    pub received_at: String,
}

/// A bounded append-only update to a finding and its rebuildable current projection.
#[derive(Clone, Debug)]
pub struct FindingEventInput {
    pub event_id: String,
    pub finding_id: String,
    pub event_kind: String,
    pub instance_id: String,
    pub profile_id: String,
    pub profile_version: String,
    pub profile_digest: String,
    pub subject: CanonicalDocument,
    pub condition_name: String,
    pub condition_state: String,
    pub visibility_state: String,
    pub operator_work_state: String,
    pub severity: String,
    pub summary: String,
    pub limitations: CanonicalDocument,
    pub safe_next_checks: CanonicalDocument,
    pub freshness: CanonicalDocument,
    pub basis: CanonicalDocument,
    pub refusal: Option<CanonicalDocument>,
    pub origin_mode: String,
    pub historical_refs: CanonicalDocument,
    pub observed_at: Option<String>,
    pub received_at: Option<String>,
    pub created_at: String,
    pub evidence: Vec<FindingEvidenceInput>,
}

/// The database watermark captured by a committed detector evaluation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EvaluationReceipt {
    pub evaluation_id: String,
    pub evaluation_sequence: u64,
    pub evaluation_revision: u64,
    pub watermarks: Vec<EvaluationWatermark>,
}

/// Exact local-run origin of one persisted evaluation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EvaluationOriginRow {
    pub evaluation_id: String,
    pub evaluation_sequence: i64,
    pub trigger_run_id: Option<String>,
}

/// An admitted report row sufficient for profile-specific reconstruction.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AdmittedReportRow {
    pub report_sequence: i64,
    pub report_id: String,
    pub instance_id: String,
    pub profile_id: String,
    pub profile_version: String,
    pub profile_digest: String,
    pub observed_at: String,
    pub received_at: String,
    pub report_status: String,
    pub canonical_json: Vec<u8>,
    pub semantic_digest: String,
}

/// A transactionally consistent set of reports and per-instance high-water marks.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EvidenceSnapshot {
    pub watermarks: Vec<EvaluationWatermark>,
    pub reports: Vec<AdmittedReportRow>,
    /// Source-expired (compact) reports of these instances that the latest
    /// event of some finding cites. They are never detector evidence: an
    /// evaluation that keeps a finding's evidence re-cites them by identity
    /// (the retained decision), without their bytes. `canonical_json` is the
    /// compact record's empty body.
    pub expired_citations: Vec<AdmittedReportRow>,
}

/// One row from the stable `nq.finding_snapshot.v3` public read model.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FindingSnapshotRow {
    pub finding_id: String,
    pub instance_id: String,
    pub detector_id: String,
    pub detector_version: String,
    pub detector_digest: String,
    pub evaluation_revision: i64,
    pub profile_id: String,
    pub profile_version: String,
    pub profile_digest: String,
    pub profile_semantic_id: String,
    pub subject_json: String,
    pub condition_name: String,
    pub condition_state: String,
    pub visibility_state: String,
    pub operator_work_state: String,
    pub severity: String,
    pub summary: String,
    pub limitations_json: String,
    pub safe_next_checks_json: String,
    pub freshness_json: String,
    pub basis_json: String,
    pub refusal_json: Option<String>,
    pub origin_mode: String,
    pub historical_refs_json: String,
    pub observed_at: Option<String>,
    pub received_at: Option<String>,
    pub evaluated_at: String,
    pub evaluation_id: String,
    pub evaluation_refusal_json: Option<String>,
    pub evidence_json: String,
}

/// One component row from the stable `nq.status_snapshot.v1` public read model.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StatusSnapshotRow {
    pub component_kind: String,
    pub component_id: String,
    pub state: String,
    pub code: String,
    pub detail_json: String,
    pub observed_at: String,
}

/// One immutable status event in append order.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StatusEventRow {
    pub status_sequence: i64,
    pub status_event_id: String,
    pub component_kind: String,
    pub component_id: String,
    /// Exact originating run for canonical non-success collection results.
    pub run_id: Option<String>,
    pub state: String,
    pub code: String,
    pub detail_json: String,
    pub observed_at: String,
}

/// One immutable detector evaluation with its exact optional governed refusal
/// and optional finding-event copy, ordered by stable evaluation identity.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EvaluationRefusalHistoryRow {
    pub evaluation_id: String,
    /// Store-wide append sequence. Unlike the opaque evaluation UUID, this is
    /// a monotone, gap-free cursor that cannot skip a concurrent later append.
    pub evaluation_sequence: i64,
    pub trigger_run_id: Option<String>,
    pub detector_id: String,
    pub detector_version: String,
    pub detector_digest: String,
    pub evaluator_artifact_digest: String,
    pub evaluation_revision: i64,
    pub started_at: String,
    pub evaluated_at: String,
    pub outcome: String,
    pub detail_json: Vec<u8>,
    pub evaluation_profile_id: String,
    pub evaluation_profile_version: String,
    pub evaluation_profile_digest: String,
    pub evaluation_profile_semantic_id: String,
    pub refusal_id: Option<String>,
    pub source_kind: Option<String>,
    pub responsible_instance_id: Option<String>,
    pub boundary: Option<String>,
    pub code: Option<String>,
    pub profile_id: Option<String>,
    pub profile_version: Option<String>,
    pub profile_digest: Option<String>,
    pub profile_semantic_id: Option<String>,
    pub refusal_detail_json: Option<Vec<u8>>,
    pub finding_event_id: Option<String>,
    pub finding_id: Option<String>,
    pub finding_event_revision: Option<i64>,
    pub finding_event_kind: Option<String>,
    pub finding_instance_id: Option<String>,
    pub finding_detector_id: Option<String>,
    pub finding_detector_version: Option<String>,
    pub finding_detector_digest: Option<String>,
    pub finding_evaluator_artifact_digest: Option<String>,
    pub finding_evaluation_revision: Option<i64>,
    pub finding_profile_id: Option<String>,
    pub finding_profile_version: Option<String>,
    pub finding_profile_digest: Option<String>,
    pub finding_subject_json: Option<Vec<u8>>,
    pub finding_condition_name: Option<String>,
    pub finding_condition_state: Option<String>,
    pub finding_visibility_state: Option<String>,
    pub finding_operator_work_state: Option<String>,
    pub finding_severity: Option<String>,
    pub finding_summary: Option<String>,
    pub finding_limitations_json: Option<Vec<u8>>,
    pub finding_safe_next_checks_json: Option<Vec<u8>>,
    pub finding_freshness_json: Option<Vec<u8>>,
    pub finding_basis_json: Option<Vec<u8>>,
    pub finding_origin_mode: Option<String>,
    pub finding_historical_refs_json: Option<Vec<u8>>,
    pub finding_observed_at: Option<String>,
    pub finding_received_at: Option<String>,
    pub finding_evaluated_at: Option<String>,
    pub finding_created_at: Option<String>,
    pub finding_refusal_json: Option<Vec<u8>>,
    pub prior_finding_event_id: Option<String>,
    pub prior_finding_event_kind: Option<String>,
    pub prior_finding_condition_state: Option<String>,
    pub prior_finding_subject_json: Option<Vec<u8>>,
    pub prior_finding_operator_work_state: Option<String>,
    pub prior_finding_severity: Option<String>,
    pub prior_finding_summary: Option<String>,
    /// Number of typed refusals linked to this evaluation. The history reader
    /// carries the count separately so a duplicate association cannot be
    /// hidden by a row limit on the joined representation.
    pub refusal_count: i64,
    /// Number of finding events linked to this evaluation. At most one is
    /// admissible, and the explicit count prevents a duplicate from being
    /// hidden by a bounded page.
    pub finding_event_count: i64,
    pub watermarks: Vec<EvaluationWatermarkHistoryRow>,
    pub finding_evidence: Vec<FindingEvidenceHistoryRow>,
    pub prior_finding_evidence: Vec<FindingEvidenceHistoryRow>,
}

/// Canonical finding-lineage fields used to reopen the state immediately
/// before a frozen evaluation-history cursor.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EvaluationFindingLineage {
    pub instance_id: String,
    pub detector_id: String,
    pub detector_version: String,
    pub detector_digest: String,
    pub profile_id: String,
    pub profile_version: String,
    pub profile_digest: String,
    pub profile_semantic_id: String,
    pub subject_json: Vec<u8>,
    pub condition_name: String,
    pub basis_json: Vec<u8>,
}

/// Minimal immutable finding state needed to validate the next evaluation in
/// one canonical lineage.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PriorEvaluationFindingRow {
    pub event_id: String,
    pub finding_id: String,
    pub event_revision: i64,
    pub condition_state: String,
}

/// One persisted evaluation watermark with the actual report reached by its
/// `(instance_id, max_report_sequence)` identity, when non-empty.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EvaluationWatermarkHistoryRow {
    pub instance_id: String,
    pub max_report_sequence: i64,
    pub watermark_received_at: Option<String>,
    pub report_received_at: Option<String>,
    pub report_observed_at: Option<String>,
    pub report_status: Option<String>,
    pub report_canonical_json: Option<Vec<u8>>,
    pub report_semantic_digest: Option<String>,
}

/// One finding-evidence row with the admitted report and observation facts
/// needed for exact semantic reopening.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FindingEvidenceHistoryRow {
    pub ordinal: i64,
    pub report_id: String,
    pub report_semantic_digest: String,
    pub observation_ordinal: Option<i64>,
    pub observed_at: String,
    pub received_at: String,
    pub report_instance_id: String,
    pub report_sequence: i64,
    pub report_observed_at: String,
    pub report_received_at: String,
    pub observation_exists: bool,
    pub observation_observed_at: Option<String>,
    /// The cited report survives only as a compact source-expired record.
    pub report_source_expired: bool,
}

/// Exact admitted report projections and the number of evaluations durably
/// linked to its originating collection run.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AdmittedCollectionRow {
    pub run_id: String,
    pub instance_id: String,
    pub report_id: String,
    pub report_sequence: i64,
    pub report_status: String,
    pub semantic_digest: String,
    pub canonical_json: Vec<u8>,
    pub evaluations: i64,
}

/// Exact admitted report occurrence reached by a detector evidence reference.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AdmittedEvidenceReferenceRow {
    pub instance_id: String,
    pub report_sequence: i64,
    pub observed_at: String,
    pub received_at: String,
    pub observation_exists: bool,
    pub observation_observed_at: Option<String>,
    pub canonical_json: Vec<u8>,
}

/// An immutable status event followed by a rebuildable projection update.
#[derive(Clone, Debug)]
pub struct StatusEventInput {
    pub status_event_id: String,
    pub component_kind: String,
    pub component_id: String,
    pub state: String,
    pub code: String,
    pub detail: CanonicalDocument,
    pub observed_at: String,
}

/// Canonical non-success result committed in the same transaction as its run,
/// optional custody bytes, and mandatory typed refusal.
#[derive(Clone, Debug)]
pub struct RunResultStatusInput {
    /// Exact run created by the accompanying collection input.
    pub run_id: String,
    /// Instance status whose canonical detail carries that same run identity.
    pub status: StatusEventInput,
}

/// A durable notification request.
#[derive(Clone, Debug)]
pub struct NotificationInput {
    pub notification_id: String,
    pub idempotency_key: String,
    pub finding_event_id: Option<String>,
    pub destination_kind: String,
    pub payload: CanonicalDocument,
    pub available_at: String,
    pub max_attempts: u32,
    pub created_at: String,
}

/// One immutable delivery attempt.
#[derive(Clone, Debug)]
pub struct NotificationAttemptInput {
    pub notification_id: String,
    pub attempt_number: u32,
    pub attempted_at: String,
    pub outcome: String,
    pub delivery_identity: Option<String>,
    pub detail: CanonicalDocument,
}

/// Immutable custody for one requested human-notification delivery.
#[derive(Clone, Debug)]
pub struct NotificationDeliveryIntentInput {
    pub notification_id: String,
    pub stable_event_id: String,
    pub attention_kind: String,
    pub attention_receipt_digest: Option<String>,
    pub attention_policy_id: String,
    pub attention_policy_digest: String,
    pub transition_id: String,
    pub route_reference: String,
    pub destination_identity: String,
    pub content_digest: String,
    pub intent: CanonicalDocument,
    pub created_at: String,
}
#[derive(Clone, Debug)]
pub struct NotificationDeliveryEventInput {
    pub notification_id: String,
    pub event_number: u32,
    pub occurred_at: String,
    pub outcome: String,
    pub detail: CanonicalDocument,
}
#[derive(Clone, Debug, Serialize)]
pub struct NotificationDeliveryStatus {
    pub notification_id: String,
    pub stable_event_id: String,
    pub route_reference: String,
    pub destination_identity: String,
    pub content_digest: String,
    pub event_count: u32,
    pub delivery_state: String,
}
/// Read-time counts over retained notification delivery custody, per route.
#[derive(Clone, Debug, Default, Serialize)]
pub struct NotificationDeliverySummary {
    pub routes: BTreeMap<String, NotificationRouteDeliverySummary>,
}

impl NotificationDeliverySummary {
    /// Number of retained delivery records.
    #[must_use]
    pub fn total(&self) -> u64 {
        self.routes
            .values()
            .map(NotificationRouteDeliverySummary::total)
            .sum()
    }
}

/// Counts and unresolved failures for one route reference.
#[derive(Clone, Debug, Default, Serialize)]
pub struct NotificationRouteDeliverySummary {
    /// Retained without a claim.
    pub pending: u64,
    /// Claimed without a terminal outcome: in flight, or interrupted.
    pub claimed_without_outcome: u64,
    pub refused: u64,
    pub failed: u64,
    pub unknown: u64,
    pub accepted: u64,
    pub newest_accepted_at: Option<String>,
    /// For each condition (the route, plus the v2 condition when present)
    /// whose newest terminal outcome is a failure, that failure, oldest
    /// first. A refusal counts, except the deliberate network-disabled
    /// refusal and the saved-check input refusals.
    pub unresolved: Vec<NotificationDeliveryFailure>,
}

impl NotificationRouteDeliverySummary {
    /// Number of retained delivery records on this route.
    #[must_use]
    pub fn total(&self) -> u64 {
        self.pending
            + self.claimed_without_outcome
            + self.refused
            + self.failed
            + self.unknown
            + self.accepted
    }
}

/// The newest failed, uncertain or refused outcome of one condition.
#[derive(Clone, Debug, Serialize)]
pub struct NotificationDeliveryFailure {
    pub notification_id: String,
    /// `site:component:rule[:target_class]` for a v2 condition.
    pub condition: Option<String>,
    pub outcome: String,
    pub occurred_at: String,
    pub detail_json: Vec<u8>,
}

/// Bounded status projection for legacy/general outbox rows not represented by
/// the newer delivery-intent contract. Callers must treat absent or nonterminal
/// attempts as ineligible rather than infer delivery.
#[derive(Clone, Debug, Serialize)]
pub struct LegacyNotificationAttemptStatus {
    pub notification_id: String,
    pub max_attempts: u32,
    pub attempt_count: u32,
    pub last_outcome: Option<String>,
}
#[derive(Clone, Debug)]
pub enum NotificationDeliveryRetention {
    Inserted,
    Existing(NotificationDeliveryStatus),
}
#[derive(Clone, Debug)]
pub struct SavedCheckDefinitionInput {
    pub definition_id: String,
    pub stable_reference: String,
    pub definition_digest: String,
    pub definition: CanonicalDocument,
    pub installed_at: String,
}
#[derive(Clone, Debug)]
pub struct SavedCheckEventInput {
    pub definition_id: String,
    pub event_number: u32,
    pub occurred_at: String,
    pub outcome: String,
    pub detail: CanonicalDocument,
    pub evaluation_id: Option<String>,
}
#[derive(Clone, Debug)]
pub struct SavedCheckDefinitionRecord {
    pub definition_id: String,
    pub stable_reference: String,
    pub definition_digest: String,
    pub definition_json: Vec<u8>,
    pub installed_at: String,
}
#[derive(Clone, Debug)]
pub struct SavedCheckEventRecord {
    pub outcome: String,
    pub detail_json: Vec<u8>,
}
/// The exact immutable claim retained for one saved-check evaluation identity.
#[derive(Clone, Debug)]
pub struct SavedCheckClaimRecord {
    pub definition_id: String,
    pub event_number: u32,
    pub detail_json: Vec<u8>,
}
/// One immutable saved-check event in its per-definition append order.
#[derive(Clone, Debug)]
pub struct SavedCheckHistoryEventRecord {
    pub event_number: u32,
    pub occurred_at: String,
    pub outcome: String,
    pub detail_json: Vec<u8>,
    pub evaluation_id: Option<String>,
}
/// One retained evaluation joined to its immutable saved-check definition.
/// This read-only view lets a consumer verify binding material without relying
/// only on event detail supplied at evaluation time.
#[derive(Clone, Debug)]
pub struct SavedCheckEvaluationRecord {
    pub definition_id: String,
    pub stable_reference: String,
    pub definition_digest: String,
    pub definition_json: Vec<u8>,
    pub installed_at: String,
    pub outcome: String,
    pub detail_json: Vec<u8>,
}
#[derive(Clone, Debug)]
pub struct MaintenanceDeclarationInput {
    pub maintenance_id: String,
    pub declaration_digest: String,
    pub declaration: CanonicalDocument,
    pub declared_at: String,
}
#[derive(Clone, Debug)]
pub struct MaintenanceDeclarationRecord {
    pub maintenance_id: String,
    pub declaration_digest: String,
    pub declaration_json: Vec<u8>,
    pub declared_at: String,
}
/// One immutable notification delivery intent, including its retained canonical bytes.
#[derive(Clone, Debug)]
pub struct NotificationDeliveryIntentRecord {
    pub notification_id: String,
    pub stable_event_id: String,
    pub attention_kind: String,
    pub attention_receipt_digest: Option<String>,
    pub attention_policy_id: String,
    pub attention_policy_digest: String,
    pub transition_id: String,
    pub route_reference: String,
    pub destination_identity: String,
    pub content_digest: String,
    pub intent_json: Vec<u8>,
    pub created_at: String,
    /// Exact retained outbox bytes whose canonical digest is content_digest.
    pub payload_json: Vec<u8>,
}
/// One immutable notification delivery event in its per-notification append order.
#[derive(Clone, Debug)]
pub struct NotificationDeliveryHistoryEventRecord {
    pub event_number: u32,
    pub occurred_at: String,
    pub outcome: String,
    pub detail_json: Vec<u8>,
}

fn notification_delivery_state(event_count: u32, state: String) -> String {
    if event_count > 0 && state == "pending" {
        "unknown".into()
    } else {
        state
    }
}

/// A logical retention marker. It never rewrites the original evidence row.
#[derive(Clone, Debug)]
pub struct RetentionTombstoneInput {
    pub tombstone_id: String,
    pub target_kind: String,
    pub target_id: String,
    pub target_digest: Option<String>,
    pub reason_code: String,
    pub detail: CanonicalDocument,
    pub created_at: String,
}

/// The fresh-store genesis record and optional frozen legacy-cut digest.
#[derive(Clone, Debug)]
pub struct GenesisInput {
    pub genesis_id: String,
    pub legacy_manifest_digest: Option<String>,
    pub created_at: String,
    pub detail: CanonicalDocument,
}

/// An immutable reference into frozen legacy custody.
#[derive(Clone, Debug)]
pub struct LegacyReferenceInput {
    pub legacy_reference_id: String,
    pub genesis_id: String,
    pub reference_uri: String,
    pub artifact_digest: Option<String>,
    pub detail: CanonicalDocument,
    pub created_at: String,
}

/// A successful or failed explicit administrative upgrade receipt.
#[derive(Clone, Debug)]
pub struct UpgradeReceiptInput {
    pub receipt_id: String,
    pub from_schema_version: u32,
    pub to_schema_version: u32,
    pub migrations: CanonicalDocument,
    pub binary_digest: String,
    pub backup_digest: String,
    pub backup_location: String,
    pub started_at: String,
    pub finished_at: String,
    pub result: String,
    pub operator_identity: CanonicalDocument,
    pub verification: CanonicalDocument,
}

/// Immutable fence for one caller-named ordinary-local successor acquisition.
#[derive(Clone, Debug)]
pub struct LocalSuccessorAcquisitionIntentInput {
    pub acquisition_id: String,
    pub watcher_instance_id: String,
    pub watcher_semantic_digest: String,
    pub selection_digest: String,
    pub run_id: String,
    pub intake_id: String,
    pub intent: CanonicalDocument,
}

/// Reopened local-successor fence.  A missing completion event is deliberately
/// indeterminate rather than permission to invoke the provider again.
#[derive(Clone, Debug)]
pub struct LocalSuccessorAcquisitionIntentRow {
    pub acquisition_id: String,
    pub watcher_instance_id: String,
    pub watcher_semantic_digest: String,
    pub selection_digest: String,
    pub run_id: String,
    pub intake_id: String,
    pub intent: CanonicalDocument,
}

/// Retained rows naming the run and intake a local successor fence dispatched.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LocalSuccessorDispatchResidue {
    /// Rows in any table that names the fence's run identifier.
    pub run_rows: u64,
    /// Rows in any table that names the fence's intake identifier.
    pub intake_rows: u64,
}

impl LocalSuccessorDispatchResidue {
    /// No retained row names the run or the intake.
    #[must_use]
    pub fn is_empty(self) -> bool {
        self.run_rows == 0 && self.intake_rows == 0
    }
}

/// The recorded non-success outcome of a local successor fence's run, as
/// retained history states it (NQ #29).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LocalSuccessorRecordedFailure {
    /// The run the fence dispatched.
    pub run_id: String,
    /// `watcher_runs.acquisition_outcome` of that run.
    pub acquisition_outcome: String,
    /// The one terminal instance status recorded for the run.
    pub status_event_id: String,
    /// That status's state: `failed` or `degraded`.
    pub state: String,
    /// That status's code: `collection_failed`, `helper_refused` or
    /// `report_rejected`.
    pub code: String,
}

/// Counts read beside a fence's run while settling a recorded failure.
struct RecordedFailureEvidence {
    acquisition_outcome: String,
    instance_id: String,
    intake_links: i64,
    artifacts: i64,
    statuses: i64,
    refusals: i64,
}

/// A verified SQLite backup artifact.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BackupArtifact {
    pub path: PathBuf,
    pub sha256: String,
    pub size_bytes: u64,
}

/// How a history page associates each evaluation with its refusal and
/// finding-event rows and counts them (the evaluation laws require at most
/// one of each).
#[derive(Clone, Copy)]
enum AssociationCounts {
    /// The refusal and finding-event rows naming the page's evaluations
    /// are materialized once per page (read from a rowid range when the page
    /// is beyond a reference frontier, otherwise found by one scan of each
    /// table), then joined and counted by grouped joins. No more than the
    /// page's own association rows are copied, and none is read per
    /// evaluation.
    Grouped,
    /// The original form: joins straight onto the unindexed tables (an
    /// automatic index built from a scan of each whole table per page) and
    /// correlated `COUNT(*)` subqueries (a scan of each table per
    /// evaluation). Kept to prove the two forms return the same rows.
    #[cfg(test)]
    Correlated,
}

impl AssociationCounts {
    /// The statement's `WITH` prefix, its two count columns, and its joins,
    /// given the rowid-range condition of each table for an alias.
    fn sql(self, refusal_range: &str, finding_range: &str) -> (String, String, String) {
        const PRIOR: &str = "
             LEFT JOIN finding_events AS prior
               ON prior.finding_id = finding.finding_id
              AND prior.event_revision = finding.event_revision - 1";
        match self {
            Self::Grouped => (
                format!(
                    "WITH page_evaluations AS MATERIALIZED (
                 SELECT page.evaluation_id FROM evaluation_runs AS page
                 WHERE page.evaluation_sequence > COALESCE(?1, 0)
                   AND page.evaluation_sequence <= ?2
                 ORDER BY page.evaluation_sequence LIMIT ?3),
             refusal_range AS MATERIALIZED (
                 SELECT * FROM refusals AS range_refusal
                 WHERE range_refusal.evaluation_id IN page_evaluations{refusal_range}),
             finding_range AS MATERIALIZED (
                 SELECT * FROM finding_events AS range_finding
                 WHERE range_finding.evaluation_id IN page_evaluations{finding_range}),
             refusal_count AS (
                 SELECT evaluation_id, COUNT(*) AS associations
                 FROM refusal_range GROUP BY evaluation_id),
             finding_count AS (
                 SELECT evaluation_id, COUNT(*) AS associations
                 FROM finding_range GROUP BY evaluation_id)
             "
                ),
                "COALESCE(refusal_count.associations, 0),
                    COALESCE(finding_count.associations, 0)"
                    .to_owned(),
                format!(
                    "
             LEFT JOIN refusal_range AS refusal
               ON refusal.evaluation_id = evaluation.evaluation_id
             LEFT JOIN finding_range AS finding
               ON finding.evaluation_id = evaluation.evaluation_id{PRIOR}
             LEFT JOIN refusal_count
               ON refusal_count.evaluation_id = evaluation.evaluation_id
             LEFT JOIN finding_count
               ON finding_count.evaluation_id = evaluation.evaluation_id"
                ),
            ),
            #[cfg(test)]
            Self::Correlated => {
                let refusal = |alias: &str| refusal_range.replace("range_refusal", alias);
                let finding = |alias: &str| finding_range.replace("range_finding", alias);
                (
                    String::new(),
                    format!(
                        "(SELECT COUNT(*) FROM refusals AS linked_refusal
                     WHERE linked_refusal.evaluation_id = evaluation.evaluation_id{}),
                    (SELECT COUNT(*) FROM finding_events AS linked_finding
                     WHERE linked_finding.evaluation_id = evaluation.evaluation_id{})",
                        refusal("linked_refusal"),
                        finding("linked_finding"),
                    ),
                    format!(
                        "
             LEFT JOIN refusals AS refusal
               ON refusal.evaluation_id = evaluation.evaluation_id{}
             LEFT JOIN finding_events AS finding
               ON finding.evaluation_id = evaluation.evaluation_id{}{PRIOR}",
                        refusal("refusal"),
                        finding("finding"),
                    ),
                )
            }
        }
    }
}

/// Read-only semantic view of the transaction that is assembling one admitted
/// collection (or a set of evaluations). The newly inserted report is visible
/// here, while no partial collection state is visible outside the
/// transaction.
pub struct AdmittedCollectionView<'transaction, 'connection> {
    transaction: &'transaction Transaction<'connection>,
}

impl AdmittedCollectionView<'_, '_> {
    /// Read the exact evidence snapshot including the pending admitted report.
    pub fn evidence_snapshot(
        &self,
        instance_ids: &[String],
    ) -> Result<EvidenceSnapshot, StoreError> {
        evidence_snapshot_from_connection(self.transaction, instance_ids)
    }

    /// Read the current finding projection visible to the pending transaction.
    pub fn finding_snapshots(&self) -> Result<Vec<FindingSnapshotRow>, StoreError> {
        finding_snapshots_from_connection(self.transaction)
    }
}

impl Store {
    /// Create a consistent, verified backup without overwriting an existing path.
    pub fn backup_verified(
        &self,
        destination: impl AsRef<Path>,
    ) -> Result<BackupArtifact, StoreError> {
        self.validate()?;
        let destination = destination.as_ref();
        let _source_guard = self
            .path
            .as_deref()
            .map(capacity::operation_guard)
            .transpose()?;
        let (_destination_guard, destination_envelope) =
            capacity::admit_backup_from_connection(&self.connection, destination)?;
        if destination.exists() {
            return Err(StoreError::Invariant(format!(
                "backup destination already exists: {}",
                destination.display()
            )));
        }
        drop(
            std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(destination)?,
        );
        let result = (|| {
            let mut target =
                Connection::open_with_flags(destination, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
            capacity::configure_backup_target(&target, &destination_envelope)?;
            {
                let backup = rusqlite::backup::Backup::new(&self.connection, &mut target)?;
                backup.run_to_completion(64, std::time::Duration::from_millis(10), None)?;
            }
            drop(target);
            #[cfg(test)]
            if BACKUP_VERIFY_FAULT_FOR_TEST.with(|armed| armed.replace(false)) {
                return Err(StoreError::Integrity("injected backup verification fault".into()));
            }

            // Opening through Store validates identity, schema, integrity, and public views.
            drop(Self::open_read_only(destination)?);
            let size_bytes = std::fs::metadata(destination)?.len();
            let sha256 = sha256_file(destination)?;
            Ok(BackupArtifact {
                path: destination.to_path_buf(),
                sha256,
                size_bytes,
            })
        })();
        if result.is_err() {
            remove_database_artifact(destination);
        }
        result
    }

    /// Create and semantically verify the mandatory pre-upgrade backup of the
    /// exact qualified schema-v3 store. This does not accept v1, v2, stale-v3,
    /// or current-v4 bytes under the upgrade-source identity.
    pub fn backup_v3_verified(
        source: impl AsRef<Path>,
        destination: impl AsRef<Path>,
    ) -> Result<BackupArtifact, StoreError> {
        let source_store = Self::open_v3_upgrade_source_read_only(&source)?;
        let destination = destination.as_ref();
        let (_source_guard, _destination_guard, destination_envelope) =
            capacity::admit_backup_destination(source.as_ref(), destination)?;
        if destination.exists() {
            return Err(StoreError::Invariant(format!(
                "backup destination already exists: {}",
                destination.display()
            )));
        }
        drop(
            std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(destination)?,
        );
        let result = (|| {
            let mut target =
                Connection::open_with_flags(destination, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
            capacity::configure_backup_target(&target, &destination_envelope)?;
            {
                let backup = rusqlite::backup::Backup::new(&source_store.connection, &mut target)?;
                backup.run_to_completion(64, std::time::Duration::from_millis(10), None)?;
            }
            drop(target);
            drop(Self::open_v3_upgrade_source_read_only(destination)?);
            Ok(BackupArtifact {
                path: destination.to_path_buf(),
                sha256: sha256_file(destination)?,
                size_bytes: std::fs::metadata(destination)?.len(),
            })
        })();
        if result.is_err() {
            remove_database_artifact(destination);
        }
        result
    }

    /// Create and verify the mandatory pre-upgrade backup of the exact
    /// qualified schema-v4 store.
    pub fn backup_v4_verified(
        source: impl AsRef<Path>,
        destination: impl AsRef<Path>,
    ) -> Result<BackupArtifact, StoreError> {
        let source_store = Self::open_v4_upgrade_source_read_only(&source)?;
        let destination = destination.as_ref();
        let (_source_guard, _destination_guard, destination_envelope) =
            capacity::admit_backup_destination(source.as_ref(), destination)?;
        if destination.exists() {
            return Err(StoreError::Invariant(format!(
                "backup destination already exists: {}",
                destination.display()
            )));
        }
        drop(
            std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(destination)?,
        );
        let result = (|| {
            let mut target =
                Connection::open_with_flags(destination, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
            capacity::configure_backup_target(&target, &destination_envelope)?;
            {
                let backup = rusqlite::backup::Backup::new(&source_store.connection, &mut target)?;
                backup.run_to_completion(64, std::time::Duration::from_millis(10), None)?;
            }
            drop(target);
            drop(Self::open_v4_upgrade_source_read_only(destination)?);
            Ok(BackupArtifact {
                path: destination.to_path_buf(),
                sha256: sha256_file(destination)?,
                size_bytes: std::fs::metadata(destination)?.len(),
            })
        })();
        if result.is_err() {
            remove_database_artifact(destination);
        }
        result
    }

    /// Create and verify the mandatory backup of the exact published schema-v5
    /// source before the direct public v5-to-v12 upgrade.
    pub fn backup_v5_verified(
        source: impl AsRef<Path>,
        destination: impl AsRef<Path>,
    ) -> Result<BackupArtifact, StoreError> {
        validate_v5_public_upgrade_source(source.as_ref())?;
        let source_connection = Connection::open_with_flags(
            source.as_ref(),
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        let source_logical_digest = v5_logical_state_digest(&source_connection)?;
        let destination = destination.as_ref();
        let (_source_guard, _destination_guard, destination_envelope) =
            capacity::admit_backup_destination(source.as_ref(), destination)?;
        if destination.exists() {
            return Err(StoreError::Invariant(format!(
                "backup destination already exists: {}",
                destination.display()
            )));
        }
        drop(
            std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(destination)?,
        );
        let result = (|| {
            let source = Connection::open_with_flags(
                source,
                OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
            )?;
            let mut target =
                Connection::open_with_flags(destination, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
            capacity::configure_backup_target(&target, &destination_envelope)?;
            {
                let backup = rusqlite::backup::Backup::new(&source, &mut target)?;
                backup.run_to_completion(64, std::time::Duration::from_millis(10), None)?;
            }
            drop(target);
            validate_v5_public_upgrade_source(destination)?;
            let copied = Connection::open_with_flags(
                destination,
                OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
            )?;
            if v5_logical_state_digest(&copied)? != source_logical_digest {
                return Err(StoreError::Integrity(
                    "verified v5 backup logical state differs from its source".into(),
                ));
            }
            Ok(BackupArtifact {
                path: destination.to_path_buf(),
                sha256: sha256_file(destination)?,
                size_bytes: std::fs::metadata(destination)?.len(),
            })
        })();
        if result.is_err() {
            remove_database_artifact(destination);
        }
        result
    }

    /// Back up the exact public v12 predecessor before the additive v13 fence
    /// migration. This source is never opened as current writable storage.
    pub fn backup_v13_verified(
        source: impl AsRef<Path>,
        destination: impl AsRef<Path>,
    ) -> Result<BackupArtifact, StoreError> {
        validate_v13_upgrade_source(source.as_ref())?;
        let source_connection = Connection::open_with_flags(
            source.as_ref(),
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        let source_logical_digest = v13_logical_state_digest(&source_connection)?;
        let destination = destination.as_ref();
        let (_source_guard, _destination_guard, destination_envelope) =
            capacity::admit_backup_destination(source.as_ref(), destination)?;
        if destination.exists() {
            return Err(StoreError::Invariant(format!(
                "backup destination already exists: {}",
                destination.display()
            )));
        }
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(destination)?;
        let result = (|| {
            let source_connection = Connection::open_with_flags(
                source.as_ref(),
                OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
            )?;
            let mut target =
                Connection::open_with_flags(destination, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
            capacity::configure_backup_target(&target, &destination_envelope)?;
            rusqlite::backup::Backup::new(&source_connection, &mut target)?.run_to_completion(
                64,
                std::time::Duration::from_millis(10),
                None,
            )?;
            drop(target);
            validate_v13_upgrade_source(destination)?;
            let copied = Connection::open_with_flags(
                destination,
                OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
            )?;
            if v13_logical_state_digest(&copied)? != source_logical_digest {
                return Err(StoreError::Integrity(
                    "verified v13 backup logical state differs from its source".into(),
                ));
            }
            Ok(BackupArtifact {
                path: destination.to_path_buf(),
                sha256: sha256_file(destination)?,
                size_bytes: std::fs::metadata(destination)?.len(),
            })
        })();
        if result.is_err() {
            remove_database_artifact(destination);
        }
        result
    }

    pub fn backup_v12_verified(
        source: impl AsRef<Path>,
        destination: impl AsRef<Path>,
    ) -> Result<BackupArtifact, StoreError> {
        validate_v12_upgrade_source(source.as_ref())?;
        let source_connection = Connection::open_with_flags(
            source.as_ref(),
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        let source_logical_digest = v12_logical_state_digest(&source_connection)?;
        let destination = destination.as_ref();
        let (_source_guard, _destination_guard, destination_envelope) =
            capacity::admit_backup_destination(source.as_ref(), destination)?;
        if destination.exists() {
            return Err(StoreError::Invariant(format!(
                "backup destination already exists: {}",
                destination.display()
            )));
        }
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(destination)?;
        let result = (|| {
            let source_connection = Connection::open_with_flags(
                source.as_ref(),
                OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
            )?;
            let mut target =
                Connection::open_with_flags(destination, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
            capacity::configure_backup_target(&target, &destination_envelope)?;
            rusqlite::backup::Backup::new(&source_connection, &mut target)?.run_to_completion(
                64,
                std::time::Duration::from_millis(10),
                None,
            )?;
            drop(target);
            validate_v12_upgrade_source(destination)?;
            let copied = Connection::open_with_flags(
                destination,
                OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
            )?;
            if v12_logical_state_digest(&copied)? != source_logical_digest {
                return Err(StoreError::Integrity(
                    "verified v12 backup logical state differs from its source".into(),
                ));
            }
            Ok(BackupArtifact {
                path: destination.to_path_buf(),
                sha256: sha256_file(destination)?,
                size_bytes: std::fs::metadata(destination)?.len(),
            })
        })();
        if result.is_err() {
            remove_database_artifact(destination);
        }
        result
    }

    /// Explicitly migrate the exact qualified v0.1.0 schema-v3 store to v4.
    ///
    /// The caller must first create the verified backup named in `receipt`.
    /// Historical runs receive only an explicit limitation marker: the
    /// migration never synthesizes provider intake or acknowledgment evidence.
    #[allow(clippy::too_many_lines)]
    pub fn upgrade_v3_to_v4(
        path: impl AsRef<Path>,
        receipt: &UpgradeReceiptInput,
    ) -> Result<(), StoreError> {
        let path = path.as_ref();
        validate_v3_to_v4_receipt(receipt)?;
        let backup_path = Path::new(&receipt.backup_location);
        if !backup_path.is_file() || sha256_file(backup_path)? != receipt.backup_digest {
            return Err(StoreError::Invariant(
                "v3-to-v4 migration requires the exact verified backup named by its receipt".into(),
            ));
        }
        let source_metadata = std::fs::metadata(path)?;
        let backup_metadata = std::fs::metadata(backup_path)?;
        if std::fs::canonicalize(path)? == std::fs::canonicalize(backup_path)?
            || (source_metadata.dev(), source_metadata.ino())
                == (backup_metadata.dev(), backup_metadata.ino())
        {
            return Err(StoreError::Invariant(
                "v3-to-v4 migration backup must be distinct from the source database".into(),
            ));
        }
        let (_capacity_guard, maintenance_envelope) =
            capacity::admit_maintenance(path, capacity::DEFAULT_HORIZON_SECONDS, None, None, None)?;
        let backup_store = Self::open_v3_upgrade_source_read_only(backup_path)?;
        let backup_logical_digest = v3_logical_state_digest(&backup_store.connection)?;
        let source_store = Self::open_v3_upgrade_source_read_only(path)?;
        let source_logical_digest = v3_logical_state_digest(&source_store.connection)?;
        if source_logical_digest != backup_logical_digest {
            return Err(StoreError::Invariant(format!(
                "v3-to-v4 migration backup logical state {backup_logical_digest} does not match source {source_logical_digest}"
            )));
        }
        drop(source_store);
        drop(backup_store);

        let connection = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        capacity::configure(&connection, &maintenance_envelope)?;
        configure_connection(&connection, false)?;
        capacity::checkpoint_before_write(&connection, path, &maintenance_envelope)?;
        let mut store = Self {
            connection,
            path: Some(path.to_path_buf()),
            schema_mode: StoreSchemaMode::Current,
            validation: ValidationState::default(),
            capacity: None,
        };
        store.validate_v3_upgrade_source()?;
        {
            let transaction = store
                .connection
                .transaction_with_behavior(TransactionBehavior::Immediate)?;
            // The read-only preflight above provides an early diagnostic. This
            // second complete validation is authoritative: BEGIN IMMEDIATE now
            // prevents a writer from changing the v3 source between validation
            // and migration. Reopen and rehash the named backup here as well so
            // the receipt is bound to this exact locked logical source state.
            validate_v3_upgrade_source_connection(&transaction)?;
            if sha256_file(backup_path)? != receipt.backup_digest {
                return Err(StoreError::Invariant(
                    "v3-to-v4 migration backup changed after preflight validation".into(),
                ));
            }
            let locked_backup = Self::open_v3_upgrade_source_read_only(backup_path)?;
            let locked_backup_digest = v3_logical_state_digest(&locked_backup.connection)?;
            let locked_source_digest = v3_logical_state_digest(&transaction)?;
            if locked_source_digest != locked_backup_digest {
                return Err(StoreError::Invariant(format!(
                    "v3-to-v4 migration backup logical state {locked_backup_digest} does not match locked source {locked_source_digest}"
                )));
            }
            drop(locked_backup);
            transaction.execute_batch(
                "DROP TRIGGER immutable_schema_metadata_update;
                 DROP TRIGGER immutable_schema_metadata_delete;
                 ALTER TABLE schema_metadata RENAME TO schema_metadata_v3;",
            )?;
            transaction.execute_batch(SCHEMA_METADATA_V4)?;
            transaction.execute(
                "INSERT INTO schema_metadata (
                    singleton, product, schema_version, schema_artifact_digest, initialized_at
                 )
                 SELECT singleton, product, 4, ?1, initialized_at
                 FROM schema_metadata_v3",
                [SCHEMA_V4_ARTIFACT_DIGEST],
            )?;
            transaction.execute("DROP TABLE schema_metadata_v3", [])?;
            transaction.execute_batch(SCHEMA_METADATA_V4_TRIGGERS)?;
            transaction.execute_batch(SCHEMA_V3_TO_V4_PROVIDER)?;
            let migrated_at = now_utc();
            migrate_local_provider_admissions(&transaction, &migrated_at)?;

            let run_ids = {
                let mut statement =
                    transaction.prepare("SELECT run_id FROM watcher_runs ORDER BY run_id")?;
                statement
                    .query_map([], |row| row.get::<_, String>(0))?
                    .collect::<Result<Vec<_>, _>>()?
            };
            let limitation = CanonicalDocument::from_serializable(&serde_json::json!({
                "schema": "nq.legacy_provider_intake_gap.v1",
                "source_schema_version": 3,
                "source_schema_artifact_digest": SCHEMA_V3_ARTIFACT_DIGEST,
                "limitation": "schema v3 did not preserve a versioned provider intake or exact outer raw capture for every acquisition",
                "provider_intake_synthesized": false,
                "acknowledgment_synthesized": false,
            }))?;
            for run_id in run_ids {
                transaction.execute(
                    "INSERT INTO legacy_v3_watcher_run_intake_gaps (
                        run_id, source_schema_version, source_schema_artifact_digest,
                        limitation_code, detail_json, migrated_at
                     ) VALUES (?1, 3, ?2, 'provider_intake_not_recorded', ?3, ?4)",
                    params![
                        run_id,
                        SCHEMA_V3_ARTIFACT_DIGEST,
                        limitation.as_bytes(),
                        migrated_at,
                    ],
                )?;
            }
            transaction.pragma_update(None, "user_version", 4)?;

            let expected = EXPECTED_SCHEMA_V4_FINGERPRINT.as_ref().map_err(|error| {
                StoreError::Integrity(format!(
                    "compiled v4 schema cannot be fingerprinted after migration: {error}"
                ))
            })?;
            let actual = schema_fingerprint(&transaction)?;
            if &actual != expected {
                return Err(StoreError::Integrity(format!(
                    "migrated v4 schema fingerprint {actual} differs from fresh v4 {expected}"
                )));
            }
            validate_stored_digests(&transaction, Scope::FULL)?;
            validate_upgrade_receipts(&transaction)?;
            validate_all_admission_context_digests(&transaction)?;
            validate_provider_intake_invariants(&transaction, Scope::FULL)?;
            validate_refusal_invariants(&transaction, Scope::FULL)?;
            validate_run_results(&transaction, Scope::FULL)?;
            validate_evaluation_refusal_invariants(&transaction, Scope::FULL)?;
            validate_status_sequence_lower_bound(&transaction, Scope::FULL)?;
            validate_projection_invariants(&transaction, Scope::FULL)?;
            let mut committed_receipt = receipt.clone();
            committed_receipt.finished_at = now_utc();
            insert_upgrade_receipt(&transaction, &committed_receipt)?;
            validate_upgrade_receipts(&transaction)?;
            validate_local_provider_admissions(&transaction)?;
            transaction.commit()?;
        }
        validate_v4_upgrade_source_connection(&store.connection)?;
        Ok(())
    }

    /// Explicitly migrate the exact qualified schema-v4 store to schema v5.
    ///
    /// No diagnostic artifact is synthesized from schema-v4 history. The
    /// absence of a durable pre-v5 artifact commitment remains distinct from a
    /// committed artifact whose bytes later became unavailable.
    #[allow(clippy::too_many_lines)]
    pub fn upgrade_v4_to_v5(
        path: impl AsRef<Path>,
        receipt: &UpgradeReceiptInput,
    ) -> Result<Self, StoreError> {
        let path = path.as_ref();
        let (_capacity_guard, maintenance_envelope) =
            capacity::admit_maintenance(path, capacity::DEFAULT_HORIZON_SECONDS, None, None, None)?;
        validate_v4_to_v5_receipt(receipt)?;
        let backup_path = Path::new(&receipt.backup_location);
        if !backup_path.is_file() || sha256_file(backup_path)? != receipt.backup_digest {
            return Err(StoreError::Invariant(
                "v4-to-v5 migration requires the exact verified backup named by its receipt".into(),
            ));
        }
        let source_metadata = std::fs::metadata(path)?;
        let backup_metadata = std::fs::metadata(backup_path)?;
        if std::fs::canonicalize(path)? == std::fs::canonicalize(backup_path)?
            || (source_metadata.dev(), source_metadata.ino())
                == (backup_metadata.dev(), backup_metadata.ino())
        {
            return Err(StoreError::Invariant(
                "v4-to-v5 migration backup must be distinct from the source database".into(),
            ));
        }
        let backup_store = Self::open_v4_upgrade_source_read_only(backup_path)?;
        let backup_logical_digest = v4_logical_state_digest(&backup_store.connection)?;
        let source_store = Self::open_v4_upgrade_source_read_only(path)?;
        let source_logical_digest = v4_logical_state_digest(&source_store.connection)?;
        if source_logical_digest != backup_logical_digest {
            return Err(StoreError::Invariant(format!(
                "v4-to-v5 migration backup logical state {backup_logical_digest} does not match source {source_logical_digest}"
            )));
        }
        drop(source_store);
        drop(backup_store);

        let connection = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        capacity::configure(&connection, &maintenance_envelope)?;
        configure_connection(&connection, false)?;
        capacity::checkpoint_before_write(&connection, path, &maintenance_envelope)?;
        let mut store = Self {
            connection,
            path: Some(path.to_path_buf()),
            schema_mode: StoreSchemaMode::Current,
            validation: ValidationState::default(),
            capacity: None,
        };
        validate_v4_upgrade_source_connection(&store.connection)?;
        {
            let transaction = store
                .connection
                .transaction_with_behavior(TransactionBehavior::Immediate)?;
            validate_v4_upgrade_source_connection(&transaction)?;
            if sha256_file(backup_path)? != receipt.backup_digest {
                return Err(StoreError::Invariant(
                    "v4-to-v5 migration backup changed after preflight validation".into(),
                ));
            }
            let locked_backup = Self::open_v4_upgrade_source_read_only(backup_path)?;
            let locked_backup_digest = v4_logical_state_digest(&locked_backup.connection)?;
            let locked_source_digest = v4_logical_state_digest(&transaction)?;
            if locked_source_digest != locked_backup_digest {
                return Err(StoreError::Invariant(format!(
                    "v4-to-v5 migration backup logical state {locked_backup_digest} does not match locked source {locked_source_digest}"
                )));
            }
            drop(locked_backup);

            transaction.execute_batch(
                "DROP TRIGGER immutable_schema_metadata_update;
                 DROP TRIGGER immutable_schema_metadata_delete;
                 ALTER TABLE schema_metadata RENAME TO schema_metadata_v4;",
            )?;
            transaction.execute_batch(SCHEMA_METADATA_V5)?;
            transaction.execute(
                "INSERT INTO schema_metadata (
                    singleton, product, schema_version, schema_artifact_digest, initialized_at
                 )
                 SELECT singleton, product, 5, ?1, initialized_at
                 FROM schema_metadata_v4",
                [SCHEMA_V5_ARTIFACT_DIGEST],
            )?;
            transaction.execute("DROP TABLE schema_metadata_v4", [])?;
            transaction.execute_batch(SCHEMA_METADATA_V5_TRIGGERS)?;
            transaction.execute_batch(SCHEMA_V4_TO_V5_DIAGNOSTIC_ARTIFACTS)?;
            transaction.pragma_update(None, "user_version", 5)?;
            validate_stored_digests(&transaction, Scope::FULL)?;
            validate_upgrade_receipts(&transaction)?;
            validate_all_admission_context_digests(&transaction)?;
            validate_local_provider_admissions(&transaction)?;
            validate_provider_intake_invariants(&transaction, Scope::FULL)?;
            validate_refusal_invariants(&transaction, Scope::FULL)?;
            validate_run_results(&transaction, Scope::FULL)?;
            validate_evaluation_refusal_invariants(&transaction, Scope::FULL)?;
            validate_diagnostic_artifact_invariants(&transaction, Scope::FULL)?;
            validate_status_sequence_lower_bound(&transaction, Scope::FULL)?;
            validate_projection_invariants(&transaction, Scope::FULL)?;
            let mut committed_receipt = receipt.clone();
            committed_receipt.finished_at = now_utc();
            insert_upgrade_receipt(&transaction, &committed_receipt)?;
            validate_upgrade_receipts(&transaction)?;
            transaction.commit()?;
        }
        // The returned handle is an explicitly chained v5 intermediate. It
        // cannot be treated as a current store; callers must immediately take
        // the verified v5 backup and run the separate direct v5-to-v12 step.
        validate_v5_public_upgrade_source_connection(&store.connection)?;
        configure_connection(&store.connection, true)?;
        Ok(store)
    }

    /// Explicit public schema-v5 to schema-v12 upgrade. It accepts the exact
    /// public v5 artifact only; unpublished lineage versions are not decoded.
    pub fn upgrade_v5_to_v12(
        path: impl AsRef<Path>,
        receipt: &UpgradeReceiptInput,
    ) -> Result<Self, StoreError> {
        let path = path.as_ref();
        let (_capacity_guard, maintenance_envelope) =
            capacity::admit_maintenance(path, capacity::DEFAULT_HORIZON_SECONDS, None, None, None)?;
        validate_v5_to_v12_receipt(receipt)?;
        let backup = Path::new(&receipt.backup_location);
        if !backup.is_file() || sha256_file(backup)? != receipt.backup_digest {
            return Err(StoreError::Invariant(
                "v5-to-v12 migration requires the exact verified backup named by its receipt"
                    .into(),
            ));
        }
        if std::fs::canonicalize(path)? == std::fs::canonicalize(backup)? {
            return Err(StoreError::Invariant(
                "v5-to-v12 migration backup must be distinct from the source database".into(),
            ));
        }
        validate_v5_public_upgrade_source(path)?;
        validate_v5_public_upgrade_source(backup)?;
        let source_read = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        let backup_read = Connection::open_with_flags(
            backup,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        if v5_logical_state_digest(&source_read)? != v5_logical_state_digest(&backup_read)? {
            return Err(StoreError::Invariant(
                "v5-to-v12 migration backup logical state differs from its source".into(),
            ));
        }
        let connection = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        capacity::configure(&connection, &maintenance_envelope)?;
        configure_connection(&connection, false)?;
        capacity::checkpoint_before_write(&connection, path, &maintenance_envelope)?;
        let mut store = Self {
            connection,
            path: Some(path.to_path_buf()),
            schema_mode: StoreSchemaMode::Current,
            validation: ValidationState::default(),
            capacity: None,
        };
        let transaction = store
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        validate_v5_public_upgrade_source_connection(&transaction)?;
        if sha256_file(backup)? != receipt.backup_digest {
            return Err(StoreError::Invariant(
                "v5-to-v12 migration backup changed after preflight validation".into(),
            ));
        }
        let locked_backup = Connection::open_with_flags(
            backup,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        if v5_logical_state_digest(&transaction)? != v5_logical_state_digest(&locked_backup)? {
            return Err(StoreError::Invariant(
                "v5-to-v12 migration locked source differs from its verified backup".into(),
            ));
        }
        transaction.execute_batch("DROP TRIGGER immutable_schema_metadata_update; DROP TRIGGER immutable_schema_metadata_delete; ALTER TABLE schema_metadata RENAME TO schema_metadata_v5;")?;
        transaction.execute_batch(SCHEMA_METADATA_V12)?;
        transaction.execute("INSERT INTO schema_metadata (singleton, product, schema_version, schema_artifact_digest, initialized_at) SELECT singleton, product, 12, ?1, initialized_at FROM schema_metadata_v5", [SCHEMA_V12_ARTIFACT_DIGEST])?;
        transaction.execute("DROP TABLE schema_metadata_v5", [])?;
        transaction.execute_batch(SCHEMA_METADATA_V12_TRIGGERS)?;
        transaction.execute_batch(SCHEMA_V5_TO_V12_LOCAL_CHECKS_NOTIFICATIONS)?;
        transaction.pragma_update(None, "user_version", 12)?;
        let mut committed = receipt.clone();
        committed.finished_at = now_utc();
        insert_upgrade_receipt(&transaction, &committed)?;
        let expected = EXPECTED_SCHEMA_V12_FINGERPRINT.as_ref().map_err(|error| {
            StoreError::Integrity(format!(
                "compiled schema cannot be fingerprinted after migration: {error}"
            ))
        })?;
        if schema_fingerprint(&transaction)? != *expected {
            return Err(StoreError::Integrity(
                "migrated v12 schema fingerprint differs from pinned public v12".into(),
            ));
        }
        validate_stored_digests(&transaction, Scope::FULL)?;
        validate_upgrade_receipts(&transaction)?;
        validate_all_admission_context_digests(&transaction)?;
        validate_local_provider_admissions(&transaction)?;
        validate_provider_intake_invariants(&transaction, Scope::FULL)?;
        validate_refusal_invariants(&transaction, Scope::FULL)?;
        validate_run_results(&transaction, Scope::FULL)?;
        validate_evaluation_refusal_invariants(&transaction, Scope::FULL)?;
        validate_diagnostic_artifact_invariants(&transaction, Scope::FULL)?;
        validate_admitted_report_associations_connection(&transaction, Scope::FULL)?;
        validate_status_sequence_lower_bound(&transaction, Scope::FULL)?;
        validate_projection_invariants(&transaction, Scope::FULL)?;
        transaction.commit()?;
        store.schema_mode = StoreSchemaMode::LegacyUpgradeV12;
        validate_v12_upgrade_source_connection(&store.connection)?;
        configure_connection(&store.connection, true)?;
        Ok(store)
    }

    /// Add the local-successor fence to the exact public schema-v12 store.
    /// Historical rows are deliberately not synthesized; v12 has no such
    /// occurrence identity and its absence remains explicit.
    pub fn upgrade_v13_to_v14(
        path: impl AsRef<Path>,
        receipt: &UpgradeReceiptInput,
    ) -> Result<Self, StoreError> {
        Self::upgrade_v13_to_v14_with_capacity(
            path,
            receipt,
            capacity::DEFAULT_HORIZON_SECONDS,
            None,
            None,
            None,
        )
    }

    pub fn upgrade_v13_to_v14_with_capacity(
        path: impl AsRef<Path>,
        receipt: &UpgradeReceiptInput,
        horizon_seconds: u64,
        byte_ceiling: Option<u64>,
        reserve_bytes: Option<u64>,
        auxiliary_bytes: Option<u64>,
    ) -> Result<Self, StoreError> {
        if receipt.from_schema_version != 13 || receipt.to_schema_version != 14 {
            return Err(StoreError::Invariant(
                "v13-to-v14 receipt has wrong schema endpoints".into(),
            ));
        }
        validate_digest("backup_digest", &receipt.backup_digest)?;
        let path = path.as_ref();
        let (_capacity_guard, maintenance_envelope) = capacity::admit_maintenance(
            path,
            horizon_seconds,
            byte_ceiling,
            reserve_bytes,
            auxiliary_bytes,
        )?;
        let backup = Path::new(&receipt.backup_location);
        if !backup.is_file() || sha256_file(backup)? != receipt.backup_digest {
            return Err(StoreError::Invariant(
                "v13-to-v14 migration requires its exact verified backup".into(),
            ));
        }
        if std::fs::canonicalize(path)? == std::fs::canonicalize(backup)? {
            return Err(StoreError::Invariant(
                "v13-to-v14 backup must differ from source database".into(),
            ));
        }
        validate_v13_upgrade_source(path)?;
        validate_v13_upgrade_source(backup)?;
        let source_read = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        let backup_read = Connection::open_with_flags(
            backup,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        if v13_logical_state_digest(&source_read)? != v13_logical_state_digest(&backup_read)? {
            return Err(StoreError::Invariant(
                "v13-to-v14 migration backup logical state differs from its source".into(),
            ));
        }
        let mut connection = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        capacity::configure(&connection, &maintenance_envelope)?;
        configure_connection(&connection, false)?;
        capacity::checkpoint_before_write(&connection, path, &maintenance_envelope)?;
        validate_v13_upgrade_source_connection(&connection)?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        if sha256_file(backup)? != receipt.backup_digest {
            return Err(StoreError::Invariant(
                "v13-to-v14 migration backup changed after preflight validation".into(),
            ));
        }
        let locked_backup = Connection::open_with_flags(
            backup,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        if v13_logical_state_digest(&transaction)? != v13_logical_state_digest(&locked_backup)? {
            return Err(StoreError::Invariant(
                "v13-to-v14 migration locked source differs from its verified backup".into(),
            ));
        }
        transaction.execute_batch("DROP TRIGGER immutable_schema_metadata_update; DROP TRIGGER immutable_schema_metadata_delete; ALTER TABLE schema_metadata RENAME TO schema_metadata_v13;")?;
        transaction.execute_batch(SCHEMA_METADATA_V14)?;
        transaction.execute("INSERT INTO schema_metadata (singleton, product, schema_version, schema_artifact_digest, initialized_at) SELECT singleton, product, 14, ?1, initialized_at FROM schema_metadata_v13", [SCHEMA_V14_ARTIFACT_DIGEST])?;
        transaction.execute("DROP TABLE schema_metadata_v13", [])?;
        transaction.execute_batch(SCHEMA_METADATA_V5_TRIGGERS)?;
        transaction.execute_batch(SCHEMA_V13_TO_V14_RETENTION)?;
        let capacity_document = CanonicalDocument::from_serializable(&maintenance_envelope)?;
        transaction.execute(
            "UPDATE retention_state SET capacity_json=?1 WHERE singleton=1",
            [capacity_document.as_bytes()],
        )?;
        transaction.pragma_update(None, "user_version", 14)?;
        insert_upgrade_receipt(&transaction, receipt)?;
        transaction.commit()?;
        let store = Self {
            connection,
            path: Some(path.to_path_buf()),
            schema_mode: StoreSchemaMode::LegacyUpgradeV14,
            validation: ValidationState::default(),
            capacity: Some(maintenance_envelope),
        };
        store.validate()?;
        configure_connection(&store.connection, true)?;
        Ok(store)
    }

    /// Back up the exact schema-v14 predecessor before the declared-holes
    /// migration. This source is never opened as current writable storage.
    pub fn backup_v14_verified(
        source: impl AsRef<Path>,
        destination: impl AsRef<Path>,
    ) -> Result<BackupArtifact, StoreError> {
        validate_v14_upgrade_source(source.as_ref())?;
        let source_connection = Connection::open_with_flags(
            source.as_ref(),
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        let source_logical_digest = v14_logical_state_digest(&source_connection)?;
        drop(source_connection);
        let destination = destination.as_ref();
        let (_source_guard, _destination_guard, destination_envelope) =
            capacity::admit_backup_destination(source.as_ref(), destination)?;
        if destination.exists() {
            return Err(StoreError::Invariant(format!(
                "backup destination already exists: {}",
                destination.display()
            )));
        }
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(destination)?;
        let result = (|| {
            let source_connection = Connection::open_with_flags(
                source.as_ref(),
                OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
            )?;
            let mut target =
                Connection::open_with_flags(destination, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
            capacity::configure_backup_target(&target, &destination_envelope)?;
            rusqlite::backup::Backup::new(&source_connection, &mut target)?.run_to_completion(
                64,
                std::time::Duration::from_millis(10),
                None,
            )?;
            drop(target);
            validate_v14_upgrade_source(destination)?;
            let copied = Connection::open_with_flags(
                destination,
                OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
            )?;
            if v14_logical_state_digest(&copied)? != source_logical_digest {
                return Err(StoreError::Integrity(
                    "v14 backup logical state differs from its source".into(),
                ));
            }
            drop(copied);
            Ok(BackupArtifact {
                path: destination.to_path_buf(),
                sha256: sha256_file(destination)?,
                size_bytes: std::fs::metadata(destination)?.len(),
            })
        })();
        if result.is_err() {
            remove_database_artifact(destination);
        }
        result
    }

    /// Add declared protected holes to the exact schema-v14 store. The
    /// persisted operating envelope is reused unchanged: this migration only
    /// adds columns, replaces three update triggers, and adds indexes, so it
    /// never resizes or re-derives capacity.
    pub fn upgrade_v14_to_v15(
        path: impl AsRef<Path>,
        receipt: &UpgradeReceiptInput,
    ) -> Result<Self, StoreError> {
        if receipt.from_schema_version != 14 || receipt.to_schema_version != 15 {
            return Err(StoreError::Invariant(
                "v14-to-v15 receipt has wrong schema endpoints".into(),
            ));
        }
        validate_digest("backup_digest", &receipt.backup_digest)?;
        let path = path.as_ref();
        let (_capacity_guard, envelope) = capacity::admit_persisted_maintenance(path)?;
        let backup = Path::new(&receipt.backup_location);
        if !backup.is_file() || sha256_file(backup)? != receipt.backup_digest {
            return Err(StoreError::Invariant(
                "v14-to-v15 migration requires its exact verified backup".into(),
            ));
        }
        if std::fs::canonicalize(path)? == std::fs::canonicalize(backup)? {
            return Err(StoreError::Invariant(
                "v14-to-v15 backup must differ from source database".into(),
            ));
        }
        validate_v14_upgrade_source(path)?;
        validate_v14_upgrade_source(backup)?;
        let mut connection = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        capacity::configure(&connection, &envelope)?;
        configure_connection(&connection, false)?;
        capacity::checkpoint_before_write(&connection, path, &envelope)?;
        validate_v14_upgrade_source_connection(&connection)?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        if sha256_file(backup)? != receipt.backup_digest {
            return Err(StoreError::Invariant(
                "v14-to-v15 migration backup changed after preflight validation".into(),
            ));
        }
        let locked_backup = Connection::open_with_flags(
            backup,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        if v14_logical_state_digest(&transaction)? != v14_logical_state_digest(&locked_backup)? {
            return Err(StoreError::Invariant(
                "v14-to-v15 migration locked source differs from its verified backup".into(),
            ));
        }
        drop(locked_backup);
        let persisted_envelope: Vec<u8> = transaction.query_row(
            "SELECT capacity_json FROM retention_state WHERE singleton=1",
            [],
            |row| row.get(0),
        )?;
        transaction.execute_batch("DROP TRIGGER immutable_schema_metadata_update; DROP TRIGGER immutable_schema_metadata_delete; ALTER TABLE schema_metadata RENAME TO schema_metadata_v14;")?;
        transaction.execute_batch(SCHEMA_METADATA_V15)?;
        transaction.execute("INSERT INTO schema_metadata (singleton, product, schema_version, schema_artifact_digest, initialized_at) SELECT singleton, product, 15, ?1, initialized_at FROM schema_metadata_v14", [schema_artifact_digest()])?;
        transaction.execute("DROP TABLE schema_metadata_v14", [])?;
        transaction.execute_batch(SCHEMA_METADATA_V5_TRIGGERS)?;
        transaction.execute_batch(SCHEMA_V14_TO_V15_HOLES)?;
        let unchanged: Vec<u8> = transaction.query_row(
            "SELECT capacity_json FROM retention_state WHERE singleton=1",
            [],
            |row| row.get(0),
        )?;
        if unchanged != persisted_envelope {
            return Err(StoreError::Integrity(
                "v14-to-v15 migration changed the persisted operating envelope".into(),
            ));
        }
        transaction.pragma_update(None, "user_version", SCHEMA_VERSION)?;
        insert_upgrade_receipt(&transaction, receipt)?;
        transaction.commit()?;
        let store = Self {
            connection,
            path: Some(path.to_path_buf()),
            schema_mode: StoreSchemaMode::Current,
            validation: ValidationState::default(),
            capacity: Some(envelope),
        };
        store.validate()?;
        configure_connection(&store.connection, true)?;
        Ok(store)
    }

    pub fn upgrade_v12_to_v13(
        path: impl AsRef<Path>,
        receipt: &UpgradeReceiptInput,
    ) -> Result<Self, StoreError> {
        if receipt.from_schema_version != 12 || receipt.to_schema_version != 13 {
            return Err(StoreError::Invariant(
                "v12-to-v13 receipt has wrong schema endpoints".into(),
            ));
        }
        validate_digest("backup_digest", &receipt.backup_digest)?;
        let path = path.as_ref();
        let (_capacity_guard, maintenance_envelope) =
            capacity::admit_maintenance(path, capacity::DEFAULT_HORIZON_SECONDS, None, None, None)?;
        let backup = Path::new(&receipt.backup_location);
        if !backup.is_file() || sha256_file(backup)? != receipt.backup_digest {
            return Err(StoreError::Invariant(
                "v12-to-v13 migration requires its exact verified backup".into(),
            ));
        }
        if std::fs::canonicalize(path)? == std::fs::canonicalize(backup)? {
            return Err(StoreError::Invariant(
                "v12-to-v13 backup must differ from source database".into(),
            ));
        }
        validate_v12_upgrade_source(path)?;
        validate_v12_upgrade_source(backup)?;
        let source_read = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        let backup_read = Connection::open_with_flags(
            backup,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        if v12_logical_state_digest(&source_read)? != v12_logical_state_digest(&backup_read)? {
            return Err(StoreError::Invariant(
                "v12-to-v13 migration backup logical state differs from its source".into(),
            ));
        }
        let mut connection = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        capacity::configure(&connection, &maintenance_envelope)?;
        configure_connection(&connection, false)?;
        capacity::checkpoint_before_write(&connection, path, &maintenance_envelope)?;
        validate_v12_upgrade_source_connection(&connection)?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        if sha256_file(backup)? != receipt.backup_digest {
            return Err(StoreError::Invariant(
                "v12-to-v13 migration backup changed after preflight validation".into(),
            ));
        }
        let locked_backup = Connection::open_with_flags(
            backup,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        if v12_logical_state_digest(&transaction)? != v12_logical_state_digest(&locked_backup)? {
            return Err(StoreError::Invariant(
                "v12-to-v13 migration locked source differs from its verified backup".into(),
            ));
        }
        transaction.execute_batch("DROP TRIGGER immutable_schema_metadata_update; DROP TRIGGER immutable_schema_metadata_delete; ALTER TABLE schema_metadata RENAME TO schema_metadata_v12;")?;
        transaction.execute_batch(SCHEMA_METADATA_V13)?;
        transaction.execute("INSERT INTO schema_metadata (singleton, product, schema_version, schema_artifact_digest, initialized_at) SELECT singleton, product, 13, ?1, initialized_at FROM schema_metadata_v12", [SCHEMA_V13_ARTIFACT_DIGEST])?;
        transaction.execute("DROP TABLE schema_metadata_v12", [])?;
        transaction.execute_batch(SCHEMA_METADATA_V5_TRIGGERS)?;
        transaction.execute_batch(SCHEMA_V12_TO_V13_LOCAL_SUCCESSOR)?;
        transaction.pragma_update(None, "user_version", 13)?;
        insert_upgrade_receipt(&transaction, receipt)?;
        transaction.commit()?;
        let store = Self {
            connection,
            path: Some(path.to_path_buf()),
            schema_mode: StoreSchemaMode::LegacyUpgradeV13,
            validation: ValidationState::default(),
            capacity: None,
        };
        store.validate()?;
        configure_connection(&store.connection, true)?;
        Ok(store)
    }

    /// Create a consistent, verified backup of a database file that `open`
    /// refuses (incompatible schema, stale candidate) — so an operator can
    /// preserve it before recreation. A backup must be possible *before* a
    /// refusal, never gated behind passing validation. The source is opened
    /// read-only with no schema/identity checks; the copy is verified only for
    /// SQLite-level integrity (`quick_check`), not schema currency, and hashed.
    pub fn backup_incompatible(
        source: impl AsRef<Path>,
        destination: impl AsRef<Path>,
    ) -> Result<BackupArtifact, StoreError> {
        let source = source.as_ref();
        if !source.is_file() || std::fs::metadata(source)?.len() == 0 {
            return Err(StoreError::NotInitialized(source.to_path_buf()));
        }
        let destination = destination.as_ref();
        let (_source_guard, _destination_guard, destination_envelope) =
            capacity::admit_backup_destination(source, destination)?;
        if destination.exists() {
            return Err(StoreError::Invariant(format!(
                "backup destination already exists: {}",
                destination.display()
            )));
        }
        drop(
            std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(destination)?,
        );
        let result = (|| {
            let source_connection = Connection::open_with_flags(
                source,
                OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
            )?;
            let mut target =
                Connection::open_with_flags(destination, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
            capacity::configure_backup_target(&target, &destination_envelope)?;
            {
                let backup = rusqlite::backup::Backup::new(&source_connection, &mut target)?;
                backup.run_to_completion(64, std::time::Duration::from_millis(10), None)?;
            }
            // Prove the copy is a structurally intact SQLite database, WITHOUT
            // asserting schema currency — preserving an incompatible one is the
            // whole point.
            let quick_check: String =
                target.query_row("PRAGMA quick_check(1)", [], |row| row.get(0))?;
            if quick_check != "ok" {
                return Err(StoreError::Integrity(format!(
                    "backup integrity: {quick_check}"
                )));
            }
            drop(target);
            let size_bytes = std::fs::metadata(destination)?.len();
            let sha256 = sha256_file(destination)?;
            Ok(BackupArtifact {
                path: destination.to_path_buf(),
                sha256,
                size_bytes,
            })
        })();
        if result.is_err() {
            remove_database_artifact(destination);
        }
        result
    }

    /// Read canonical admitted reports under one consistent SQLite snapshot.
    pub fn evidence_snapshot(
        &mut self,
        instance_ids: &[String],
    ) -> Result<EvidenceSnapshot, StoreError> {
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Deferred)?;
        let snapshot = evidence_snapshot_from_connection(&transaction, instance_ids)?;
        transaction.commit()?;
        Ok(snapshot)
    }

    /// Return the newest durably acknowledged non-null checkpoint for one
    /// instance. Rejected submissions, uncommitted reports, and migrated v3
    /// reports lacking a real provider-intake acknowledgment can never advance
    /// the live cursor.
    pub fn latest_checkpoint(
        &self,
        instance_id: &str,
        checkpoint_contract_digest: &str,
    ) -> Result<Option<Vec<u8>>, StoreError> {
        validate_digest("checkpoint_contract_digest", checkpoint_contract_digest)?;
        self.connection
            .query_row(
                "SELECT report.next_checkpoint_json
                 FROM admitted_reports AS report
                 JOIN raw_submissions AS submission
                   ON submission.submission_id = report.submission_id
                 JOIN watcher_runs AS run ON run.run_id = submission.run_id
                 JOIN local_watcher_provider_intakes AS local
                   ON local.run_id = run.run_id
                 JOIN provider_intake_acknowledgments AS acknowledgment
                   ON acknowledgment.intake_id = local.intake_id
                  AND acknowledgment.run_id = run.run_id
                 WHERE report.instance_id = ?1
                   AND report.next_checkpoint_json IS NOT NULL
                   AND run.checkpoint_contract_digest = ?2
                 ORDER BY report.report_sequence DESC LIMIT 1",
                params![instance_id, checkpoint_contract_digest],
                |row| row.get(0),
            )
            .optional()
            .map_err(StoreError::from)
    }

    /// Commit an evaluation, its consistent watermark, optional refusal, and finding event.
    #[allow(clippy::too_many_lines)]
    pub fn commit_evaluation(
        &mut self,
        evaluation: &EvaluationInput,
        finding: Option<&FindingEventInput>,
    ) -> Result<EvaluationReceipt, StoreError> {
        if evaluation.trigger_run_id.is_some() {
            return Err(StoreError::Invariant(
                "run-triggered evaluation requires atomic admitted completion".into(),
            ));
        }
        let transaction = self.immediate_transaction()?;
        let receipt = insert_evaluation(&transaction, evaluation, finding)?;
        transaction.commit()?;
        Ok(receipt)
    }

    /// Commit evaluations without a triggering run, as one transaction:
    /// `build` runs inside an IMMEDIATE transaction with this handle (whose
    /// reads then see exactly the committed history the evaluations build
    /// on, with no other writer able to commit until it ends) and the append
    /// bounds captured in it, plus a view of the transaction for the
    /// evidence and finding reads, and returns the evaluations to insert.
    /// Any failure rolls every one back.
    pub fn commit_evaluations_validated<T, E, F>(&mut self, build: F) -> Result<T, E>
    where
        E: From<StoreError>,
        F: FnOnce(
            &Self,
            &AdmittedCollectionView<'_, '_>,
            &HistoryFrontier,
        ) -> Result<(Vec<EvaluationCommitInput>, T), E>,
    {
        let _timing = operation_timing::PhaseTiming::start("store.evaluation_commit");
        self.observe_retention_boundary().map_err(E::from)?;
        let validated = self.validation.store_validated.clone();
        let scope = validated.as_ref().map_or(Scope::FULL, Scope::after);
        let transaction = self.shared_immediate_transaction().map_err(E::from)?;
        let bounds = HistoryFrontier::capture_bounds(&transaction).map_err(E::from)?;
        let build_timing = operation_timing::PhaseTiming::start("store.evaluation_build");
        let (evaluations, value) = {
            let view = AdmittedCollectionView {
                transaction: &transaction,
            };
            build(self, &view, &bounds)?
        };
        drop(build_timing);
        let validation_timing = operation_timing::PhaseTiming::start("store.evaluation_insert_validate");
        for input in &evaluations {
            if input.evaluation.trigger_run_id.is_some() {
                return Err(E::from(StoreError::Invariant(
                    "run-triggered evaluation requires atomic admitted completion".into(),
                )));
            }
            insert_evaluation(&transaction, &input.evaluation, input.finding.as_ref())
                .map_err(E::from)?;
        }
        // The same store-level laws an admitted collection checks, so the
        // handle's validated frontier can advance past this commit.
        let committed = (|| {
            validate_provider_intake_invariants(&transaction, scope)?;
            validate_refusal_invariants(&transaction, scope)?;
            validate_run_results(&transaction, scope)?;
            validate_evaluation_refusal_invariants(&transaction, scope)?;
            validate_diagnostic_artifact_invariants(&transaction, scope)?;
            validated
                .is_some()
                .then(|| HistoryFrontier::capture_bounds(&transaction))
                .transpose()
        })()
        .map_err(E::from)?;
        drop(validation_timing);
        let commit_timing = operation_timing::PhaseTiming::start("store.evaluation_sql_commit");
        transaction
            .commit()
            .map_err(StoreError::from)
            .map_err(E::from)?;
        drop(commit_timing);
        if committed.is_some() {
            self.validation.store_validated = committed;
        }
        Ok(value)
    }

    /// Run `read` over one read snapshot of this handle (a deferred read
    /// transaction, which takes no write lock), with the append bounds of
    /// that snapshot. Readers and writers of other connections proceed
    /// meanwhile.
    pub fn with_read_snapshot<T, E, F>(&self, read: F) -> Result<T, E>
    where
        E: From<StoreError>,
        F: FnOnce(&Self, &HistoryFrontier) -> Result<T, E>,
    {
        let snapshot = Transaction::new_unchecked(&self.connection, TransactionBehavior::Deferred)
            .map_err(StoreError::from)
            .map_err(E::from)?;
        let bounds = HistoryFrontier::capture_bounds(&snapshot).map_err(E::from)?;
        let value = read(self, &bounds)?;
        drop(snapshot);
        Ok(value)
    }

    /// Read the complete stable finding projection in opaque finding-id order.
    pub fn finding_snapshots(&self) -> Result<Vec<FindingSnapshotRow>, StoreError> {
        finding_snapshots_from_connection(&self.connection)
    }

    /// Read one bounded page of finding snapshots after an opaque finding-id cursor.
    pub fn finding_snapshots_bounded(
        &self,
        limit: u32,
        after_finding_id: Option<&str>,
    ) -> Result<Vec<FindingSnapshotRow>, StoreError> {
        validate_public_limit(limit)?;
        let mut statement = self.connection.prepare(
            "SELECT finding_id, instance_id, detector_id, detector_version,
                    detector_digest, evaluation_revision, profile_id, profile_version,
                    profile_digest, profile_semantic_id, subject_json, condition_name,
                    condition_state, visibility_state,
                    operator_work_state, severity, summary, limitations_json,
                    safe_next_checks_json, freshness_json, basis_json, refusal_json,
                    origin_mode, historical_refs_json, observed_at, received_at,
                    evaluated_at, evaluation_id, evaluation_refusal_json, evidence_json
             FROM public_finding_snapshot_v3
             WHERE ?1 IS NULL OR finding_id > ?1
             ORDER BY finding_id LIMIT ?2",
        )?;
        let rows = statement.query_map(params![after_finding_id, limit], |row| {
            Ok(FindingSnapshotRow {
                finding_id: row.get(0)?,
                instance_id: row.get(1)?,
                detector_id: row.get(2)?,
                detector_version: row.get(3)?,
                detector_digest: row.get(4)?,
                evaluation_revision: row.get(5)?,
                profile_id: row.get(6)?,
                profile_version: row.get(7)?,
                profile_digest: row.get(8)?,
                profile_semantic_id: row.get(9)?,
                subject_json: row.get(10)?,
                condition_name: row.get(11)?,
                condition_state: row.get(12)?,
                visibility_state: row.get(13)?,
                operator_work_state: row.get(14)?,
                severity: row.get(15)?,
                summary: row.get(16)?,
                limitations_json: row.get(17)?,
                safe_next_checks_json: row.get(18)?,
                freshness_json: row.get(19)?,
                basis_json: row.get(20)?,
                refusal_json: row.get(21)?,
                origin_mode: row.get(22)?,
                historical_refs_json: row.get(23)?,
                observed_at: row.get(24)?,
                received_at: row.get(25)?,
                evaluated_at: row.get(26)?,
                evaluation_id: row.get(27)?,
                evaluation_refusal_json: row.get(28)?,
                evidence_json: row.get(29)?,
            })
        })?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    /// Append a status event and atomically advance only its rebuildable pointer.
    pub fn record_status(&mut self, status: &StatusEventInput) -> Result<(), StoreError> {
        let transaction = self.immediate_transaction()?;
        insert_status_event(&transaction, status, None)?;
        transaction.commit()?;
        Ok(())
    }

    /// Read the stable status projection in component order.
    pub fn status_snapshots(&self) -> Result<Vec<StatusSnapshotRow>, StoreError> {
        let mut statement = self.connection.prepare(
            "SELECT component_kind, component_id, state, code, detail_json, observed_at
             FROM public_status_snapshot_v1 ORDER BY component_kind, component_id",
        )?;
        let rows = statement.query_map([], |row| {
            Ok(StatusSnapshotRow {
                component_kind: row.get(0)?,
                component_id: row.get(1)?,
                state: row.get(2)?,
                code: row.get(3)?,
                detail_json: row.get(4)?,
                observed_at: row.get(5)?,
            })
        })?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    /// Return the highest committed immutable status-event sequence.
    pub fn latest_status_sequence(&self) -> Result<i64, StoreError> {
        validate_status_sequence_lower_bound(&self.connection, Scope::FULL)?;
        self.connection
            .query_row(
                "SELECT COALESCE(MAX(status_sequence), 0) FROM status_events",
                [],
                |row| row.get(0),
            )
            .map_err(StoreError::from)
    }

    /// Read one bounded status page after a `(component_kind, component_id)` cursor.
    pub fn status_snapshots_bounded(
        &self,
        limit: u32,
        after_component: Option<(&str, &str)>,
    ) -> Result<Vec<StatusSnapshotRow>, StoreError> {
        validate_public_limit(limit)?;
        let (after_kind, after_id) =
            after_component.map_or((None, None), |(kind, id)| (Some(kind), Some(id)));
        let mut statement = self.connection.prepare(
            "SELECT component_kind, component_id, state, code, detail_json, observed_at
             FROM public_status_snapshot_v1
             WHERE ?1 IS NULL
                OR component_kind > ?1
                OR (component_kind = ?1 AND component_id > ?2)
             ORDER BY component_kind, component_id LIMIT ?3",
        )?;
        let rows = statement.query_map(params![after_kind, after_id, limit], |row| {
            Ok(StatusSnapshotRow {
                component_kind: row.get(0)?,
                component_id: row.get(1)?,
                state: row.get(2)?,
                code: row.get(3)?,
                detail_json: row.get(4)?,
                observed_at: row.get(5)?,
            })
        })?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    /// Read one bounded page of immutable status history after a sequence.
    ///
    /// This is the semantic-reopen path for archives. It reads source events,
    /// not the rebuildable current projection, so an older unversioned result
    /// cannot be hidden by a newer row for the same component.
    pub fn status_history_bounded(
        &self,
        limit: u32,
        after_sequence: Option<i64>,
    ) -> Result<Vec<StatusEventRow>, StoreError> {
        validate_public_limit(limit)?;
        validate_status_sequence_lower_bound(&self.connection, Scope::FULL)?;
        if after_sequence.is_some_and(|sequence| sequence < 0) {
            return Err(StoreError::Invariant(
                "status history cursor cannot be negative".into(),
            ));
        }
        let mut statement = self.connection.prepare(
            "SELECT status_sequence, status_event_id, component_kind,
                    component_id, run_id, state, code,
                    CAST(detail_json AS TEXT), observed_at
             FROM status_events
             WHERE status_sequence > COALESCE(?1, 0)
             ORDER BY status_sequence
             LIMIT ?2",
        )?;
        let rows = statement.query_map(params![after_sequence, limit], |row| {
            Ok(StatusEventRow {
                status_sequence: row.get(0)?,
                status_event_id: row.get(1)?,
                component_kind: row.get(2)?,
                component_id: row.get(3)?,
                run_id: row.get(4)?,
                state: row.get(5)?,
                code: row.get(6)?,
                detail_json: row.get(7)?,
                observed_at: row.get(8)?,
            })
        })?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    /// Prove every completed admitted or non-success watcher run has exactly
    /// one atomically linked canonical instance result.
    pub fn validate_run_results(&self) -> Result<(), StoreError> {
        validate_run_results(&self.connection, Scope::FULL)
    }

    /// Return the highest committed store-wide evaluation sequence.
    pub fn latest_evaluation_sequence(&self) -> Result<i64, StoreError> {
        validate_evaluation_revision_shape(&self.connection, self.since_open())?;
        self.connection
            .query_row(
                "SELECT COALESCE(MAX(evaluation_sequence), 0) FROM evaluation_runs",
                [],
                |row| row.get(0),
            )
            .map_err(StoreError::from)
    }

    /// Reopen one exact evaluation origin without scanning bounded history.
    pub fn evaluation_origin(
        &self,
        evaluation_id: &str,
    ) -> Result<Option<EvaluationOriginRow>, StoreError> {
        self.connection
            .query_row(
                "SELECT evaluation_id, evaluation_sequence, trigger_run_id
                 FROM evaluation_runs WHERE evaluation_id = ?1",
                [evaluation_id],
                |row| {
                    Ok(EvaluationOriginRow {
                        evaluation_id: row.get(0)?,
                        evaluation_sequence: row.get(1)?,
                        trigger_run_id: row.get(2)?,
                    })
                },
            )
            .optional()
            .map_err(StoreError::from)
    }

    /// Read one bounded immutable page of evaluations with exact refusal and
    /// finding-event associations. Both bounds use the stable store-wide
    /// append sequence, so later inserts cannot fall behind a returned cursor.
    pub fn evaluation_refusal_history_bounded(
        &self,
        limit: u32,
        after_evaluation_sequence: Option<i64>,
        through_evaluation_sequence: i64,
    ) -> Result<Vec<EvaluationRefusalHistoryRow>, StoreError> {
        self.evaluation_refusal_history_page(
            limit,
            after_evaluation_sequence,
            through_evaluation_sequence,
            None,
            AssociationCounts::Grouped,
        )
    }

    /// [`Self::evaluation_refusal_history_bounded`] for a page that resumes at
    /// or beyond `reference`: append bounds captured inside one transaction
    /// (as [`Self::commit_admitted_collection_validated`] passes them), so
    /// every refusal and finding event naming an evaluation newer than
    /// `reference.evaluation_sequence` lies beyond its rowid bounds. Without
    /// one that applies, the handle's own reference frontier is used.
    pub fn evaluation_refusal_history_beyond(
        &self,
        limit: u32,
        after_evaluation_sequence: Option<i64>,
        through_evaluation_sequence: i64,
        reference: Option<&HistoryFrontier>,
    ) -> Result<Vec<EvaluationRefusalHistoryRow>, StoreError> {
        self.evaluation_refusal_history_page(
            limit,
            after_evaluation_sequence,
            through_evaluation_sequence,
            reference,
            AssociationCounts::Grouped,
        )
    }

    #[allow(clippy::too_many_lines)]
    fn evaluation_refusal_history_page(
        &self,
        limit: u32,
        after_evaluation_sequence: Option<i64>,
        through_evaluation_sequence: i64,
        reference: Option<&HistoryFrontier>,
        counts: AssociationCounts,
    ) -> Result<Vec<EvaluationRefusalHistoryRow>, StoreError> {
        validate_public_limit(limit)?;
        if after_evaluation_sequence.is_some_and(|sequence| sequence < 0) {
            return Err(StoreError::Invariant(
                "evaluation history cursor cannot be negative".into(),
            ));
        }
        if through_evaluation_sequence < 0
            || after_evaluation_sequence
                .is_some_and(|sequence| sequence > through_evaluation_sequence)
        {
            return Err(StoreError::Invariant(
                "evaluation history snapshot bound is invalid".into(),
            ));
        }
        validate_evaluation_revision_shape(&self.connection, self.since_open())?;
        // `refusals.evaluation_id` and `finding_events.evaluation_id` are
        // unindexed. Evaluations newer than a captured frontier can only be
        // named by refusals and finding events newer than it, so a page of
        // such evaluations reads only those ranges.
        let after = after_evaluation_sequence.unwrap_or(0);
        let applicable = reference
            .into_iter()
            .chain(self.reference_frontiers())
            .filter(|frontier| after >= frontier.evaluation_sequence)
            .max_by_key(|frontier| frontier.evaluation_sequence);
        let (refusal_range, finding_range) = match applicable {
            Some(frontier) => (
                format!(
                    " AND {{alias}}.rowid > {}",
                    frontier.max_rowid("refusals").unwrap_or(i64::MIN)
                ),
                format!(
                    " AND {{alias}}.rowid > {}",
                    frontier.max_rowid("finding_events").unwrap_or(i64::MIN)
                ),
            ),
            _ => (String::new(), String::new()),
        };
        let refusal = |alias: &str| refusal_range.replace("{alias}", alias);
        let finding = |alias: &str| finding_range.replace("{alias}", alias);
        let (with, count_columns, joins) =
            counts.sql(&refusal("range_refusal"), &finding("range_finding"));
        let full = retention::full_source_condition(&self.connection, "evaluation")?;
        let mut statement = self.connection.prepare(&format!(
            "{with}SELECT evaluation.evaluation_id, evaluation.trigger_run_id,
                    evaluation.detector_id, evaluation.detector_version,
                    evaluation.detector_digest, evaluation.evaluator_artifact_digest,
                    evaluation.evaluation_revision, evaluation.started_at,
                    evaluation.evaluated_at, evaluation.outcome,
                    evaluation.detail_json, evaluation.profile_id,
                    evaluation.profile_version, evaluation.profile_digest,
                    evaluation.profile_semantic_id, refusal.refusal_id,
                    refusal.source_kind, refusal.responsible_instance_id,
                    refusal.boundary, refusal.code, refusal.profile_id,
                    refusal.profile_version, refusal.profile_digest,
                    refusal.profile_semantic_id, refusal.detail_json,
                    finding.event_id, finding.finding_id, finding.event_revision,
                    finding.event_kind, finding.instance_id, finding.detector_id,
                    finding.detector_version, finding.detector_digest,
                    finding.evaluator_artifact_digest, finding.evaluation_revision,
                    finding.profile_id, finding.profile_version,
                    finding.profile_digest, finding.subject_json,
                    finding.condition_name, finding.condition_state,
                    finding.visibility_state, finding.operator_work_state,
                    finding.severity, finding.summary, finding.limitations_json,
                    finding.safe_next_checks_json, finding.freshness_json,
                    finding.basis_json, finding.origin_mode,
                    finding.historical_refs_json, finding.observed_at,
                    finding.received_at, finding.evaluated_at, finding.created_at,
                    finding.refusal_json, prior.event_id, prior.event_kind,
                    prior.condition_state, prior.subject_json,
                    prior.operator_work_state, prior.severity, prior.summary,
                    evaluation.evaluation_sequence, {count_columns}
             FROM evaluation_runs AS evaluation{joins}
             WHERE evaluation.evaluation_sequence > COALESCE(?1, 0)
               AND evaluation.evaluation_sequence <= ?2 AND {full}
             ORDER BY evaluation.evaluation_sequence
             LIMIT ?3"
        ))?;
        let rows = statement.query_map(
            params![
                after_evaluation_sequence,
                through_evaluation_sequence,
                limit
            ],
            |row| {
                Ok(EvaluationRefusalHistoryRow {
                    evaluation_id: row.get(0)?,
                    evaluation_sequence: row.get(63)?,
                    trigger_run_id: row.get(1)?,
                    detector_id: row.get(2)?,
                    detector_version: row.get(3)?,
                    detector_digest: row.get(4)?,
                    evaluator_artifact_digest: row.get(5)?,
                    evaluation_revision: row.get(6)?,
                    started_at: row.get(7)?,
                    evaluated_at: row.get(8)?,
                    outcome: row.get(9)?,
                    detail_json: row.get(10)?,
                    evaluation_profile_id: row.get(11)?,
                    evaluation_profile_version: row.get(12)?,
                    evaluation_profile_digest: row.get(13)?,
                    evaluation_profile_semantic_id: row.get(14)?,
                    refusal_id: row.get(15)?,
                    source_kind: row.get(16)?,
                    responsible_instance_id: row.get(17)?,
                    boundary: row.get(18)?,
                    code: row.get(19)?,
                    profile_id: row.get(20)?,
                    profile_version: row.get(21)?,
                    profile_digest: row.get(22)?,
                    profile_semantic_id: row.get(23)?,
                    refusal_detail_json: row.get(24)?,
                    finding_event_id: row.get(25)?,
                    finding_id: row.get(26)?,
                    finding_event_revision: row.get(27)?,
                    finding_event_kind: row.get(28)?,
                    finding_instance_id: row.get(29)?,
                    finding_detector_id: row.get(30)?,
                    finding_detector_version: row.get(31)?,
                    finding_detector_digest: row.get(32)?,
                    finding_evaluator_artifact_digest: row.get(33)?,
                    finding_evaluation_revision: row.get(34)?,
                    finding_profile_id: row.get(35)?,
                    finding_profile_version: row.get(36)?,
                    finding_profile_digest: row.get(37)?,
                    finding_subject_json: row.get(38)?,
                    finding_condition_name: row.get(39)?,
                    finding_condition_state: row.get(40)?,
                    finding_visibility_state: row.get(41)?,
                    finding_operator_work_state: row.get(42)?,
                    finding_severity: row.get(43)?,
                    finding_summary: row.get(44)?,
                    finding_limitations_json: row.get(45)?,
                    finding_safe_next_checks_json: row.get(46)?,
                    finding_freshness_json: row.get(47)?,
                    finding_basis_json: row.get(48)?,
                    finding_origin_mode: row.get(49)?,
                    finding_historical_refs_json: row.get(50)?,
                    finding_observed_at: row.get(51)?,
                    finding_received_at: row.get(52)?,
                    finding_evaluated_at: row.get(53)?,
                    finding_created_at: row.get(54)?,
                    finding_refusal_json: row.get(55)?,
                    prior_finding_event_id: row.get(56)?,
                    prior_finding_event_kind: row.get(57)?,
                    prior_finding_condition_state: row.get(58)?,
                    prior_finding_subject_json: row.get(59)?,
                    prior_finding_operator_work_state: row.get(60)?,
                    prior_finding_severity: row.get(61)?,
                    prior_finding_summary: row.get(62)?,
                    refusal_count: row.get(64)?,
                    finding_event_count: row.get(65)?,
                    watermarks: Vec::new(),
                    finding_evidence: Vec::new(),
                    prior_finding_evidence: Vec::new(),
                })
            },
        )?;
        let mut rows = rows.collect::<Result<Vec<_>, _>>()?;
        drop(statement);
        for row in &mut rows {
            let mut watermarks = self.connection.prepare(
                "SELECT watermark.instance_id, watermark.max_report_sequence,
                        watermark.watermark_received_at, report.received_at,
                        report.observed_at, report.report_status, report.canonical_json,
                        report.semantic_digest
                 FROM evaluation_watermarks AS watermark
                 LEFT JOIN admitted_reports AS report
                   ON report.instance_id = watermark.instance_id
                  AND report.report_sequence = watermark.max_report_sequence
                 WHERE watermark.evaluation_id = ?1
                 ORDER BY watermark.instance_id",
            )?;
            row.watermarks = watermarks
                .query_map([&row.evaluation_id], |watermark| {
                    Ok(EvaluationWatermarkHistoryRow {
                        instance_id: watermark.get(0)?,
                        max_report_sequence: watermark.get(1)?,
                        watermark_received_at: watermark.get(2)?,
                        report_received_at: watermark.get(3)?,
                        report_observed_at: watermark.get(4)?,
                        report_status: watermark.get(5)?,
                        report_canonical_json: watermark.get(6)?,
                        report_semantic_digest: watermark.get(7)?,
                    })
                })?
                .collect::<Result<Vec<_>, _>>()?;

            if let Some(event_id) = row.finding_event_id.as_deref() {
                row.finding_evidence = finding_evidence_history(&self.connection, event_id)?;
            }
            if let Some(event_id) = row.prior_finding_event_id.as_deref() {
                row.prior_finding_evidence = finding_evidence_history(&self.connection, event_id)?;
            }
        }
        Ok(rows)
    }

    /// Reopen the latest immutable finding event in one exact canonical
    /// lineage at or before an evaluation-sequence cursor.
    ///
    /// This is the continuation-state primitive for bounded evaluation
    /// history. It never consults `finding_current`, whose selected row may be
    /// newer than the caller's frozen history bound.
    pub fn prior_finding_for_evaluation_lineage(
        &self,
        through_evaluation_sequence: i64,
        lineage: &EvaluationFindingLineage,
    ) -> Result<Option<PriorEvaluationFindingRow>, StoreError> {
        if through_evaluation_sequence < 0 {
            return Err(StoreError::Invariant(
                "prior finding cursor cannot be negative".into(),
            ));
        }
        let subject = CanonicalDocument::from_canonical_bytes(lineage.subject_json.clone())?;
        let basis = CanonicalDocument::from_canonical_bytes(lineage.basis_json.clone())?;
        self.connection
            .query_row(
                "SELECT event.event_id, event.finding_id, event.event_revision,
                        event.condition_state
                 FROM finding_events AS event
                 JOIN evaluation_runs AS evaluation
                   ON evaluation.evaluation_id = event.evaluation_id
                 WHERE evaluation.evaluation_sequence <= ?1
                   AND event.instance_id = ?2
                   AND event.detector_id = ?3
                   AND event.detector_version = ?4
                   AND event.detector_digest = ?5
                   AND event.profile_id = ?6
                   AND event.profile_version = ?7
                   AND event.profile_digest = ?8
                   AND evaluation.profile_semantic_id = ?9
                   AND event.subject_json = ?10
                   AND event.condition_name = ?11
                   AND event.basis_json = ?12
                 ORDER BY evaluation.evaluation_sequence DESC
                 LIMIT 1",
                params![
                    through_evaluation_sequence,
                    lineage.instance_id,
                    lineage.detector_id,
                    lineage.detector_version,
                    lineage.detector_digest,
                    lineage.profile_id,
                    lineage.profile_version,
                    lineage.profile_digest,
                    lineage.profile_semantic_id,
                    subject.as_bytes(),
                    lineage.condition_name,
                    basis.as_bytes(),
                ],
                |row| {
                    Ok(PriorEvaluationFindingRow {
                        event_id: row.get(0)?,
                        finding_id: row.get(1)?,
                        event_revision: row.get(2)?,
                        condition_state: row.get(3)?,
                    })
                },
            )
            .optional()
            .map_err(StoreError::from)
    }

    /// Exhaustively validate storage-level evaluation/refusal/finding
    /// invariants. Archive and whole-history reopeners call this once before
    /// streaming rows; bounded public pages validate only their selected rows.
    pub fn validate_evaluation_history_invariants(&self) -> Result<(), StoreError> {
        validate_evaluation_refusal_invariants(&self.connection, Scope::FULL)
    }

    /// Enqueue a notification with an application-level idempotency key.
    pub fn enqueue_notification(
        &mut self,
        notification: &NotificationInput,
    ) -> Result<(), StoreError> {
        let transaction = self.immediate_transaction()?;
        transaction.execute(
            "INSERT INTO notification_outbox (
                notification_id, idempotency_key, finding_event_id, destination_kind,
                payload_json, available_at, max_attempts, created_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                notification.notification_id,
                notification.idempotency_key,
                notification.finding_event_id,
                notification.destination_kind,
                notification.payload.as_bytes(),
                notification.available_at,
                notification.max_attempts,
                notification.created_at,
            ],
        )?;
        transaction.commit()?;
        Ok(())
    }

    /// Append a bounded notification delivery attempt.
    pub fn append_notification_attempt(
        &mut self,
        attempt: &NotificationAttemptInput,
    ) -> Result<(), StoreError> {
        let transaction = self.immediate_transaction()?;
        transaction.execute(
            "INSERT INTO notification_attempts (
                notification_id, attempt_number, attempted_at, outcome,
                delivery_identity, detail_json
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                attempt.notification_id,
                attempt.attempt_number,
                attempt.attempted_at,
                attempt.outcome,
                attempt.delivery_identity,
                attempt.detail.as_bytes(),
            ],
        )?;
        transaction.commit()?;
        Ok(())
    }

    /// Atomically retain an outbox row and its immutable delivery intent.
    pub fn retain_notification_delivery(
        &mut self,
        notification: &NotificationInput,
        intent: &NotificationDeliveryIntentInput,
    ) -> Result<NotificationDeliveryRetention, StoreError> {
        validate_digest("attention_policy_digest", &intent.attention_policy_digest)?;
        validate_digest("content_digest", &intent.content_digest)?;
        if let Some(receipt) = &intent.attention_receipt_digest {
            validate_digest("attention_receipt_digest", receipt)?;
        }
        if !matches!(
            intent.attention_kind.as_str(),
            "operator_assertion" | "nightshift_receipt"
        ) || (intent.attention_kind == "nightshift_receipt"
            && intent.attention_receipt_digest.is_none())
        {
            return Err(StoreError::Invariant(
                "notification delivery intent has no supported attention binding".into(),
            ));
        }
        let transaction = self.immediate_transaction()?;
        let existing: Option<(String, String, Vec<u8>)> = transaction.query_row("SELECT notification_id, content_digest, intent_json FROM notification_delivery_intents WHERE stable_event_id = ?1 AND destination_identity = ?2", params![intent.stable_event_id, intent.destination_identity], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?))).optional()?;
        if let Some((notification_id, digest, bytes)) = existing {
            if digest != intent.content_digest || bytes != intent.intent.as_bytes() {
                return Err(StoreError::Invariant(
                    "notification identity is already retained with different canonical intent"
                        .into(),
                ));
            }
            let status = notification_delivery_status_row(&transaction, &notification_id)?;
            transaction.commit()?;
            return Ok(NotificationDeliveryRetention::Existing(status));
        }
        transaction.execute("INSERT INTO notification_outbox (notification_id, idempotency_key, finding_event_id, destination_kind, payload_json, available_at, max_attempts, created_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)", params![notification.notification_id, notification.idempotency_key, notification.finding_event_id, notification.destination_kind, notification.payload.as_bytes(), notification.available_at, notification.max_attempts, notification.created_at])?;
        transaction.execute("INSERT INTO notification_delivery_intents (notification_id, intent_schema, stable_event_id, attention_kind, attention_receipt_digest, attention_policy_id, attention_policy_digest, transition_id, route_reference, destination_identity, content_digest, intent_json, created_at) VALUES (?1, 'nq.notification_delivery_intent.v1', ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)", params![intent.notification_id, intent.stable_event_id, intent.attention_kind, intent.attention_receipt_digest, intent.attention_policy_id, intent.attention_policy_digest, intent.transition_id, intent.route_reference, intent.destination_identity, intent.content_digest, intent.intent.as_bytes(), intent.created_at])?;
        transaction.commit()?;
        Ok(NotificationDeliveryRetention::Inserted)
    }

    /// Record one claim or terminal delivery observation. A claim without a terminal observation reads as unknown.
    pub fn append_notification_delivery_event(
        &mut self,
        event: &NotificationDeliveryEventInput,
    ) -> Result<(), StoreError> {
        let transaction = self.immediate_transaction()?;
        transaction.execute("INSERT INTO notification_delivery_events (notification_id, event_number, occurred_at, outcome, detail_json) VALUES (?1, ?2, ?3, ?4, ?5)", params![event.notification_id, event.event_number, event.occurred_at, event.outcome, event.detail.as_bytes()])?;
        transaction.commit()?;
        Ok(())
    }

    pub fn notification_delivery_by_identity(
        &self,
        stable_event_id: &str,
        destination_identity: &str,
    ) -> Result<Option<NotificationDeliveryStatus>, StoreError> {
        self.connection.query_row("SELECT notification_id, stable_event_id, route_reference, destination_identity, content_digest, event_count, delivery_state FROM public_notification_delivery_status_v1 WHERE stable_event_id = ?1 AND destination_identity = ?2", params![stable_event_id, destination_identity], notification_delivery_status_from_row).optional().map_err(StoreError::from)
    }

    /// Read exact retained intent for duplicate reconciliation, without
    /// reopening the delivery route or requiring its producer to be available.
    pub fn notification_delivery_intent_by_identity(
        &self,
        stable_event_id: &str,
        destination_identity: &str,
    ) -> Result<Option<CanonicalDocument>, StoreError> {
        let bytes: Option<Vec<u8>> = self.connection.query_row(
            "SELECT intent_json FROM notification_delivery_intents WHERE stable_event_id=?1 AND destination_identity=?2",
            params![stable_event_id, destination_identity], |row| row.get(0),
        ).optional()?;
        bytes
            .map(CanonicalDocument::from_canonical_bytes)
            .transpose()
    }

    pub fn notification_delivery_status(
        &self,
        notification_id: Option<&str>,
    ) -> Result<Vec<NotificationDeliveryStatus>, StoreError> {
        let sql = if notification_id.is_some() {
            "SELECT notification_id, stable_event_id, route_reference, destination_identity, content_digest, event_count, delivery_state FROM public_notification_delivery_status_v1 WHERE notification_id = ?1 ORDER BY notification_id"
        } else {
            "SELECT notification_id, stable_event_id, route_reference, destination_identity, content_digest, event_count, delivery_state FROM public_notification_delivery_status_v1 ORDER BY notification_id"
        };
        let mut statement = self.connection.prepare(sql)?;
        let rows = if let Some(id) = notification_id {
            statement.query_map([id], notification_delivery_status_from_row)?
        } else {
            statement.query_map([], notification_delivery_status_from_row)?
        };
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    /// Read one retained delivery intent by its notification identity.
    pub fn notification_delivery_intent_by_id(
        &self,
        notification_id: &str,
    ) -> Result<Option<CanonicalDocument>, StoreError> {
        let bytes: Option<Vec<u8>> = self
            .connection
            .query_row(
                "SELECT intent_json FROM notification_delivery_intents WHERE notification_id=?1",
                [notification_id],
                |row| row.get(0),
            )
            .optional()?;
        bytes
            .map(CanonicalDocument::from_canonical_bytes)
            .transpose()
    }

    /// Summarize retained delivery custody per route at read time. It reads
    /// the existing status view and every terminal event (no index; the cost
    /// grows with retained deliveries) and records nothing. A claim without an
    /// outcome made before `stale_before` is reported as an `unknown` failure
    /// with reason `claim_stale`; a later one is in flight.
    #[allow(
        clippy::too_many_lines,
        reason = "Counts, newest-per-condition and stale-claim folding share one read"
    )]
    pub fn notification_delivery_summary(
        &self,
        stale_before: chrono::DateTime<chrono::Utc>,
    ) -> Result<NotificationDeliverySummary, StoreError> {
        let mut summary = NotificationDeliverySummary::default();
        // Older supported stores, read before migration, have no delivery custody.
        let has_custody: bool = self.connection.query_row(
            "SELECT EXISTS (SELECT 1 FROM sqlite_master WHERE type = 'view' AND name = 'public_notification_delivery_status_v1')",
            [],
            |row| row.get(0),
        )?;
        if !has_custody {
            return Ok(summary);
        }
        let mut statement = self.connection.prepare(
            "SELECT route_reference, event_count, delivery_state, COUNT(*) FROM public_notification_delivery_status_v1 GROUP BY route_reference, event_count, delivery_state",
        )?;
        let rows = statement.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, u32>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, u64>(3)?,
            ))
        })?;
        for row in rows {
            let (route, event_count, state, count) = row?;
            let route = summary.routes.entry(route).or_default();
            let slot = match (state.as_str(), event_count) {
                ("pending", 0) => &mut route.pending,
                ("pending", _) => &mut route.claimed_without_outcome,
                ("refused", _) => &mut route.refused,
                ("failed", _) => &mut route.failed,
                ("unknown", _) => &mut route.unknown,
                ("accepted", _) => &mut route.accepted,
                (other, _) => {
                    return Err(StoreError::Invariant(format!(
                        "unsupported notification delivery state {other}"
                    )));
                }
            };
            *slot += count;
        }
        let mut statement = self.connection.prepare(
            "SELECT i.route_reference, i.notification_id, e.outcome, e.occurred_at, e.detail_json, \
                CASE WHEN json_extract(CAST(i.intent_json AS TEXT), '$.schema') = 'nq.notification_delivery_intent.v2' \
                  THEN json_extract(CAST(i.intent_json AS TEXT), '$.condition.site') || ':' || json_extract(CAST(i.intent_json AS TEXT), '$.condition.component') || ':' || json_extract(CAST(i.intent_json AS TEXT), '$.condition.rule') || COALESCE(':' || json_extract(CAST(i.intent_json AS TEXT), '$.condition.target_class'), '') END \
             FROM notification_delivery_events AS e JOIN notification_delivery_intents AS i ON i.notification_id = e.notification_id \
             WHERE e.outcome IN ('failed', 'unknown', 'accepted') \
                OR (e.outcome = 'refused' AND COALESCE(json_extract(CAST(e.detail_json AS TEXT), '$.reason'), '') NOT IN ('network_dispatch_not_explicitly_enabled', 'saved_check_attention_event_not_current', 'saved_check_attention_event_time_invalid')) \
                OR (e.outcome = 'claimed' AND NOT EXISTS (SELECT 1 FROM notification_delivery_events AS t WHERE t.notification_id = e.notification_id AND t.event_number > e.event_number)) \
             ORDER BY e.occurred_at, e.rowid",
        )?;
        let rows = statement.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                NotificationDeliveryFailure {
                    notification_id: row.get(1)?,
                    outcome: row.get(2)?,
                    occurred_at: row.get(3)?,
                    detail_json: row.get(4)?,
                    condition: row.get(5)?,
                },
            ))
        })?;
        let mut newest: BTreeMap<(String, Option<String>), NotificationDeliveryFailure> =
            BTreeMap::new();
        for row in rows {
            let (route, mut event) = row?;
            if event.outcome == "claimed" {
                let stale = chrono::DateTime::parse_from_rfc3339(&event.occurred_at)
                    .map_or(true, |claimed| claimed < stale_before);
                if !stale {
                    continue;
                }
                let counts = summary.routes.entry(route.clone()).or_default();
                counts.claimed_without_outcome = counts.claimed_without_outcome.saturating_sub(1);
                counts.unknown += 1;
                event.outcome = "unknown".into();
                event.detail_json = br#"{"reason":"claim_stale"}"#.to_vec();
            }
            if event.outcome == "accepted" {
                summary
                    .routes
                    .entry(route.clone())
                    .or_default()
                    .newest_accepted_at = Some(event.occurred_at.clone());
            }
            newest.insert((route, event.condition.clone()), event);
        }
        for ((route, _), event) in newest {
            if event.outcome != "accepted" {
                summary
                    .routes
                    .entry(route)
                    .or_default()
                    .unresolved
                    .push(event);
            }
        }
        for counts in summary.routes.values_mut() {
            counts
                .unresolved
                .sort_by(|left, right| left.occurred_at.cmp(&right.occurred_at));
        }
        Ok(summary)
    }

    /// Name the newest record created after `notification_id` on the same
    /// route for the same v2 condition, if any.
    pub fn notification_delivery_newer_same_condition(
        &self,
        notification_id: &str,
    ) -> Result<Option<String>, StoreError> {
        self.connection
            .query_row(
                "SELECT n.notification_id FROM notification_delivery_intents AS o \
                 JOIN notification_delivery_intents AS n ON n.route_reference = o.route_reference AND n.notification_id != o.notification_id \
                   AND (n.created_at > o.created_at OR (n.created_at = o.created_at AND n.rowid > o.rowid)) \
                 WHERE o.notification_id = ?1 \
                   AND json_extract(CAST(n.intent_json AS TEXT), '$.schema') = 'nq.notification_delivery_intent.v2' \
                   AND json_extract(CAST(n.intent_json AS TEXT), '$.condition.site') = json_extract(CAST(o.intent_json AS TEXT), '$.condition.site') \
                   AND json_extract(CAST(n.intent_json AS TEXT), '$.condition.component') = json_extract(CAST(o.intent_json AS TEXT), '$.condition.component') \
                   AND json_extract(CAST(n.intent_json AS TEXT), '$.condition.rule') = json_extract(CAST(o.intent_json AS TEXT), '$.condition.rule') \
                   AND json_extract(CAST(n.intent_json AS TEXT), '$.condition.target_class') IS json_extract(CAST(o.intent_json AS TEXT), '$.condition.target_class') \
                 ORDER BY n.created_at DESC, n.rowid DESC LIMIT 1",
                [notification_id],
                |row| row.get(0),
            )
            .optional()
            .map_err(StoreError::from)
    }

    /// Page every legacy/general outbox status without unbounded materialization.
    pub fn legacy_notification_attempt_statuses_bounded(
        &self,
        limit: u32,
        after: Option<&str>,
    ) -> Result<Vec<LegacyNotificationAttemptStatus>, StoreError> {
        validate_public_query_limit(limit)?;
        let mut statement = self.connection.prepare(
            "SELECT o.notification_id, o.max_attempts, COUNT(a.attempt_number),
                    (SELECT outcome FROM notification_attempts x WHERE x.notification_id=o.notification_id ORDER BY x.attempt_number DESC LIMIT 1)
             FROM notification_outbox o LEFT JOIN notification_attempts a ON a.notification_id=o.notification_id
             WHERE o.notification_id > ?1
               AND NOT EXISTS (SELECT 1 FROM notification_delivery_intents i WHERE i.notification_id = o.notification_id)
             GROUP BY o.notification_id, o.max_attempts ORDER BY o.notification_id LIMIT ?2",
        )?;
        statement
            .query_map(params![after.unwrap_or(""), i64::from(limit)], |row| {
                Ok(LegacyNotificationAttemptStatus {
                    notification_id: row.get(0)?,
                    max_attempts: row.get(1)?,
                    attempt_count: row.get(2)?,
                    last_outcome: row.get(3)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    /// Page immutable delivery intents by their stable primary-key cursor.
    pub fn notification_delivery_intents_bounded(
        &self,
        limit: u32,
        after_notification_id: Option<&str>,
    ) -> Result<Vec<NotificationDeliveryIntentRecord>, StoreError> {
        validate_public_limit(limit)?;
        let mut statement = self.connection.prepare("SELECT i.notification_id, i.stable_event_id, i.attention_kind, i.attention_receipt_digest, i.attention_policy_id, i.attention_policy_digest, i.transition_id, i.route_reference, i.destination_identity, i.content_digest, i.intent_json, i.created_at, o.payload_json FROM notification_delivery_intents i LEFT JOIN notification_outbox o ON o.notification_id = i.notification_id WHERE (?1 IS NULL OR i.notification_id > ?1) ORDER BY i.notification_id LIMIT ?2")?;
        statement
            .query_map(params![after_notification_id, i64::from(limit)], |row| {
                Ok(NotificationDeliveryIntentRecord {
                    notification_id: row.get(0)?,
                    stable_event_id: row.get(1)?,
                    attention_kind: row.get(2)?,
                    attention_receipt_digest: row.get(3)?,
                    attention_policy_id: row.get(4)?,
                    attention_policy_digest: row.get(5)?,
                    transition_id: row.get(6)?,
                    route_reference: row.get(7)?,
                    destination_identity: row.get(8)?,
                    content_digest: row.get(9)?,
                    intent_json: row.get(10)?,
                    created_at: row.get(11)?,
                    payload_json: row.get(12)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    /// Page immutable delivery events for one retained intent.
    pub fn notification_delivery_events_bounded(
        &self,
        notification_id: &str,
        limit: u32,
        after_event_number: Option<u32>,
    ) -> Result<Vec<NotificationDeliveryHistoryEventRecord>, StoreError> {
        validate_public_limit(limit)?;
        let mut statement = self.connection.prepare("SELECT event_number, occurred_at, outcome, detail_json FROM notification_delivery_events WHERE notification_id = ?1 AND (?2 IS NULL OR event_number > ?2) ORDER BY event_number LIMIT ?3")?;
        statement
            .query_map(
                params![notification_id, after_event_number, i64::from(limit)],
                |row| {
                    Ok(NotificationDeliveryHistoryEventRecord {
                        event_number: row.get(0)?,
                        occurred_at: row.get(1)?,
                        outcome: row.get(2)?,
                        detail_json: row.get(3)?,
                    })
                },
            )?
            .collect::<Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    /// Install immutable saved-check bytes. An existing stable reference can only replay exact material.
    pub fn install_saved_check(
        &mut self,
        input: &SavedCheckDefinitionInput,
    ) -> Result<(), StoreError> {
        validate_bounded_identity("saved check definition_id", &input.definition_id)?;
        validate_bounded_identity("saved check stable_reference", &input.stable_reference)?;
        validate_digest("saved check definition_digest", &input.definition_digest)?;
        let transaction = self.immediate_transaction()?;
        let existing: Option<(String, Vec<u8>)> = transaction.query_row("SELECT definition_digest, definition_json FROM saved_check_definitions WHERE stable_reference = ?1", [&input.stable_reference], |row| Ok((row.get(0)?, row.get(1)?))).optional()?;
        if let Some((digest, bytes)) = existing {
            if digest == input.definition_digest && bytes == input.definition.as_bytes() {
                transaction.commit()?;
                return Ok(());
            }
            return Err(StoreError::Invariant(
                "saved check stable reference is already bound to different material".into(),
            ));
        }
        transaction.execute("INSERT INTO saved_check_definitions (definition_id, stable_reference, definition_digest, definition_json, installed_at) VALUES (?1, ?2, ?3, ?4, ?5)", params![input.definition_id, input.stable_reference, input.definition_digest, input.definition.as_bytes(), input.installed_at])?;
        transaction.execute("INSERT INTO saved_check_events (definition_id, event_number, occurred_at, outcome, detail_json) VALUES (?1, 1, ?2, 'installed', ?3)", params![input.definition_id, input.installed_at, CanonicalDocument::from_serializable(&serde_json::json!({"definition_digest": input.definition_digest}))?.as_bytes()])?;
        transaction.commit()?;
        Ok(())
    }

    pub fn claim_saved_check_evaluation(
        &mut self,
        definition_id: &str,
        evaluation_id: &str,
        occurred_at: &str,
        detail: &CanonicalDocument,
    ) -> Result<bool, StoreError> {
        validate_bounded_identity("saved check definition_id", definition_id)?;
        validate_bounded_identity("saved check evaluation_id", evaluation_id)?;
        let claim: Value = serde_json::from_slice(detail.as_bytes())
            .map_err(|_| StoreError::Invariant("saved check claim detail is not JSON".into()))?;
        if !claim
            .get("binding")
            .is_some_and(|v| v.as_object().is_some_and(|o| !o.is_empty()))
        {
            return Err(StoreError::Invariant(
                "saved check claim requires an explicit nonempty binding".into(),
            ));
        }
        let transaction = self.immediate_transaction()?;
        let existing: Option<(String, Vec<u8>)> = transaction.query_row("SELECT definition_id, detail_json FROM saved_check_events WHERE evaluation_id = ?1 AND outcome = 'claimed'", [evaluation_id], |row| Ok((row.get(0)?, row.get(1)?))).optional()?;
        if let Some((id, bytes)) = existing {
            if id == definition_id && bytes == detail.as_bytes() {
                transaction.commit()?;
                return Ok(false);
            }
            return Err(StoreError::Invariant(
                "saved check evaluation id is already bound to different material".into(),
            ));
        }
        let number: i64 = transaction.query_row("SELECT COALESCE(MAX(event_number), 0) + 1 FROM saved_check_events WHERE definition_id = ?1", [definition_id], |row| row.get(0))?;
        transaction.execute("INSERT INTO saved_check_events (definition_id, event_number, occurred_at, outcome, detail_json, evaluation_id) VALUES (?1, ?2, ?3, 'claimed', ?4, ?5)", params![definition_id, number, occurred_at, detail.as_bytes(), evaluation_id])?;
        transaction.commit()?;
        Ok(true)
    }

    pub fn append_saved_check_event(
        &mut self,
        input: &SavedCheckEventInput,
    ) -> Result<(), StoreError> {
        if !matches!(input.outcome.as_str(), "refused" | "passed" | "failed") {
            return Err(StoreError::Invariant(
                "saved check event outcome is unsupported".into(),
            ));
        }
        let Some(evaluation_id) = input.evaluation_id.as_deref() else {
            return Err(StoreError::Invariant(
                "saved check terminal event requires an evaluation claim".into(),
            ));
        };
        validate_bounded_identity("saved check definition_id", &input.definition_id)?;
        validate_bounded_identity("saved check evaluation_id", evaluation_id)?;
        let transaction = self.immediate_transaction()?;
        let existing: Option<(String, String, Vec<u8>)> = transaction.query_row("SELECT definition_id, outcome, detail_json FROM saved_check_events WHERE evaluation_id = ?1 AND outcome IN ('refused', 'passed', 'failed')", [evaluation_id], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?))).optional()?;
        if let Some((id, outcome, bytes)) = existing {
            if id == input.definition_id
                && outcome == input.outcome
                && bytes == input.detail.as_bytes()
            {
                transaction.commit()?;
                return Ok(());
            }
            return Err(StoreError::Invariant(
                "saved check evaluation id is already bound to different terminal material".into(),
            ));
        }
        let claim: Option<(String, Vec<u8>)> = transaction.query_row("SELECT definition_id, detail_json FROM saved_check_events WHERE evaluation_id = ?1 AND outcome = 'claimed'", [evaluation_id], |row| Ok((row.get(0)?, row.get(1)?))).optional()?;
        let Some((id, claim_bytes)) = claim else {
            return Err(StoreError::Invariant(
                "saved check terminal event has no retained claim".into(),
            ));
        };
        let claim: Value = serde_json::from_slice(&claim_bytes)
            .map_err(|_| StoreError::Invariant("saved check claim detail is not JSON".into()))?;
        let terminal: Value = serde_json::from_slice(input.detail.as_bytes())
            .map_err(|_| StoreError::Invariant("saved check terminal detail is not JSON".into()))?;
        if id != input.definition_id
            || claim.get("binding").is_none()
            || claim.get("binding") != terminal.get("binding")
        {
            return Err(StoreError::Invariant(
                "saved check terminal binding differs from its exact claim".into(),
            ));
        }
        let number: i64 = transaction.query_row("SELECT COALESCE(MAX(event_number), 0) + 1 FROM saved_check_events WHERE definition_id = ?1", [&input.definition_id], |row| row.get(0))?;
        transaction.execute("INSERT INTO saved_check_events (definition_id, event_number, occurred_at, outcome, detail_json, evaluation_id) VALUES (?1, ?2, ?3, ?4, ?5, ?6)", params![input.definition_id, number, input.occurred_at, input.outcome, input.detail.as_bytes(), input.evaluation_id])?;
        transaction.commit()?;
        Ok(())
    }

    pub fn declare_maintenance(
        &mut self,
        input: &MaintenanceDeclarationInput,
    ) -> Result<(), StoreError> {
        validate_bounded_identity("maintenance_id", &input.maintenance_id)?;
        validate_digest("maintenance declaration_digest", &input.declaration_digest)?;
        let transaction = self.immediate_transaction()?;
        let existing: Option<(String, Vec<u8>, String)> = transaction.query_row("SELECT declaration_digest, declaration_json, declared_at FROM maintenance_declarations WHERE maintenance_id = ?1", [&input.maintenance_id], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?))).optional()?;
        if let Some((digest, bytes, at)) = existing {
            if digest == input.declaration_digest
                && bytes == input.declaration.as_bytes()
                && at == input.declared_at
            {
                transaction.commit()?;
                return Ok(());
            }
            return Err(StoreError::Invariant(
                "maintenance declaration is already bound to different material".into(),
            ));
        }
        transaction.execute("INSERT INTO maintenance_declarations (maintenance_id, declaration_digest, declaration_json, declared_at) VALUES (?1, ?2, ?3, ?4)", params![input.maintenance_id, input.declaration_digest, input.declaration.as_bytes(), input.declared_at])?;
        transaction.commit()?;
        Ok(())
    }

    /// Atomically retain one successor maintenance declaration and its
    /// immutable reference to verified archive custody.  This narrow pairing
    /// prevents a new active declaration from being left without its required
    /// rollover lineage receipt.
    pub fn carry_maintenance_with_legacy_reference(
        &mut self,
        declaration: &MaintenanceDeclarationInput,
        reference: &LegacyReferenceInput,
    ) -> Result<bool, StoreError> {
        validate_bounded_identity("maintenance_id", &declaration.maintenance_id)?;
        validate_bounded_identity("legacy_reference_id", &reference.legacy_reference_id)?;
        validate_digest(
            "maintenance declaration_digest",
            &declaration.declaration_digest,
        )?;
        if declaration.declaration.digest() != declaration.declaration_digest {
            return Err(StoreError::Invariant(
                "maintenance carry declaration digest differs from canonical bytes".into(),
            ));
        }
        if let Some(digest) = &reference.artifact_digest {
            validate_digest("artifact_digest", digest)?;
        }
        let transaction = self.immediate_transaction()?;
        let existing: Option<(String, Vec<u8>)> = transaction
            .query_row(
                "SELECT declaration_digest, declaration_json FROM maintenance_declarations WHERE maintenance_id = ?1",
                [&declaration.maintenance_id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        if let Some((digest, bytes)) = existing {
            if digest != declaration.declaration_digest
                || bytes != declaration.declaration.as_bytes()
            {
                return Err(StoreError::Invariant(
                    "maintenance carry target is already bound to different material".into(),
                ));
            }
            let stored: Option<(String, String, Option<String>, Vec<u8>)> = transaction.query_row(
                "SELECT genesis_id, reference_uri, artifact_digest, detail_json FROM legacy_references WHERE legacy_reference_id = ?1",
                [&reference.legacy_reference_id],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            ).optional()?;
            if stored
                == Some((
                    reference.genesis_id.clone(),
                    reference.reference_uri.clone(),
                    reference.artifact_digest.clone(),
                    reference.detail.as_bytes().to_vec(),
                ))
            {
                transaction.commit()?;
                return Ok(false);
            }
            return Err(StoreError::Invariant(
                "maintenance carry target lacks its exact lineage receipt".into(),
            ));
        }
        transaction.execute(
            "INSERT INTO maintenance_declarations (maintenance_id, declaration_digest, declaration_json, declared_at) VALUES (?1, ?2, ?3, ?4)",
            params![declaration.maintenance_id, declaration.declaration_digest, declaration.declaration.as_bytes(), declaration.declared_at],
        )?;
        transaction.execute(
            "INSERT INTO legacy_references (legacy_reference_id, genesis_id, reference_uri, artifact_digest, detail_json, created_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![reference.legacy_reference_id, reference.genesis_id, reference.reference_uri, reference.artifact_digest, reference.detail.as_bytes(), reference.created_at],
        )?;
        transaction.commit()?;
        Ok(true)
    }

    pub fn saved_check_definition(
        &self,
        reference: &str,
    ) -> Result<Option<SavedCheckDefinitionRecord>, StoreError> {
        self.connection.query_row("SELECT definition_id, stable_reference, definition_digest, definition_json, installed_at FROM saved_check_definitions WHERE stable_reference = ?1", [reference], |row| Ok(SavedCheckDefinitionRecord { definition_id: row.get(0)?, stable_reference: row.get(1)?, definition_digest: row.get(2)?, definition_json: row.get(3)?, installed_at: row.get(4)? })).optional().map_err(StoreError::from)
    }

    /// Page immutable saved-check definitions by their stable primary-key cursor.
    pub fn saved_check_definitions_bounded(
        &self,
        limit: u32,
        after_definition_id: Option<&str>,
    ) -> Result<Vec<SavedCheckDefinitionRecord>, StoreError> {
        validate_public_limit(limit)?;
        let mut statement = self.connection.prepare("SELECT definition_id, stable_reference, definition_digest, definition_json, installed_at FROM saved_check_definitions WHERE (?1 IS NULL OR definition_id > ?1) ORDER BY definition_id LIMIT ?2")?;
        statement
            .query_map(params![after_definition_id, i64::from(limit)], |row| {
                Ok(SavedCheckDefinitionRecord {
                    definition_id: row.get(0)?,
                    stable_reference: row.get(1)?,
                    definition_digest: row.get(2)?,
                    definition_json: row.get(3)?,
                    installed_at: row.get(4)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    /// Page immutable saved-check events for one definition.
    pub fn saved_check_events_bounded(
        &self,
        definition_id: &str,
        limit: u32,
        after_event_number: Option<u32>,
    ) -> Result<Vec<SavedCheckHistoryEventRecord>, StoreError> {
        validate_public_limit(limit)?;
        let mut statement = self.connection.prepare("SELECT event_number, occurred_at, outcome, detail_json, evaluation_id FROM saved_check_events WHERE definition_id = ?1 AND (?2 IS NULL OR event_number > ?2) ORDER BY event_number LIMIT ?3")?;
        statement
            .query_map(
                params![definition_id, after_event_number, i64::from(limit)],
                |row| {
                    Ok(SavedCheckHistoryEventRecord {
                        event_number: row.get(0)?,
                        occurred_at: row.get(1)?,
                        outcome: row.get(2)?,
                        detail_json: row.get(3)?,
                        evaluation_id: row.get(4)?,
                    })
                },
            )?
            .collect::<Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    pub fn saved_check_event_by_evaluation_id(
        &self,
        evaluation_id: &str,
    ) -> Result<Option<SavedCheckEventRecord>, StoreError> {
        self.connection.query_row("SELECT outcome, detail_json FROM saved_check_events WHERE evaluation_id = ?1 ORDER BY event_number DESC LIMIT 1", [evaluation_id], |row| Ok(SavedCheckEventRecord { outcome: row.get(0)?, detail_json: row.get(1)? })).optional().map_err(StoreError::from)
    }

    /// Read the exact retained claim for one evaluation without opening a source target.
    pub fn saved_check_claim_by_evaluation_id(
        &self,
        evaluation_id: &str,
    ) -> Result<Option<SavedCheckClaimRecord>, StoreError> {
        self.connection.query_row("SELECT definition_id, event_number, detail_json FROM saved_check_events WHERE evaluation_id = ?1 AND outcome = 'claimed'", [evaluation_id], |row| Ok(SavedCheckClaimRecord { definition_id: row.get(0)?, event_number: row.get(1)?, detail_json: row.get(2)? })).optional().map_err(StoreError::from)
    }

    /// Read one retained evaluation together with the definition selected by
    /// its foreign key. No source target is opened by this custody query.
    pub fn saved_check_evaluation_by_id(
        &self,
        evaluation_id: &str,
    ) -> Result<Option<SavedCheckEvaluationRecord>, StoreError> {
        self.connection
            .query_row(
                "SELECT d.definition_id, d.stable_reference, d.definition_digest, d.definition_json, d.installed_at, e.outcome, e.detail_json FROM saved_check_events e JOIN saved_check_definitions d ON d.definition_id = e.definition_id WHERE e.evaluation_id = ?1 ORDER BY e.event_number DESC LIMIT 1",
                [evaluation_id],
                |row| Ok(SavedCheckEvaluationRecord {
                    definition_id: row.get(0)?,
                    stable_reference: row.get(1)?,
                    definition_digest: row.get(2)?,
                    definition_json: row.get(3)?,
                    installed_at: row.get(4)?,
                    outcome: row.get(5)?,
                    detail_json: row.get(6)?,
                }),
            )
            .optional()
            .map_err(StoreError::from)
    }

    pub fn maintenance_declarations(
        &self,
    ) -> Result<Vec<MaintenanceDeclarationRecord>, StoreError> {
        let mut statement = self.connection.prepare("SELECT maintenance_id, declaration_digest, declaration_json, declared_at FROM maintenance_declarations ORDER BY declared_at, maintenance_id")?;
        statement
            .query_map([], |row| {
                Ok(MaintenanceDeclarationRecord {
                    maintenance_id: row.get(0)?,
                    declaration_digest: row.get(1)?,
                    declaration_json: row.get(2)?,
                    declared_at: row.get(3)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    pub fn maintenance_declaration(
        &self,
        id: &str,
    ) -> Result<Option<MaintenanceDeclarationRecord>, StoreError> {
        self.connection.query_row("SELECT maintenance_id, declaration_digest, declaration_json, declared_at FROM maintenance_declarations WHERE maintenance_id = ?1", [id], |row| Ok(MaintenanceDeclarationRecord { maintenance_id: row.get(0)?, declaration_digest: row.get(1)?, declaration_json: row.get(2)?, declared_at: row.get(3)? })).optional().map_err(StoreError::from)
    }

    /// Page immutable maintenance declarations in their deterministic public order.
    pub fn maintenance_declarations_bounded(
        &self,
        limit: u32,
        after_declared_at: Option<&str>,
        after_maintenance_id: Option<&str>,
    ) -> Result<Vec<MaintenanceDeclarationRecord>, StoreError> {
        validate_public_limit(limit)?;
        if after_declared_at.is_some() != after_maintenance_id.is_some() {
            return Err(StoreError::Invariant(
                "maintenance cursor requires both timestamp and identity".into(),
            ));
        }
        let mut statement = self.connection.prepare("SELECT maintenance_id, declaration_digest, declaration_json, declared_at FROM maintenance_declarations WHERE (?1 IS NULL OR declared_at > ?1 OR (declared_at = ?1 AND maintenance_id > ?2)) ORDER BY declared_at, maintenance_id LIMIT ?3")?;
        statement
            .query_map(
                params![after_declared_at, after_maintenance_id, i64::from(limit)],
                |row| {
                    Ok(MaintenanceDeclarationRecord {
                        maintenance_id: row.get(0)?,
                        declaration_digest: row.get(1)?,
                        declaration_json: row.get(2)?,
                        declared_at: row.get(3)?,
                    })
                },
            )?
            .collect::<Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    /// Append a logical retention tombstone without refreshing or rewriting evidence.
    pub fn append_retention_tombstone(
        &mut self,
        tombstone: &RetentionTombstoneInput,
    ) -> Result<(), StoreError> {
        if let Some(digest) = &tombstone.target_digest {
            validate_digest("target_digest", digest)?;
        }
        let transaction = self.immediate_transaction()?;
        transaction.execute(
            "INSERT INTO retention_tombstones (
                tombstone_id, target_kind, target_id, target_digest,
                reason_code, detail_json, created_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                tombstone.tombstone_id,
                tombstone.target_kind,
                tombstone.target_id,
                tombstone.target_digest,
                tombstone.reason_code,
                tombstone.detail.as_bytes(),
                tombstone.created_at,
            ],
        )?;
        transaction.commit()?;
        Ok(())
    }

    /// Append the genesis link for a fresh store.
    pub fn append_genesis(&mut self, genesis: &GenesisInput) -> Result<(), StoreError> {
        if let Some(digest) = &genesis.legacy_manifest_digest {
            validate_digest("legacy_manifest_digest", digest)?;
        }
        let transaction = self.immediate_transaction()?;
        transaction.execute(
            "INSERT INTO genesis_records (
                genesis_id, legacy_manifest_digest, created_at, detail_json
             ) VALUES (?1, ?2, ?3, ?4)",
            params![
                genesis.genesis_id,
                genesis.legacy_manifest_digest,
                genesis.created_at,
                genesis.detail.as_bytes(),
            ],
        )?;
        transaction.commit()?;
        Ok(())
    }

    /// Return the sole immutable genesis identity of this initialized store.
    ///
    /// The diagnostic-execution producer uses this as its logical NQ node
    /// generation.  It is deliberately a store-generation identity rather
    /// than a hostname, path, process, or mutable configuration label.
    pub fn sole_genesis_id(&self) -> Result<String, StoreError> {
        let mut statement = self
            .connection
            .prepare("SELECT genesis_id FROM genesis_records ORDER BY genesis_id LIMIT 2")?;
        let identities = statement
            .query_map([], |row| row.get::<_, String>(0))?
            .collect::<Result<Vec<_>, _>>()?;
        match identities.as_slice() {
            [identity] if !identity.is_empty() => Ok(identity.clone()),
            [] => Err(StoreError::Invariant(
                "initialized store has no genesis identity".into(),
            )),
            [_] => Err(StoreError::Invariant(
                "initialized store has an empty genesis identity".into(),
            )),
            _ => Err(StoreError::Invariant(
                "initialized store has more than one genesis identity".into(),
            )),
        }
    }

    /// Append an opaque historical reference; it cannot create current finding state.
    pub fn append_legacy_reference(
        &mut self,
        reference: &LegacyReferenceInput,
    ) -> Result<(), StoreError> {
        if let Some(digest) = &reference.artifact_digest {
            validate_digest("artifact_digest", digest)?;
        }
        let transaction = self.immediate_transaction()?;
        transaction.execute(
            "INSERT INTO legacy_references (
                legacy_reference_id, genesis_id, reference_uri, artifact_digest,
                detail_json, created_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                reference.legacy_reference_id,
                reference.genesis_id,
                reference.reference_uri,
                reference.artifact_digest,
                reference.detail.as_bytes(),
                reference.created_at,
            ],
        )?;
        transaction.commit()?;
        Ok(())
    }

    /// Append an explicit upgrade receipt. Upgrade orchestration remains outside this crate.
    pub fn append_upgrade_receipt(
        &mut self,
        receipt: &UpgradeReceiptInput,
    ) -> Result<(), StoreError> {
        let transaction = self.immediate_transaction()?;
        insert_upgrade_receipt(&transaction, receipt)?;
        transaction.commit()?;
        Ok(())
    }
}

fn notification_delivery_status_from_row(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<NotificationDeliveryStatus> {
    let event_count: u32 = row.get(5)?;
    let state: String = row.get(6)?;
    Ok(NotificationDeliveryStatus {
        notification_id: row.get(0)?,
        stable_event_id: row.get(1)?,
        route_reference: row.get(2)?,
        destination_identity: row.get(3)?,
        content_digest: row.get(4)?,
        event_count,
        delivery_state: notification_delivery_state(event_count, state),
    })
}

fn notification_delivery_status_row(
    transaction: &Transaction<'_>,
    notification_id: &str,
) -> Result<NotificationDeliveryStatus, StoreError> {
    transaction.query_row("SELECT notification_id, stable_event_id, route_reference, destination_identity, content_digest, event_count, delivery_state FROM public_notification_delivery_status_v1 WHERE notification_id = ?1", [notification_id], notification_delivery_status_from_row).map_err(StoreError::from)
}

fn validate_v5_public_upgrade_source(path: &Path) -> Result<(), StoreError> {
    capacity::bootstrap_preflight(path)?;
    let connection = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    validate_v5_public_upgrade_source_connection(&connection)
}

fn validate_v14_upgrade_source(path: &Path) -> Result<(), StoreError> {
    capacity::bootstrap_preflight(path)?;
    let connection = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    validate_v14_upgrade_source_connection(&connection)
}

/// Validate the exact schema-v14 predecessor structurally before the
/// declared-holes migration. The complete current validation runs on the
/// migrated store before it is returned.
fn validate_v14_upgrade_source_connection(connection: &Connection) -> Result<(), StoreError> {
    if pragma_i64(connection, "user_version")? != 14
        || pragma_i64(connection, "application_id")? != APPLICATION_ID
    {
        return Err(StoreError::SchemaVersionMismatch {
            found: pragma_i64(connection, "user_version")?,
            supported: 14,
        });
    }
    let digest: String = connection.query_row(
        "SELECT schema_artifact_digest FROM schema_metadata WHERE singleton = 1",
        [],
        |row| row.get(0),
    )?;
    if digest != SCHEMA_V14_ARTIFACT_DIGEST {
        return Err(StoreError::Invariant(
            "v14-to-v15 source is not the pinned schema-v14 artifact".into(),
        ));
    }
    if sha256_digest(SCHEMA_V14.as_bytes()) != SCHEMA_V14_ARTIFACT_DIGEST {
        return Err(StoreError::Integrity(
            "compiled pinned schema-v14 artifact digest disagrees with its declared provenance"
                .into(),
        ));
    }
    let quick: String = connection.query_row("PRAGMA quick_check(1)", [], |row| row.get(0))?;
    if quick != "ok" {
        return Err(StoreError::Integrity(quick));
    }
    let foreign_key_failures: i64 =
        connection.query_row("SELECT COUNT(*) FROM pragma_foreign_key_check", [], |row| {
            row.get(0)
        })?;
    if foreign_key_failures != 0 {
        return Err(StoreError::Integrity(format!(
            "{foreign_key_failures} foreign-key violations"
        )));
    }
    let expected_schema = Connection::open_in_memory()?;
    expected_schema.execute_batch(SCHEMA_V14)?;
    let expected = schema_fingerprint(&expected_schema)?;
    let actual = schema_fingerprint(connection)?;
    if actual != expected {
        return Err(StoreError::Integrity(format!(
            "schema-v14 definition fingerprint {actual} differs from pinned {expected}"
        )));
    }
    let delete_enabled: i64 = connection.query_row(
        "SELECT delete_enabled FROM retention_state WHERE singleton=1",
        [],
        |row| row.get(0),
    )?;
    if delete_enabled != 0 {
        return Err(StoreError::Integrity(
            "schema-v14 source has an unfinished deletion transaction".into(),
        ));
    }
    Ok(())
}

fn validate_v13_upgrade_source(path: &Path) -> Result<(), StoreError> {
    capacity::bootstrap_preflight(path)?;
    let connection = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    validate_v13_upgrade_source_connection(&connection)
}

/// Validate the sole retained public v13 predecessor without treating it as a
/// normal current-store opener. This deliberately excludes v13-only tables
/// and invariants, which did not exist in the retained source.
fn validate_v13_upgrade_source_connection(connection: &Connection) -> Result<(), StoreError> {
    if pragma_i64(&connection, "user_version")? != 13
        || pragma_i64(&connection, "application_id")? != APPLICATION_ID
    {
        return Err(StoreError::SchemaVersionMismatch {
            found: pragma_i64(&connection, "user_version")?,
            supported: 13,
        });
    }
    let digest: String = connection.query_row(
        "SELECT schema_artifact_digest FROM schema_metadata WHERE singleton = 1",
        [],
        |row| row.get(0),
    )?;
    if digest != SCHEMA_V13_ARTIFACT_DIGEST {
        return Err(StoreError::Invariant(
            "v13-to-v14 source is not the pinned public schema-v13 artifact".into(),
        ));
    }
    if sha256_digest(SCHEMA_V13.as_bytes()) != SCHEMA_V13_ARTIFACT_DIGEST {
        return Err(StoreError::Integrity(
            "compiled pinned schema-v13 artifact digest disagrees with its declared provenance"
                .into(),
        ));
    }
    let quick: String = connection.query_row("PRAGMA quick_check(1)", [], |row| row.get(0))?;
    if quick != "ok" {
        return Err(StoreError::Integrity(quick));
    }
    let foreign_key_failures: i64 =
        connection.query_row("SELECT COUNT(*) FROM pragma_foreign_key_check", [], |row| {
            row.get(0)
        })?;
    if foreign_key_failures != 0 {
        return Err(StoreError::Integrity(format!(
            "{foreign_key_failures} foreign-key violations"
        )));
    }
    let expected_schema = Connection::open_in_memory()?;
    expected_schema.execute_batch(SCHEMA_V13)?;
    let expected = schema_fingerprint(&expected_schema)?;
    let actual = schema_fingerprint(connection)?;
    if actual != expected {
        return Err(StoreError::Integrity(format!(
            "schema-v13 definition fingerprint {actual} differs from pinned public {expected}"
        )));
    }
    validate_stored_digests(connection, Scope::FULL)?;
    validate_upgrade_receipts(connection)?;
    validate_all_admission_context_digests(connection)?;
    validate_local_provider_admissions(connection)?;
    validate_provider_intake_invariants(connection, Scope::FULL)?;
    validate_refusal_invariants(connection, Scope::FULL)?;
    validate_run_results(connection, Scope::FULL)?;
    validate_evaluation_refusal_invariants(connection, Scope::FULL)?;
    validate_diagnostic_artifact_invariants(connection, Scope::FULL)?;
    validate_admitted_report_associations_connection(connection, Scope::FULL)?;
    validate_status_sequence_lower_bound(connection, Scope::FULL)?;
    validate_projection_invariants(connection, Scope::FULL)?;
    Ok(())
}

fn validate_v12_upgrade_source(path: &Path) -> Result<(), StoreError> {
    capacity::bootstrap_preflight(path)?;
    let connection = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    validate_v12_upgrade_source_connection(&connection)
}

/// Validate the sole retained public v12 predecessor without treating it as a
/// normal current-store opener. This deliberately excludes v13-only tables
/// and invariants, which did not exist in the retained source.
fn validate_v12_upgrade_source_connection(connection: &Connection) -> Result<(), StoreError> {
    if pragma_i64(&connection, "user_version")? != 12
        || pragma_i64(&connection, "application_id")? != APPLICATION_ID
    {
        return Err(StoreError::SchemaVersionMismatch {
            found: pragma_i64(&connection, "user_version")?,
            supported: 12,
        });
    }
    let digest: String = connection.query_row(
        "SELECT schema_artifact_digest FROM schema_metadata WHERE singleton = 1",
        [],
        |row| row.get(0),
    )?;
    if digest != SCHEMA_V12_ARTIFACT_DIGEST {
        return Err(StoreError::Invariant(
            "v12-to-v13 source is not the pinned public schema-v12 artifact".into(),
        ));
    }
    if sha256_digest(SCHEMA_V12.as_bytes()) != SCHEMA_V12_ARTIFACT_DIGEST {
        return Err(StoreError::Integrity(
            "compiled pinned schema-v12 artifact digest disagrees with its declared provenance"
                .into(),
        ));
    }
    let quick: String = connection.query_row("PRAGMA quick_check(1)", [], |row| row.get(0))?;
    if quick != "ok" {
        return Err(StoreError::Integrity(quick));
    }
    let foreign_key_failures: i64 =
        connection.query_row("SELECT COUNT(*) FROM pragma_foreign_key_check", [], |row| {
            row.get(0)
        })?;
    if foreign_key_failures != 0 {
        return Err(StoreError::Integrity(format!(
            "{foreign_key_failures} foreign-key violations"
        )));
    }
    let expected = EXPECTED_SCHEMA_V12_FINGERPRINT.as_ref().map_err(|error| {
        StoreError::Integrity(format!(
            "compiled pinned schema-v12 cannot be fingerprinted: {error}"
        ))
    })?;
    let actual = schema_fingerprint(connection)?;
    if &actual != expected {
        return Err(StoreError::Integrity(format!(
            "schema-v12 definition fingerprint {actual} differs from pinned public {expected}"
        )));
    }
    validate_stored_digests(connection, Scope::FULL)?;
    validate_upgrade_receipts(connection)?;
    validate_all_admission_context_digests(connection)?;
    validate_local_provider_admissions(connection)?;
    validate_provider_intake_invariants(connection, Scope::FULL)?;
    validate_refusal_invariants(connection, Scope::FULL)?;
    validate_run_results(connection, Scope::FULL)?;
    validate_evaluation_refusal_invariants(connection, Scope::FULL)?;
    validate_diagnostic_artifact_invariants(connection, Scope::FULL)?;
    validate_admitted_report_associations_connection(connection, Scope::FULL)?;
    validate_status_sequence_lower_bound(connection, Scope::FULL)?;
    validate_projection_invariants(connection, Scope::FULL)?;
    Ok(())
}

fn validate_v5_public_upgrade_source_connection(connection: &Connection) -> Result<(), StoreError> {
    let version = pragma_i64(connection, "user_version")?;
    if version != 5 {
        return Err(StoreError::SchemaVersionMismatch {
            found: version,
            supported: 5,
        });
    }
    if pragma_i64(connection, "application_id")? != APPLICATION_ID {
        return Err(StoreError::Integrity(
            "v5-to-v12 source has another application identity".into(),
        ));
    }
    let digest: String = connection.query_row(
        "SELECT schema_artifact_digest FROM schema_metadata WHERE singleton = 1",
        [],
        |row| row.get(0),
    )?;
    if digest != SCHEMA_V5_ARTIFACT_DIGEST
        || sha256_digest(SCHEMA_V5.as_bytes()) != SCHEMA_V5_ARTIFACT_DIGEST
    {
        return Err(StoreError::Invariant(
            "v5-to-v12 source is not the pinned public schema-v5 artifact".into(),
        ));
    }
    let quick_check: String =
        connection.query_row("PRAGMA quick_check(1)", [], |row| row.get(0))?;
    if quick_check != "ok" {
        return Err(StoreError::Integrity(quick_check));
    }
    let foreign_key_failures: i64 =
        connection.query_row("SELECT COUNT(*) FROM pragma_foreign_key_check", [], |row| {
            row.get(0)
        })?;
    if foreign_key_failures != 0 {
        return Err(StoreError::Integrity(format!(
            "{foreign_key_failures} schema-v5 foreign-key violations"
        )));
    }
    let expected = EXPECTED_SCHEMA_V5_FINGERPRINT.as_ref().map_err(|error| {
        StoreError::Integrity(format!(
            "compiled v5 schema cannot be fingerprinted: {error}"
        ))
    })?;
    let actual = schema_fingerprint(connection)?;
    if &actual != expected {
        return Err(StoreError::Integrity(format!(
            "schema-v5 definition fingerprint {actual} differs from exact public v5 {expected}"
        )));
    }
    validate_stored_digests(connection, Scope::FULL)?;
    validate_upgrade_receipts(connection)?;
    validate_all_admission_context_digests(connection)?;
    validate_local_provider_admissions(connection)?;
    validate_provider_intake_invariants(connection, Scope::FULL)?;
    validate_refusal_invariants(connection, Scope::FULL)?;
    validate_run_results(connection, Scope::FULL)?;
    validate_evaluation_refusal_invariants(connection, Scope::FULL)?;
    validate_diagnostic_artifact_invariants(connection, Scope::FULL)?;
    validate_admitted_report_associations_connection(connection, Scope::FULL)?;
    validate_status_sequence_lower_bound(connection, Scope::FULL)?;
    validate_projection_invariants(connection, Scope::FULL)
}

fn insert_upgrade_receipt(
    transaction: &Transaction<'_>,
    receipt: &UpgradeReceiptInput,
) -> Result<(), StoreError> {
    validate_digest("binary_digest", &receipt.binary_digest)?;
    validate_digest("backup_digest", &receipt.backup_digest)?;
    validate_upgrade_receipt_times(receipt)?;
    match (receipt.from_schema_version, receipt.to_schema_version) {
        (3, 4) => validate_v3_to_v4_receipt(receipt)?,
        (4, 5) => validate_v4_to_v5_receipt(receipt)?,
        (5, 12) => validate_v5_to_v12_receipt(receipt)?,
        _ => {}
    }
    transaction.execute(
        "INSERT INTO upgrade_receipts (
            receipt_id, from_schema_version, to_schema_version, migrations_json,
            binary_digest, backup_digest, backup_location, started_at, finished_at,
            result, operator_identity_json, verification_json
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
        params![
            receipt.receipt_id,
            receipt.from_schema_version,
            receipt.to_schema_version,
            receipt.migrations.as_bytes(),
            receipt.binary_digest,
            receipt.backup_digest,
            receipt.backup_location,
            receipt.started_at,
            receipt.finished_at,
            receipt.result,
            receipt.operator_identity.as_bytes(),
            receipt.verification.as_bytes(),
        ],
    )?;
    Ok(())
}

fn validate_upgrade_receipt_times(receipt: &UpgradeReceiptInput) -> Result<(), StoreError> {
    let started_at = chrono::DateTime::parse_from_rfc3339(&receipt.started_at)
        .map_err(|_| StoreError::Invariant("upgrade receipt started_at is not RFC 3339".into()))?;
    let finished_at = chrono::DateTime::parse_from_rfc3339(&receipt.finished_at)
        .map_err(|_| StoreError::Invariant("upgrade receipt finished_at is not RFC 3339".into()))?;
    if started_at > finished_at {
        return Err(StoreError::Invariant(
            "upgrade receipt finished_at precedes started_at".into(),
        ));
    }
    Ok(())
}

fn validate_v3_to_v4_receipt(receipt: &UpgradeReceiptInput) -> Result<(), StoreError> {
    if receipt.from_schema_version != 3 || receipt.to_schema_version != 4 {
        return Err(StoreError::Invariant(
            "v3-to-v4 migration receipt names the wrong version transition".into(),
        ));
    }
    validate_digest("binary_digest", &receipt.binary_digest)?;
    validate_digest("backup_digest", &receipt.backup_digest)?;
    validate_upgrade_receipt_times(receipt)?;
    let expected_migrations =
        CanonicalDocument::from_serializable(&["schema_v3_to_v4_provider_intake"])?;
    if receipt.migrations != expected_migrations {
        return Err(StoreError::Invariant(
            "v3-to-v4 migration receipt does not name the exact migration vocabulary".into(),
        ));
    }
    if receipt.result != "migrated" {
        return Err(StoreError::Invariant(
            "v3-to-v4 migration receipt result must be exactly migrated".into(),
        ));
    }
    let expected_verification = CanonicalDocument::from_serializable(&serde_json::json!({
        "integrity": "ok",
        "source_schema_version": 3,
        "source_schema_artifact_digest": SCHEMA_V3_ARTIFACT_DIGEST,
        "backup_reopened": true,
        "historical_provider_intake": "explicit_gap_only",
        "provider_intakes_synthesized": false,
        "acknowledgments_synthesized": false,
    }))?;
    if receipt.verification != expected_verification {
        return Err(StoreError::Invariant(
            "v3-to-v4 migration receipt verification does not match the exact closed vocabulary"
                .into(),
        ));
    }
    Ok(())
}

fn validate_v4_to_v5_receipt(receipt: &UpgradeReceiptInput) -> Result<(), StoreError> {
    if receipt.from_schema_version != 4 || receipt.to_schema_version != 5 {
        return Err(StoreError::Invariant(
            "v4-to-v5 migration receipt names the wrong version transition".into(),
        ));
    }
    validate_digest("binary_digest", &receipt.binary_digest)?;
    validate_digest("backup_digest", &receipt.backup_digest)?;
    validate_upgrade_receipt_times(receipt)?;
    let expected_migrations =
        CanonicalDocument::from_serializable(&["schema_v4_to_v5_diagnostic_artifacts"])?;
    if receipt.migrations != expected_migrations {
        return Err(StoreError::Invariant(
            "v4-to-v5 migration receipt does not name the exact migration vocabulary".into(),
        ));
    }
    if receipt.result != "migrated" {
        return Err(StoreError::Invariant(
            "v4-to-v5 migration receipt result must be exactly migrated".into(),
        ));
    }
    let expected_verification = CanonicalDocument::from_serializable(&serde_json::json!({
        "integrity": "ok",
        "source_schema_version": 4,
        "source_schema_artifact_digest": SCHEMA_V4_ARTIFACT_DIGEST,
        "backup_reopened": true,
        "historical_diagnostic_artifacts": "no_durable_commitments",
        "diagnostic_artifacts_synthesized": false,
    }))?;
    if receipt.verification != expected_verification {
        return Err(StoreError::Invariant(
            "v4-to-v5 migration receipt verification does not match the exact closed vocabulary"
                .into(),
        ));
    }
    Ok(())
}

fn validate_v5_to_v12_receipt(receipt: &UpgradeReceiptInput) -> Result<(), StoreError> {
    if receipt.from_schema_version != 5 || receipt.to_schema_version != 12 {
        return Err(StoreError::Invariant(
            "v5-to-v12 migration receipt names the wrong version transition".into(),
        ));
    }
    validate_digest("binary_digest", &receipt.binary_digest)?;
    validate_digest("backup_digest", &receipt.backup_digest)?;
    validate_upgrade_receipt_times(receipt)?;
    if receipt.migrations
        != CanonicalDocument::from_serializable(&["schema_v5_to_v12_local_checks_notifications"])?
        || receipt.result != "migrated"
    {
        return Err(StoreError::Invariant(
            "v5-to-v12 migration receipt does not name the exact migration vocabulary".into(),
        ));
    }
    let expected = CanonicalDocument::from_serializable(&serde_json::json!({
        "integrity": "ok", "source_schema_version": 5,
        "source_schema_artifact_digest": SCHEMA_V5_ARTIFACT_DIGEST,
        "backup_reopened": true,
        "historical_saved_checks": "absent_not_synthesized",
        "historical_notification_delivery": "absent_not_synthesized",
    }))?;
    if receipt.verification != expected {
        return Err(StoreError::Invariant(
            "v5-to-v12 migration receipt verification does not match the exact closed vocabulary"
                .into(),
        ));
    }
    Ok(())
}

fn validate_upgrade_receipts(connection: &Connection) -> Result<(), StoreError> {
    let mut statement = connection.prepare(
        "SELECT receipt_id, from_schema_version, to_schema_version,
                migrations_json, binary_digest, backup_digest, backup_location,
                started_at, finished_at, result, operator_identity_json,
                verification_json
         FROM upgrade_receipts ORDER BY receipt_id",
    )?;
    let mut rows = statement.query([])?;
    while let Some(row) = rows.next()? {
        let receipt_id: String = row.get(0)?;
        let from_schema_version: u32 = row.get(1)?;
        let to_schema_version: u32 = row.get(2)?;
        let receipt = UpgradeReceiptInput {
            receipt_id: receipt_id.clone(),
            from_schema_version,
            to_schema_version,
            migrations: CanonicalDocument::from_canonical_bytes(row.get(3)?).map_err(|error| {
                StoreError::Integrity(format!(
                    "upgrade receipt {receipt_id} migrations are not canonical: {error}"
                ))
            })?,
            binary_digest: row.get(4)?,
            backup_digest: row.get(5)?,
            backup_location: row.get(6)?,
            started_at: row.get(7)?,
            finished_at: row.get(8)?,
            result: row.get(9)?,
            operator_identity: CanonicalDocument::from_canonical_bytes(row.get(10)?).map_err(
                |error| {
                    StoreError::Integrity(format!(
                        "upgrade receipt {receipt_id} operator identity is not canonical: {error}"
                    ))
                },
            )?,
            verification: CanonicalDocument::from_canonical_bytes(row.get(11)?).map_err(
                |error| {
                    StoreError::Integrity(format!(
                        "upgrade receipt {receipt_id} verification is not canonical: {error}"
                    ))
                },
            )?,
        };
        validate_digest("upgrade receipt binary_digest", &receipt.binary_digest)
            .map_err(|error| StoreError::Integrity(format!("{receipt_id}: {error}")))?;
        validate_digest("upgrade receipt backup_digest", &receipt.backup_digest)
            .map_err(|error| StoreError::Integrity(format!("{receipt_id}: {error}")))?;
        validate_upgrade_receipt_times(&receipt)
            .map_err(|error| StoreError::Integrity(format!("{receipt_id}: {error}")))?;
        match (from_schema_version, to_schema_version) {
            (3, 4) => validate_v3_to_v4_receipt(&receipt)
                .map_err(|error| StoreError::Integrity(format!("{receipt_id}: {error}")))?,
            (4, 5) => validate_v4_to_v5_receipt(&receipt)
                .map_err(|error| StoreError::Integrity(format!("{receipt_id}: {error}")))?,
            _ => {}
        }
    }
    Ok(())
}

fn validate_bounded_identity(label: &str, value: &str) -> Result<(), StoreError> {
    if value.is_empty() || value.len() > 256 || value.chars().any(char::is_control) {
        return Err(StoreError::Invariant(format!(
            "{label} must contain 1..=256 non-control bytes"
        )));
    }
    Ok(())
}

fn diagnostic_artifact_import_disposition_name(
    disposition: DiagnosticArtifactImportDisposition,
) -> &'static str {
    match disposition {
        DiagnosticArtifactImportDisposition::Committed => "committed",
        DiagnosticArtifactImportDisposition::CommittedUnavailable => "committed_unavailable",
        DiagnosticArtifactImportDisposition::Existing => "existing",
        DiagnosticArtifactImportDisposition::Rematerialized => "rematerialized",
    }
}

fn parse_diagnostic_artifact_import_disposition(
    value: &str,
) -> Result<DiagnosticArtifactImportDisposition, StoreError> {
    match value {
        "committed" => Ok(DiagnosticArtifactImportDisposition::Committed),
        "committed_unavailable" => Ok(DiagnosticArtifactImportDisposition::CommittedUnavailable),
        "existing" => Ok(DiagnosticArtifactImportDisposition::Existing),
        "rematerialized" => Ok(DiagnosticArtifactImportDisposition::Rematerialized),
        other => Err(StoreError::Integrity(format!(
            "unknown diagnostic artifact import outcome {other}"
        ))),
    }
}

fn diagnostic_artifact_import_preflight(
    connection: &Connection,
    import_id: &str,
    artifact_id: &Sha256Digest,
    contract_schema: &str,
    canonical_bytes_sha256: &Sha256Digest,
    canonical_bytes_length: u64,
    _imported_at: &str,
) -> Result<Option<DiagnosticArtifactImportReceipt>, StoreError> {
    let existing = connection
        .query_row(
            "SELECT artifact_id, contract_schema, canonical_bytes_sha256,
                    canonical_bytes_length, outcome, imported_at
             FROM diagnostic_artifact_import_events WHERE import_id = ?1",
            [import_id],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, i64>(3)?,
                    row.get::<_, String>(4)?,
                    row.get::<_, String>(5)?,
                ))
            },
        )
        .optional()?;
    let Some((
        stored_artifact_id,
        stored_contract_schema,
        stored_digest,
        stored_length,
        outcome,
        stored_imported_at,
    )) = existing
    else {
        return Ok(None);
    };
    if stored_artifact_id != artifact_id.as_str()
        || stored_contract_schema != contract_schema
        || stored_digest != canonical_bytes_sha256.as_str()
        || u64::try_from(stored_length).ok() != Some(canonical_bytes_length)
    {
        return Err(StoreError::ReplayConflict(format!(
            "diagnostic artifact import {import_id} was reused for different evidence"
        )));
    }
    Ok(Some(DiagnosticArtifactImportReceipt {
        import_id: import_id.to_owned(),
        artifact_id: artifact_id.clone(),
        contract_schema: stored_contract_schema,
        canonical_bytes_sha256: canonical_bytes_sha256.clone(),
        canonical_bytes_length,
        disposition: parse_diagnostic_artifact_import_disposition(&outcome)?,
        imported_at: stored_imported_at,
    }))
}

#[allow(clippy::too_many_arguments)] // One immutable receipt row binds every exact import field.
fn insert_diagnostic_artifact_import_event(
    transaction: &Transaction<'_>,
    import_id: &str,
    artifact_id: &Sha256Digest,
    contract_schema: &str,
    canonical_bytes_sha256: &Sha256Digest,
    canonical_bytes_length: u64,
    disposition: DiagnosticArtifactImportDisposition,
    imported_at: &str,
) -> Result<(), StoreError> {
    let canonical_bytes_length = i64::try_from(canonical_bytes_length)
        .map_err(|_| StoreError::Invariant("diagnostic artifact length overflowed".into()))?;
    transaction.execute(
        "INSERT INTO diagnostic_artifact_import_events (
            import_id, artifact_id, contract_schema, canonical_bytes_sha256,
            canonical_bytes_length, outcome, imported_at
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![
            import_id,
            artifact_id.as_str(),
            contract_schema,
            canonical_bytes_sha256.as_str(),
            canonical_bytes_length,
            diagnostic_artifact_import_disposition_name(disposition),
            imported_at,
        ],
    )?;
    Ok(())
}

fn canonical_document_schema(document: &CanonicalDocument) -> Result<String, StoreError> {
    let value: Value = serde_json::from_slice(document.as_bytes())
        .map_err(|error| StoreError::CanonicalJson(error.to_string()))?;
    value
        .as_object()
        .and_then(|object| object.get("schema"))
        .and_then(Value::as_str)
        .filter(|schema| !schema.is_empty())
        .map(str::to_owned)
        .ok_or_else(|| {
            StoreError::Invariant(
                "diagnostic artifact canonical document has no nonempty top-level schema".into(),
            )
        })
}

fn validate_diagnostic_artifact_document(
    artifact_id: &Sha256Digest,
    contract_schema: &str,
    canonical_bytes: &CanonicalDocument,
) -> Result<(), StoreError> {
    validate_bounded_identity("diagnostic artifact contract_schema", contract_schema)?;
    if canonical_document_schema(canonical_bytes)? != contract_schema {
        return Err(StoreError::Invariant(format!(
            "diagnostic artifact {artifact_id} contract schema disagrees with its canonical bytes"
        )));
    }
    Ok(())
}

fn insert_diagnostic_artifact_commitment(
    transaction: &Transaction<'_>,
    artifact_id: &Sha256Digest,
    contract_schema: &str,
    canonical_bytes: &CanonicalDocument,
    committed_at: &str,
) -> Result<(), StoreError> {
    validate_diagnostic_artifact_document(artifact_id, contract_schema, canonical_bytes)?;
    if chrono::DateTime::parse_from_rfc3339(committed_at).is_err() {
        return Err(StoreError::Invariant(
            "diagnostic artifact committed_at is not RFC 3339".into(),
        ));
    }
    let byte_length = i64::try_from(canonical_bytes.as_bytes().len())
        .map_err(|_| StoreError::Invariant("diagnostic artifact length overflowed".into()))?;
    transaction.execute(
        "INSERT INTO diagnostic_artifact_commitments (
            artifact_id, contract_schema, canonical_bytes_sha256,
            canonical_bytes_length, committed_at
         ) VALUES (?1, ?2, ?3, ?4, ?5)",
        params![
            artifact_id.as_str(),
            contract_schema,
            canonical_bytes.digest(),
            byte_length,
            committed_at,
        ],
    )?;
    transaction.execute(
        "INSERT INTO diagnostic_artifact_payloads (
            artifact_id, canonical_bytes
         ) VALUES (?1, ?2)",
        params![artifact_id.as_str(), canonical_bytes.as_bytes()],
    )?;
    Ok(())
}

fn diagnostic_artifact_id_for_run_on_connection(
    connection: &Connection,
    run_id: &str,
) -> Result<Option<Sha256Digest>, StoreError> {
    let artifact_id = connection
        .query_row(
            "SELECT artifact_id FROM local_diagnostic_artifact_origins WHERE run_id = ?1",
            [run_id],
            |row| row.get::<_, String>(0),
        )
        .optional()?;
    artifact_id
        .map(|value| {
            Sha256Digest::parse(value).map_err(|error| {
                StoreError::Integrity(format!(
                    "local diagnostic artifact for run {run_id} has invalid identity: {error}"
                ))
            })
        })
        .transpose()
}

fn validate_local_diagnostic_artifact_provenance(
    artifact: &DiagnosticArtifactCommitInput,
    run: &RunInput,
) -> Result<(), StoreError> {
    validate_local_diagnostic_artifact_provenance_fields(
        &artifact.canonical_bytes,
        &run.run_id,
        &run.request_id,
        &run.profile_id,
        &run.profile_version,
        &run.profile_digest,
        &artifact.local_origin.completed_at,
    )
}

fn validate_local_diagnostic_artifact_provenance_fields(
    canonical_bytes: &CanonicalDocument,
    run_id: &str,
    request_id: &str,
    profile_id: &str,
    profile_version: &str,
    profile_digest: &str,
    completed_at: &str,
) -> Result<(), StoreError> {
    let value: Value = serde_json::from_slice(canonical_bytes.as_bytes())
        .map_err(|error| StoreError::CanonicalJson(error.to_string()))?;
    let string_at = |pointer: &str| {
        value
            .pointer(pointer)
            .and_then(Value::as_str)
            .ok_or_else(|| {
                StoreError::Invariant(format!(
                    "local diagnostic artifact has no string provenance field {pointer}"
                ))
            })
    };
    let artifact_run_id = string_at("/run_id")?;
    let artifact_request_id = string_at("/request_id")?;
    let artifact_profile_id = string_at("/profile/id")?;
    let artifact_profile_version = string_at("/profile/version")?;
    let artifact_profile_digest = string_at("/profile/digest")?;
    let artifact_completed_at = string_at("/completed_at")?;
    let origin_completed_at = chrono::DateTime::parse_from_rfc3339(completed_at).map_err(|_| {
        StoreError::Invariant(
            "local diagnostic artifact origin completed_at is not RFC 3339".into(),
        )
    })?;
    let artifact_completed_at = chrono::DateTime::parse_from_rfc3339(artifact_completed_at)
        .map_err(|_| {
            StoreError::Invariant("local diagnostic artifact completed_at is not RFC 3339".into())
        })?;
    if artifact_run_id != run_id
        || artifact_request_id != request_id
        || artifact_profile_id != profile_id
        || artifact_profile_version != profile_version
        || artifact_profile_digest != profile_digest
        || artifact_completed_at != origin_completed_at
    {
        return Err(StoreError::Invariant(
            "local diagnostic artifact run, request, or profile provenance or completion time differs from its origin".into(),
        ));
    }
    Ok(())
}

fn insert_local_diagnostic_artifact<T>(
    transaction: &Transaction<'_>,
    collection: &CollectionInput,
    completion: &AdmittedCollectionCompletion<T>,
    artifact: &DiagnosticArtifactCommitInput,
) -> Result<(), StoreError> {
    if artifact.local_origin.run_id != collection.run.run_id {
        return Err(StoreError::Invariant(
            "local diagnostic artifact run differs from its admitted collection".into(),
        ));
    }
    validate_local_diagnostic_artifact_provenance(artifact, &collection.run)?;
    let evaluation_id = artifact
        .local_origin
        .evaluation_id
        .as_deref()
        .ok_or_else(|| {
            StoreError::Invariant(
                "admitted diagnostic artifact requires an exact evaluation origin".into(),
            )
        })?;
    let matching_evaluations = completion
        .evaluations
        .iter()
        .filter(|input| input.evaluation.evaluation_id == evaluation_id)
        .collect::<Vec<_>>();
    let [evaluation] = matching_evaluations.as_slice() else {
        return Err(StoreError::Invariant(
            "local diagnostic artifact requires exactly one evaluation in the same completion"
                .into(),
        ));
    };
    if evaluation.evaluation.trigger_run_id.as_deref()
        != Some(artifact.local_origin.run_id.as_str())
    {
        return Err(StoreError::Invariant(
            "local diagnostic artifact evaluation is not triggered by its bound run".into(),
        ));
    }
    insert_local_diagnostic_artifact_rows(transaction, artifact)
}

fn validate_run_only_diagnostic_artifact(
    collection: &CollectionInput,
    artifact: &DiagnosticArtifactCommitInput,
) -> Result<(), StoreError> {
    if artifact.local_origin.run_id != collection.run.run_id {
        return Err(StoreError::Invariant(
            "run-only diagnostic artifact differs from its non-success collection run".into(),
        ));
    }
    if artifact.local_origin.evaluation_id.is_some() {
        return Err(StoreError::Invariant(
            "run-only diagnostic artifact cannot claim an evaluation origin".into(),
        ));
    }
    validate_local_diagnostic_artifact_provenance(artifact, &collection.run)
}

fn insert_run_only_diagnostic_artifact(
    transaction: &Transaction<'_>,
    collection: &CollectionInput,
    artifact: &DiagnosticArtifactCommitInput,
) -> Result<(), StoreError> {
    validate_run_only_diagnostic_artifact(collection, artifact)?;
    insert_local_diagnostic_artifact_rows(transaction, artifact)
}

fn fail_non_success_after_artifact_insert_for_test() -> bool {
    #[cfg(test)]
    {
        FAIL_NON_SUCCESS_AFTER_ARTIFACT_INSERT.with(std::cell::Cell::take)
    }
    #[cfg(not(test))]
    {
        false
    }
}

fn insert_local_diagnostic_artifact_rows(
    transaction: &Transaction<'_>,
    artifact: &DiagnosticArtifactCommitInput,
) -> Result<(), StoreError> {
    let committed_at = now_utc();
    insert_diagnostic_artifact_commitment(
        transaction,
        &artifact.artifact_id,
        &artifact.contract_schema,
        &artifact.canonical_bytes,
        &committed_at,
    )?;
    transaction.execute(
        "INSERT INTO local_diagnostic_artifact_origins (
            artifact_id, run_id, evaluation_id, completed_at
         ) VALUES (?1, ?2, ?3, ?4)",
        params![
            artifact.artifact_id.as_str(),
            artifact.local_origin.run_id,
            artifact.local_origin.evaluation_id,
            artifact.local_origin.completed_at,
        ],
    )?;
    Ok(())
}

#[allow(clippy::too_many_lines)] // Keep exact commitment/origin reopening in one fail-closed audit.
fn diagnostic_artifact_commitment_on_connection(
    connection: &Connection,
    artifact_id: &Sha256Digest,
) -> Result<Option<DiagnosticArtifactCommitment>, StoreError> {
    let row = connection
        .query_row(
            "SELECT artifact_sequence, artifact_id, contract_schema,
                    canonical_bytes_sha256, canonical_bytes_length, committed_at
             FROM diagnostic_artifact_commitments WHERE artifact_id = ?1",
            [artifact_id.as_str()],
            |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, i64>(4)?,
                    row.get::<_, String>(5)?,
                ))
            },
        )
        .optional()?;
    let Some((sequence, stored_id, contract_schema, bytes_digest, byte_length, committed_at)) = row
    else {
        return Ok(None);
    };
    if sequence <= 0 || byte_length <= 0 {
        return Err(StoreError::Integrity(format!(
            "diagnostic artifact {stored_id} has a nonpositive sequence or byte length"
        )));
    }
    validate_bounded_identity(
        "persisted diagnostic artifact contract_schema",
        &contract_schema,
    )
    .map_err(|error| StoreError::Integrity(error.to_string()))?;
    if chrono::DateTime::parse_from_rfc3339(&committed_at).is_err() {
        return Err(StoreError::Integrity(format!(
            "diagnostic artifact {stored_id} has invalid committed_at"
        )));
    }
    let stored_id = Sha256Digest::parse(stored_id).map_err(|error| {
        StoreError::Integrity(format!("diagnostic artifact identity is invalid: {error}"))
    })?;
    let canonical_bytes_sha256 = Sha256Digest::parse(bytes_digest).map_err(|error| {
        StoreError::Integrity(format!(
            "diagnostic artifact {stored_id} byte digest is invalid: {error}"
        ))
    })?;
    let local_origin = connection
        .query_row(
            "SELECT run_id, evaluation_id, completed_at
             FROM local_diagnostic_artifact_origins
             WHERE artifact_id = ?1",
            [stored_id.as_str()],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, Option<String>>(1)?,
                    row.get::<_, String>(2)?,
                ))
            },
        )
        .optional()?;
    let imported_origin = connection
        .query_row(
            "SELECT import_id, imported_at FROM imported_diagnostic_artifact_origins
             WHERE artifact_id = ?1",
            [stored_id.as_str()],
            |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)),
        )
        .optional()?;
    let origin = match (local_origin, imported_origin) {
        (Some((run_id, evaluation_id, completed_at)), None) => {
            let completed = chrono::DateTime::parse_from_rfc3339(&completed_at).map_err(|_| {
                StoreError::Integrity(format!(
                    "local diagnostic artifact {stored_id} has invalid completed_at"
                ))
            })?;
            let committed =
                chrono::DateTime::parse_from_rfc3339(&committed_at).expect("validated above");
            if completed > committed {
                return Err(StoreError::Integrity(format!(
                    "local diagnostic artifact {stored_id} completes after its custody commitment"
                )));
            }
            DiagnosticArtifactOrigin::Local {
                run_id,
                evaluation_id,
                completed_at,
            }
        }
        (None, Some((import_id, imported_at))) => {
            if chrono::DateTime::parse_from_rfc3339(&imported_at).is_err() {
                return Err(StoreError::Integrity(format!(
                    "diagnostic artifact {stored_id} has invalid imported_at"
                )));
            }
            DiagnosticArtifactOrigin::Imported {
                import_id,
                imported_at,
            }
        }
        (None, None) => {
            return Err(StoreError::Integrity(format!(
                "diagnostic artifact {stored_id} has no exact origin"
            )));
        }
        (Some(_), Some(_)) => {
            return Err(StoreError::Integrity(format!(
                "diagnostic artifact {stored_id} has more than one exact origin"
            )));
        }
    };
    Ok(Some(DiagnosticArtifactCommitment {
        artifact_sequence: u64::try_from(sequence)
            .map_err(|_| StoreError::Integrity("diagnostic artifact sequence overflowed".into()))?,
        artifact_id: stored_id,
        contract_schema,
        canonical_bytes_sha256,
        canonical_bytes_length: u64::try_from(byte_length).map_err(|_| {
            StoreError::Integrity("diagnostic artifact byte length overflowed".into())
        })?,
        committed_at,
        origin,
    }))
}

fn diagnostic_artifact_on_connection(
    connection: &Connection,
    artifact_id: &Sha256Digest,
    supported_contract_schemas: &[&str],
) -> Result<DiagnosticArtifactLookup, StoreError> {
    let Some(commitment) = diagnostic_artifact_commitment_on_connection(connection, artifact_id)?
    else {
        return Ok(DiagnosticArtifactLookup::NotFound);
    };
    let schema_support =
        if supported_contract_schemas.contains(&commitment.contract_schema.as_str()) {
            DiagnosticArtifactSchemaSupport::Supported
        } else {
            DiagnosticArtifactSchemaSupport::Unsupported {
                contract_schema: commitment.contract_schema.clone(),
            }
        };
    let payload = connection
        .query_row(
            "SELECT canonical_bytes FROM diagnostic_artifact_payloads
             WHERE artifact_id = ?1",
            [artifact_id.as_str()],
            |row| row.get::<_, Vec<u8>>(0),
        )
        .optional()?;
    let byte_state = match payload {
        None => DiagnosticArtifactByteState::CommittedUnavailable,
        Some(bytes) => {
            let actual_length = u64::try_from(bytes.len())
                .map_err(|_| StoreError::Integrity("artifact byte length overflowed".into()))?;
            let actual_digest = sha256_digest(&bytes);
            if actual_length != commitment.canonical_bytes_length {
                DiagnosticArtifactByteState::Corrupt {
                    reason: format!(
                        "stored byte length {actual_length} differs from committed {}",
                        commitment.canonical_bytes_length
                    ),
                }
            } else if actual_digest != commitment.canonical_bytes_sha256.as_str() {
                DiagnosticArtifactByteState::Corrupt {
                    reason: format!(
                        "stored byte digest {actual_digest} differs from committed {}",
                        commitment.canonical_bytes_sha256
                    ),
                }
            } else {
                match CanonicalDocument::from_canonical_bytes(bytes) {
                    Err(error) => DiagnosticArtifactByteState::Corrupt {
                        reason: format!("stored bytes are not canonical JSON: {error}"),
                    },
                    Ok(document) => match canonical_document_schema(&document) {
                        Ok(schema) if schema == commitment.contract_schema => {
                            DiagnosticArtifactByteState::VerifiedAvailable {
                                canonical_bytes: document,
                            }
                        }
                        Ok(schema) => DiagnosticArtifactByteState::Corrupt {
                            reason: format!(
                                "stored contract schema {schema} differs from committed {}",
                                commitment.contract_schema
                            ),
                        },
                        Err(error) => DiagnosticArtifactByteState::Corrupt {
                            reason: error.to_string(),
                        },
                    },
                }
            }
        }
    };
    Ok(DiagnosticArtifactLookup::Found(DiagnosticArtifactAccess {
        commitment,
        schema_support,
        byte_state,
    }))
}

fn validate_diagnostic_artifact_invariants(
    connection: &Connection,
    scope: Scope<'_>,
) -> Result<(), StoreError> {
    // A commitment's obligations change when it is new or a new payload or
    // origin names it.
    let artifacts = scope.affected(
        "commitment.artifact_id",
        "diagnostic_artifact_commitments",
        &[
            ("diagnostic_artifact_payloads", "artifact_id"),
            ("local_diagnostic_artifact_origins", "artifact_id"),
            ("imported_diagnostic_artifact_origins", "artifact_id"),
        ],
    );
    validate_diagnostic_artifact_origin_cardinality(connection, &artifacts)?;
    validate_diagnostic_artifact_import_history(connection, scope)?;
    validate_local_diagnostic_artifact_origin_modes(connection, scope)?;
    validate_local_diagnostic_artifact_provenance_history(connection, &artifacts)
}

fn validate_diagnostic_artifact_import_history(
    connection: &Connection,
    scope: Scope<'_>,
) -> Result<(), StoreError> {
    let new_events = scope.new_rows("diagnostic_artifact_import_events", "event");
    // A receipt's correspondence changes when it is new or a new commitment
    // or import origin matches it.
    let events = scope.affected_with(
        "event.import_id",
        "diagnostic_artifact_import_events",
        &[("imported_diagnostic_artifact_origins", "import_id")],
        &[format!(
            "SELECT named.import_id FROM diagnostic_artifact_import_events AS named \
             WHERE named.artifact_id IN (SELECT child.artifact_id FROM \
             diagnostic_artifact_commitments AS child WHERE {})",
            scope.new_rows("diagnostic_artifact_commitments", "child"),
        )],
    );
    let invalid_correspondence: Option<(String, String)> = connection
        .query_row(
            &format!(
                "SELECT event.import_id, event.artifact_id
             FROM diagnostic_artifact_import_events AS event
             LEFT JOIN diagnostic_artifact_commitments AS commitment
               ON commitment.artifact_id = event.artifact_id
             LEFT JOIN imported_diagnostic_artifact_origins AS origin
               ON origin.import_id = event.import_id
             WHERE {events} AND (commitment.artifact_id IS NULL
                OR event.contract_schema <> commitment.contract_schema
                OR event.canonical_bytes_sha256 <> commitment.canonical_bytes_sha256
                OR event.canonical_bytes_length <> commitment.canonical_bytes_length
                OR (
                    event.outcome IN ('committed', 'committed_unavailable')
                    AND (
                        origin.artifact_id IS NULL
                        OR origin.artifact_id <> event.artifact_id
                        OR origin.imported_at <> event.imported_at
                        OR origin.initial_outcome <> event.outcome
                        OR commitment.committed_at <> event.imported_at
                    )
                )
                OR (
                    event.outcome IN ('existing', 'rematerialized')
                    AND origin.artifact_id IS NOT NULL
                ))
             ORDER BY event.import_sequence
             LIMIT 1"
            ),
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;
    if let Some((import_id, artifact_id)) = invalid_correspondence {
        return Err(StoreError::Integrity(format!(
            "diagnostic artifact import receipt {import_id} does not exactly correspond to commitment {artifact_id} and its custody origin"
        )));
    }

    let mut statement = connection.prepare(&format!(
        "SELECT import_id, imported_at
         FROM diagnostic_artifact_import_events AS event
         WHERE {new_events}
         ORDER BY import_sequence",
    ))?;
    let events = statement
        .query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    for (import_id, imported_at) in events {
        if chrono::DateTime::parse_from_rfc3339(&imported_at).is_err() {
            return Err(StoreError::Integrity(format!(
                "diagnostic artifact import receipt {import_id} has invalid imported_at"
            )));
        }
    }
    Ok(())
}

fn validate_diagnostic_artifact_origin_cardinality(
    connection: &Connection,
    artifacts: &str,
) -> Result<(), StoreError> {
    let invalid_origin: Option<(String, i64)> = connection
        .query_row(
            &format!(
                "SELECT commitment.artifact_id,
                    (SELECT COUNT(*) FROM local_diagnostic_artifact_origins AS local
                     WHERE local.artifact_id = commitment.artifact_id)
                  + (SELECT COUNT(*) FROM imported_diagnostic_artifact_origins AS imported
                     WHERE imported.artifact_id = commitment.artifact_id) AS origin_count
             FROM diagnostic_artifact_commitments AS commitment
             WHERE {artifacts} AND (
                    (SELECT COUNT(*) FROM local_diagnostic_artifact_origins AS local
                     WHERE local.artifact_id = commitment.artifact_id)
                  + (SELECT COUNT(*) FROM imported_diagnostic_artifact_origins AS imported
                     WHERE imported.artifact_id = commitment.artifact_id)
                   ) <> 1
             ORDER BY commitment.artifact_sequence LIMIT 1"
            ),
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;
    if let Some((artifact_id, count)) = invalid_origin {
        return Err(StoreError::Integrity(format!(
            "diagnostic artifact {artifact_id} requires exactly one origin; found {count}"
        )));
    }
    Ok(())
}

fn validate_local_diagnostic_artifact_origin_modes(
    connection: &Connection,
    scope: Scope<'_>,
) -> Result<(), StoreError> {
    let new_origins = scope.new_rows("local_diagnostic_artifact_origins", "local");
    // A run-only origin can be invalidated by the origin itself or by a new
    // evaluation of its run; new submissions, statuses, and acknowledgments
    // only add the evidence it requires.
    let run_only_origins = scope.affected(
        "local.run_id",
        "local_diagnostic_artifact_origins",
        &[("evaluation_runs", "trigger_run_id")],
    );
    let invalid_evaluated_local: Option<String> = connection
        .query_row(
            &format!(
                "SELECT local.artifact_id
             FROM local_diagnostic_artifact_origins AS local
             LEFT JOIN evaluation_runs AS evaluation
               ON evaluation.evaluation_id = local.evaluation_id
             WHERE {new_origins} AND local.evaluation_id IS NOT NULL
               AND (
                    evaluation.evaluation_id IS NULL
                 OR evaluation.trigger_run_id IS NOT local.run_id
               )
             ORDER BY local.artifact_id LIMIT 1"
            ),
            [],
            |row| row.get(0),
        )
        .optional()?;
    if let Some(artifact_id) = invalid_evaluated_local {
        return Err(StoreError::Integrity(format!(
            "local diagnostic artifact {artifact_id} run/evaluation linkage disagrees"
        )));
    }
    // `trigger_run_id` is unindexed; a run newer than the frontier can only
    // be named by evaluations newer than it, so only that range is read.
    let any_evaluation = "EXISTS (SELECT 1 FROM evaluation_runs AS evaluation
                          WHERE evaluation.trigger_run_id = local.run_id)";
    let run_has_evaluation = match scope.frontier() {
        Some(frontier) => format!(
            "(CASE WHEN run.rowid > {} THEN EXISTS (SELECT 1 FROM evaluation_runs AS evaluation
                  NOT INDEXED
                  WHERE evaluation.trigger_run_id = local.run_id AND evaluation.rowid > {})
              ELSE {any_evaluation} END)",
            frontier.max_rowid("watcher_runs").unwrap_or(i64::MIN),
            frontier.max_rowid("evaluation_runs").unwrap_or(i64::MIN),
        ),
        None => any_evaluation.to_owned(),
    };
    let invalid_run_only_local: Option<String> = connection
        .query_row(
            &format!(
                "SELECT local.artifact_id
             FROM local_diagnostic_artifact_origins AS local
             JOIN watcher_runs AS run ON run.run_id = local.run_id
             WHERE {run_only_origins} AND local.evaluation_id IS NULL
               AND (
                    {run_has_evaluation}
                 OR (
                        run.acquisition_outcome = 'response'
                    AND NOT EXISTS (
                        SELECT 1 FROM raw_submissions AS submission
                        WHERE submission.run_id = local.run_id
                          AND submission.admission_outcome = 'rejected'
                    )
                 )
                 OR NOT EXISTS (
                        SELECT 1 FROM status_events AS status
                        WHERE status.run_id = local.run_id
                          AND status.component_kind = 'instance'
                          AND status.component_id = run.instance_id
                    )
                 OR NOT EXISTS (
                        SELECT 1 FROM provider_intake_acknowledgments AS acknowledgment
                        WHERE acknowledgment.run_id = local.run_id
                    )
               )
             ORDER BY local.artifact_id LIMIT 1"
            ),
            [],
            |row| row.get(0),
        )
        .optional()?;
    if let Some(artifact_id) = invalid_run_only_local {
        return Err(StoreError::Integrity(format!(
            "run-only diagnostic artifact {artifact_id} is not bound to one canonical non-success run"
        )));
    }
    Ok(())
}

fn validate_local_diagnostic_artifact_provenance_history(
    connection: &Connection,
    artifacts: &str,
) -> Result<(), StoreError> {
    let mut statement = connection.prepare(&format!(
        "SELECT artifact_id FROM diagnostic_artifact_commitments AS commitment
         WHERE {artifacts}
         ORDER BY artifact_sequence",
    ))?;
    let artifact_ids = statement
        .query_map([], |row| row.get::<_, String>(0))?
        .collect::<Result<Vec<_>, _>>()?;
    for value in artifact_ids {
        let artifact_id = Sha256Digest::parse(value).map_err(|error| {
            StoreError::Integrity(format!("diagnostic artifact identity is invalid: {error}"))
        })?;
        let Some(commitment) =
            diagnostic_artifact_commitment_on_connection(connection, &artifact_id)?
        else {
            return Err(StoreError::Integrity(format!(
                "diagnostic artifact index lost commitment {artifact_id}"
            )));
        };
        let DiagnosticArtifactOrigin::Local {
            run_id,
            completed_at,
            ..
        } = &commitment.origin
        else {
            continue;
        };
        let payload = connection
            .query_row(
                "SELECT canonical_bytes FROM diagnostic_artifact_payloads
                 WHERE artifact_id = ?1",
                [artifact_id.as_str()],
                |row| row.get::<_, Vec<u8>>(0),
            )
            .optional()?;
        let Some(payload) = payload else {
            continue;
        };
        let Ok(document) = CanonicalDocument::from_canonical_bytes(payload) else {
            continue;
        };
        let run_binding = connection
            .query_row(
                "SELECT request_id, profile_id, profile_version, profile_digest
                 FROM watcher_runs WHERE run_id = ?1",
                [run_id],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, String>(3)?,
                    ))
                },
            )
            .optional()?
            .ok_or_else(|| {
                StoreError::Integrity(format!(
                    "local diagnostic artifact {artifact_id} names missing run {run_id}"
                ))
            })?;
        validate_local_diagnostic_artifact_provenance_fields(
            &document,
            run_id,
            &run_binding.0,
            &run_binding.1,
            &run_binding.2,
            &run_binding.3,
            completed_at,
        )
        .map_err(|error| {
            StoreError::Integrity(format!(
                "local diagnostic artifact {artifact_id} provenance is invalid: {error}"
            ))
        })?;
    }
    Ok(())
}

// Start with current references so historical citations and unrelated reports
// cannot drive this lookup. Inner-join predicates and result ordering stay exact.
const EXPIRED_CITATIONS_SQL: &str = "SELECT DISTINCT report.report_sequence, report.report_id, report.instance_id,
                        report.profile_id, report.profile_version, report.profile_digest,
                        report.observed_at, report.received_at, report.report_status,
                        report.canonical_json, report.semantic_digest
                 FROM finding_current AS current
                 CROSS JOIN finding_evidence AS evidence ON evidence.event_id = current.latest_event_id
                 CROSS JOIN admitted_reports AS report
                   ON report.report_id = evidence.report_id
                  AND report.semantic_digest = evidence.report_semantic_digest
                 WHERE report.instance_id = ?1 AND report.source_expired = 1
                 ORDER BY report.report_sequence";

fn evidence_snapshot_from_connection(
    connection: &Connection,
    instance_ids: &[String],
) -> Result<EvidenceSnapshot, StoreError> {
    let mut instances = BTreeSet::new();
    instances.extend(instance_ids.iter().cloned());
    let mut watermarks = Vec::with_capacity(instances.len());
    let mut reports = Vec::new();
    let mut expired_citations = Vec::new();
    for instance_id in instances {
        let max_report_sequence: i64 = connection.query_row(
            "SELECT COALESCE(MAX(report_sequence), 0)
             FROM admitted_reports WHERE instance_id = ?1",
            [&instance_id],
            |row| row.get(0),
        )?;
        let watermark_received_at = if max_report_sequence == 0 {
            None
        } else {
            connection.query_row(
                "SELECT received_at FROM admitted_reports
                 WHERE instance_id = ?1 AND report_sequence = ?2",
                params![instance_id, max_report_sequence],
                |row| row.get(0),
            )?
        };
        watermarks.push(EvaluationWatermark {
            instance_id: instance_id.clone(),
            max_report_sequence,
            watermark_received_at,
        });

        // Source-expired reports are retained identities, not evidence.
        let mut statement = connection.prepare(&format!(
            "SELECT report_sequence, report_id, instance_id, profile_id,
                    profile_version, profile_digest, observed_at, received_at,
                    report_status, canonical_json, semantic_digest
             FROM admitted_reports AS report
             WHERE instance_id = ?1 AND report_sequence <= ?2 AND {}
             ORDER BY report_sequence",
            retention::full_source_condition(connection, "report")?
        ))?;
        let rows = statement.query_map(params![instance_id, max_report_sequence], |row| {
            Ok(AdmittedReportRow {
                report_sequence: row.get(0)?,
                report_id: row.get(1)?,
                instance_id: row.get(2)?,
                profile_id: row.get(3)?,
                profile_version: row.get(4)?,
                profile_digest: row.get(5)?,
                observed_at: row.get(6)?,
                received_at: row.get(7)?,
                report_status: row.get(8)?,
                canonical_json: row.get(9)?,
                semantic_digest: row.get(10)?,
            })
        })?;
        reports.extend(rows.collect::<Result<Vec<_>, _>>()?);
        if retention::holes_schema(connection)? {
            let mut statement = connection.prepare(
                EXPIRED_CITATIONS_SQL,
            )?;
            let rows = statement.query_map([&instance_id], |row| {
                Ok(AdmittedReportRow {
                    report_sequence: row.get(0)?,
                    report_id: row.get(1)?,
                    instance_id: row.get(2)?,
                    profile_id: row.get(3)?,
                    profile_version: row.get(4)?,
                    profile_digest: row.get(5)?,
                    observed_at: row.get(6)?,
                    received_at: row.get(7)?,
                    report_status: row.get(8)?,
                    canonical_json: row.get(9)?,
                    semantic_digest: row.get(10)?,
                })
            })?;
            expired_citations.extend(rows.collect::<Result<Vec<_>, _>>()?);
        }
    }
    Ok(EvidenceSnapshot {
        watermarks,
        reports,
        expired_citations,
    })
}

fn finding_snapshots_from_connection(
    connection: &Connection,
) -> Result<Vec<FindingSnapshotRow>, StoreError> {
    let mut statement = connection.prepare(
        "SELECT finding_id, instance_id, detector_id, detector_version,
                detector_digest, evaluation_revision, profile_id, profile_version,
                profile_digest, profile_semantic_id, subject_json, condition_name,
                condition_state, visibility_state,
                operator_work_state, severity, summary, limitations_json,
                safe_next_checks_json, freshness_json, basis_json, refusal_json,
                origin_mode, historical_refs_json, observed_at, received_at,
                evaluated_at, evaluation_id, evaluation_refusal_json, evidence_json
         FROM public_finding_snapshot_v3 ORDER BY finding_id",
    )?;
    let rows = statement.query_map([], |row| {
        Ok(FindingSnapshotRow {
            finding_id: row.get(0)?,
            instance_id: row.get(1)?,
            detector_id: row.get(2)?,
            detector_version: row.get(3)?,
            detector_digest: row.get(4)?,
            evaluation_revision: row.get(5)?,
            profile_id: row.get(6)?,
            profile_version: row.get(7)?,
            profile_digest: row.get(8)?,
            profile_semantic_id: row.get(9)?,
            subject_json: row.get(10)?,
            condition_name: row.get(11)?,
            condition_state: row.get(12)?,
            visibility_state: row.get(13)?,
            operator_work_state: row.get(14)?,
            severity: row.get(15)?,
            summary: row.get(16)?,
            limitations_json: row.get(17)?,
            safe_next_checks_json: row.get(18)?,
            freshness_json: row.get(19)?,
            basis_json: row.get(20)?,
            refusal_json: row.get(21)?,
            origin_mode: row.get(22)?,
            historical_refs_json: row.get(23)?,
            observed_at: row.get(24)?,
            received_at: row.get(25)?,
            evaluated_at: row.get(26)?,
            evaluation_id: row.get(27)?,
            evaluation_refusal_json: row.get(28)?,
            evidence_json: row.get(29)?,
        })
    })?;
    rows.collect::<Result<Vec<_>, _>>()
        .map_err(StoreError::from)
}

fn configure_connection(connection: &Connection, on_disk: bool) -> Result<(), StoreError> {
    connection.pragma_update(None, "foreign_keys", "ON")?;
    // With recursive triggers off, the implicit DELETE of an INSERT OR REPLACE
    // does not fire DELETE triggers, which would let a direct-SQL writer replace
    // an append-only parent row (run/submission/admission) and silently
    // invalidate the report->admission-context binding. Enabling it makes the
    // immutability triggers, and therefore that binding, hold against REPLACE.
    connection.pragma_update(None, "recursive_triggers", "ON")?;
    connection.busy_timeout(std::time::Duration::from_secs(5))?;
    if on_disk {
        connection.pragma_update(None, "journal_mode", "WAL")?;
        connection.pragma_update(None, "synchronous", "NORMAL")?;
    }
    Ok(())
}

fn initialize_connection(connection: &mut Connection) -> Result<(), StoreError> {
    let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
    transaction.execute_batch(SCHEMA)?;
    transaction.execute(
        "INSERT INTO schema_metadata (
            singleton, product, schema_version, schema_artifact_digest, initialized_at
         ) VALUES (1, 'nq-ng', ?1, ?2, ?3)",
        params![SCHEMA_VERSION, schema_artifact_digest(), now_utc()],
    )?;
    transaction.commit()?;
    Ok(())
}

/// Digest of the exact `schema.sql` artifact compiled into this binary. Stored
/// at creation and compared at startup so a database created by a different
/// schema revision is refused rather than opened and misread.
#[must_use]
pub fn schema_artifact_digest() -> String {
    sha256_digest(SCHEMA.as_bytes())
}

fn now_utc() -> String {
    Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true)
}

fn validate_v3_upgrade_source_connection(connection: &Connection) -> Result<(), StoreError> {
    let version = pragma_i64(connection, "user_version")?;
    if version != 3 {
        return Err(StoreError::SchemaVersionMismatch {
            found: version,
            supported: 3,
        });
    }
    let application_id = pragma_i64(connection, "application_id")?;
    if application_id != APPLICATION_ID {
        return Err(StoreError::ApplicationIdMismatch {
            found: application_id,
            expected: APPLICATION_ID,
        });
    }
    let metadata: (i64, String) = connection.query_row(
        "SELECT schema_version, schema_artifact_digest
         FROM schema_metadata WHERE singleton = 1",
        [],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    if metadata.0 != 3 || metadata.1 != SCHEMA_V3_ARTIFACT_DIGEST {
        return Err(StoreError::Integrity(
            "schema-v3 metadata does not identify the exact qualified v0.1.0 schema artifact"
                .into(),
        ));
    }
    if sha256_digest(SCHEMA_V3.as_bytes()) != SCHEMA_V3_ARTIFACT_DIGEST {
        return Err(StoreError::Integrity(
            "compiled schema_v3.sql does not match its pinned release digest".into(),
        ));
    }
    let quick_check: String =
        connection.query_row("PRAGMA quick_check(1)", [], |row| row.get(0))?;
    if quick_check != "ok" {
        return Err(StoreError::Integrity(quick_check));
    }
    let foreign_key_failures: i64 =
        connection.query_row("SELECT COUNT(*) FROM pragma_foreign_key_check", [], |row| {
            row.get(0)
        })?;
    if foreign_key_failures != 0 {
        return Err(StoreError::Integrity(format!(
            "{foreign_key_failures} schema-v3 foreign-key violations"
        )));
    }
    let expected = EXPECTED_SCHEMA_V3_FINGERPRINT.as_ref().map_err(|error| {
        StoreError::Integrity(format!(
            "compiled v3 schema cannot be fingerprinted: {error}"
        ))
    })?;
    let actual = schema_fingerprint(connection)?;
    if &actual != expected {
        return Err(StoreError::Integrity(format!(
            "schema-v3 definition fingerprint {actual} differs from exact qualified v0.1.0 {expected}"
        )));
    }
    validate_stored_digests(connection, Scope::FULL)?;
    validate_all_admission_context_digests(connection)?;
    validate_refusal_invariants(connection, Scope::FULL)?;
    validate_run_results(connection, Scope::FULL)?;
    validate_evaluation_refusal_invariants(connection, Scope::FULL)?;
    validate_admitted_report_associations_connection(connection, Scope::FULL)?;
    validate_status_sequence_lower_bound(connection, Scope::FULL)?;
    validate_projection_invariants(connection, Scope::FULL)
}

fn validate_v4_upgrade_source_connection(connection: &Connection) -> Result<(), StoreError> {
    let version = pragma_i64(connection, "user_version")?;
    if version != 4 {
        return Err(StoreError::SchemaVersionMismatch {
            found: version,
            supported: 4,
        });
    }
    let application_id = pragma_i64(connection, "application_id")?;
    if application_id != APPLICATION_ID {
        return Err(StoreError::ApplicationIdMismatch {
            found: application_id,
            expected: APPLICATION_ID,
        });
    }
    let metadata: (i64, String) = connection.query_row(
        "SELECT schema_version, schema_artifact_digest
         FROM schema_metadata WHERE singleton = 1",
        [],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    if metadata.0 != 4 || metadata.1 != SCHEMA_V4_ARTIFACT_DIGEST {
        return Err(StoreError::Integrity(
            "schema-v4 metadata does not identify the exact qualified schema artifact".into(),
        ));
    }
    if sha256_digest(SCHEMA_V4.as_bytes()) != SCHEMA_V4_ARTIFACT_DIGEST {
        return Err(StoreError::Integrity(
            "compiled schema_v4.sql does not match its pinned digest".into(),
        ));
    }
    let quick_check: String =
        connection.query_row("PRAGMA quick_check(1)", [], |row| row.get(0))?;
    if quick_check != "ok" {
        return Err(StoreError::Integrity(quick_check));
    }
    let foreign_key_failures: i64 =
        connection.query_row("SELECT COUNT(*) FROM pragma_foreign_key_check", [], |row| {
            row.get(0)
        })?;
    if foreign_key_failures != 0 {
        return Err(StoreError::Integrity(format!(
            "{foreign_key_failures} schema-v4 foreign-key violations"
        )));
    }
    let expected = EXPECTED_SCHEMA_V4_FINGERPRINT.as_ref().map_err(|error| {
        StoreError::Integrity(format!(
            "compiled v4 schema cannot be fingerprinted: {error}"
        ))
    })?;
    let actual = schema_fingerprint(connection)?;
    if &actual != expected {
        return Err(StoreError::Integrity(format!(
            "schema-v4 definition fingerprint {actual} differs from exact qualified v4 {expected}"
        )));
    }
    validate_stored_digests(connection, Scope::FULL)?;
    validate_upgrade_receipts(connection)?;
    validate_all_admission_context_digests(connection)?;
    validate_local_provider_admissions(connection)?;
    validate_provider_intake_invariants(connection, Scope::FULL)?;
    validate_refusal_invariants(connection, Scope::FULL)?;
    validate_run_results(connection, Scope::FULL)?;
    validate_evaluation_refusal_invariants(connection, Scope::FULL)?;
    validate_admitted_report_associations_connection(connection, Scope::FULL)?;
    validate_status_sequence_lower_bound(connection, Scope::FULL)?;
    validate_projection_invariants(connection, Scope::FULL)
}

fn validate_admitted_report_associations_connection(
    connection: &Connection,
    scope: Scope<'_>,
) -> Result<(), StoreError> {
    let new_reports = scope.new_rows("admitted_reports", "report");
    let invalid_sequence: Option<i64> = connection
        .query_row(
            &format!(
                "SELECT report_sequence FROM admitted_reports AS report
             WHERE {new_reports} AND report_sequence <= 0 ORDER BY report_sequence LIMIT 1"
            ),
            [],
            |row| row.get(0),
        )
        .optional()?;
    if let Some(sequence) = invalid_sequence {
        return Err(StoreError::Integrity(format!(
            "admitted report sequence must be positive; found {sequence}"
        )));
    }
    let wrong_count: Option<(String, i64)> = connection
        .query_row(
            &format!(
                "SELECT submission.submission_id, COUNT(report.report_id)
             FROM raw_submissions AS submission
             LEFT JOIN admitted_reports AS report
               ON report.submission_id = submission.submission_id
             WHERE submission.admission_outcome = 'admitted' AND {}
             GROUP BY submission.submission_id
             HAVING COUNT(report.report_id) <> 1
             ORDER BY submission.submission_id LIMIT 1",
                scope.affected(
                    "submission.submission_id",
                    "raw_submissions",
                    &[("admitted_reports", "submission_id")],
                )
            ),
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;
    if let Some((submission_id, count)) = wrong_count {
        return Err(StoreError::Integrity(format!(
            "admitted submission {submission_id} requires exactly one report; found {count}"
        )));
    }
    let broken: Option<String> = connection
        .query_row(
            &format!(
                "SELECT report.report_id
             FROM admitted_reports AS report
             LEFT JOIN raw_submissions AS submission
               ON submission.submission_id = report.submission_id
             LEFT JOIN watcher_runs AS run ON run.run_id = submission.run_id
             LEFT JOIN admission_records AS admission
               ON admission.admission_id = run.admission_id
             WHERE {new_reports} AND (submission.submission_id IS NULL
                OR submission.admission_outcome <> 'admitted'
                OR run.run_id IS NULL OR admission.admission_id IS NULL
                OR report.instance_id IS NOT run.instance_id
                OR report.instance_id IS NOT admission.instance_id
                OR report.profile_id IS NOT run.profile_id
                OR report.profile_version IS NOT run.profile_version
                OR report.profile_digest IS NOT run.profile_digest
                OR report.profile_id IS NOT admission.profile_id
                OR report.profile_version IS NOT admission.profile_version
                OR report.profile_digest IS NOT admission.profile_digest
                OR report.received_at IS NOT submission.received_at)
             ORDER BY {}
             LIMIT 1",
                scope.order("report", "report_id")
            ),
            [],
            |row| row.get(0),
        )
        .optional()?;
    if let Some(report_id) = broken {
        return Err(StoreError::Integrity(format!(
            "admitted report {report_id} has a broken submission/run/admission association"
        )));
    }
    Ok(())
}

fn append_digest_field(hasher: &mut Sha256, bytes: &[u8]) -> Result<(), StoreError> {
    let length = u64::try_from(bytes.len())
        .map_err(|_| StoreError::Invariant("logical-state field exceeds u64".into()))?;
    hasher.update(length.to_be_bytes());
    hasher.update(bytes);
    Ok(())
}

/// Hash the typed contents of every schema-v3 table as an order-independent
/// row multiset. This deliberately excludes SQLite page layout while retaining
/// value types, duplicate rows, `sqlite_sequence`, and every durable byte.
fn v3_logical_state_digest(connection: &Connection) -> Result<String, StoreError> {
    logical_state_digest(connection, b"nq.schema_v3.logical_state.v1\0")
}

fn v4_logical_state_digest(connection: &Connection) -> Result<String, StoreError> {
    logical_state_digest(connection, b"nq.schema_v4.logical_state.v1\0")
}

fn v5_logical_state_digest(connection: &Connection) -> Result<String, StoreError> {
    logical_state_digest(connection, b"nq.schema_v5.logical_state.v1\0")
}

fn v13_logical_state_digest(connection: &Connection) -> Result<String, StoreError> {
    logical_state_digest(connection, b"nq.schema_v13.logical_state.v1\0")
}

fn v14_logical_state_digest(connection: &Connection) -> Result<String, StoreError> {
    logical_state_digest(connection, b"nq.schema_v14.logical_state.v1\0")
}

fn v12_logical_state_digest(connection: &Connection) -> Result<String, StoreError> {
    logical_state_digest(connection, b"nq.schema_v12.logical_state.v1\0")
}

fn logical_state_digest(connection: &Connection, domain: &[u8]) -> Result<String, StoreError> {
    let mut names =
        connection.prepare("SELECT name FROM sqlite_schema WHERE type = 'table' ORDER BY name")?;
    let table_names = names
        .query_map([], |row| row.get::<_, String>(0))?
        .collect::<Result<Vec<_>, _>>()?;
    drop(names);

    let mut state = Sha256::new();
    state.update(domain);
    state.update(pragma_i64(connection, "application_id")?.to_be_bytes());
    state.update(pragma_i64(connection, "user_version")?.to_be_bytes());
    for table_name in table_names {
        append_digest_field(&mut state, table_name.as_bytes())?;
        let quoted = table_name.replace('"', "\"\"");
        let mut statement = connection.prepare(&format!("SELECT * FROM \"{quoted}\""))?;
        let column_count = statement.column_count();
        state.update(
            u64::try_from(column_count)
                .map_err(|_| StoreError::Invariant("v3 table has too many columns".into()))?
                .to_be_bytes(),
        );
        let mut rows = statement.query([])?;
        let mut row_digests = Vec::new();
        while let Some(row) = rows.next()? {
            let mut row_hasher = Sha256::new();
            row_hasher.update(b"nq.schema_v3.logical_row.v1\0");
            for index in 0..column_count {
                use rusqlite::types::ValueRef;
                match row.get_ref(index)? {
                    ValueRef::Null => row_hasher.update([0]),
                    ValueRef::Integer(value) => {
                        row_hasher.update([1]);
                        row_hasher.update(value.to_be_bytes());
                    }
                    ValueRef::Real(value) => {
                        row_hasher.update([2]);
                        row_hasher.update(value.to_bits().to_be_bytes());
                    }
                    ValueRef::Text(value) => {
                        row_hasher.update([3]);
                        append_digest_field(&mut row_hasher, value)?;
                    }
                    ValueRef::Blob(value) => {
                        row_hasher.update([4]);
                        append_digest_field(&mut row_hasher, value)?;
                    }
                }
            }
            row_digests.push(row_hasher.finalize());
        }
        row_digests.sort_unstable();
        state.update(
            u64::try_from(row_digests.len())
                .map_err(|_| StoreError::Invariant("v3 table has too many rows".into()))?
                .to_be_bytes(),
        );
        for row_digest in row_digests {
            state.update(row_digest);
        }
    }
    Ok(format!("sha256:{:x}", state.finalize()))
}

fn pragma_i64(connection: &Connection, pragma: &str) -> Result<i64, StoreError> {
    let sql = match pragma {
        "application_id" => "PRAGMA application_id",
        "user_version" => "PRAGMA user_version",
        _ => {
            return Err(StoreError::Invariant(format!(
                "unsupported internal pragma {pragma}"
            )));
        }
    };
    connection
        .query_row(sql, [], |row| row.get(0))
        .map_err(StoreError::from)
}

fn validate_required_objects(connection: &Connection) -> Result<(), StoreError> {
    const TABLES: &[&str] = &[
        "schema_metadata",
        "profile_descriptor_snapshots",
        "admission_records",
        "local_provider_admissions",
        "instance_binding_events",
        "binding_materialization_events",
        "watcher_runs",
        "provider_intake_attempts",
        "local_watcher_provider_intakes",
        "legacy_v3_watcher_run_intake_gaps",
        "raw_submissions",
        "admitted_reports",
        "observations",
        "report_coverage",
        "observation_coverage",
        "report_errors",
        "evaluation_runs",
        "evaluation_watermarks",
        "refusals",
        "finding_events",
        "finding_evidence",
        "finding_current",
        "notification_outbox",
        "notification_attempts",
        "retention_tombstones",
        "genesis_records",
        "legacy_references",
        "upgrade_receipts",
        "status_events",
        "provider_intake_acknowledgments",
        "status_current",
    ];
    const VIEWS: &[&str] = &[
        "public_finding_snapshot_v3",
        "public_status_snapshot_v1",
        "public_notification_status_v1",
    ];
    for (object_type, names) in [("table", TABLES), ("view", VIEWS)] {
        for name in names {
            let present: bool = connection.query_row(
                "SELECT EXISTS(
                    SELECT 1 FROM sqlite_schema WHERE type = ?1 AND name = ?2
                 )",
                params![object_type, name],
                |row| row.get(0),
            )?;
            if !present {
                return Err(StoreError::Integrity(format!(
                    "required {object_type} {name} is missing"
                )));
            }
        }
    }
    Ok(())
}

fn schema_fingerprint(connection: &Connection) -> Result<String, StoreError> {
    let mut statement = connection.prepare(
        "SELECT type, name, tbl_name, COALESCE(sql, '')
         FROM sqlite_schema
         WHERE name NOT LIKE 'sqlite_%'
         ORDER BY type, name, tbl_name",
    )?;
    let rows = statement.query_map([], |row| {
        Ok((
            row.get::<_, String>(0)?,
            row.get::<_, String>(1)?,
            row.get::<_, String>(2)?,
            row.get::<_, String>(3)?,
        ))
    })?;
    let mut basis = Vec::new();
    for row in rows {
        let (object_type, name, table, sql) = row?;
        for field in [object_type, name, table, sql] {
            basis.extend_from_slice(field.len().to_string().as_bytes());
            basis.push(b':');
            basis.extend_from_slice(field.as_bytes());
            basis.push(b'\n');
        }
    }
    Ok(sha256_digest(&basis))
}

/// Recompute every stored content-addressed digest from its persisted bytes and
/// refuse any mismatch. This catches silent byte corruption that schema,
/// foreign-key, and `quick_check` passes cannot: raw custody bytes, admitted
/// report bytes, and compiled descriptor bytes must each still hash to their
/// recorded identity. O(rows in scope); descriptors are configuration-scale
/// and always rehashed.
fn validate_stored_digests(connection: &Connection, scope: Scope<'_>) -> Result<(), StoreError> {
    // Source-expired rows cleared their bytes; retention validation proves
    // them as declared commitments instead.
    let mut raw = connection.prepare(&format!(
        "SELECT submission_id, raw_bytes, raw_sha256 FROM raw_submissions AS submission
         WHERE {} AND {} ORDER BY {}",
        scope.new_rows("raw_submissions", "submission"),
        retention::full_source_condition(connection, "submission")?,
        scope.order("submission", "submission_id")
    ))?;
    let mut raw_rows = raw.query([])?;
    while let Some(row) = raw_rows.next()? {
        let submission_id: String = row.get(0)?;
        let raw_bytes: Vec<u8> = row.get(1)?;
        let stored: String = row.get(2)?;
        let recomputed = sha256_digest(&raw_bytes);
        if recomputed != stored {
            return Err(StoreError::Integrity(format!(
                "raw submission {submission_id} bytes hash to {recomputed}, not stored {stored}"
            )));
        }
    }

    let mut reports = connection.prepare(&format!(
        "SELECT report_id, canonical_json, semantic_digest FROM admitted_reports AS report
         WHERE {} AND {} ORDER BY {}",
        scope.new_rows("admitted_reports", "report"),
        retention::full_source_condition(connection, "report")?,
        scope.order("report", "report_id")
    ))?;
    let mut report_rows = reports.query([])?;
    while let Some(row) = report_rows.next()? {
        let report_id: String = row.get(0)?;
        let canonical_json: Vec<u8> = row.get(1)?;
        let stored: String = row.get(2)?;
        let document =
            CanonicalDocument::from_canonical_bytes(canonical_json).map_err(|error| {
                StoreError::Integrity(format!("admitted report {report_id}: {error}"))
            })?;
        if document.digest() != stored {
            return Err(StoreError::Integrity(format!(
                "admitted report {report_id} bytes hash to {}, not stored {stored}",
                document.digest()
            )));
        }
    }

    let mut descriptors = connection.prepare(
        "SELECT profile_id, profile_version, descriptor_json, profile_digest
         FROM profile_descriptor_snapshots ORDER BY profile_id, profile_version, profile_digest",
    )?;
    let mut descriptor_rows = descriptors.query([])?;
    while let Some(row) = descriptor_rows.next()? {
        let profile_id: String = row.get(0)?;
        let profile_version: String = row.get(1)?;
        let descriptor_json: Vec<u8> = row.get(2)?;
        let stored: String = row.get(3)?;
        let document =
            CanonicalDocument::from_canonical_bytes(descriptor_json).map_err(|error| {
                StoreError::Integrity(format!(
                    "descriptor {profile_id}/{profile_version}: {error}"
                ))
            })?;
        if document.digest() != stored {
            return Err(StoreError::Integrity(format!(
                "descriptor {profile_id}/{profile_version} bytes hash to {}, not stored {stored}",
                document.digest()
            )));
        }
    }
    Ok(())
}

fn stored_provider_intake_row(
    row: &rusqlite::Row<'_>,
) -> Result<StoredProviderIntake, rusqlite::Error> {
    Ok(StoredProviderIntake {
        intake_id: row.get(0)?,
        attempt_id: row.get(1)?,
        idempotency_key: row.get(2)?,
        request_id: row.get(3)?,
        provider_admission_id: row.get(4)?,
        admission_context_digest: row.get(5)?,
        provider_semantic_id: row.get(6)?,
        provider_artifact_digest: row.get(7)?,
        provider_protocol_identity: row.get(8)?,
        provider_config_digest: row.get(9)?,
        binding_digest: row.get(10)?,
        instance_id: row.get(11)?,
        profile_id: row.get(12)?,
        profile_version: row.get(13)?,
        profile_digest: row.get(14)?,
        profile_semantic_id: row.get(15)?,
        evaluator_artifact_digest: row.get(16)?,
        context_json: row.get(17)?,
        context_digest: row.get(18)?,
        interpretation_kind: row.get(19)?,
        interpretation_json: row.get(20)?,
        interpretation_digest: row.get(21)?,
        native_outcome_kind: row.get(22)?,
        native_outcome_json: row.get(23)?,
        native_outcome_digest: row.get(24)?,
        raw_bytes: row.get(25)?,
        raw_sha256: row.get(26)?,
        started_at: row.get(27)?,
        finished_at: row.get(28)?,
        received_at: row.get(29)?,
        replay_digest: row.get(30)?,
        intake_digest: row.get(31)?,
        source_admission_id: row.get(32)?,
        provider_sequence: row.get(33)?,
        origin_carrier: row.get(34)?,
        deadline_at: row.get(35)?,
        checkpoint_contract_digest: row.get(36)?,
        execution_identity_digest: row.get(37)?,
        run_id: row.get(38)?,
        source_capability_grant_json: row.get(39)?,
        source_lock_json: row.get(40)?,
    })
}

/// Prove that provider-intake custody is exact and every run is explicitly
/// classified as either a real v4 intake or a non-upgraded v3 historical gap.
#[allow(clippy::too_many_lines, clippy::type_complexity)]
fn validate_local_successor_acquisition_invariants(
    connection: &Connection,
    scope: Scope<'_>,
) -> Result<(), StoreError> {
    // An intent's obligations change when the intent or one of its events is
    // new, or when a new artifact origin or intake names its run.
    let affected = scope.affected_with(
        "intent.acquisition_id",
        "local_successor_acquisition_intents",
        &[("local_successor_acquisition_events", "acquisition_id")],
        &[format!(
            "SELECT named.acquisition_id FROM local_successor_acquisition_intents AS named \
             WHERE named.run_id IN (SELECT child.run_id FROM local_diagnostic_artifact_origins \
             AS child WHERE {} UNION SELECT child.run_id FROM local_watcher_provider_intakes \
             AS child WHERE {})",
            scope.new_rows("local_diagnostic_artifact_origins", "child"),
            scope.new_rows("local_watcher_provider_intakes", "child"),
        )],
    );
    let mut statement = connection.prepare(&format!(
        "SELECT acquisition_id, watcher_instance_id, watcher_semantic_digest, selection_digest, run_id, intake_id, intent_json, intent_digest FROM local_successor_acquisition_intents AS intent WHERE {affected} ORDER BY acquisition_id",
    ))?;
    let rows = statement.query_map([], |row| {
        Ok((
            row.get::<_, String>(0)?,
            row.get::<_, String>(1)?,
            row.get::<_, String>(2)?,
            row.get::<_, String>(3)?,
            row.get::<_, String>(4)?,
            row.get::<_, String>(5)?,
            row.get::<_, Vec<u8>>(6)?,
            row.get::<_, String>(7)?,
        ))
    })?;
    for row in rows {
        let (
            acquisition_id,
            watcher,
            watcher_digest,
            selection_digest,
            run_id,
            intake_id,
            bytes,
            digest,
        ) = row?;
        validate_bounded_identity("local successor acquisition", &acquisition_id)?;
        validate_bounded_identity("local successor watcher", &watcher)?;
        validate_digest("local successor watcher semantic", &watcher_digest)?;
        validate_digest("local successor selection", &selection_digest)?;
        let intent = CanonicalDocument::from_canonical_bytes(bytes)?;
        if intent.digest() != digest {
            return Err(StoreError::Integrity(
                "local successor intent digest differs from canonical bytes".into(),
            ));
        }
        let phases: Vec<(String, Vec<u8>, String)> = connection.prepare("SELECT phase,event_json,event_digest FROM local_successor_acquisition_events WHERE acquisition_id=?1 ORDER BY event_number")?.query_map([&acquisition_id], |event| Ok((event.get(0)?,event.get(1)?,event.get(2)?)))?.collect::<Result<_,_>>()?;
        if phases.is_empty()
            || phases.len() > 2
            || phases[0].0 != "provider_invocation_started"
            || (phases.len() == 2 && phases[1].0 != "provider_intake_completed")
        {
            return Err(StoreError::Integrity(
                "local successor acquisition has an invalid phase sequence".into(),
            ));
        }
        for (_, event_bytes, event_digest) in &phases {
            let event = CanonicalDocument::from_canonical_bytes(event_bytes.clone())?;
            if event.digest() != *event_digest {
                return Err(StoreError::Integrity(
                    "local successor event digest differs from canonical bytes".into(),
                ));
            }
        }
        if phases.len() == 2 {
            let artifact: String = serde_json::from_slice::<Value>(&phases[1].1)
                .ok()
                .and_then(|value| {
                    value
                        .get("artifact_id")
                        .and_then(Value::as_str)
                        .map(ToOwned::to_owned)
                })
                .ok_or_else(|| {
                    StoreError::Integrity(
                        "local successor completion has no artifact identity".into(),
                    )
                })?;
            let expected = diagnostic_artifact_id_for_run_on_connection(connection, &run_id)?
                .ok_or_else(|| {
                    StoreError::Integrity("local successor completed run lacks artifact".into())
                })?;
            if expected.as_str() != artifact || connection.query_row("SELECT COUNT(*) FROM local_watcher_provider_intakes WHERE intake_id=?1 AND run_id=?2", params![intake_id,run_id], |r| r.get::<_,i64>(0))? != 1 { return Err(StoreError::Integrity("local successor completion differs from its exact run/intake".into())); }
        }
    }
    Ok(())
}

/// Which provider intakes an invariant pass covers.
#[derive(Clone, Copy)]
enum IntakeSelection<'a> {
    /// Every intake, run, and gap the scope covers.
    Scope(Scope<'a>),
    /// One intake, its run, and its acknowledgment.
    One(&'a str),
}

impl IntakeSelection<'_> {
    fn runs(self) -> String {
        match self {
            Self::Scope(scope) => scope.affected(
                "run.run_id",
                "watcher_runs",
                &[
                    ("local_watcher_provider_intakes", "run_id"),
                    ("legacy_v3_watcher_run_intake_gaps", "run_id"),
                ],
            ),
            Self::One(intake_id) => format!(
                "run.run_id IN (SELECT run_id FROM local_watcher_provider_intakes WHERE intake_id = {})",
                sql_string_literal(intake_id)
            ),
        }
    }

    fn intakes(self) -> String {
        match self {
            Self::Scope(scope) => scope.affected(
                "intake.intake_id",
                "provider_intake_attempts",
                &[
                    ("local_watcher_provider_intakes", "intake_id"),
                    ("provider_intake_acknowledgments", "intake_id"),
                ],
            ),
            Self::One(intake_id) => format!("intake.intake_id = {}", sql_string_literal(intake_id)),
        }
    }

    /// Intakes whose run-side correspondence may have changed: the intake
    /// itself, or a new run or protocol submission for its run.
    fn intake_correspondence(self) -> String {
        match self {
            Self::Scope(scope) if !scope.is_full() => scope.affected_with(
                "intake.intake_id",
                "provider_intake_attempts",
                &[
                    ("local_watcher_provider_intakes", "intake_id"),
                    ("provider_intake_acknowledgments", "intake_id"),
                ],
                &[format!(
                    "SELECT origin.intake_id FROM local_watcher_provider_intakes AS origin \
                     WHERE origin.run_id IN (SELECT child.run_id FROM watcher_runs AS child \
                     WHERE {} UNION SELECT child.run_id FROM raw_submissions AS child WHERE {})",
                    scope.new_rows("watcher_runs", "child"),
                    scope.new_rows("raw_submissions", "child"),
                )],
            ),
            Self::Scope(_) | Self::One(_) => self.intakes(),
        }
    }

    fn legacy_gaps(self) -> String {
        match self {
            Self::Scope(scope) => scope.new_rows("legacy_v3_watcher_run_intake_gaps", "gap"),
            Self::One(_) => "0".to_owned(),
        }
    }
}

/// Quote one value as an SQLite string literal.
fn sql_string_literal(value: &str) -> String {
    format!("'{}'", value.replace('\'', "''"))
}

fn validate_provider_intake_invariants(
    connection: &Connection,
    scope: Scope<'_>,
) -> Result<(), StoreError> {
    validate_provider_intake_selection(connection, IntakeSelection::Scope(scope))
}

#[allow(clippy::too_many_lines, clippy::type_complexity)]
fn validate_provider_intake_selection(
    connection: &Connection,
    selection: IntakeSelection<'_>,
) -> Result<(), StoreError> {
    let invalid_run: Option<(String, i64, i64)> = connection
        .query_row(
            &format!(
                "SELECT run.run_id,
                    COUNT(DISTINCT local.intake_id),
                    COUNT(DISTINCT legacy.run_id)
             FROM watcher_runs AS run
             LEFT JOIN local_watcher_provider_intakes AS local ON local.run_id = run.run_id
             LEFT JOIN legacy_v3_watcher_run_intake_gaps AS legacy ON legacy.run_id = run.run_id
             WHERE ({}) AND {}
             GROUP BY run.run_id
             HAVING COUNT(DISTINCT local.intake_id) + COUNT(DISTINCT legacy.run_id) <> 1
             ORDER BY run.run_id LIMIT 1",
                selection.runs(),
                retention::non_anchor_run_condition(connection, "run")?
            ),
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional()?;
    if let Some((run_id, intakes, gaps)) = invalid_run {
        return Err(StoreError::Integrity(format!(
            "watcher run {run_id} must have exactly one real provider intake or explicit v3 gap; found {intakes} intake links and {gaps} gaps"
        )));
    }

    let incomplete_intake: Option<(String, i64, i64)> = connection
        .query_row(
            &format!(
                "SELECT intake.intake_id,
                    COUNT(DISTINCT local.run_id),
                    COUNT(DISTINCT acknowledgment.acknowledgment_id)
             FROM provider_intake_attempts AS intake
             LEFT JOIN local_watcher_provider_intakes AS local
               ON local.intake_id = intake.intake_id
             LEFT JOIN provider_intake_acknowledgments AS acknowledgment
               ON acknowledgment.intake_id = intake.intake_id
              AND acknowledgment.provider_admission_id = intake.provider_admission_id
             WHERE {}
             GROUP BY intake.intake_id
             HAVING COUNT(DISTINCT local.run_id) <> 1
                 OR COUNT(DISTINCT acknowledgment.acknowledgment_id) <> 1
             ORDER BY intake.intake_id LIMIT 1",
                format!(
                    "({}) AND {}",
                    selection.intakes(),
                    retention::available_intake_condition(connection, "intake")?
                )
            ),
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional()?;
    if let Some((intake_id, origins, acknowledgments)) = incomplete_intake {
        return Err(StoreError::Integrity(format!(
            "provider intake {intake_id} requires one local origin and one durable acknowledgment; found {origins} origins and {acknowledgments} acknowledgments"
        )));
    }

    let mut legacy = connection.prepare(&format!(
        "SELECT run_id, source_schema_version, source_schema_artifact_digest,
                limitation_code, detail_json
         FROM legacy_v3_watcher_run_intake_gaps AS gap WHERE {} ORDER BY run_id",
        selection.legacy_gaps()
    ))?;
    let mut legacy_rows = legacy.query([])?;
    while let Some(row) = legacy_rows.next()? {
        let run_id: String = row.get(0)?;
        let source_version: i64 = row.get(1)?;
        let source_digest: String = row.get(2)?;
        let limitation: String = row.get(3)?;
        let detail: Vec<u8> = row.get(4)?;
        if source_version != 3
            || source_digest != SCHEMA_V3_ARTIFACT_DIGEST
            || limitation != "provider_intake_not_recorded"
        {
            return Err(StoreError::Integrity(format!(
                "legacy provider-intake gap {run_id} substitutes its source or limitation"
            )));
        }
        CanonicalDocument::from_canonical_bytes(detail).map_err(|error| {
            StoreError::Integrity(format!(
                "legacy provider-intake gap {run_id} is not canonical: {error}"
            ))
        })?;
    }

    let mut statement = connection.prepare(&format!(
        "SELECT intake.intake_id, intake.attempt_id, intake.idempotency_key,
                intake.request_id, intake.provider_admission_id,
                intake.admission_context_digest, intake.provider_semantic_id,
                intake.provider_artifact_digest, intake.provider_protocol_identity,
                intake.provider_config_digest, intake.binding_digest,
                intake.instance_id, intake.profile_id, intake.profile_version,
                intake.profile_digest, intake.profile_semantic_id,
                intake.evaluator_artifact_digest, intake.context_json,
                intake.context_digest, intake.interpretation_kind,
                intake.interpretation_json, intake.interpretation_digest,
                intake.native_outcome_kind, intake.native_outcome_json,
                intake.native_outcome_digest, intake.raw_bytes, intake.raw_sha256,
                intake.started_at, intake.finished_at, intake.received_at,
                intake.replay_digest, intake.intake_digest,
                intake.source_admission_id, intake.provider_sequence,
                intake.origin_carrier, intake.deadline_at,
                intake.checkpoint_contract_digest,
                intake.execution_identity_digest, local.run_id,
                source.capability_grant_json, source.lock_json
         FROM provider_intake_attempts AS intake
         JOIN local_watcher_provider_intakes AS local ON local.intake_id = intake.intake_id
         JOIN admission_records AS source
           ON source.admission_id = intake.source_admission_id
         WHERE {}
         ORDER BY intake.intake_sequence",
        selection.intake_correspondence()
    ))?;
    let rows = statement.query_map([], stored_provider_intake_row)?;
    for row in rows {
        let stored = row?;
        let parse_digest = |name: &str, value: String| {
            Sha256Digest::parse(value).map_err(|error| {
                StoreError::Integrity(format!(
                    "provider intake {} has invalid {name}: {error}",
                    stored.intake_id
                ))
            })
        };
        let context = CanonicalDocument::from_canonical_bytes(stored.context_json.clone())
            .map_err(|error| {
                StoreError::Integrity(format!(
                    "provider intake {} context is not canonical: {error}",
                    stored.intake_id
                ))
            })?;
        let interpretation = CanonicalDocument::from_canonical_bytes(
            stored.interpretation_json.clone(),
        )
        .map_err(|error| {
            StoreError::Integrity(format!(
                "provider intake {} interpretation is not canonical: {error}",
                stored.intake_id
            ))
        })?;
        let native_outcome = CanonicalDocument::from_canonical_bytes(
            stored.native_outcome_json.clone(),
        )
        .map_err(|error| {
            StoreError::Integrity(format!(
                "provider intake {} native outcome is not canonical: {error}",
                stored.intake_id
            ))
        })?;
        let intake = ProviderIntakeInput {
            intake_id: stored.intake_id.clone(),
            attempt_id: stored.attempt_id.clone(),
            idempotency_key: stored.idempotency_key.clone(),
            request_id: stored.request_id.clone(),
            provider_admission_id: stored.provider_admission_id.clone(),
            source_admission_id: stored.source_admission_id.clone(),
            provider_sequence: stored.provider_sequence.clone(),
            origin_carrier: stored.origin_carrier.clone(),
            deadline_at: stored.deadline_at.clone(),
            checkpoint_contract_digest: stored.checkpoint_contract_digest.clone(),
            execution_identity_digest: Sha256Digest::parse(
                stored.execution_identity_digest.clone(),
            )
            .map_err(|error| {
                StoreError::Integrity(format!(
                    "provider intake {} has invalid execution identity digest: {error}",
                    stored.intake_id
                ))
            })?,
            admission_context_digest: parse_digest(
                "admission context digest",
                stored.admission_context_digest.clone(),
            )?,
            provider_semantic_id: parse_digest(
                "provider semantic identity",
                stored.provider_semantic_id.clone(),
            )?,
            provider_artifact_digest: parse_digest(
                "provider artifact digest",
                stored.provider_artifact_digest.clone(),
            )?,
            provider_protocol_identity: stored.provider_protocol_identity.clone(),
            provider_config_digest: parse_digest(
                "provider configuration digest",
                stored.provider_config_digest.clone(),
            )?,
            binding_digest: stored.binding_digest.clone(),
            instance_id: stored.instance_id.clone(),
            profile_id: stored.profile_id.clone(),
            profile_version: stored.profile_version.clone(),
            profile_digest: stored.profile_digest.clone(),
            profile_semantic_id: parse_digest(
                "profile semantic identity",
                stored.profile_semantic_id.clone(),
            )?,
            evaluator_artifact_digest: parse_digest(
                "evaluator artifact digest",
                stored.evaluator_artifact_digest.clone(),
            )?,
            context,
            interpretation_kind: stored.interpretation_kind.clone(),
            interpretation,
            native_outcome_kind: stored.native_outcome_kind.clone(),
            native_outcome,
            raw_bytes: stored.raw_bytes.clone(),
            started_at: stored.started_at.clone(),
            finished_at: stored.finished_at.clone(),
            received_at: stored.received_at.clone(),
        };
        validate_provider_admission(connection, &intake, false)?;
        let digests = provider_intake_digests(&intake)?;
        if digests.context_digest != stored.context_digest
            || digests.interpretation_digest != stored.interpretation_digest
            || digests.native_outcome_digest != stored.native_outcome_digest
            || digests.raw_sha256 != stored.raw_sha256
            || digests.replay_digest != stored.replay_digest
            || digests.intake_digest != stored.intake_digest
        {
            return Err(StoreError::Integrity(format!(
                "provider intake {} has substituted canonical bytes or derived digests",
                stored.intake_id
            )));
        }
        let run: (
            String,
            Option<String>,
            String,
            String,
            String,
            String,
            String,
            String,
            String,
            Vec<u8>,
            String,
            String,
            String,
            Vec<u8>,
        ) = connection.query_row(
            "SELECT request_id, admission_id, binding_digest, instance_id,
                        profile_id, profile_version, profile_digest, started_at,
                        finished_at, resource_outcome_json, carrier, deadline_at,
                        checkpoint_contract_digest, execution_identity_json
                 FROM watcher_runs WHERE run_id = ?1",
            [&stored.run_id],
            |run| {
                Ok((
                    run.get(0)?,
                    run.get(1)?,
                    run.get(2)?,
                    run.get(3)?,
                    run.get(4)?,
                    run.get(5)?,
                    run.get(6)?,
                    run.get(7)?,
                    run.get(8)?,
                    run.get(9)?,
                    run.get(10)?,
                    run.get(11)?,
                    run.get(12)?,
                    run.get(13)?,
                ))
            },
        )?;
        let run_execution_identity =
            CanonicalDocument::from_canonical_bytes(run.13).map_err(|error| {
                StoreError::Integrity(format!(
                    "watcher run {} execution identity is not canonical: {error}",
                    stored.run_id
                ))
            })?;
        if stored.request_id != run.0
            || run.1.as_deref() != Some(stored.source_admission_id.as_str())
            || stored.binding_digest != run.2
            || stored.instance_id != run.3
            || stored.profile_id != run.4
            || stored.profile_version != run.5
            || stored.profile_digest != run.6
            || stored.started_at != run.7
            || stored.finished_at != run.8
            || stored.native_outcome_json != run.9
            || stored.origin_carrier != run.10
            || stored.deadline_at != run.11
            || stored.checkpoint_contract_digest != run.12
            || stored.execution_identity_digest != run_execution_identity.digest()
        {
            return Err(StoreError::Integrity(format!(
                "provider intake {} does not match its local watcher run {}",
                stored.intake_id, stored.run_id
            )));
        }
        let submission: Option<(Vec<u8>, String, String)> = connection
            .query_row(
                "SELECT raw_bytes, raw_sha256, received_at
                 FROM raw_submissions WHERE run_id = ?1",
                [&stored.run_id],
                |submission| Ok((submission.get(0)?, submission.get(1)?, submission.get(2)?)),
            )
            .optional()?;
        if let Some((bytes, digest, received_at)) = submission
            && (bytes != stored.raw_bytes
                || digest != stored.raw_sha256
                || received_at != stored.received_at)
        {
            return Err(StoreError::Integrity(format!(
                "provider intake {} and protocol submission do not share exact raw custody",
                stored.intake_id
            )));
        }
        if provider_acknowledgment_for_intake(connection, &stored.intake_id)?.is_none() {
            return Err(StoreError::Integrity(format!(
                "provider intake {} lacks an exact durable acknowledgment",
                stored.intake_id
            )));
        }
    }
    Ok(())
}

/// Prove that every rejected custody row has one exact typed refusal and that
/// every duplicated projection agrees with the refusal's originating run.
///
/// Schema v2 and later store the full association in `refusals.submission_id`; these
/// semantic checks make that representation fail closed without inventing
/// testimony for historical rows.
#[allow(clippy::too_many_lines)]
fn validate_refusal_invariants(
    connection: &Connection,
    scope: Scope<'_>,
) -> Result<(), StoreError> {
    let new_refusals = scope.new_rows("refusals", "refusal");
    // A rejected submission's refusal obligations change when the submission
    // or a refusal naming it is new.
    let submissions = scope.affected(
        "submission.submission_id",
        "raw_submissions",
        &[("refusals", "submission_id")],
    );
    let invalid_association: Option<String> = connection
        .query_row(
            &format!(
                "SELECT refusal_id FROM refusals AS refusal
             WHERE {new_refusals} AND NOT (
                    (run_id IS NOT NULL AND submission_id IS NOT NULL
                     AND evaluation_id IS NULL)
                 OR (run_id IS NULL AND submission_id IS NULL
                     AND evaluation_id IS NOT NULL)
             )
             ORDER BY {}
             LIMIT 1",
                scope.order("refusal", "refusal_id")
            ),
            [],
            |row| row.get(0),
        )
        .optional()?;
    if let Some(refusal_id) = invalid_association {
        return Err(StoreError::Integrity(format!(
            "typed refusal {refusal_id} is orphaned or cross-linked across identity models"
        )));
    }

    let missing_or_duplicate: Option<(String, i64)> = connection
        .query_row(
            &format!(
                "SELECT submission.submission_id, COUNT(refusal.refusal_id)
             FROM raw_submissions AS submission
             LEFT JOIN refusals AS refusal
               ON refusal.submission_id = submission.submission_id
             WHERE submission.admission_outcome = 'rejected' AND {submissions}
             GROUP BY submission.submission_id
             HAVING COUNT(refusal.refusal_id) <> 1
             ORDER BY submission.submission_id
             LIMIT 1"
            ),
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;
    if let Some((submission_id, count)) = missing_or_duplicate {
        return Err(StoreError::Integrity(format!(
            "rejected custody {submission_id} requires exactly one typed refusal; found {count}"
        )));
    }

    let admitted_link: Option<String> = connection
        .query_row(
            &format!(
                "SELECT submission.submission_id
             FROM raw_submissions AS submission
             JOIN refusals AS refusal
               ON refusal.submission_id = submission.submission_id
             WHERE submission.admission_outcome <> 'rejected' AND {submissions}
             ORDER BY submission.submission_id
             LIMIT 1"
            ),
            [],
            |row| row.get(0),
        )
        .optional()?;
    if let Some(submission_id) = admitted_link {
        return Err(StoreError::Integrity(format!(
            "admitted custody {submission_id} is incorrectly linked to a typed refusal"
        )));
    }

    let mismatch: Option<String> = connection
        .query_row(
            &format!(
                "SELECT submission.submission_id
             FROM raw_submissions AS submission
             JOIN watcher_runs AS run ON run.run_id = submission.run_id
             JOIN refusals AS refusal
               ON refusal.submission_id = submission.submission_id
             LEFT JOIN admission_records AS admission
               ON admission.admission_id = run.admission_id
             WHERE submission.admission_outcome = 'rejected' AND {submissions}
               AND (
                    submission.rejection_code IS NOT refusal.code
                 OR refusal.run_id IS NOT submission.run_id
                 OR refusal.responsible_instance_id IS NOT run.instance_id
                 OR refusal.profile_id IS NOT run.profile_id
                 OR refusal.profile_version IS NOT run.profile_version
                 OR refusal.profile_digest IS NOT run.profile_digest
                 OR refusal.evaluation_id IS NOT NULL
                 OR (refusal.source_kind = 'profile' AND (
                        run.admission_id IS NULL
                     OR admission.admission_id IS NULL
                     OR admission.instance_id IS NOT run.instance_id
                     OR admission.profile_id IS NOT run.profile_id
                     OR admission.profile_version IS NOT run.profile_version
                     OR admission.profile_digest IS NOT run.profile_digest
                     OR refusal.profile_semantic_id IS NOT admission.profile_semantic_id
                 ))
                 OR (refusal.source_kind <> 'profile'
                     AND refusal.profile_semantic_id IS NOT NULL)
               )
             ORDER BY submission.submission_id
             LIMIT 1"
            ),
            [],
            |row| row.get(0),
        )
        .optional()?;
    if let Some(submission_id) = mismatch {
        return Err(StoreError::Integrity(format!(
            "rejected custody {submission_id} has a typed refusal whose code or run identity does not match"
        )));
    }

    let mut statement = connection.prepare(&format!(
        "SELECT refusal_id, detail_json FROM refusals AS refusal WHERE {new_refusals} ORDER BY {}",
        scope.order("refusal", "refusal_id")
    ))?;
    let mut rows = statement.query([])?;
    while let Some(row) = rows.next()? {
        let refusal_id: String = row.get(0)?;
        let detail_json: Vec<u8> = row.get(1)?;
        CanonicalDocument::from_canonical_bytes(detail_json).map_err(|error| {
            StoreError::Integrity(format!(
                "typed refusal {refusal_id} detail is not exact canonical JSON: {error}"
            ))
        })?;
    }
    Ok(())
}

/// Every watcher run has exactly one canonical result linked by
/// `status_events.run_id`.
/// Admission-refused statuses have no watcher run and remain out of scope.
fn validate_run_results(connection: &Connection, scope: Scope<'_>) -> Result<(), StoreError> {
    // A run's result obligations change when the run is new or a new
    // submission, report, evaluation, or status event names it. Anchor runs
    // (kept only as the identity a compact report names) retired theirs.
    let runs = format!(
        "({}) AND {}",
        run_result_scope(scope),
        retention::non_anchor_run_condition(connection, "run")?
    );
    let missing_or_duplicate: Option<(String, i64)> = connection
        .query_row(
            &format!(
                "SELECT run.run_id, COUNT(status.status_event_id)
             FROM watcher_runs AS run
             LEFT JOIN status_events AS status ON status.run_id = run.run_id
             WHERE {runs}
             GROUP BY run.run_id
             HAVING COUNT(status.status_event_id) <> 1
             ORDER BY run.run_id
             LIMIT 1"
            ),
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;
    if let Some((run_id, count)) = missing_or_duplicate {
        return Err(StoreError::Integrity(format!(
            "completed watcher run {run_id} requires exactly one canonical run-linked result; found {count}"
        )));
    }

    let invalid_link: Option<String> = connection
        .query_row(
            &format!(
                "SELECT status.run_id
             FROM status_events AS status
             JOIN watcher_runs AS run ON run.run_id = status.run_id
             WHERE status.run_id IS NOT NULL
               AND {runs}
               AND (
                    status.component_kind <> 'instance'
                 OR status.component_id <> run.instance_id
               )
             ORDER BY status.run_id
             LIMIT 1"
            ),
            [],
            |row| row.get(0),
        )
        .optional()?;
    if let Some(run_id) = invalid_link {
        return Err(StoreError::Integrity(format!(
            "status event has invalid canonical completed-run link {run_id}"
        )));
    }

    validate_admitted_evaluation_closures(connection, scope, &runs)?;
    validate_admitted_run_result_documents(connection, scope, &runs)?;

    let invalid_evaluation_trigger: Option<String> = connection
        .query_row(
            &format!(
                "SELECT evaluation.evaluation_id
             FROM evaluation_runs AS evaluation
             WHERE evaluation.trigger_run_id IS NOT NULL AND {}
               AND NOT EXISTS (
                   SELECT 1
                   FROM raw_submissions AS submission
                   WHERE submission.run_id = evaluation.trigger_run_id
                     AND submission.admission_outcome = 'admitted'
               )
             ORDER BY evaluation.evaluation_id LIMIT 1",
                scope.new_rows("evaluation_runs", "evaluation")
            ),
            [],
            |row| row.get(0),
        )
        .optional()?;
    if let Some(evaluation_id) = invalid_evaluation_trigger {
        return Err(StoreError::Integrity(format!(
            "evaluation {evaluation_id} links a run without an admitted report"
        )));
    }
    Ok(())
}

/// Predicate over `run` selecting runs whose completed-result obligations the
/// scope covers.
fn run_result_scope(scope: Scope<'_>) -> String {
    scope.affected_with(
        "run.run_id",
        "watcher_runs",
        &[
            ("raw_submissions", "run_id"),
            ("status_events", "run_id"),
            ("evaluation_runs", "trigger_run_id"),
        ],
        &[format!(
            "SELECT submission.run_id FROM admitted_reports AS child \
             JOIN raw_submissions AS submission ON submission.submission_id = child.submission_id \
             WHERE {}",
            scope.new_rows("admitted_reports", "child"),
        )],
    )
}

/// An admitted run must execute exactly the detector suite and evaluator
/// artifact bound by its admission. This validation is shared by the atomic
/// writer and historical reopening, so neither path can accept a semantically
/// partial or substituted judging mechanism.
/// Rowid lower bound for the evaluations that can name a run: a run appended
/// after `frontier` was captured can only be named by evaluations appended
/// after it, because evaluations reference their run and history is
/// append-only. `None` when every evaluation must be searched.
fn run_evaluation_bound(frontier: Option<&HistoryFrontier>, run_rowid: i64) -> Option<i64> {
    let frontier = frontier?;
    frontier
        .max_rowid("watcher_runs")
        .is_none_or(|bound| run_rowid > bound)
        .then(|| frontier.max_rowid("evaluation_runs").unwrap_or(i64::MIN))
}

/// The evaluations of one run (`?1`), in append order, read only above
/// `bound` when the run is newer than a captured frontier. `trigger_run_id`
/// is not indexed in schema 13, so without a bound this scans the table.
fn run_evaluations_sql(columns: &str, bound: Option<i64>) -> String {
    let (hint, range) = bound.map_or_else(
        || (String::new(), String::new()),
        |bound| ("NOT INDEXED ".to_owned(), format!(" AND rowid > {bound}")),
    );
    format!(
        "SELECT {columns} FROM evaluation_runs {hint}WHERE trigger_run_id = ?1{range} \
         ORDER BY evaluation_sequence"
    )
}

/// Evaluation rowids by triggering run, in append order, from one scan of
/// `evaluation_runs` (`trigger_run_id` is unindexed in schema 13, so per-run
/// lookups would each scan the table, or for a scoped validation each scan
/// the whole range beyond its frontier: work proportional to runs beyond
/// times evaluations beyond, cartography #150). A full validation indexes
/// every evaluation. A scoped validation indexes only the evaluations beyond
/// its frontier, built on first use, which answer exactly the runs newer than
/// that frontier (see [`run_evaluation_bound`]); any other run is left to
/// its own lookup.
struct RunEvaluationIndex<'a> {
    scope: Scope<'a>,
    built: Option<std::collections::HashMap<String, Vec<i64>>>,
}

impl<'a> RunEvaluationIndex<'a> {
    fn new(scope: Scope<'a>) -> Self {
        Self { scope, built: None }
    }

    /// The evaluations of the run at `run_rowid`, when this index answers it
    /// exactly; `None` sends the run to the per-run lookup. Each run is taken
    /// once.
    fn take(
        &mut self,
        run_id: &str,
        run_rowid: i64,
        connection: &Connection,
    ) -> Result<Option<Vec<i64>>, StoreError> {
        let bound = if self.scope.is_full() {
            None
        } else {
            match run_evaluation_bound(self.scope.frontier(), run_rowid) {
                Some(bound) => Some(bound),
                None => return Ok(None),
            }
        };
        if self.built.is_none() {
            let mut by_run: std::collections::HashMap<String, Vec<i64>> =
                std::collections::HashMap::new();
            let (hint, range) = bound.map_or_else(
                || (String::new(), String::new()),
                |bound| ("NOT INDEXED ".to_owned(), format!(" AND rowid > {bound}")),
            );
            let mut statement = connection.prepare(&format!(
                "SELECT trigger_run_id, rowid FROM evaluation_runs {hint}\
                 WHERE trigger_run_id IS NOT NULL{range} ORDER BY evaluation_sequence"
            ))?;
            let mut rows = statement.query([])?;
            while let Some(row) = rows.next()? {
                by_run.entry(row.get(0)?).or_default().push(row.get(1)?);
            }
            self.built = Some(by_run);
        }
        Ok(self
            .built
            .as_mut()
            .map(|by_run| by_run.remove(run_id).unwrap_or_default()))
    }
}

/// Read the given evaluation rows, in the given order.
fn evaluations_by_rowid<T>(
    connection: &Connection,
    columns: &str,
    rowids: &[i64],
    map: impl Fn(&rusqlite::Row<'_>) -> rusqlite::Result<T>,
) -> Result<Vec<T>, StoreError> {
    let mut statement = connection.prepare(&format!(
        "SELECT {columns} FROM evaluation_runs WHERE rowid = ?1"
    ))?;
    rowids
        .iter()
        .map(|rowid| statement.query_row([rowid], &map).map_err(StoreError::from))
        .collect()
}

fn validate_admitted_evaluation_closures(
    connection: &Connection,
    scope: Scope<'_>,
    runs: &str,
) -> Result<(), StoreError> {
    let admitted_runs = {
        let mut statement = connection.prepare(&format!(
            "SELECT run.run_id, admission.detector_identity_digest,
                    admission.evaluator_artifact_digest, run.rowid
             FROM watcher_runs AS run
             JOIN raw_submissions AS submission ON submission.run_id = run.run_id
             JOIN admission_records AS admission
               ON admission.admission_id = run.admission_id
             WHERE submission.admission_outcome = 'admitted' AND {runs}
             ORDER BY run.run_id",
        ))?;
        statement
            .query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, i64>(3)?,
                ))
            })?
            .collect::<Result<Vec<_>, _>>()?
    };

    let mut covered = RunEvaluationIndex::new(scope);
    for (run_id, expected_detector_identity, expected_evaluator_artifact, run_rowid) in
        admitted_runs
    {
        let evaluations = if let Some(rowids) = covered.take(&run_id, run_rowid, connection)? {
            evaluations_by_rowid(
                connection,
                "evaluation_id, detector_digest, evaluator_artifact_digest",
                &rowids,
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                    ))
                },
            )?
        } else {
            let mut statement = connection.prepare(&run_evaluations_sql(
                "evaluation_id, detector_digest, evaluator_artifact_digest",
                run_evaluation_bound(scope.frontier(), run_rowid),
            ))?;
            statement
                .query_map([&run_id], |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                    ))
                })?
                .collect::<Result<Vec<_>, _>>()?
        };
        let detector_digests = evaluations
            .iter()
            .map(|(_, detector_digest, _)| detector_digest.clone())
            .collect::<Vec<_>>();
        let unique_detectors = detector_digests.iter().collect::<BTreeSet<_>>();
        if unique_detectors.len() != detector_digests.len() {
            return Err(StoreError::Integrity(format!(
                "admitted watcher run {run_id} evaluates a detector more than once"
            )));
        }
        let actual_detector_identity = detector_suite_identity_digest(detector_digests)
            .map_err(|error| StoreError::Integrity(error.to_string()))?;
        if actual_detector_identity.as_str() != expected_detector_identity {
            return Err(StoreError::Integrity(format!(
                "admitted watcher run {run_id} detector suite identity {} does not match admission {expected_detector_identity}",
                actual_detector_identity.as_str()
            )));
        }
        if let Some((evaluation_id, actual_evaluator_artifact)) =
            evaluations
                .iter()
                .find_map(|(evaluation_id, _, evaluator_artifact)| {
                    (evaluator_artifact != &expected_evaluator_artifact)
                        .then_some((evaluation_id, evaluator_artifact))
                })
        {
            return Err(StoreError::Integrity(format!(
                "evaluation {evaluation_id} for admitted watcher run {run_id} uses evaluator artifact {actual_evaluator_artifact} but its admission binds {expected_evaluator_artifact}"
            )));
        }
    }
    Ok(())
}

fn validate_admitted_run_result_documents(
    connection: &Connection,
    scope: Scope<'_>,
    runs: &str,
) -> Result<(), StoreError> {
    let admitted_results = {
        let mut statement = connection.prepare(&format!(
            "SELECT run.run_id, run.instance_id, report.report_id,
                    report.report_status, report.semantic_digest, status.detail_json, run.rowid
             FROM watcher_runs AS run
             JOIN raw_submissions AS submission ON submission.run_id = run.run_id
             JOIN admitted_reports AS report
               ON report.submission_id = submission.submission_id
             JOIN status_events AS status ON status.run_id = run.run_id
             WHERE submission.admission_outcome = 'admitted' AND {runs}
             ORDER BY run.run_id",
        ))?;
        statement
            .query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, String>(4)?,
                    row.get::<_, Vec<u8>>(5)?,
                    row.get::<_, i64>(6)?,
                ))
            })?
            .collect::<Result<Vec<_>, _>>()?
    };
    let mut covered = RunEvaluationIndex::new(scope);
    for (run_id, instance_id, report_id, report_status, semantic_digest, detail, run_rowid) in
        admitted_results
    {
        let evaluations = if let Some(rowids) = covered.take(&run_id, run_rowid, connection)? {
            evaluations_by_rowid(connection, "detail_json", &rowids, |row| {
                row.get::<_, Vec<u8>>(0)
            })?
        } else {
            let mut statement = connection.prepare(&run_evaluations_sql(
                "detail_json",
                run_evaluation_bound(scope.frontier(), run_rowid),
            ))?;
            statement
                .query_map([&run_id], |row| row.get::<_, Vec<u8>>(0))?
                .collect::<Result<Vec<_>, _>>()?
        };
        validate_admitted_result_document(
            &detail,
            &run_id,
            &instance_id,
            &report_id,
            &report_status,
            &semantic_digest,
            evaluations.iter().map(Vec::as_slice),
        )
        .map_err(|defect| {
            StoreError::Integrity(format!(
                "admitted watcher run {run_id} has an invalid canonical result: {defect}"
            ))
        })?;
    }
    Ok(())
}

fn validate_status_sequence_lower_bound(
    connection: &Connection,
    scope: Scope<'_>,
) -> Result<(), StoreError> {
    let invalid_sequence: Option<i64> = connection
        .query_row(
            &format!(
                "SELECT status_sequence FROM status_events AS status
             WHERE {} AND status_sequence <= 0 ORDER BY status_sequence LIMIT 1",
                scope.new_rows("status_events", "status")
            ),
            [],
            |row| row.get(0),
        )
        .optional()?;
    if let Some(sequence) = invalid_sequence {
        return Err(StoreError::Integrity(format!(
            "status event sequence must be positive; found {sequence}"
        )));
    }
    Ok(())
}

fn validate_all_admission_context_digests(connection: &Connection) -> Result<(), StoreError> {
    let mut statement = connection.prepare(
        "SELECT admission_id, config_digest, helper_artifact_digest,
                profile_semantic_id, detector_identity_digest,
                evaluator_source_digest, evaluator_artifact_digest,
                protocol_version, admission_context_digest
         FROM admission_records ORDER BY admission_id",
    )?;
    let mut rows = statement.query([])?;
    while let Some(row) = rows.next()? {
        let admission_id: String = row.get(0)?;
        let parse = |field: &str, value: String| {
            Sha256Digest::parse(value).map_err(|_| {
                StoreError::Integrity(format!(
                    "admission {admission_id} has invalid {field} digest"
                ))
            })
        };
        let identity = AdmissionIdentity {
            config_digest: parse("config", row.get(1)?)?,
            helper_artifact_digest: parse("helper artifact", row.get(2)?)?,
            profile_semantic_id: parse("profile semantic", row.get(3)?)?,
            detector_identity_digest: parse("detector identity", row.get(4)?)?,
            evaluator_source_digest: parse("evaluator source", row.get(5)?)?,
            evaluator_artifact_digest: parse("evaluator artifact", row.get(6)?)?,
            protocol_version: row.get(7)?,
            target_triple: String::new(),
            artifact_identity_method: String::new(),
            platform_runtime_version: String::new(),
        };
        let stored: String = row.get(8)?;
        let recomputed = identity
            .context_digest()
            .map_err(|error| StoreError::Integrity(error.to_string()))?;
        if recomputed != stored {
            return Err(StoreError::Integrity(format!(
                "admission {admission_id} context digest {stored} does not recompute to {recomputed}"
            )));
        }
    }
    Ok(())
}

#[allow(clippy::too_many_lines, clippy::type_complexity)]
fn validate_local_provider_admissions(connection: &Connection) -> Result<(), StoreError> {
    let rows = {
        let mut statement = connection.prepare(
            "SELECT provider.provider_admission_id, provider.source_admission_id,
                    provider.provider_semantic_id, provider.provider_artifact_digest,
                    provider.provider_protocol_identity,
                    provider.provider_config_digest, provider.contract_json,
                    provider.contract_digest, admission.instance_id,
                    admission.admission_context_digest, admission.profile_id,
                    admission.profile_version, admission.profile_digest,
                    admission.profile_semantic_id,
                    admission.evaluator_artifact_digest,
                    admission.capability_grant_json, admission.conformance_json,
                    admission.lock_json, admission.helper_artifact_digest,
                    admission.protocol_version, admission.config_digest,
                    provider.source_admitted_at, provider.derived_at,
                    provider.derivation_kind, admission.admitted_at
             FROM local_provider_admissions AS provider
             JOIN admission_records AS admission
               ON admission.admission_id = provider.source_admission_id
             ORDER BY provider.provider_admission_id",
        )?;
        statement
            .query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, String>(4)?,
                    row.get::<_, String>(5)?,
                    row.get::<_, Vec<u8>>(6)?,
                    row.get::<_, String>(7)?,
                    row.get::<_, String>(8)?,
                    row.get::<_, String>(9)?,
                    row.get::<_, String>(10)?,
                    row.get::<_, String>(11)?,
                    row.get::<_, String>(12)?,
                    row.get::<_, String>(13)?,
                    row.get::<_, String>(14)?,
                    row.get::<_, Vec<u8>>(15)?,
                    row.get::<_, Vec<u8>>(16)?,
                    row.get::<_, Vec<u8>>(17)?,
                    row.get::<_, String>(18)?,
                    row.get::<_, String>(19)?,
                    row.get::<_, String>(20)?,
                    row.get::<_, String>(21)?,
                    row.get::<_, String>(22)?,
                    row.get::<_, String>(23)?,
                    row.get::<_, String>(24)?,
                ))
            })?
            .collect::<Result<Vec<_>, _>>()?
    };
    for row in rows {
        let contract = CanonicalDocument::from_canonical_bytes(row.6).map_err(|error| {
            StoreError::Integrity(format!(
                "local provider admission {} contract is not canonical: {error}",
                row.0
            ))
        })?;
        let capability = CanonicalDocument::from_canonical_bytes(row.15)?;
        let conformance = CanonicalDocument::from_canonical_bytes(row.16)?;
        let lock = CanonicalDocument::from_canonical_bytes(row.17)?;
        let expected_semantic = local_provider_semantic_id(&row.19, &conformance)?.into_string();
        let expected_contract =
            CanonicalDocument::from_serializable(&LocalProviderAdmissionContract {
                schema: LOCAL_PROVIDER_ADMISSION_SCHEMA,
                source_admission_id: &row.1,
                instance_id: &row.8,
                provider_semantic_id: &expected_semantic,
                provider_artifact_digest: &row.18,
                provider_protocol_identity: &row.19,
                provider_config_digest: &row.20,
                admission_context_digest: &row.9,
                profile_id: &row.10,
                profile_version: &row.11,
                profile_digest: &row.12,
                profile_semantic_id: &row.13,
                evaluator_artifact_digest: &row.14,
                capability_grant_digest: capability.digest(),
                conformance_digest: conformance.digest(),
                lock_digest: lock.digest(),
            })?;
        if row.2 != expected_semantic
            || row.3 != row.18
            || row.4 != row.19
            || row.5 != row.20
            || contract.as_bytes() != expected_contract.as_bytes()
            || row.7 != expected_contract.digest()
            || row.0 != expected_contract.digest()
            || row.21 != row.24
            || chrono::DateTime::parse_from_rfc3339(&row.21).is_err()
            || chrono::DateTime::parse_from_rfc3339(&row.22).is_err()
            || !matches!(row.23.as_str(), "admission_append" | "schema_v3_migration")
        {
            return Err(StoreError::Integrity(format!(
                "local provider admission {} does not recompute from its NQ-owned source admission",
                row.0
            )));
        }
    }
    let missing: i64 = connection.query_row(
        "SELECT COUNT(*) FROM admission_records AS admission
         WHERE NOT EXISTS (
             SELECT 1 FROM local_provider_admissions AS provider
             WHERE provider.source_admission_id = admission.admission_id
         )",
        [],
        |row| row.get(0),
    )?;
    if missing != 0 {
        return Err(StoreError::Integrity(format!(
            "{missing} source admissions lack their derived local-provider admission"
        )));
    }
    let orphaned_migration_derivations: i64 = connection.query_row(
        "SELECT COUNT(*) FROM local_provider_admissions AS provider
         WHERE provider.derivation_kind = 'schema_v3_migration'
           AND NOT EXISTS (
               SELECT 1 FROM upgrade_receipts AS receipt
               WHERE receipt.from_schema_version = 3
                 AND receipt.to_schema_version = 4
           )",
        [],
        |row| row.get(0),
    )?;
    if orphaned_migration_derivations != 0 {
        return Err(StoreError::Integrity(format!(
            "{orphaned_migration_derivations} local-provider admissions claim schema-v3 derivation without a transactional v3-to-v4 receipt"
        )));
    }
    Ok(())
}

#[allow(clippy::too_many_lines)]
fn validate_evaluation_refusal_invariants(
    connection: &Connection,
    scope: Scope<'_>,
) -> Result<(), StoreError> {
    validate_evaluation_revision_shape(connection, scope)?;
    // An evaluation's refusal/finding obligations change when it is new or a
    // new refusal, finding event, or evaluation watermark names it.
    let evaluations = scope.affected(
        "evaluation.evaluation_id",
        "evaluation_runs",
        &[
            ("refusals", "evaluation_id"),
            ("finding_events", "evaluation_id"),
            ("evaluation_watermarks", "evaluation_id"),
        ],
    );
    let new_findings = scope.new_rows("finding_events", "event");
    // Compact decision records retired their refusals and watermarks.
    let full = retention::full_source_condition(connection, "evaluation")?;
    // `refusals.evaluation_id` is unindexed, so joining it per evaluation
    // scans the whole table once for each affected evaluation (cartography
    // #150: a status export validating 1,000 new evaluations read the
    // refusals 1,000 times). The refusals naming an affected evaluation are
    // selected once instead; the joins below see exactly those rows.
    let associations = format!(
        "WITH affected AS MATERIALIZED (
             SELECT evaluation.evaluation_id FROM evaluation_runs AS evaluation
             WHERE {evaluations}),
         affected_refusal AS MATERIALIZED (
             SELECT * FROM refusals
             WHERE evaluation_id IN (SELECT evaluation_id FROM affected))"
    );
    let wrong_count: Option<(String, String, i64)> = connection
        .query_row(
            &format!(
                "{associations}
             SELECT evaluation.evaluation_id, evaluation.outcome,
                    COUNT(refusal.refusal_id)
             FROM evaluation_runs AS evaluation
             LEFT JOIN affected_refusal AS refusal
               ON refusal.evaluation_id = evaluation.evaluation_id
             WHERE ({evaluations}) AND {full}
             GROUP BY evaluation.evaluation_id
             HAVING (evaluation.outcome = 'cannot_evaluate'
                     AND COUNT(refusal.refusal_id) <> 1)
                 OR (evaluation.outcome <> 'cannot_evaluate'
                     AND COUNT(refusal.refusal_id) <> 0)
             ORDER BY evaluation.evaluation_id
             LIMIT 1"
            ),
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional()?;
    if let Some((evaluation_id, outcome, count)) = wrong_count {
        return Err(StoreError::Integrity(format!(
            "evaluation {evaluation_id} outcome {outcome} has {count} typed refusals"
        )));
    }

    let duplicate_finding: Option<(String, i64)> = connection
        .query_row(
            &format!("SELECT evaluation_id, COUNT(event_id)
             FROM finding_events
             WHERE {}
             GROUP BY evaluation_id HAVING COUNT(event_id) > 1
             ORDER BY evaluation_id LIMIT 1", if scope.is_full() {
                "1".to_owned()
             } else {
                format!("evaluation_id IN (SELECT event.evaluation_id FROM finding_events AS event WHERE {new_findings})")
             }),
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;
    if let Some((evaluation_id, count)) = duplicate_finding {
        return Err(StoreError::Integrity(format!(
            "evaluation {evaluation_id} has {count} finding events; expected at most one"
        )));
    }

    let substituted_lineage: Option<String> = connection
        .query_row(
            &format!(
                "SELECT event.event_id
             FROM finding_events AS event
             JOIN evaluation_runs AS evaluation
               ON evaluation.evaluation_id = event.evaluation_id
             WHERE {new_findings} AND ((event.event_revision = 1 AND event.event_kind <> 'opened')
                OR (event.event_revision > 1 AND NOT EXISTS (
                    SELECT 1
                    FROM finding_events AS prior
                    JOIN evaluation_runs AS prior_evaluation
                      ON prior_evaluation.evaluation_id = prior.evaluation_id
                    WHERE prior.finding_id = event.finding_id
                      AND prior.event_revision = event.event_revision - 1
                      AND event.event_kind <> 'opened'
                      AND prior.instance_id = event.instance_id
                      AND prior.detector_id = event.detector_id
                      AND prior.detector_version = event.detector_version
                      AND prior.detector_digest = event.detector_digest
                      AND prior.profile_id = event.profile_id
                      AND prior.profile_version = event.profile_version
                      AND prior.profile_digest = event.profile_digest
                      AND prior_evaluation.profile_semantic_id = evaluation.profile_semantic_id
                      AND prior_evaluation.evaluation_revision
                          < evaluation.evaluation_revision
                      AND prior.subject_json = event.subject_json
                      AND prior.condition_name = event.condition_name
                      AND prior.basis_json = event.basis_json
                )))
             ORDER BY {}
             LIMIT 1",
                scope.order("event", "event_id")
            ),
            [],
            |row| row.get(0),
        )
        .optional()?;
    if let Some(event_id) = substituted_lineage {
        return Err(StoreError::Integrity(format!(
            "finding event {event_id} substitutes immutable finding lineage"
        )));
    }

    let mismatch: Option<String> = connection
        .query_row(
            &format!(
                "{associations}
             SELECT evaluation.evaluation_id
             FROM evaluation_runs AS evaluation
             LEFT JOIN affected_refusal AS refusal
               ON refusal.evaluation_id = evaluation.evaluation_id
             LEFT JOIN finding_events AS finding
               ON finding.evaluation_id = evaluation.evaluation_id
             WHERE {evaluations} AND ((refusal.refusal_id IS NOT NULL AND (
                       refusal.source_kind <> 'profile'
                    OR refusal.profile_id IS NULL
                    OR refusal.profile_version IS NULL
                    OR refusal.profile_digest IS NULL
                    OR refusal.profile_semantic_id IS NULL
                    OR refusal.profile_id IS NOT evaluation.profile_id
                    OR refusal.profile_version IS NOT evaluation.profile_version
                    OR refusal.profile_digest IS NOT evaluation.profile_digest
                    OR refusal.profile_semantic_id IS NOT evaluation.profile_semantic_id
                    OR NOT EXISTS (
                        SELECT 1 FROM evaluation_watermarks AS watermark
                        WHERE watermark.evaluation_id = evaluation.evaluation_id
                          AND watermark.instance_id = refusal.responsible_instance_id
                    )
                 ))
                OR (finding.event_id IS NOT NULL AND (
                       finding.detector_id IS NOT evaluation.detector_id
                    OR finding.detector_version IS NOT evaluation.detector_version
                    OR finding.detector_digest IS NOT evaluation.detector_digest
                    OR finding.evaluator_artifact_digest
                        IS NOT evaluation.evaluator_artifact_digest
                    OR finding.evaluation_revision IS NOT evaluation.evaluation_revision
                    OR finding.profile_id IS NOT evaluation.profile_id
                    OR finding.profile_version IS NOT evaluation.profile_version
                    OR finding.profile_digest IS NOT evaluation.profile_digest
                    OR finding.evaluated_at IS NOT evaluation.evaluated_at
                    OR (evaluation.outcome = 'condition_present'
                        AND finding.condition_state <> 'present')
                    OR (evaluation.outcome = 'condition_explicitly_absent'
                        AND finding.condition_state <> 'explicitly_absent')
                    OR (refusal.refusal_id IS NULL AND finding.refusal_json IS NOT NULL AND {full})
                    OR (refusal.refusal_id IS NOT NULL
                        AND finding.refusal_json IS NOT refusal.detail_json)
                 ))
                OR (evaluation.outcome = 'cannot_evaluate'
                    AND finding.event_id IS NOT NULL
                    AND (
                         finding.visibility_state = 'sufficient'
                      OR NOT EXISTS (
                          SELECT 1 FROM finding_events AS prior
                          WHERE prior.finding_id = finding.finding_id
                            AND prior.event_revision = finding.event_revision - 1
                            AND prior.condition_state = finding.condition_state
                      )
                    )))
             ORDER BY evaluation.evaluation_id
             LIMIT 1"
            ),
            [],
            |row| row.get(0),
        )
        .optional()?;
    if let Some(evaluation_id) = mismatch {
        return Err(StoreError::Integrity(format!(
            "evaluation {evaluation_id} has inconsistent governed refusal or finding linkage"
        )));
    }

    let mut evaluations = connection.prepare(&format!(
        "SELECT evaluation_id, detail_json FROM evaluation_runs AS evaluation WHERE {} ORDER BY {}",
        scope.new_rows("evaluation_runs", "evaluation"),
        scope.order("evaluation", "evaluation_id")
    ))?;
    let mut rows = evaluations.query([])?;
    while let Some(row) = rows.next()? {
        let evaluation_id: String = row.get(0)?;
        let detail: Vec<u8> = row.get(1)?;
        CanonicalDocument::from_canonical_bytes(detail).map_err(|error| {
            StoreError::Integrity(format!(
                "evaluation {evaluation_id} detail is not exact canonical JSON: {error}"
            ))
        })?;
    }
    Ok(())
}

fn validate_evaluation_revision_shape(
    connection: &Connection,
    scope: Scope<'_>,
) -> Result<(), StoreError> {
    // The checks below compare counts and bounds read by separate
    // statements; outside a transaction a concurrent commit between them
    // would read as a broken sequence. One read transaction gives them a
    // single snapshot (it reads only, so dropping it rolls nothing back).
    let _snapshot = if connection.is_autocommit() {
        Some(connection.unchecked_transaction()?)
    } else {
        None
    };
    // Per-row revision bounds cover only the scope; in scope the rowid range
    // drives the scan (NOT INDEXED keeps SQLite from walking a whole index).
    let not_indexed = if scope.is_full() { "" } else { "NOT INDEXED" };
    let invalid_revision: Option<(String, i64)> = connection
        .query_row(
            &format!(
                "SELECT identity, revision FROM (
                 SELECT evaluation_id AS identity, evaluation_revision AS revision
                 FROM evaluation_runs AS evaluation {not_indexed}
                 WHERE {} AND evaluation_revision <= 0
                 UNION ALL
                 SELECT event_id AS identity, event_revision AS revision
                 FROM finding_events AS event {not_indexed} WHERE {} AND event_revision <= 0
                 UNION ALL
                 SELECT event_id AS identity, evaluation_revision AS revision
                 FROM finding_events AS event {not_indexed}
                 WHERE {} AND evaluation_revision <= 0
             ) ORDER BY identity LIMIT 1",
                scope.new_rows("evaluation_runs", "evaluation"),
                scope.new_rows("finding_events", "event"),
                scope.new_rows("finding_events", "event"),
            ),
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;
    if let Some((identity, revision)) = invalid_revision {
        return Err(StoreError::Integrity(format!(
            "evaluation/finding {identity} has impossible durable revision {revision}"
        )));
    }
    // A foreign expiry can retire the handle's entire validated prefix. In
    // that case replay the surviving sequence from its declared floor instead
    // of demanding contiguous rows from a frontier whose rows no longer exist.
    let floor = retention::boundary(connection)?.evaluation_floor;
    if let Some(frontier) = scope.frontier()
        && frontier.evaluation_sequence >= floor
    {
        return validate_evaluation_revision_shape_since(connection, frontier);
    }
    // Rows at or below the floor are declared islands or compact records,
    // proven by retention validation; the append sequence above it is exact.
    let sequence_shape: (i64, i64, i64) = connection.query_row(
        "SELECT COALESCE(MIN(evaluation_sequence), 0),
                COALESCE(MAX(evaluation_sequence), 0), COUNT(*)
         FROM evaluation_runs WHERE evaluation_sequence > ?1",
        [floor],
        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
    )?;
    if sequence_shape.2 != 0
        && (sequence_shape.0 != floor + 1 || sequence_shape.1 != floor + sequence_shape.2)
    {
        return Err(StoreError::Integrity(format!(
            "evaluation append sequence is not exact: {}..{} across {} rows",
            sequence_shape.0, sequence_shape.1, sequence_shape.2
        )));
    }
    let mut statement = connection.prepare("SELECT detector_id,detector_version,MIN(evaluation_revision),MAX(evaluation_revision),COUNT(*) FROM evaluation_runs WHERE evaluation_sequence > ?1 GROUP BY detector_id,detector_version")?;
    let lineages = statement
        .query_map([floor], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, i64>(2)?,
                row.get::<_, i64>(3)?,
                row.get::<_, i64>(4)?,
            ))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    for (id, version, minimum, maximum, count) in lineages {
        let retired = retention::lineage_floor(connection, &id, &version)?;
        if minimum != retired + 1 || maximum != retired + count {
            return Err(StoreError::Integrity(format!(
                "evaluation lineage {id}/{version} does not continue retired revision {retired}: {minimum}..{maximum} across {count} rows"
            )));
        }
    }
    Ok(())
}

/// Sequence and lineage contiguity for evaluations beyond a certified
/// frontier, whose covered prefix is contiguous: the new evaluations must
/// continue the append sequence exactly, and each lineage's new revisions must
/// continue its covered revisions without a gap or overlap. Index range reads
/// only, O(new rows).
fn validate_evaluation_revision_shape_since(
    connection: &Connection,
    frontier: &HistoryFrontier,
) -> Result<(), StoreError> {
    let bound = frontier.max_rowid("evaluation_runs").unwrap_or(i64::MIN);
    let covered = frontier.evaluation_sequence;
    let (count, minimum, maximum): (i64, Option<i64>, Option<i64>) = connection.query_row(
        "SELECT COUNT(*), MIN(evaluation_sequence), MAX(evaluation_sequence)
         FROM evaluation_runs NOT INDEXED WHERE rowid > ?1",
        [bound],
        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
    )?;
    let (beyond_covered, highest): (i64, Option<i64>) = connection.query_row(
        "SELECT (SELECT COUNT(*) FROM evaluation_runs WHERE evaluation_sequence > ?1),
                (SELECT MAX(evaluation_sequence) FROM evaluation_runs)",
        [covered],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    let exact = beyond_covered == count
        && (count == 0
            || (minimum == Some(covered + 1)
                && maximum == Some(covered + count)
                && highest == maximum));
    if !exact {
        return Err(StoreError::Integrity(format!(
            "evaluation append sequence does not continue the validated sequence {covered}: \
             {count} new rows span {minimum:?}..{maximum:?}"
        )));
    }
    let lineages: Vec<(String, String, i64, i64, i64)> = connection
        .prepare(
            "SELECT detector_id, detector_version, MIN(evaluation_revision),
                    MAX(evaluation_revision), COUNT(*)
             FROM evaluation_runs NOT INDEXED WHERE rowid > ?1
             GROUP BY detector_id, detector_version
             ORDER BY detector_id, detector_version",
        )?
        .query_map([bound], |row| {
            Ok((
                row.get(0)?,
                row.get(1)?,
                row.get(2)?,
                row.get(3)?,
                row.get(4)?,
            ))
        })?
        .collect::<Result<_, _>>()?;
    for (detector_id, detector_version, minimum, maximum, count) in lineages {
        let (from_minimum, predecessor): (i64, Option<i64>) = connection.query_row(
            "SELECT (SELECT COUNT(*) FROM evaluation_runs
                     WHERE detector_id = ?1 AND detector_version = ?2
                       AND evaluation_revision >= ?3),
                    (SELECT rowid FROM evaluation_runs
                     WHERE detector_id = ?1 AND detector_version = ?2
                       AND evaluation_revision = ?3 - 1)",
            params![detector_id, detector_version, minimum],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        // After expiry the predecessor revision may have been retired; the
        // persisted lineage floor then names it exactly.
        let retired = retention::lineage_floor(connection, &detector_id, &detector_version)?;
        let continues = maximum - minimum + 1 == count
            && from_minimum == count
            && if minimum == 1 {
                predecessor.is_none()
            } else {
                predecessor.is_some_and(|rowid| rowid <= bound)
                    || (predecessor.is_none() && retired == minimum - 1)
            };
        if !continues {
            return Err(StoreError::Integrity(format!(
                "evaluation lineage {detector_id}/{detector_version} new revisions \
                 {minimum}..{maximum} across {count} rows do not continue its validated revisions"
            )));
        }
    }
    Ok(())
}

/// Current-state projections beyond a certified frontier: every current
/// pointer selects the latest event of its component or finding (one index
/// probe per pointer), and every new event's component or finding has one.
/// Bindings are configuration-scale and are checked in full.
fn validate_projection_invariants_since(
    connection: &Connection,
    frontier: &HistoryFrontier,
) -> Result<(), StoreError> {
    let status_bound = frontier.max_rowid("status_events").unwrap_or(i64::MIN);
    let finding_bound = frontier.max_rowid("finding_events").unwrap_or(i64::MIN);
    let stale_status: Option<String> = connection
        .query_row(
            "SELECT current.component_id FROM status_current AS current
             LEFT JOIN status_events AS selected
               ON selected.status_event_id = current.latest_status_event_id
             WHERE selected.status_event_id IS NULL
                OR selected.component_kind <> current.component_kind
                OR selected.component_id <> current.component_id
                OR selected.status_sequence <> (
                    SELECT MAX(latest.status_sequence) FROM status_events AS latest
                    WHERE latest.component_kind = current.component_kind
                      AND latest.component_id = current.component_id)
             UNION ALL
             SELECT event.component_id FROM status_events AS event
             WHERE event.rowid > ?1 AND NOT EXISTS (
                 SELECT 1 FROM status_current AS current
                 WHERE current.component_kind = event.component_kind
                   AND current.component_id = event.component_id)
             LIMIT 1",
            [status_bound],
            |row| row.get(0),
        )
        .optional()?;
    if let Some(component) = stale_status {
        return Err(StoreError::Integrity(format!(
            "status_current is stale or inconsistent for component {component}"
        )));
    }
    let stale_finding: Option<String> = connection
        .query_row(
            "SELECT current.finding_id FROM finding_current AS current
             LEFT JOIN finding_events AS selected
               ON selected.event_id = current.latest_event_id
             WHERE selected.event_id IS NULL
                OR selected.finding_id <> current.finding_id
                OR selected.event_revision <> (
                    SELECT MAX(latest.event_revision) FROM finding_events AS latest
                    WHERE latest.finding_id = current.finding_id)
             UNION ALL
             SELECT event.finding_id FROM finding_events AS event
             WHERE event.rowid > ?1 AND NOT EXISTS (
                 SELECT 1 FROM finding_current AS current
                 WHERE current.finding_id = event.finding_id)
             LIMIT 1",
            [finding_bound],
            |row| row.get(0),
        )
        .optional()?;
    if let Some(finding) = stale_finding {
        return Err(StoreError::Integrity(format!(
            "finding_current is stale or inconsistent for finding {finding}"
        )));
    }
    Ok(())
}

fn validate_projection_invariants(
    connection: &Connection,
    scope: Scope<'_>,
) -> Result<(), StoreError> {
    let bindings_without_intent: i64 = connection.query_row(
        "SELECT COUNT(*) FROM instance_binding_events AS binding
         WHERE NOT EXISTS (
             SELECT 1 FROM binding_materialization_events AS intent
             WHERE intent.binding_event_id = binding.binding_event_id
               AND intent.instance_id = binding.instance_id
               AND intent.phase = 'intent'
         )",
        [],
        |row| row.get(0),
    )?;
    if bindings_without_intent != 0 {
        return Err(StoreError::Integrity(format!(
            "{bindings_without_intent} binding events lack a recovery intent"
        )));
    }
    let invalid_completions: i64 = connection.query_row(
        "SELECT COUNT(*) FROM binding_materialization_events AS completed
         WHERE completed.phase = 'completed' AND NOT EXISTS (
             SELECT 1 FROM binding_materialization_events AS intent
             WHERE intent.operation_id = completed.operation_id
               AND intent.instance_id = completed.instance_id
               AND intent.binding_event_id = completed.binding_event_id
               AND intent.phase = 'intent'
         )",
        [],
        |row| row.get(0),
    )?;
    if invalid_completions != 0 {
        return Err(StoreError::Integrity(format!(
            "{invalid_completions} binding materialization completions lack an exact intent"
        )));
    }
    let multiply_pending_instances: i64 = connection.query_row(
        "SELECT COUNT(*) FROM (
             SELECT intent.instance_id
             FROM binding_materialization_events AS intent
             WHERE intent.phase = 'intent' AND NOT EXISTS (
                 SELECT 1 FROM binding_materialization_events AS completed
                 WHERE completed.operation_id = intent.operation_id
                   AND completed.phase = 'completed'
             )
             GROUP BY intent.instance_id HAVING COUNT(*) > 1
         )",
        [],
        |row| row.get(0),
    )?;
    if multiply_pending_instances != 0 {
        return Err(StoreError::Integrity(format!(
            "{multiply_pending_instances} instances have multiple pending binding materializations"
        )));
    }

    if let Some(frontier) = scope.frontier() {
        return validate_projection_invariants_since(connection, frontier);
    }
    let stale_findings: i64 = connection.query_row(
        "SELECT COUNT(*) FROM finding_events AS event
         WHERE NOT EXISTS (
            SELECT 1 FROM finding_current AS current
            JOIN finding_events AS selected ON selected.event_id = current.latest_event_id
            WHERE current.finding_id = event.finding_id
              AND selected.finding_id = event.finding_id
              AND selected.event_revision >= event.event_revision
         )",
        [],
        |row| row.get(0),
    )?;
    if stale_findings != 0 {
        return Err(StoreError::Integrity(format!(
            "finding_current is stale or inconsistent for {stale_findings} events"
        )));
    }
    let stale_statuses: i64 = connection.query_row(
        "SELECT COUNT(*) FROM status_events AS event
         WHERE NOT EXISTS (
            SELECT 1 FROM status_current AS current
            JOIN status_events AS selected
              ON selected.status_event_id = current.latest_status_event_id
            WHERE current.component_kind = event.component_kind
              AND current.component_id = event.component_id
              AND selected.component_kind = event.component_kind
              AND selected.component_id = event.component_id
              AND selected.status_sequence >= event.status_sequence
         )",
        [],
        |row| row.get(0),
    )?;
    if stale_statuses != 0 {
        return Err(StoreError::Integrity(format!(
            "status_current is stale or inconsistent for {stale_statuses} events"
        )));
    }
    Ok(())
}

fn sha256_digest(bytes: &[u8]) -> String {
    nq_protocol::sha256_bytes(bytes).into_string()
}

fn sha256_file(path: &Path) -> Result<String, StoreError> {
    let mut file = std::fs::File::open(path)?;
    let mut digest = Sha256::new();
    let mut buffer = vec![0_u8; 64 * 1024];
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        digest.update(&buffer[..read]);
    }
    Ok(format!("sha256:{:x}", digest.finalize()))
}

/// Remove a failed backup destination this process created, with its SQLite
/// sidecars and its capacity lock. Every caller still holds the destination's
/// own operation guard, so the lock is unlinked by its holder (a waiter on
/// the unlinked inode re-locks the current name) and no zero-byte lock is left
/// beside a destination that does not exist.
fn remove_database_artifact(path: &Path) {
    let _ = std::fs::remove_file(path);
    for suffix in ["-wal", "-shm"] {
        let mut sidecar = path.as_os_str().to_os_string();
        sidecar.push(suffix);
        let _ = std::fs::remove_file(PathBuf::from(sidecar));
    }
    if let Ok(lock) = capacity::capacity_lock_path(path) {
        let _ = std::fs::remove_file(lock);
    }
}

#[cfg(test)]
thread_local! {
    /// One-shot fault: the next `backup_verified` on this thread fails after
    /// copying, before verification.
    static BACKUP_VERIFY_FAULT_FOR_TEST: std::cell::Cell<bool> =
        const { std::cell::Cell::new(false) };
}

fn validate_digest(field: &str, digest: &str) -> Result<(), StoreError> {
    let Some(hex) = digest.strip_prefix("sha256:") else {
        return Err(StoreError::Invariant(format!(
            "{field} must be an algorithm-qualified lowercase SHA-256 digest"
        )));
    };
    if hex.len() == 64
        && hex
            .as_bytes()
            .iter()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(byte))
    {
        Ok(())
    } else {
        Err(StoreError::Invariant(format!(
            "{field} must be an algorithm-qualified lowercase SHA-256 digest"
        )))
    }
}

fn validate_public_limit(limit: u32) -> Result<(), StoreError> {
    if (1..=MAX_PUBLIC_QUERY_ROWS).contains(&limit) {
        Ok(())
    } else {
        Err(StoreError::Invariant(format!(
            "public query limit must be between 1 and {MAX_PUBLIC_QUERY_ROWS}"
        )))
    }
}

fn rejected_custody_row(row: &rusqlite::Row<'_>) -> Result<RejectedCustodyRow, rusqlite::Error> {
    Ok(RejectedCustodyRow {
        submission_id: row.get(0)?,
        run_id: row.get(1)?,
        request_id: row.get(2)?,
        instance_id: row.get(3)?,
        profile_id: row.get(4)?,
        profile_version: row.get(5)?,
        profile_digest: row.get(6)?,
        admission_id: row.get(7)?,
        profile_semantic_id: row.get(8)?,
        raw_sha256: row.get(9)?,
        received_at: row.get(10)?,
        protocol_outcome: row.get(11)?,
        refusal_id: row.get(12)?,
        source_kind: row.get(13)?,
        responsible_instance_id: row.get(14)?,
        boundary: row.get(15)?,
        code: row.get(16)?,
        detail_json: row.get(17)?,
        created_at: row.get(18)?,
    })
}

fn finding_evidence_history(
    connection: &Connection,
    event_id: &str,
) -> Result<Vec<FindingEvidenceHistoryRow>, StoreError> {
    let source_expired = if retention::holes_schema(connection)? {
        "report.source_expired"
    } else {
        "0"
    };
    let mut evidence = connection.prepare(&format!(
        "SELECT evidence.ordinal, evidence.report_id,
                evidence.report_semantic_digest, evidence.observation_ordinal,
                evidence.observed_at, evidence.received_at, report.instance_id,
                report.report_sequence, report.observed_at, report.received_at,
                CASE WHEN evidence.observation_ordinal IS NULL THEN 1
                     ELSE EXISTS (
                         SELECT 1 FROM observations AS observation
                         WHERE observation.report_id = evidence.report_id
                           AND observation.ordinal = evidence.observation_ordinal
                     )
                END,
                (SELECT observation.observed_at
                 FROM observations AS observation
                 WHERE observation.report_id = evidence.report_id
                   AND observation.ordinal = evidence.observation_ordinal),
                {source_expired}
         FROM finding_evidence AS evidence
         JOIN admitted_reports AS report
           ON report.report_id = evidence.report_id
          AND report.semantic_digest = evidence.report_semantic_digest
         WHERE evidence.event_id = ?1
         ORDER BY evidence.ordinal"
    ))?;
    evidence
        .query_map([event_id], |evidence| {
            Ok(FindingEvidenceHistoryRow {
                ordinal: evidence.get(0)?,
                report_id: evidence.get(1)?,
                report_semantic_digest: evidence.get(2)?,
                observation_ordinal: evidence.get(3)?,
                observed_at: evidence.get(4)?,
                received_at: evidence.get(5)?,
                report_instance_id: evidence.get(6)?,
                report_sequence: evidence.get(7)?,
                report_observed_at: evidence.get(8)?,
                report_received_at: evidence.get(9)?,
                observation_exists: evidence.get(10)?,
                observation_observed_at: evidence.get(11)?,
                report_source_expired: evidence.get(12)?,
            })
        })?
        .collect::<Result<Vec<_>, _>>()
        .map_err(StoreError::from)
}

fn validate_document_size(size: usize) -> Result<(), StoreError> {
    if size <= MAX_STORED_JSON_BYTES {
        Ok(())
    } else {
        Err(StoreError::Invariant(format!(
            "canonical document is {size} bytes; limit is {MAX_STORED_JSON_BYTES}"
        )))
    }
}

#[allow(clippy::too_many_lines)]
fn validate_collection(collection: &CollectionInput) -> Result<(), StoreError> {
    validate_provider_intake_shape(
        &collection.intake,
        &collection.run,
        collection.submission.as_ref(),
    )?;
    validate_digest("binding_digest", &collection.run.binding_digest)?;
    validate_digest(
        "checkpoint_contract_digest",
        &collection.run.checkpoint_contract_digest,
    )?;
    validate_digest("profile_digest", &collection.run.profile_digest)?;
    let resource: Value = serde_json::from_slice(collection.run.resource_outcome.as_bytes())
        .map_err(|error| {
            StoreError::Invariant(format!("run resource outcome cannot decode: {error}"))
        })?;
    if resource.get("schema").and_then(Value::as_str) != Some("nq.run_resource_outcome.v1") {
        return Err(StoreError::Invariant(
            "run resource outcome has unsupported or missing schema".into(),
        ));
    }
    let exact_outcome = resource
        .pointer("/outcome/outcome")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            StoreError::Invariant(
                "run resource outcome lacks exact typed acquisition outcome".into(),
            )
        })?;
    let projected_outcome = match exact_outcome {
        "exchange_timeout" => "timeout",
        "response"
        | "spawn_failed"
        | "request_write_failed"
        | "timeout"
        | "output_too_large"
        | "stderr_too_large"
        | "eof"
        | "malformed_framing"
        | "malformed_json"
        | "exit_nonzero"
        | "helper_exited"
        | "disconnect"
        | "carrier_startup_failed"
        | "not_running"
        | "io_failed" => exact_outcome,
        _ => {
            return Err(StoreError::Invariant(format!(
                "run resource outcome has unknown acquisition variant {exact_outcome}"
            )));
        }
    };
    if projected_outcome != collection.run.acquisition_outcome {
        return Err(StoreError::Invariant(format!(
            "run acquisition projection {} disagrees with exact resource outcome {exact_outcome}",
            collection.run.acquisition_outcome
        )));
    }
    let Some(submission) = &collection.submission else {
        return Ok(());
    };
    if submission.raw_bytes.len() > nq_protocol::MAX_RESPONSE_FRAME_BYTES {
        return Err(StoreError::Invariant(format!(
            "raw response is {} bytes; protocol limit is {}",
            submission.raw_bytes.len(),
            nq_protocol::MAX_RESPONSE_FRAME_BYTES
        )));
    }
    match &submission.disposition {
        SubmissionDisposition::Rejected { refusal } => {
            if refusal.responsible_instance_id != collection.run.instance_id {
                return Err(StoreError::Invariant(
                    "refusal lost the run's exact responsible instance".to_owned(),
                ));
            }
        }
        SubmissionDisposition::Admitted(report) => {
            if report.observations.len() > nq_protocol::MAX_OBSERVATIONS {
                return Err(StoreError::Invariant(
                    "report exceeds the protocol observation ceiling".to_owned(),
                ));
            }
            let coverage_entries = report.coverage.len()
                + report
                    .observations
                    .iter()
                    .map(|observation| observation.coverage.len())
                    .sum::<usize>();
            if coverage_entries > nq_protocol::MAX_COVERAGE_ENTRIES {
                return Err(StoreError::Invariant(
                    "report exceeds the protocol coverage ceiling".to_owned(),
                ));
            }
            if report.errors.len() > nq_protocol::MAX_REPORT_ERRORS {
                return Err(StoreError::Invariant(
                    "report exceeds the protocol error ceiling".to_owned(),
                ));
            }
            if report.instance_id != collection.run.instance_id
                || report.profile_id != collection.run.profile_id
                || report.profile_version != collection.run.profile_version
                || report.profile_digest != collection.run.profile_digest
            {
                return Err(StoreError::Invariant(
                    "admitted report identity does not match its bound run".to_owned(),
                ));
            }
            if report.received_at != submission.received_at {
                return Err(StoreError::Invariant(
                    "report and raw submission received times disagree".to_owned(),
                ));
            }
            validate_ordered_unique(
                "observation",
                report.observations.iter().map(|item| item.ordinal),
            )?;
            validate_ordered_unique(
                "report coverage",
                report.coverage.iter().map(|item| item.ordinal),
            )?;
            validate_ordered_unique(
                "report error",
                report.errors.iter().map(|item| item.ordinal),
            )?;
            for observation in &report.observations {
                validate_ordered_unique(
                    "observation coverage",
                    observation.coverage.iter().map(|item| item.ordinal),
                )?;
            }
        }
    }
    Ok(())
}

#[allow(clippy::too_many_lines)]
fn validate_provider_intake_shape(
    intake: &ProviderIntakeInput,
    run: &RunInput,
    submission: Option<&SubmissionInput>,
) -> Result<(), StoreError> {
    for (name, value) in [
        ("intake_id", intake.intake_id.as_str()),
        ("attempt_id", intake.attempt_id.as_str()),
        ("request_id", intake.request_id.as_str()),
        (
            "provider_admission_id",
            intake.provider_admission_id.as_str(),
        ),
        ("source_admission_id", intake.source_admission_id.as_str()),
        ("instance_id", intake.instance_id.as_str()),
        ("profile_id", intake.profile_id.as_str()),
        ("profile_version", intake.profile_version.as_str()),
        (
            "provider_protocol_identity",
            intake.provider_protocol_identity.as_str(),
        ),
        ("origin_carrier", intake.origin_carrier.as_str()),
    ] {
        if value.is_empty() || value.len() > 256 || value.chars().any(char::is_control) {
            return Err(StoreError::Invariant(format!(
                "provider intake {name} must be nonempty, bounded, and printable"
            )));
        }
    }
    validate_digest("idempotency_key", &intake.idempotency_key)?;
    if intake.idempotency_key
        != provider_idempotency_key(&intake.provider_admission_id, &intake.attempt_id)?
    {
        return Err(StoreError::Invariant(
            "provider idempotency key does not match its admitted provider and attempt".into(),
        ));
    }
    validate_digest("binding_digest", &intake.binding_digest)?;
    validate_digest("profile_digest", &intake.profile_digest)?;
    validate_digest(
        "checkpoint_contract_digest",
        &intake.checkpoint_contract_digest,
    )?;
    if intake.provider_sequence.as_ref().is_some_and(|sequence| {
        sequence.is_empty() || sequence.len() > 256 || sequence.chars().any(char::is_control)
    }) {
        return Err(StoreError::Invariant(
            "provider sequence must be absent or nonempty, bounded, and printable".into(),
        ));
    }
    if intake.provider_sequence.is_some() {
        return Err(StoreError::Invariant(
            "the schema-v4 local-helper provider contract does not admit a provider sequence"
                .into(),
        ));
    }
    let raw_limit = nq_protocol::MAX_RESPONSE_FRAME_BYTES
        + usize::from(intake.native_outcome_kind == "output_too_large");
    if intake.raw_bytes.len() > raw_limit {
        return Err(StoreError::Invariant(format!(
            "provider intake raw capture is {} bytes; exact outcome limit is {raw_limit}",
            intake.raw_bytes.len(),
        )));
    }
    if intake.context.as_bytes().len() > 1_048_576
        || intake.native_outcome.as_bytes().len() > 1_048_576
    {
        return Err(StoreError::Invariant(
            "provider intake context or native outcome exceeds its 1 MiB bound".into(),
        ));
    }
    if !matches!(
        intake.interpretation_kind.as_str(),
        "unavailable" | "protocol_rejected" | "provider_refusal" | "candidate_report"
    ) {
        return Err(StoreError::Invariant(
            "provider intake has an unsupported interpretation kind".into(),
        ));
    }
    if !matches!(
        intake.native_outcome_kind.as_str(),
        "response"
            | "spawn_failed"
            | "request_write_failed"
            | "timeout"
            | "output_too_large"
            | "stderr_too_large"
            | "eof"
            | "malformed_framing"
            | "malformed_json"
            | "exit_nonzero"
            | "helper_exited"
            | "disconnect"
            | "carrier_startup_failed"
            | "not_running"
            | "io_failed"
    ) {
        return Err(StoreError::Invariant(
            "provider intake has an unsupported native outcome kind".into(),
        ));
    }
    for (name, value) in [
        ("started_at", intake.started_at.as_str()),
        ("finished_at", intake.finished_at.as_str()),
        ("received_at", intake.received_at.as_str()),
        ("deadline_at", intake.deadline_at.as_str()),
    ] {
        if chrono::DateTime::parse_from_rfc3339(value).is_err() {
            return Err(StoreError::Invariant(format!(
                "provider intake {name} is not an RFC3339 timestamp"
            )));
        }
    }
    let started_at = chrono::DateTime::parse_from_rfc3339(&intake.started_at)
        .expect("provider intake start was validated");
    let finished_at = chrono::DateTime::parse_from_rfc3339(&intake.finished_at)
        .expect("provider intake finish was validated");
    let received_at = chrono::DateTime::parse_from_rfc3339(&intake.received_at)
        .expect("provider intake receive time was validated");
    if started_at > finished_at || finished_at > received_at {
        return Err(StoreError::Invariant(
            "provider intake timestamps must satisfy start <= finish <= receive".into(),
        ));
    }
    if intake.request_id != run.request_id
        || intake.source_admission_id != run.admission_id.as_deref().unwrap_or_default()
        || intake.binding_digest != run.binding_digest
        || intake.origin_carrier != run.carrier
        || intake.deadline_at != run.deadline_at
        || intake.checkpoint_contract_digest != run.checkpoint_contract_digest
        || intake.execution_identity_digest.as_str() != run.execution_identity.digest()
        || intake.instance_id != run.instance_id
        || intake.profile_id != run.profile_id
        || intake.profile_version != run.profile_version
        || intake.profile_digest != run.profile_digest
        || intake.started_at != run.started_at
        || intake.finished_at != run.finished_at
        || intake.native_outcome_kind != run.acquisition_outcome
        || intake.native_outcome.as_bytes() != run.resource_outcome.as_bytes()
    {
        return Err(StoreError::Invariant(
            "provider intake identity or native outcome does not match its local watcher run"
                .into(),
        ));
    }
    if run.acquisition_outcome == "response" && intake.interpretation_kind == "unavailable" {
        return Err(StoreError::Invariant(
            "a completed response requires an exact pre-admission interpretation".into(),
        ));
    }
    if run.acquisition_outcome != "response" && intake.interpretation_kind != "unavailable" {
        return Err(StoreError::Invariant(
            "a non-response acquisition cannot claim a parsed provider interpretation".into(),
        ));
    }
    if let Some(submission) = submission
        && (submission.raw_bytes != intake.raw_bytes
            || submission.received_at != intake.received_at)
    {
        return Err(StoreError::Invariant(
            "protocol submission does not preserve the provider intake's exact raw bytes or receive time"
                .into(),
        ));
    }
    let interpretation_matches_protocol = match (intake.interpretation_kind.as_str(), submission) {
        ("unavailable", None) => true,
        ("unavailable", Some(submission)) => {
            submission.protocol_outcome == "not_validated"
                && matches!(
                    &submission.disposition,
                    SubmissionDisposition::Rejected { .. }
                )
        }
        ("protocol_rejected", Some(submission)) => submission.protocol_outcome == "rejected",
        ("provider_refusal", Some(submission)) => submission.protocol_outcome == "valid_refusal",
        ("candidate_report", Some(submission)) => submission.protocol_outcome == "valid_report",
        _ => false,
    };
    if !interpretation_matches_protocol {
        return Err(StoreError::Invariant(
            "provider interpretation does not match the raw submission protocol outcome".into(),
        ));
    }
    Ok(())
}

fn validate_ordered_unique(
    kind: &str,
    ordinals: impl IntoIterator<Item = u32>,
) -> Result<(), StoreError> {
    for (expected, actual) in ordinals.into_iter().enumerate() {
        let expected = u32::try_from(expected)
            .map_err(|_| StoreError::Invariant(format!("too many {kind} entries")))?;
        if actual != expected {
            return Err(StoreError::Invariant(format!(
                "{kind} ordinals must be contiguous from zero; expected {expected}, got {actual}"
            )));
        }
    }
    Ok(())
}

fn validate_materialization(
    event: &BindingMaterializationInput,
    expected_phase: &str,
) -> Result<(), StoreError> {
    if event.phase != expected_phase
        || uuid::Uuid::parse_str(&event.materialization_event_id).is_err()
        || uuid::Uuid::parse_str(&event.operation_id).is_err()
        || uuid::Uuid::parse_str(&event.binding_event_id).is_err()
        || event.instance_id.is_empty()
        || event.instance_id.len() > 128
        || !event
            .instance_id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
        || chrono::DateTime::parse_from_rfc3339(&event.occurred_at).is_err()
    {
        return Err(StoreError::Invariant(format!(
            "malformed {expected_phase} binding materialization event"
        )));
    }
    if event.detail.as_bytes().len() > MAX_BINDING_MATERIALIZATION_BYTES {
        return Err(StoreError::Invariant(format!(
            "binding materialization detail is {} bytes; limit is {MAX_BINDING_MATERIALIZATION_BYTES}",
            event.detail.as_bytes().len()
        )));
    }
    Ok(())
}

fn validate_binding_event(event: &BindingEventInput) -> Result<(), StoreError> {
    validate_digest("binding_digest", &event.binding_digest)?;
    let active = matches!(event.event_kind.as_str(), "activate" | "rollback");
    let inactive = matches!(event.event_kind.as_str(), "quiesce" | "revoke");
    if uuid::Uuid::parse_str(&event.binding_event_id).is_err()
        || event.instance_id.is_empty()
        || event.instance_id.len() > 128
        || !event
            .instance_id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
        || !active && !inactive
        || active
            && event
                .admission_id
                .as_deref()
                .is_none_or(|id| uuid::Uuid::parse_str(id).is_err())
        || inactive && event.admission_id.is_some()
        || chrono::DateTime::parse_from_rfc3339(&event.occurred_at).is_err()
        || event.reason_code.as_ref().is_some_and(|reason| {
            reason.is_empty() || reason.len() > 128 || reason.chars().any(char::is_control)
        })
        || event.detail.as_bytes().len() > 65_536
    {
        return Err(StoreError::Invariant(
            "malformed authoritative binding event".to_owned(),
        ));
    }
    Ok(())
}

fn insert_binding_event(
    transaction: &Transaction<'_>,
    event: &BindingEventInput,
) -> Result<(), StoreError> {
    transaction.execute(
        "INSERT INTO instance_binding_events (
            binding_event_id, instance_id, event_kind, admission_id, binding_digest,
            occurred_at, reason_code, detail_json
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        params![
            event.binding_event_id,
            event.instance_id,
            event.event_kind,
            event.admission_id,
            event.binding_digest,
            event.occurred_at,
            event.reason_code,
            event.detail.as_bytes(),
        ],
    )?;
    Ok(())
}

fn insert_materialization_event(
    transaction: &Transaction<'_>,
    event: &BindingMaterializationInput,
) -> Result<(), StoreError> {
    transaction.execute(
        "INSERT INTO binding_materialization_events (
            materialization_event_id, operation_id, instance_id,
            binding_event_id, phase, occurred_at, detail_json
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![
            event.materialization_event_id,
            event.operation_id,
            event.instance_id,
            event.binding_event_id,
            event.phase,
            event.occurred_at,
            event.detail.as_bytes(),
        ],
    )?;
    Ok(())
}

fn validate_non_success_input(
    collection: &CollectionInput,
    result: &RunResultStatusInput,
) -> Result<(), StoreError> {
    if result.run_id != collection.run.run_id {
        return Err(StoreError::Invariant(format!(
            "canonical result run {} does not match collection run {}",
            result.run_id, collection.run.run_id
        )));
    }
    if result.status.component_kind != "instance"
        || result.status.component_id != collection.run.instance_id
    {
        return Err(StoreError::Invariant(
            "run-bearing result must be an instance status for the collection instance".into(),
        ));
    }
    if !is_non_success_collection(collection) {
        return Err(StoreError::Invariant(
            "atomic non-success commit requires failed acquisition or rejected custody".into(),
        ));
    }
    Ok(())
}

fn validate_admitted_completion<T>(
    collection: &CollectionInput,
    receipt: &CollectionReceipt,
    completion: &AdmittedCollectionCompletion<T>,
) -> Result<(), StoreError> {
    if completion.status.component_kind != "instance"
        || completion.status.component_id != collection.run.instance_id
    {
        return Err(StoreError::Invariant(
            "admitted result must be an instance status for the collection instance".into(),
        ));
    }
    let mut evaluation_ids = BTreeSet::new();
    for input in &completion.evaluations {
        if input.evaluation.trigger_run_id.as_deref() != Some(collection.run.run_id.as_str()) {
            return Err(StoreError::Invariant(format!(
                "admitted evaluation {} does not link the collection run {}",
                input.evaluation.evaluation_id, collection.run.run_id
            )));
        }
        if !evaluation_ids.insert(&input.evaluation.evaluation_id) {
            return Err(StoreError::Invariant(format!(
                "admitted result duplicates evaluation {}",
                input.evaluation.evaluation_id
            )));
        }
    }
    let SubmissionDisposition::Admitted(report) = &collection
        .submission
        .as_ref()
        .expect("admitted collection was checked")
        .disposition
    else {
        unreachable!("admitted collection was checked")
    };
    validate_admitted_result_document(
        completion.status.detail.as_bytes(),
        &collection.run.run_id,
        &collection.run.instance_id,
        &report.report_id,
        &report.report_status,
        receipt
            .semantic_digest
            .as_deref()
            .expect("admitted receipt was checked"),
        completion
            .evaluations
            .iter()
            .map(|input| input.evaluation.detail.as_bytes()),
    )
    .map_err(StoreError::Invariant)?;
    Ok(())
}

fn validate_admitted_result_document<'a>(
    detail: &[u8],
    run_id: &str,
    instance_id: &str,
    report_id: &str,
    report_status: &str,
    semantic_digest: &str,
    evaluations: impl IntoIterator<Item = &'a [u8]>,
) -> Result<(), String> {
    let value: Value = serde_json::from_slice(detail)
        .map_err(|error| format!("admitted result is not JSON: {error}"))?;
    let object = value
        .as_object()
        .ok_or_else(|| "admitted result is not an object".to_owned())?;
    let top_level: BTreeSet<_> = object.keys().map(String::as_str).collect();
    if top_level != BTreeSet::from(["schema", "instance_id", "run_id", "result"]) {
        return Err("admitted result has omitted or unknown envelope fields".into());
    }
    if value.get("schema").and_then(Value::as_str) != Some("nq.collection_outcome.v2")
        || value.get("instance_id").and_then(Value::as_str) != Some(instance_id)
        || value.get("run_id").and_then(Value::as_str) != Some(run_id)
    {
        return Err("admitted result substitutes its schema, instance, or run identity".into());
    }
    let result = value
        .get("result")
        .and_then(Value::as_object)
        .ok_or_else(|| "admitted result has no typed result object".to_owned())?;
    let result_fields: BTreeSet<_> = result.keys().map(String::as_str).collect();
    if result_fields
        != BTreeSet::from([
            "outcome",
            "report_id",
            "report_status",
            "semantic_digest",
            "evaluations",
        ])
    {
        return Err("admitted result has omitted or unknown admitted fields".into());
    }
    if result.get("outcome").and_then(Value::as_str) != Some("admitted")
        || result.get("report_id").and_then(Value::as_str) != Some(report_id)
        || result.get("report_status").and_then(Value::as_str) != Some(report_status)
        || result.get("semantic_digest").and_then(Value::as_str) != Some(semantic_digest)
    {
        return Err("admitted result substitutes its report projections".into());
    }
    let carried = result
        .get("evaluations")
        .and_then(Value::as_array)
        .ok_or_else(|| "admitted result evaluations are not an array".to_owned())?;
    let carried = carried
        .iter()
        .map(|value| {
            CanonicalDocument::from_serializable(value)
                .map(|document| document.as_bytes().to_vec())
                .map_err(|error| error.to_string())
        })
        .collect::<Result<Vec<_>, _>>()?;
    let persisted = evaluations
        .into_iter()
        .map(<[u8]>::to_vec)
        .collect::<Vec<_>>();
    if carried != persisted {
        return Err(
            "admitted result evaluations differ from the exact persisted trigger sequence".into(),
        );
    }
    Ok(())
}

fn is_non_success_collection(collection: &CollectionInput) -> bool {
    collection.run.acquisition_outcome != "response"
        || collection.submission.as_ref().is_some_and(|submission| {
            matches!(
                submission.disposition,
                SubmissionDisposition::Rejected { .. }
            )
        })
}

fn is_admitted_collection(collection: &CollectionInput) -> bool {
    collection.run.acquisition_outcome == "response"
        && collection.submission.as_ref().is_some_and(|submission| {
            matches!(submission.disposition, SubmissionDisposition::Admitted(_))
        })
}

#[allow(clippy::too_many_lines)]
fn validate_provider_admission(
    connection: &Connection,
    intake: &ProviderIntakeInput,
    require_current: bool,
) -> Result<(), StoreError> {
    let admission = connection
        .query_row(
            "SELECT admission.instance_id, admission.config_digest,
                    admission.helper_artifact_digest, admission.profile_semantic_id,
                    admission.evaluator_artifact_digest,
                    admission.admission_context_digest, admission.profile_id,
                    admission.profile_version, admission.profile_digest,
                    admission.protocol_version, admission.conformance_json,
                    provider.source_admission_id, provider.provider_semantic_id,
                    provider.provider_artifact_digest,
                    provider.provider_protocol_identity,
                    provider.provider_config_digest, provider.contract_json,
                    provider.contract_digest, admission.lock_json,
                    admission.execution_chain_json
             FROM local_provider_admissions AS provider
             JOIN admission_records AS admission
               ON admission.admission_id = provider.source_admission_id
             WHERE provider.provider_admission_id = ?1",
            [&intake.provider_admission_id],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, String>(4)?,
                    row.get::<_, String>(5)?,
                    row.get::<_, String>(6)?,
                    row.get::<_, String>(7)?,
                    row.get::<_, String>(8)?,
                    row.get::<_, String>(9)?,
                    row.get::<_, Vec<u8>>(10)?,
                    row.get::<_, String>(11)?,
                    row.get::<_, String>(12)?,
                    row.get::<_, String>(13)?,
                    row.get::<_, String>(14)?,
                    row.get::<_, String>(15)?,
                    row.get::<_, Vec<u8>>(16)?,
                    row.get::<_, String>(17)?,
                    row.get::<_, Vec<u8>>(18)?,
                    row.get::<_, Vec<u8>>(19)?,
                ))
            },
        )
        .optional()?
        .ok_or_else(|| {
            StoreError::Invariant(format!(
                "provider intake names missing admission {}",
                intake.provider_admission_id
            ))
        })?;
    let conformance = CanonicalDocument::from_canonical_bytes(admission.10).map_err(|error| {
        StoreError::Integrity(format!(
            "provider admission {} conformance is not canonical: {error}",
            intake.provider_admission_id
        ))
    })?;
    let expected_semantic = local_provider_semantic_id(&admission.9, &conformance)?.into_string();
    let contract = CanonicalDocument::from_canonical_bytes(admission.16).map_err(|error| {
        StoreError::Integrity(format!(
            "provider admission {} contract is not canonical: {error}",
            intake.provider_admission_id
        ))
    })?;
    let source_lock = CanonicalDocument::from_canonical_bytes(admission.18).map_err(|error| {
        StoreError::Integrity(format!(
            "provider admission {} source lock is not canonical: {error}",
            intake.provider_admission_id
        ))
    })?;
    let source_execution =
        CanonicalDocument::from_canonical_bytes(admission.19).map_err(|error| {
            StoreError::Integrity(format!(
                "provider admission {} source execution identity is not canonical: {error}",
                intake.provider_admission_id
            ))
        })?;
    if intake.instance_id != admission.0
        || intake.source_admission_id != admission.11
        || intake.provider_config_digest.as_str() != admission.1
        || intake.provider_artifact_digest.as_str() != admission.2
        || intake.profile_semantic_id.as_str() != admission.3
        || intake.evaluator_artifact_digest.as_str() != admission.4
        || intake.admission_context_digest.as_str() != admission.5
        || intake.profile_id != admission.6
        || intake.profile_version != admission.7
        || intake.profile_digest != admission.8
        || intake.provider_protocol_identity != admission.9
        || intake.provider_semantic_id.as_str() != expected_semantic
        || admission.12 != expected_semantic
        || admission.13 != admission.2
        || admission.14 != admission.9
        || admission.15 != admission.1
        || contract.digest() != admission.17
        || contract.digest() != intake.provider_admission_id
        || source_lock.digest() != intake.binding_digest
        || source_execution.digest() != intake.execution_identity_digest.as_str()
    {
        return Err(StoreError::Invariant(
            "provider intake identity does not match NQ-owned admission facts".into(),
        ));
    }
    if require_current {
        let current: Option<(String, Option<String>, String)> = connection
            .query_row(
                "SELECT event_kind, admission_id, binding_digest
                 FROM instance_binding_events
                 WHERE instance_id = ?1
                 ORDER BY binding_sequence DESC LIMIT 1",
                [&intake.instance_id],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()?;
        let active = current.is_some_and(|(kind, admission_id, binding_digest)| {
            matches!(kind.as_str(), "activate" | "rollback")
                && admission_id.as_deref() == Some(intake.source_admission_id.as_str())
                && binding_digest == intake.binding_digest
        });
        if !active {
            return Err(StoreError::Invariant(format!(
                "provider admission {} is not the current exact active binding for {}",
                intake.provider_admission_id, intake.instance_id
            )));
        }
    }
    Ok(())
}

fn provider_intake_preflight_on_connection(
    connection: &Connection,
    intake: &ProviderIntakeInput,
    require_current: bool,
) -> Result<ProviderIntakePreflight, StoreError> {
    validate_provider_admission(connection, intake, require_current)?;
    let digests = provider_intake_digests(intake)?;
    let existing: Option<(String, String, String)> = connection
        .query_row(
            "SELECT intake_id, idempotency_key, replay_digest
             FROM provider_intake_attempts
             WHERE idempotency_key = ?1 OR attempt_id = ?2 OR request_id = ?3
             ORDER BY intake_sequence LIMIT 1",
            params![intake.idempotency_key, intake.attempt_id, intake.request_id],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional()?;
    let Some((intake_id, idempotency_key, replay_digest)) = existing else {
        if retention::boundary(connection)?.generation > 0 {
            let cutoff: Option<String> = connection.query_row(
                "SELECT cutoff FROM retention_state WHERE singleton=1",
                [],
                |r| r.get(0),
            )?;
            let receipt = chrono::DateTime::parse_from_rfc3339(&intake.received_at)
                .map_err(|e| StoreError::Invariant(format!("invalid intake receipt time: {e}")))?;
            let cutoff = cutoff.ok_or_else(|| {
                StoreError::Integrity("retention generation has no cutoff".into())
            })?;
            let cutoff = chrono::DateTime::parse_from_rfc3339(&cutoff)
                .map_err(|e| StoreError::Integrity(e.to_string()))?;
            if receipt < cutoff {
                return Err(StoreError::HistoryIdentityUnavailable(
                    intake.intake_id.clone(),
                ));
            }
        }
        return Ok(ProviderIntakePreflight::New);
    };
    if idempotency_key != intake.idempotency_key || replay_digest != digests.replay_digest {
        return Err(StoreError::ReplayConflict(format!(
            "attempt, request, or idempotency identity is already bound to intake {intake_id} with different exact evidence or context"
        )));
    }
    if retention::boundary(connection)?.generation > 0 {
        let expired: bool = connection.query_row(
            "SELECT history_expired FROM provider_intake_attempts WHERE intake_id=?1",
            [&intake_id],
            |r| r.get(0),
        )?;
        if expired {
            return Err(StoreError::HistoricalEvidenceExpired(intake_id));
        }
    }
    let (acknowledgment, canonical_result) =
        provider_acknowledgment_for_intake(connection, &intake_id)?.ok_or_else(|| {
            StoreError::Integrity(format!(
                "provider intake {intake_id} exists without a durable acknowledgment"
            ))
        })?;
    Ok(ProviderIntakePreflight::Existing {
        acknowledgment,
        canonical_result,
    })
}

fn insert_provider_intake(
    transaction: &Transaction<'_>,
    intake: &ProviderIntakeInput,
) -> Result<(), StoreError> {
    validate_provider_admission(transaction, intake, true)?;
    let digests = provider_intake_digests(intake)?;
    transaction.execute(
        "INSERT INTO provider_intake_attempts (
            intake_id, schema_id, idempotency_key, attempt_id, request_id,
            provider_admission_id, admission_context_digest,
            provider_semantic_id, provider_artifact_digest,
            provider_protocol_identity, provider_config_digest, binding_digest,
            instance_id, profile_id, profile_version, profile_digest,
            profile_semantic_id, evaluator_artifact_digest,
            context_json, context_digest, interpretation_kind,
            interpretation_json, interpretation_digest, native_outcome_kind,
            native_outcome_json, native_outcome_digest, raw_bytes, raw_sha256,
            started_at, finished_at, received_at, replay_digest, intake_digest,
            source_admission_id, provider_sequence, origin_carrier, deadline_at,
            checkpoint_contract_digest, execution_identity_digest
         ) VALUES (
            ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14,
            ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23, ?24, ?25, ?26,
            ?27, ?28, ?29, ?30, ?31, ?32, ?33, ?34, ?35, ?36, ?37, ?38,
            ?39
         )",
        params![
            intake.intake_id,
            PROVIDER_INTAKE_SCHEMA,
            intake.idempotency_key,
            intake.attempt_id,
            intake.request_id,
            intake.provider_admission_id,
            intake.admission_context_digest.as_str(),
            intake.provider_semantic_id.as_str(),
            intake.provider_artifact_digest.as_str(),
            intake.provider_protocol_identity,
            intake.provider_config_digest.as_str(),
            intake.binding_digest,
            intake.instance_id,
            intake.profile_id,
            intake.profile_version,
            intake.profile_digest,
            intake.profile_semantic_id.as_str(),
            intake.evaluator_artifact_digest.as_str(),
            intake.context.as_bytes(),
            digests.context_digest,
            intake.interpretation_kind,
            intake.interpretation.as_bytes(),
            digests.interpretation_digest,
            intake.native_outcome_kind,
            intake.native_outcome.as_bytes(),
            digests.native_outcome_digest,
            intake.raw_bytes,
            digests.raw_sha256,
            intake.started_at,
            intake.finished_at,
            intake.received_at,
            digests.replay_digest,
            digests.intake_digest,
            intake.source_admission_id,
            intake.provider_sequence,
            intake.origin_carrier,
            intake.deadline_at,
            intake.checkpoint_contract_digest,
            intake.execution_identity_digest.as_str(),
        ],
    )?;
    Ok(())
}

fn insert_local_provider_intake_link(
    transaction: &Transaction<'_>,
    intake_id: &str,
    run_id: &str,
) -> Result<(), StoreError> {
    transaction.execute(
        "INSERT INTO local_watcher_provider_intakes (intake_id, run_id)
         VALUES (?1, ?2)",
        params![intake_id, run_id],
    )?;
    Ok(())
}

fn build_provider_acknowledgment(
    intake: &ProviderIntakeInput,
    run_id: &str,
    status: &StatusEventInput,
) -> Result<(DurableIntakeAcknowledgment, CanonicalDocument), StoreError> {
    let digests = provider_intake_digests(intake)?;
    let acknowledgment_id = uuid::Uuid::new_v4().to_string();
    let committed_at = now_utc();
    let canonical_result_digest = status.detail.digest().to_owned();
    let detail = CanonicalDocument::from_serializable(&ProviderAcknowledgmentDocument {
        schema: PROVIDER_INTAKE_ACK_SCHEMA,
        acknowledgment_id: &acknowledgment_id,
        intake_id: &intake.intake_id,
        attempt_id: &intake.attempt_id,
        run_id,
        provider_admission_id: &intake.provider_admission_id,
        intake_digest: &digests.intake_digest,
        raw_sha256: &digests.raw_sha256,
        status_event_id: &status.status_event_id,
        canonical_result_digest: &canonical_result_digest,
        committed_at: &committed_at,
        establishes: "durable_custody_and_canonical_processing",
        does_not_establish: [
            "report_admission",
            "detector_result",
            "health",
            "testimonial_sufficiency",
            "authority",
            "external_obligation_discharge",
        ],
    })?;
    Ok((
        DurableIntakeAcknowledgment {
            acknowledgment_id,
            intake_id: intake.intake_id.clone(),
            attempt_id: intake.attempt_id.clone(),
            run_id: run_id.to_owned(),
            provider_admission_id: intake.provider_admission_id.clone(),
            intake_digest: digests.intake_digest,
            raw_sha256: digests.raw_sha256,
            status_event_id: status.status_event_id.clone(),
            canonical_result_digest,
            committed_at,
            detail_json: detail.as_bytes().to_vec(),
        },
        detail,
    ))
}

fn insert_provider_acknowledgment(
    transaction: &Transaction<'_>,
    intake: &ProviderIntakeInput,
    run_id: &str,
    status: &StatusEventInput,
) -> Result<DurableIntakeAcknowledgment, StoreError> {
    let (acknowledgment, detail) = build_provider_acknowledgment(intake, run_id, status)?;
    transaction.execute(
        "INSERT INTO provider_intake_acknowledgments (
            acknowledgment_id, intake_id, run_id, provider_admission_id,
            status_event_id, schema_id, detail_json, acknowledgment_digest,
            committed_at
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        params![
            acknowledgment.acknowledgment_id,
            acknowledgment.intake_id,
            acknowledgment.run_id,
            acknowledgment.provider_admission_id,
            acknowledgment.status_event_id,
            PROVIDER_INTAKE_ACK_SCHEMA,
            detail.as_bytes(),
            detail.digest(),
            acknowledgment.committed_at,
        ],
    )?;
    Ok(acknowledgment)
}

#[allow(clippy::too_many_lines)]
fn provider_acknowledgment_for_intake(
    connection: &Connection,
    intake_id: &str,
) -> Result<Option<(DurableIntakeAcknowledgment, CanonicalDocument)>, StoreError> {
    let row = connection
        .query_row(
            "SELECT acknowledgment.acknowledgment_id,
                    acknowledgment.intake_id, intake.attempt_id,
                    acknowledgment.run_id, acknowledgment.provider_admission_id,
                    intake.intake_digest, intake.raw_sha256,
                    acknowledgment.status_event_id,
                    acknowledgment.acknowledgment_digest,
                    acknowledgment.committed_at, acknowledgment.detail_json,
                    status.detail_json
             FROM provider_intake_acknowledgments AS acknowledgment
             JOIN provider_intake_attempts AS intake
               ON intake.intake_id = acknowledgment.intake_id
              AND intake.provider_admission_id = acknowledgment.provider_admission_id
             JOIN local_watcher_provider_intakes AS local
               ON local.intake_id = intake.intake_id
              AND local.run_id = acknowledgment.run_id
             JOIN status_events AS status
               ON status.status_event_id = acknowledgment.status_event_id
              AND status.run_id = local.run_id
             WHERE acknowledgment.intake_id = ?1",
            [intake_id],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, String>(4)?,
                    row.get::<_, String>(5)?,
                    row.get::<_, String>(6)?,
                    row.get::<_, String>(7)?,
                    row.get::<_, String>(8)?,
                    row.get::<_, String>(9)?,
                    row.get::<_, Vec<u8>>(10)?,
                    row.get::<_, Vec<u8>>(11)?,
                ))
            },
        )
        .optional()?;
    let Some(row) = row else {
        return Ok(None);
    };
    let detail = CanonicalDocument::from_canonical_bytes(row.10).map_err(|error| {
        StoreError::Integrity(format!(
            "provider intake {} acknowledgment is not canonical: {error}",
            row.1
        ))
    })?;
    if detail.digest() != row.8 {
        return Err(StoreError::Integrity(format!(
            "provider intake {} acknowledgment digest does not match its exact bytes",
            row.1
        )));
    }
    let canonical_result = CanonicalDocument::from_canonical_bytes(row.11).map_err(|error| {
        StoreError::Integrity(format!(
            "provider intake {} canonical result is not exact: {error}",
            row.1
        ))
    })?;
    if chrono::DateTime::parse_from_rfc3339(&row.9).is_err() {
        return Err(StoreError::Integrity(format!(
            "provider intake {} acknowledgment has an invalid transaction timestamp",
            row.1
        )));
    }
    let expected = CanonicalDocument::from_serializable(&ProviderAcknowledgmentDocument {
        schema: PROVIDER_INTAKE_ACK_SCHEMA,
        acknowledgment_id: &row.0,
        intake_id: &row.1,
        attempt_id: &row.2,
        run_id: &row.3,
        provider_admission_id: &row.4,
        intake_digest: &row.5,
        raw_sha256: &row.6,
        status_event_id: &row.7,
        canonical_result_digest: canonical_result.digest(),
        committed_at: &row.9,
        establishes: "durable_custody_and_canonical_processing",
        does_not_establish: [
            "report_admission",
            "detector_result",
            "health",
            "testimonial_sufficiency",
            "authority",
            "external_obligation_discharge",
        ],
    })?;
    if expected.as_bytes() != detail.as_bytes() {
        return Err(StoreError::Integrity(format!(
            "provider intake {} acknowledgment substitutes its bound identities or canonical result",
            row.1
        )));
    }
    Ok(Some((
        DurableIntakeAcknowledgment {
            acknowledgment_id: row.0,
            intake_id: row.1,
            attempt_id: row.2,
            run_id: row.3,
            provider_admission_id: row.4,
            intake_digest: row.5,
            raw_sha256: row.6,
            status_event_id: row.7,
            canonical_result_digest: canonical_result.digest().to_owned(),
            committed_at: row.9,
            detail_json: detail.as_bytes().to_vec(),
        },
        canonical_result,
    )))
}

fn collection_receipt_for_run(
    connection: &Connection,
    run_id: &str,
) -> Result<CollectionReceipt, StoreError> {
    let raw_sha256: Option<String> = connection
        .query_row(
            "SELECT raw_sha256 FROM raw_submissions WHERE run_id = ?1",
            [run_id],
            |row| row.get(0),
        )
        .optional()?;
    let admitted: Option<(String, i64)> = connection
        .query_row(
            "SELECT report.semantic_digest, report.report_sequence
             FROM raw_submissions AS submission
             JOIN admitted_reports AS report ON report.submission_id = submission.submission_id
             WHERE submission.run_id = ?1",
            [run_id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;
    let refusal_id: Option<String> = connection
        .query_row(
            "SELECT refusal.refusal_id
             FROM raw_submissions AS submission
             JOIN refusals AS refusal ON refusal.submission_id = submission.submission_id
             WHERE submission.run_id = ?1",
            [run_id],
            |row| row.get(0),
        )
        .optional()?;
    Ok(CollectionReceipt {
        raw_sha256,
        semantic_digest: admitted.as_ref().map(|row| row.0.clone()),
        report_sequence: admitted.map(|row| row.1),
        refusal_id,
    })
}

fn insert_collection(
    transaction: &Transaction<'_>,
    collection: &CollectionInput,
) -> Result<CollectionReceipt, StoreError> {
    if retention::boundary(transaction)?.generation > 0 {
        let (submission, report) = collection.submission.as_ref().map_or((None, None), |s| {
            (
                Some(s.submission_id.as_str()),
                match &s.disposition {
                    SubmissionDisposition::Admitted(r) => Some(r.report_id.as_str()),
                    SubmissionDisposition::Rejected { .. } => None,
                },
            )
        });
        let reused:bool=transaction.query_row("SELECT EXISTS(SELECT 1 FROM provider_intake_attempts WHERE history_expired=1 AND (retired_run_id=?1 OR retired_submission_id=?2 OR retired_report_id=?3))",params![collection.run.run_id,submission,report],|r|r.get(0))?;
        if reused {
            return Err(StoreError::ReplayConflict(
                "collection reuses an expired immutable occurrence identity".into(),
            ));
        }
    }

    insert_provider_intake(transaction, &collection.intake)?;
    insert_run(transaction, &collection.run)?;
    insert_local_provider_intake_link(
        transaction,
        &collection.intake.intake_id,
        &collection.run.run_id,
    )?;
    let mut receipt = CollectionReceipt {
        raw_sha256: None,
        semantic_digest: None,
        report_sequence: None,
        refusal_id: None,
    };
    let Some(submission) = &collection.submission else {
        return Ok(receipt);
    };
    let raw_sha256 = sha256_digest(&submission.raw_bytes);
    let (admission_outcome, rejection_code) = match &submission.disposition {
        SubmissionDisposition::Rejected { refusal } => ("rejected", Some(refusal.code.as_str())),
        SubmissionDisposition::Admitted(_) => ("admitted", None),
    };
    transaction.execute(
        "INSERT INTO raw_submissions (
            submission_id, run_id, raw_bytes, raw_sha256, received_at,
            protocol_outcome, admission_outcome, rejection_code
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        params![
            submission.submission_id,
            collection.run.run_id,
            submission.raw_bytes,
            raw_sha256,
            submission.received_at,
            submission.protocol_outcome,
            admission_outcome,
            rejection_code,
        ],
    )?;
    receipt.raw_sha256 = Some(raw_sha256);

    match &submission.disposition {
        SubmissionDisposition::Rejected { refusal } => {
            insert_refusal(
                transaction,
                refusal,
                Some(&collection.run.run_id),
                Some(&submission.submission_id),
                None,
                Some((
                    &collection.run.profile_id,
                    &collection.run.profile_version,
                    &collection.run.profile_digest,
                )),
            )?;
            receipt.refusal_id = Some(refusal.refusal_id.clone());
        }
        SubmissionDisposition::Admitted(report) => {
            let admission_id = collection.run.admission_id.as_deref().ok_or_else(|| {
                StoreError::Invariant(
                    "an admitted report requires a run bound to an admission".to_owned(),
                )
            })?;
            let (admission_instance_id, admission_context_digest): (String, String) = transaction
                .query_row(
                    "SELECT instance_id, admission_context_digest FROM admission_records
                     WHERE admission_id = ?1",
                    [admission_id],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .optional()?
                .ok_or_else(|| {
                    StoreError::Invariant(format!(
                        "run admission {admission_id} is not recorded; cannot bind report context"
                    ))
                })?;
            if admission_instance_id != collection.run.instance_id {
                return Err(StoreError::Invariant(format!(
                    "run instance {} cannot bind admission {admission_id} of instance {admission_instance_id}",
                    collection.run.instance_id
                )));
            }
            let sequence = insert_report(
                transaction,
                &submission.submission_id,
                report,
                &admission_context_digest,
            )?;
            receipt.semantic_digest = Some(report.canonical_report.digest().to_owned());
            receipt.report_sequence = Some(sequence);
        }
    }
    Ok(receipt)
}

fn insert_status_event(
    transaction: &Transaction<'_>,
    status: &StatusEventInput,
    run_id: Option<&str>,
) -> Result<(), StoreError> {
    transaction.execute(
        "INSERT INTO status_events (
            status_event_id, component_kind, component_id, run_id, state, code,
            detail_json, observed_at
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        params![
            status.status_event_id,
            status.component_kind,
            status.component_id,
            run_id,
            status.state,
            status.code,
            status.detail.as_bytes(),
            status.observed_at,
        ],
    )?;
    transaction.execute(
        "INSERT INTO status_current (component_kind, component_id, latest_status_event_id)
         VALUES (?1, ?2, ?3)
         ON CONFLICT(component_kind, component_id) DO UPDATE
         SET latest_status_event_id = excluded.latest_status_event_id",
        params![
            status.component_kind,
            status.component_id,
            status.status_event_id,
        ],
    )?;
    Ok(())
}

fn insert_run(transaction: &Transaction<'_>, run: &RunInput) -> Result<(), StoreError> {
    validate_digest(
        "checkpoint_contract_digest",
        &run.checkpoint_contract_digest,
    )?;
    if let Some(admission_id) = &run.admission_id {
        let binding: Option<(String, String, String, String)> = transaction
            .query_row(
                "SELECT instance_id, profile_id, profile_version, profile_digest
                 FROM admission_records WHERE admission_id = ?1",
                [admission_id],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )
            .optional()?;
        let Some((instance_id, profile_id, profile_version, profile_digest)) = binding else {
            return Err(StoreError::Invariant(format!(
                "watcher run names missing admission {admission_id}"
            )));
        };
        if run.instance_id != instance_id
            || run.profile_id != profile_id
            || run.profile_version != profile_version
            || run.profile_digest != profile_digest
        {
            return Err(StoreError::Invariant(format!(
                "watcher run cannot bind admission {admission_id}: instance or profile identity disagrees"
            )));
        }
    }
    transaction.execute(
        "INSERT INTO watcher_runs (
            run_id, request_id, instance_id, admission_id, binding_digest,
            checkpoint_contract_digest, profile_id, profile_version, profile_digest, carrier, started_at,
            deadline_at, finished_at, acquisition_outcome, execution_identity_json,
            resource_outcome_json
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)",
        params![
            run.run_id,
            run.request_id,
            run.instance_id,
            run.admission_id,
            run.binding_digest,
            run.checkpoint_contract_digest,
            run.profile_id,
            run.profile_version,
            run.profile_digest,
            run.carrier,
            run.started_at,
            run.deadline_at,
            run.finished_at,
            run.acquisition_outcome,
            run.execution_identity.as_bytes(),
            run.resource_outcome.as_bytes(),
        ],
    )?;
    Ok(())
}

fn insert_report(
    transaction: &Transaction<'_>,
    submission_id: &str,
    report: &ReportInput,
    admission_context_digest: &str,
) -> Result<i64, StoreError> {
    let judgment_digest =
        judgment_digest(admission_context_digest, report.validated_report.digest())?;
    transaction.execute(
        "INSERT INTO admitted_reports (
            report_id, submission_id, instance_id, profile_id, profile_version,
            profile_digest, observed_at, received_at, report_status, canonical_json,
            semantic_digest, validated_report_json, judgment_schema_version,
            judgment_digest, admission_context_digest, next_checkpoint_json, admitted_at
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17)",
        params![
            report.report_id,
            submission_id,
            report.instance_id,
            report.profile_id,
            report.profile_version,
            report.profile_digest,
            report.observed_at,
            report.received_at,
            report.report_status,
            report.canonical_report.as_bytes(),
            report.canonical_report.digest(),
            report.validated_report.as_bytes(),
            JUDGMENT_SCHEMA_VERSION,
            judgment_digest,
            admission_context_digest,
            report
                .next_checkpoint
                .as_ref()
                .map(CanonicalDocument::as_bytes),
            report.admitted_at,
        ],
    )?;
    let report_sequence = transaction.last_insert_rowid();
    for observation in &report.observations {
        transaction.execute(
            "INSERT INTO observations (
                report_id, ordinal, kind, subject_json, observed_at, payload_json
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                report.report_id,
                observation.ordinal,
                observation.kind,
                observation.subject.as_bytes(),
                observation.observed_at,
                observation.payload.as_bytes(),
            ],
        )?;
        for coverage in &observation.coverage {
            transaction.execute(
                "INSERT INTO observation_coverage (
                    report_id, observation_ordinal, ordinal, coverage_kind,
                    coverage_state, detail_json
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    report.report_id,
                    observation.ordinal,
                    coverage.ordinal,
                    coverage.coverage_kind,
                    coverage.coverage_state,
                    coverage.detail.as_bytes(),
                ],
            )?;
        }
    }
    for coverage in &report.coverage {
        transaction.execute(
            "INSERT INTO report_coverage (
                report_id, ordinal, coverage_kind, coverage_state, detail_json
             ) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                report.report_id,
                coverage.ordinal,
                coverage.coverage_kind,
                coverage.coverage_state,
                coverage.detail.as_bytes(),
            ],
        )?;
    }
    for error in &report.errors {
        transaction.execute(
            "INSERT INTO report_errors (report_id, ordinal, code, detail_json)
             VALUES (?1, ?2, ?3, ?4)",
            params![
                report.report_id,
                error.ordinal,
                error.code,
                error.detail.as_bytes(),
            ],
        )?;
    }
    Ok(report_sequence)
}

fn insert_refusal(
    transaction: &Transaction<'_>,
    refusal: &RefusalInput,
    run_id: Option<&str>,
    submission_id: Option<&str>,
    evaluation_id: Option<&str>,
    profile: Option<(&str, &str, &str)>,
) -> Result<(), StoreError> {
    if refusal.source_kind == "profile" {
        let semantic = refusal.profile_semantic_id.as_deref().ok_or_else(|| {
            StoreError::Invariant(
                "profile-origin refusal requires a profile semantic identity".into(),
            )
        })?;
        validate_digest("profile_semantic_id", semantic)?;
        if profile.is_none() {
            return Err(StoreError::Invariant(
                "profile-origin refusal requires an exact profile binding".into(),
            ));
        }
    } else if refusal.profile_semantic_id.is_some() {
        return Err(StoreError::Invariant(
            "non-profile refusal cannot carry a profile semantic projection".into(),
        ));
    }
    let (profile_id, profile_version, profile_digest) = profile
        .map_or((None, None, None), |(id, version, digest)| {
            (Some(id), Some(version), Some(digest))
        });
    transaction.execute(
        "INSERT INTO refusals (
            refusal_id, source_kind, responsible_instance_id, boundary, code,
            run_id, submission_id, evaluation_id, profile_id, profile_version,
            profile_digest, profile_semantic_id, detail_json, created_at
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
        params![
            refusal.refusal_id,
            refusal.source_kind,
            refusal.responsible_instance_id,
            refusal.boundary,
            refusal.code,
            run_id,
            submission_id,
            evaluation_id,
            profile_id,
            profile_version,
            profile_digest,
            refusal.profile_semantic_id,
            refusal.detail.as_bytes(),
            refusal.created_at,
        ],
    )?;
    Ok(())
}

fn validate_watermark(
    transaction: &Transaction<'_>,
    watermark: &EvaluationWatermark,
) -> Result<(), StoreError> {
    if watermark.max_report_sequence < 0 {
        return Err(StoreError::Invariant(
            "evaluation watermark cannot be negative".to_owned(),
        ));
    }
    if watermark.max_report_sequence == 0 {
        if watermark.watermark_received_at.is_some() {
            return Err(StoreError::Invariant(
                "empty watermark cannot carry a received time".to_owned(),
            ));
        }
        return Ok(());
    }
    let received_at: Option<String> = transaction
        .query_row(
            "SELECT received_at FROM admitted_reports
             WHERE instance_id = ?1 AND report_sequence = ?2",
            params![watermark.instance_id, watermark.max_report_sequence],
            |row| row.get(0),
        )
        .optional()?;
    if received_at.as_ref() != watermark.watermark_received_at.as_ref() {
        return Err(StoreError::Invariant(format!(
            "watermark {}:{} does not identify an admitted report",
            watermark.instance_id, watermark.max_report_sequence
        )));
    }
    Ok(())
}

#[allow(clippy::too_many_lines)]
fn insert_evaluation(
    transaction: &Transaction<'_>,
    evaluation: &EvaluationInput,
    finding: Option<&FindingEventInput>,
) -> Result<EvaluationReceipt, StoreError> {
    validate_digest("detector_digest", &evaluation.detector_digest)?;
    validate_digest(
        "evaluator_artifact_digest",
        &evaluation.evaluator_artifact_digest,
    )?;
    validate_digest("profile_digest", &evaluation.profile.profile_digest)?;
    if (evaluation.outcome == "cannot_evaluate") != evaluation.refusal.is_some() {
        return Err(StoreError::Invariant(
            "cannot_evaluate requires exactly one typed refusal".to_owned(),
        ));
    }
    if let Some(finding) = finding {
        validate_finding_against_evaluation(finding, evaluation)?;
    }

    if let Some(trigger_run_id) = evaluation.trigger_run_id.as_deref() {
        let trigger: Option<(String, String, String, String, i64, String)> = transaction
            .query_row(
                "SELECT run.instance_id, run.profile_id, run.profile_version,
                        run.profile_digest, report.report_sequence,
                        admission.evaluator_artifact_digest
                 FROM watcher_runs AS run
                 JOIN raw_submissions AS submission ON submission.run_id = run.run_id
                 JOIN admitted_reports AS report
                   ON report.submission_id = submission.submission_id
                 JOIN admission_records AS admission
                   ON admission.admission_id = run.admission_id
                 WHERE run.run_id = ?1 AND submission.admission_outcome = 'admitted'",
                [trigger_run_id],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                        row.get(5)?,
                    ))
                },
            )
            .optional()?;
        let Some((
            instance_id,
            profile_id,
            profile_version,
            profile_digest,
            report_sequence,
            admission_evaluator_artifact_digest,
        )) = trigger
        else {
            return Err(StoreError::Invariant(format!(
                "evaluation trigger run {trigger_run_id} is not an admitted collection"
            )));
        };
        if evaluation.evaluator_artifact_digest != admission_evaluator_artifact_digest {
            return Err(StoreError::Invariant(format!(
                "evaluation trigger run {trigger_run_id} uses evaluator artifact {} but its admission binds {admission_evaluator_artifact_digest}",
                evaluation.evaluator_artifact_digest
            )));
        }
        if profile_id != evaluation.profile.profile_id
            || profile_version != evaluation.profile.profile_version
            || profile_digest != evaluation.profile.profile_digest
            || !matches!(evaluation.watermarks.as_slice(), [watermark]
                if watermark.instance_id == instance_id
                    && watermark.max_report_sequence == report_sequence)
        {
            return Err(StoreError::Invariant(format!(
                "evaluation trigger run {trigger_run_id} disagrees with its profile or instance watermark"
            )));
        }
    }
    let current_revision: i64 = transaction.query_row(
        "SELECT COALESCE(MAX(evaluation_revision), 0)
         FROM evaluation_runs
         WHERE detector_id = ?1 AND detector_version = ?2",
        params![evaluation.detector_id, evaluation.detector_version],
        |row| row.get(0),
    )?;
    let evaluation_revision = current_revision.checked_add(1).ok_or_else(|| {
        StoreError::Invariant("evaluation revision space is exhausted".to_owned())
    })?;
    let current_sequence: i64 = transaction.query_row(
        "SELECT COALESCE(MAX(evaluation_sequence), 0) FROM evaluation_runs",
        [],
        |row| row.get(0),
    )?;
    let evaluation_sequence = current_sequence.checked_add(1).ok_or_else(|| {
        StoreError::Invariant("evaluation sequence space is exhausted".to_owned())
    })?;
    transaction.execute(
        "INSERT INTO evaluation_runs (
            evaluation_id, evaluation_sequence, trigger_run_id, detector_id, detector_version,
            detector_digest, evaluator_artifact_digest,
            profile_id, profile_version, profile_digest, profile_semantic_id,
            evaluation_revision, started_at, evaluated_at, outcome, detail_json,
            min_cited_report_sequence
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12,
                   ?13, ?14, ?15, ?16,
                   (SELECT MIN((SELECT a.report_sequence FROM admitted_reports AS a
                                WHERE a.report_id = j.value))
                    FROM json_tree(CAST(?16 AS TEXT)) AS j
                    WHERE j.type = 'text'))",
        params![
            evaluation.evaluation_id,
            evaluation_sequence,
            evaluation.trigger_run_id,
            evaluation.detector_id,
            evaluation.detector_version,
            evaluation.detector_digest,
            evaluation.evaluator_artifact_digest,
            evaluation.profile.profile_id,
            evaluation.profile.profile_version,
            evaluation.profile.profile_digest,
            evaluation.profile.profile_semantic_id.as_str(),
            evaluation_revision,
            evaluation.started_at,
            evaluation.evaluated_at,
            evaluation.outcome,
            evaluation.detail.as_bytes(),
        ],
    )?;

    let mut seen_instances = BTreeSet::new();
    let mut watermarks = Vec::with_capacity(evaluation.watermarks.len());
    for watermark in &evaluation.watermarks {
        if !seen_instances.insert(watermark.instance_id.clone()) {
            return Err(StoreError::Invariant(format!(
                "duplicate evaluation watermark for {}",
                watermark.instance_id
            )));
        }
        validate_watermark(transaction, watermark)?;
        transaction.execute(
            "INSERT INTO evaluation_watermarks (
                evaluation_id, instance_id, max_report_sequence, watermark_received_at
             ) VALUES (?1, ?2, ?3, ?4)",
            params![
                evaluation.evaluation_id,
                watermark.instance_id,
                watermark.max_report_sequence,
                watermark.watermark_received_at,
            ],
        )?;
        watermarks.push(watermark.clone());
    }

    if let Some(refusal) = &evaluation.refusal {
        if refusal.source_kind != "profile"
            || !evaluation
                .watermarks
                .iter()
                .any(|watermark| watermark.instance_id == refusal.responsible_instance_id)
            || refusal.profile_semantic_id.as_deref()
                != Some(evaluation.profile.profile_semantic_id.as_str())
        {
            return Err(StoreError::Invariant(
                "evaluation refusal disagrees with its required profile semantic binding".into(),
            ));
        }
        insert_refusal(
            transaction,
            refusal,
            None,
            None,
            Some(&evaluation.evaluation_id),
            Some((
                &evaluation.profile.profile_id,
                &evaluation.profile.profile_version,
                &evaluation.profile.profile_digest,
            )),
        )?;
    }
    if let Some(finding) = finding {
        insert_finding_event(
            transaction,
            evaluation,
            evaluation_revision,
            finding,
            &watermarks,
        )?;
    }
    Ok(EvaluationReceipt {
        evaluation_id: evaluation.evaluation_id.clone(),
        evaluation_sequence: u64::try_from(evaluation_sequence).map_err(|_| {
            StoreError::Invariant("allocated a negative evaluation sequence".to_owned())
        })?,
        evaluation_revision: u64::try_from(evaluation_revision).map_err(|_| {
            StoreError::Invariant("allocated a negative evaluation revision".to_owned())
        })?,
        watermarks,
    })
}

fn validate_finding_against_evaluation(
    finding: &FindingEventInput,
    evaluation: &EvaluationInput,
) -> Result<(), StoreError> {
    validate_digest("profile_digest", &finding.profile_digest)?;
    if finding.profile_id != evaluation.profile.profile_id
        || finding.profile_version != evaluation.profile.profile_version
        || finding.profile_digest != evaluation.profile.profile_digest
    {
        return Err(StoreError::Invariant(
            "finding profile binding disagrees with its evaluation".into(),
        ));
    }
    if finding.refusal.as_ref().map(CanonicalDocument::as_bytes)
        != evaluation
            .refusal
            .as_ref()
            .map(|refusal| refusal.detail.as_bytes())
    {
        return Err(StoreError::Invariant(
            "finding refusal must be the exact canonical evaluation refusal".into(),
        ));
    }
    if finding.event_kind == "resolved"
        && (evaluation.outcome != "condition_explicitly_absent"
            || finding.condition_state != "explicitly_absent"
            || finding.visibility_state != "sufficient")
    {
        return Err(StoreError::Invariant(
            "only explicit absence under sufficient current coverage can resolve a finding"
                .to_owned(),
        ));
    }
    if evaluation.outcome == "condition_present" && finding.condition_state != "present" {
        return Err(StoreError::Invariant(
            "finding condition disagrees with detector outcome".to_owned(),
        ));
    }
    if evaluation.outcome == "condition_explicitly_absent"
        && finding.condition_state != "explicitly_absent"
    {
        return Err(StoreError::Invariant(
            "finding condition disagrees with detector outcome".to_owned(),
        ));
    }
    if evaluation.outcome == "cannot_evaluate" && finding.event_kind == "resolved" {
        return Err(StoreError::Invariant(
            "a detector refusal cannot resolve a finding".to_owned(),
        ));
    }
    if evaluation.outcome == "cannot_evaluate" && finding.event_kind == "opened" {
        return Err(StoreError::Invariant(
            "a detector refusal cannot open a finding without a prior present condition".into(),
        ));
    }
    validate_ordered_unique(
        "finding evidence",
        finding.evidence.iter().map(|evidence| evidence.ordinal),
    )
}

#[allow(clippy::too_many_lines)]
fn insert_finding_event(
    transaction: &Transaction<'_>,
    evaluation: &EvaluationInput,
    evaluation_revision: i64,
    finding: &FindingEventInput,
    watermarks: &[EvaluationWatermark],
) -> Result<(), StoreError> {
    let current: Option<(i64, String, String)> = transaction
        .query_row(
            "SELECT e.event_revision, e.event_kind, e.condition_state
             FROM finding_current AS c
             JOIN finding_events AS e ON e.event_id = c.latest_event_id
             WHERE c.finding_id = ?1",
            [&finding.finding_id],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional()?;
    match &current {
        None if finding.event_kind != "opened" => {
            return Err(StoreError::Invariant(
                "a new finding must begin with an opened event".to_owned(),
            ));
        }
        Some(_) if finding.event_kind == "opened" => {
            return Err(StoreError::Invariant(
                "an existing finding cannot be opened twice".to_owned(),
            ));
        }
        _ => {}
    }
    if current.is_some() {
        let same_lineage: bool = transaction.query_row(
            "SELECT EXISTS(
                SELECT 1
                FROM finding_current AS current
                JOIN finding_events AS prior
                  ON prior.event_id = current.latest_event_id
                JOIN evaluation_runs AS prior_evaluation
                  ON prior_evaluation.evaluation_id = prior.evaluation_id
                WHERE current.finding_id = ?1
                  AND prior.instance_id = ?2
                  AND prior.detector_id = ?3
                  AND prior.detector_version = ?4
                  AND prior.detector_digest = ?5
                  AND prior.profile_id = ?6
                  AND prior.profile_version = ?7
                  AND prior.profile_digest = ?8
                  AND prior_evaluation.profile_semantic_id = ?9
                  AND prior.subject_json = ?10
                  AND prior.condition_name = ?11
                  AND prior.basis_json = ?12
             )",
            params![
                finding.finding_id,
                finding.instance_id,
                evaluation.detector_id,
                evaluation.detector_version,
                evaluation.detector_digest,
                finding.profile_id,
                finding.profile_version,
                finding.profile_digest,
                evaluation.profile.profile_semantic_id.as_str(),
                finding.subject.as_bytes(),
                finding.condition_name,
                finding.basis.as_bytes(),
            ],
            |row| row.get(0),
        )?;
        if !same_lineage {
            return Err(StoreError::Invariant(
                "finding update cannot substitute immutable detector, profile, subject, or condition lineage"
                    .into(),
            ));
        }
    }
    if evaluation.outcome == "cannot_evaluate" {
        let Some((_, _, current_condition_state)) = &current else {
            return Err(StoreError::Invariant(
                "a detector refusal cannot create a finding without prior condition state".into(),
            ));
        };
        if finding.visibility_state == "sufficient" {
            return Err(StoreError::Invariant(
                "a detector refusal cannot claim sufficient evidence visibility".into(),
            ));
        }
        if &finding.condition_state != current_condition_state {
            return Err(StoreError::Invariant(
                "a detector refusal must retain the prior finding condition state".into(),
            ));
        }
    }
    let event_revision = current.as_ref().map_or(Ok(1_i64), |(revision, _, _)| {
        revision
            .checked_add(1)
            .ok_or_else(|| StoreError::Invariant("finding revision space is exhausted".to_owned()))
    })?;

    let watermark_by_instance: BTreeMap<&str, i64> = watermarks
        .iter()
        .map(|watermark| {
            (
                watermark.instance_id.as_str(),
                watermark.max_report_sequence,
            )
        })
        .collect();
    for evidence in &finding.evidence {
        validate_digest("report_semantic_digest", &evidence.report_semantic_digest)?;
        let (instance_id, report_sequence): (String, i64) = transaction
            .query_row(
                "SELECT instance_id, report_sequence FROM admitted_reports
                 WHERE report_id = ?1 AND semantic_digest = ?2",
                params![evidence.report_id, evidence.report_semantic_digest],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .map_err(|error| {
                StoreError::Invariant(format!(
                    "finding evidence {} is not an admitted report: {error}",
                    evidence.report_id
                ))
            })?;
        let Some(max_sequence) = watermark_by_instance.get(instance_id.as_str()) else {
            return Err(StoreError::Invariant(format!(
                "finding evidence {} is outside the evaluation watermark",
                evidence.report_id
            )));
        };
        if report_sequence > *max_sequence {
            return Err(StoreError::Invariant(format!(
                "finding evidence {} is newer than the evaluation watermark",
                evidence.report_id
            )));
        }
        // A source-expired report survives only as its compact identity. It
        // may be cited only by re-citing, unchanged, the evidence of the
        // finding's current event (the retained decision): its observations
        // are gone and are not re-verified.
        let source_expired: bool = retention::holes_schema(transaction)?
            && transaction.query_row(
                "SELECT source_expired FROM admitted_reports WHERE report_id = ?1",
                [&evidence.report_id],
                |row| row.get(0),
            )?;
        if source_expired {
            let recited: bool = transaction.query_row(
                "SELECT EXISTS(
                    SELECT 1 FROM finding_current AS current
                    JOIN finding_evidence AS prior ON prior.event_id = current.latest_event_id
                    WHERE current.finding_id = ?1 AND prior.report_id = ?2
                      AND prior.report_semantic_digest = ?3
                      AND prior.observation_ordinal IS ?4
                      AND prior.observed_at = ?5 AND prior.received_at = ?6
                 )",
                params![
                    finding.finding_id,
                    evidence.report_id,
                    evidence.report_semantic_digest,
                    evidence.observation_ordinal,
                    evidence.observed_at,
                    evidence.received_at,
                ],
                |row| row.get(0),
            )?;
            if !recited {
                return Err(StoreError::Invariant(format!(
                    "finding evidence {} is a source-expired report that the finding's current event does not cite",
                    evidence.report_id
                )));
            }
            continue;
        }
        if let Some(observation_ordinal) = evidence.observation_ordinal {
            let exists: bool = transaction.query_row(
                "SELECT EXISTS(
                    SELECT 1 FROM observations WHERE report_id = ?1 AND ordinal = ?2
                 )",
                params![evidence.report_id, observation_ordinal],
                |row| row.get(0),
            )?;
            if !exists {
                return Err(StoreError::Invariant(format!(
                    "finding evidence references missing observation {}:{}",
                    evidence.report_id, observation_ordinal
                )));
            }
        }
    }

    transaction.execute(
        "INSERT INTO finding_events (
            event_id, finding_id, event_revision, event_kind, evaluation_id,
            instance_id, detector_id, detector_version, detector_digest, evaluator_artifact_digest,
            evaluation_revision, profile_id, profile_version, profile_digest,
            subject_json, condition_name, condition_state, visibility_state, operator_work_state,
            severity, summary, limitations_json, safe_next_checks_json,
            freshness_json, basis_json, refusal_json, origin_mode,
            historical_refs_json, observed_at, received_at, evaluated_at, created_at
         ) VALUES (
            ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10,
            ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20,
            ?21, ?22, ?23, ?24, ?25, ?26, ?27, ?28, ?29, ?30,
            ?31, ?32
         )",
        params![
            finding.event_id,
            finding.finding_id,
            event_revision,
            finding.event_kind,
            evaluation.evaluation_id,
            finding.instance_id,
            evaluation.detector_id,
            evaluation.detector_version,
            evaluation.detector_digest,
            evaluation.evaluator_artifact_digest,
            evaluation_revision,
            finding.profile_id,
            finding.profile_version,
            finding.profile_digest,
            finding.subject.as_bytes(),
            finding.condition_name,
            finding.condition_state,
            finding.visibility_state,
            finding.operator_work_state,
            finding.severity,
            finding.summary,
            finding.limitations.as_bytes(),
            finding.safe_next_checks.as_bytes(),
            finding.freshness.as_bytes(),
            finding.basis.as_bytes(),
            finding.refusal.as_ref().map(CanonicalDocument::as_bytes),
            finding.origin_mode,
            finding.historical_refs.as_bytes(),
            finding.observed_at,
            finding.received_at,
            evaluation.evaluated_at,
            finding.created_at,
        ],
    )?;
    for evidence in &finding.evidence {
        transaction.execute(
            "INSERT INTO finding_evidence (
                event_id, ordinal, report_id, report_semantic_digest,
                observation_ordinal, observed_at, received_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                finding.event_id,
                evidence.ordinal,
                evidence.report_id,
                evidence.report_semantic_digest,
                evidence.observation_ordinal,
                evidence.observed_at,
                evidence.received_at,
            ],
        )?;
    }
    transaction.execute(
        "INSERT INTO finding_current (finding_id, latest_event_id)
         VALUES (?1, ?2)
         ON CONFLICT(finding_id) DO UPDATE
         SET latest_event_id = excluded.latest_event_id",
        params![finding.finding_id, finding.event_id],
    )?;
    Ok(())
}

#[cfg(test)]
#[allow(clippy::needless_pass_by_value, clippy::too_many_lines)]
mod tests {
    use serde_json::json;
    use tempfile::tempdir;

    use super::*;

    const TIME: &str = "2026-07-16T12:00:00.000Z";
    const ADMISSION_A: &str = "00000000-0000-4000-8000-000000000000";
    const BINDING_A: &str = "00000000-0000-4000-8000-000000000001";
    const OPERATION_A: &str = "00000000-0000-4000-8000-000000000002";
    const INTENT_A: &str = "00000000-0000-4000-8000-000000000003";
    const COMPLETE_A: &str = "00000000-0000-4000-8000-000000000004";
    const BINDING_B: &str = "00000000-0000-4000-8000-000000000005";
    const OPERATION_B: &str = "00000000-0000-4000-8000-000000000006";
    const INTENT_B: &str = "00000000-0000-4000-8000-000000000007";
    const OVERSIZED: &str = "00000000-0000-4000-8000-000000000008";

    fn document(value: Value) -> CanonicalDocument {
        CanonicalDocument::from_serializable(&value).expect("fixture JSON canonicalizes")
    }

    fn digest(label: &str) -> String {
        nq_protocol::sha256_bytes(label.as_bytes()).into_string()
    }

    fn write_empty_exact_v3(path: &Path) {
        let connection = Connection::open(path).expect("open exact schema-v3 fixture");
        connection
            .execute_batch(SCHEMA_V3)
            .expect("install exact schema-v3 definition");
        connection
            .execute(
                "INSERT INTO schema_metadata (
                    singleton, product, schema_version,
                    schema_artifact_digest, initialized_at
                 ) VALUES (1, 'nq-ng', 3, ?1, ?2)",
                params![SCHEMA_V3_ARTIFACT_DIGEST, TIME],
            )
            .expect("record exact schema-v3 identity");
    }

    fn write_empty_exact_v4(path: &Path) {
        let connection = Connection::open(path).expect("open exact schema-v4 fixture");
        connection
            .execute_batch(SCHEMA_V4)
            .expect("install exact schema-v4 definition");
        connection
            .execute(
                "INSERT INTO schema_metadata (
                    singleton, product, schema_version,
                    schema_artifact_digest, initialized_at
                 ) VALUES (1, 'nq-ng', 4, ?1, ?2)",
                params![SCHEMA_V4_ARTIFACT_DIGEST, TIME],
            )
            .expect("record exact schema-v4 identity");
    }

    fn exact_v3_to_v4_receipt(backup: &BackupArtifact) -> UpgradeReceiptInput {
        UpgradeReceiptInput {
            receipt_id: "upgrade-v3-v4-provider".to_owned(),
            from_schema_version: 3,
            to_schema_version: 4,
            migrations: document(json!(["schema_v3_to_v4_provider_intake"])),
            binary_digest: digest("migration-binary"),
            backup_digest: backup.sha256.clone(),
            backup_location: backup.path.to_string_lossy().into_owned(),
            started_at: "2026-07-22T12:00:00Z".to_owned(),
            finished_at: "2026-07-22T12:00:01Z".to_owned(),
            result: "migrated".to_owned(),
            operator_identity: document(json!({"uid": 991})),
            verification: document(json!({
                "integrity": "ok",
                "source_schema_version": 3,
                "source_schema_artifact_digest": SCHEMA_V3_ARTIFACT_DIGEST,
                "backup_reopened": true,
                "historical_provider_intake": "explicit_gap_only",
                "provider_intakes_synthesized": false,
                "acknowledgments_synthesized": false,
            })),
        }
    }

    fn exact_v4_to_v5_receipt(backup: &BackupArtifact) -> UpgradeReceiptInput {
        UpgradeReceiptInput {
            receipt_id: "upgrade-v4-v5-diagnostic-artifacts".to_owned(),
            from_schema_version: 4,
            to_schema_version: 5,
            migrations: document(json!(["schema_v4_to_v5_diagnostic_artifacts"])),
            binary_digest: digest("migration-binary-v5"),
            backup_digest: backup.sha256.clone(),
            backup_location: backup.path.to_string_lossy().into_owned(),
            started_at: "2026-07-28T12:00:00Z".to_owned(),
            finished_at: "2026-07-28T12:00:01Z".to_owned(),
            result: "migrated".to_owned(),
            operator_identity: document(json!({"uid": 991})),
            verification: document(json!({
                "integrity": "ok",
                "source_schema_version": 4,
                "source_schema_artifact_digest": SCHEMA_V4_ARTIFACT_DIGEST,
                "backup_reopened": true,
                "historical_diagnostic_artifacts": "no_durable_commitments",
                "diagnostic_artifacts_synthesized": false,
            })),
        }
    }

    fn configured_store() -> (Store, String) {
        let mut store = Store::initialize_in_memory().expect("store initializes");
        let profile_digest = append_fixture_descriptor(&mut store);
        (store, profile_digest)
    }

    #[test]
    fn sole_genesis_identity_fails_closed_on_zero_or_multiple_records() {
        let mut store = Store::initialize_in_memory().expect("store initializes");
        assert!(
            store
                .sole_genesis_id()
                .expect_err("a store without genesis cannot identify a node")
                .to_string()
                .contains("no genesis identity")
        );

        store
            .append_genesis(&GenesisInput {
                genesis_id: "genesis-a".to_owned(),
                legacy_manifest_digest: None,
                created_at: TIME.to_owned(),
                detail: document(json!({"source": "test"})),
            })
            .expect("append first genesis");
        assert_eq!(
            store.sole_genesis_id().expect("one genesis is exact"),
            "genesis-a"
        );

        store
            .append_genesis(&GenesisInput {
                genesis_id: "genesis-b".to_owned(),
                legacy_manifest_digest: None,
                created_at: TIME.to_owned(),
                detail: document(json!({"source": "test"})),
            })
            .expect("append second genesis");
        assert!(
            store
                .sole_genesis_id()
                .expect_err("multiple genesis records cannot identify one node")
                .to_string()
                .contains("more than one genesis identity")
        );
    }

    #[test]
    fn ordinary_prefix_expiry_reclaims_repeated_cycles_and_retains_null_run_status() {
        let (mut store, profile) = configured_store();
        store
            .record_status(&StatusEventInput {
                status_event_id: "daemon-start".into(),
                component_kind: "daemon".into(),
                component_id: "daemon".into(),
                state: "healthy".into(),
                code: "started".into(),
                detail: document(json!({"schema":"fixture.daemon.v1"})),
                observed_at: TIME.into(),
            })
            .expect("daemon status");
        for suffix in ["a", "b", "c"] {
            commit_admitted(
                &mut store,
                "fixture-a",
                suffix,
                &profile,
                document(json!({"state":"healthy"})),
                suffix.as_bytes().to_vec(),
            );
        }
        let first = store
            .expire_ordinary_before("2100-01-01T00:00:00Z")
            .expect("first expiry");
        // Declared holes: the floor passes the instance's latest report,
        // which survives below it as a protected island.
        assert_eq!(first.boundary.report_floor, 3);
        assert!(first.deleted_rows > 0);
        assert_eq!(admitted_report_count(&store), 1);
        store.validate().expect("retained store validates");
        assert!(matches!(
            store.require_complete_history(),
            Err(StoreError::HistoryExpired { .. })
        ));
        assert!(matches!(
            store.verify_admitted_snapshot("report-a"),
            Err(SnapshotVerificationError::ReportExpired(_))
        ));
        assert!(store.verify_admitted_snapshot("report-c").is_ok());
        let daemon: i64 = store
            .connection
            .query_row(
                "SELECT COUNT(*) FROM status_events WHERE status_event_id='daemon-start'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(daemon, 1);
        for suffix in ["d", "e"] {
            let admission_id = format!("admission-{suffix}");
            append_fixture_admission(&mut store, &profile, "fixture-a", &admission_id);
            let mut fresh = run("fixture-a", suffix, &profile);
            fresh.admission_id = Some(admission_id);
            fresh.started_at = "2100-01-02T00:00:00Z".into();
            fresh.finished_at = "2100-01-02T00:00:01Z".into();
            fresh.deadline_at = "2100-01-02T00:00:10Z".into();
            let mut observed = report(
                "fixture-a",
                suffix,
                &profile,
                document(json!({"state":"healthy"})),
            );
            observed.received_at = fresh.finished_at.clone();
            observed.admitted_at = fresh.finished_at.clone();
            let received_at = fresh.finished_at.clone();
            let collection = fixture_collection(
                &mut store,
                fresh,
                Some(SubmissionInput {
                    submission_id: format!("submission-{suffix}"),
                    raw_bytes: suffix.as_bytes().to_vec(),
                    received_at,
                    protocol_outcome: "valid_report".into(),
                    disposition: SubmissionDisposition::Admitted(observed),
                }),
            );
            commit_admitted_fixture(&mut store, collection).expect("fresh collection after expiry");
        }
        let second = store
            .expire_ordinary_before("2100-01-03T00:00:00Z")
            .expect("second expiry");
        assert_eq!(second.boundary.report_floor, 5);
        assert_eq!(admitted_report_count(&store), 1);
        assert!(second.boundary.generation > first.boundary.generation);
        store.validate().expect("second retained store validates");
    }

    fn retention_collection(
        store: &mut Store,
        profile: &str,
        suffix: &str,
        receipt: &str,
    ) -> CollectionInput {
        retention_collection_with_raw(store, profile, suffix, receipt, suffix.as_bytes().to_vec())
    }

    fn retention_collection_with_raw(
        store: &mut Store,
        profile: &str,
        suffix: &str,
        receipt: &str,
        raw_bytes: Vec<u8>,
    ) -> CollectionInput {
        let receipt = chrono::DateTime::parse_from_rfc3339(receipt)
            .expect("retention fixture receipt")
            .to_rfc3339_opts(SecondsFormat::Millis, true);
        if store
            .admission("retention-shared-admission")
            .unwrap()
            .is_none()
        {
            append_fixture_admission(store, profile, "fixture-a", "retention-shared-admission");
        }
        let mut bound = run("fixture-a", suffix, profile);
        bound.admission_id = Some("retention-shared-admission".into());
        let mut observed = report(
            "fixture-a",
            suffix,
            profile,
            document(json!({"state":"healthy"})),
        );
        observed.received_at = receipt.clone();
        observed.admitted_at = receipt.clone();
        let mut judgment: Value = serde_json::from_slice(observed.validated_report.as_bytes())
            .expect("fixture judgment JSON");
        judgment["received_at"] = json!(receipt);
        observed.validated_report = document(judgment);
        fixture_collection(
            store,
            bound,
            Some(SubmissionInput {
                submission_id: format!("submission-{suffix}"),
                raw_bytes,
                received_at: receipt,
                protocol_outcome: "valid_report".into(),
                disposition: SubmissionDisposition::Admitted(observed),
            }),
        )
    }

    fn retention_qualification_phase(
        store: &Store,
        case: &str,
        phase: &str,
        started: std::time::Instant,
    ) {
        let secure_delete: i64 = store
            .connection
            .query_row("PRAGMA secure_delete", [], |r| r.get(0))
            .unwrap();
        let sqlite_version: String = store
            .connection
            .query_row("SELECT sqlite_version()", [], |r| r.get(0))
            .unwrap();
        let options: Vec<String> = store
            .connection
            .prepare("PRAGMA compile_options")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        let memory: Vec<String> = std::fs::read_to_string("/proc/self/status")
            .unwrap_or_default()
            .lines()
            .filter(|line| line.starts_with("VmHWM:") || line.starts_with("VmRSS:"))
            .map(str::to_owned)
            .collect();
        let (identities, retired): (i64, i64) = store
            .connection
            .query_row(
                "SELECT COUNT(*), COALESCE(SUM(history_expired),0) FROM provider_intake_attempts",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        println!(
            "{}",
            json!({"qualification":"retention", "case":case, "phase":phase,
            "phase_elapsed_ms":started.elapsed().as_millis(), "identities":identities,
            "retired_identities":retired, "sqlite_version":sqlite_version,
            "secure_delete":secure_delete, "compile_options":options, "process_memory":memory})
        );
    }

    #[test]
    #[ignore = "bounded cardinality qualification; root admits durable serialized runner"]
    fn retained_identity_cardinality_two_expiry_cycles_qualification() {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(1800);
        for cardinality in [128_usize, 4096] {
            let root = tempdir().unwrap();
            let path = root.path().join("cardinality.db");
            let mut store = Store::initialize_with_capacity(
                &path,
                604800,
                Some(256 * 1024 * 1024),
                Some(1024 * 1024),
                Some(1024 * 1024),
            )
            .unwrap();
            let profile = append_fixture_descriptor(&mut store);
            // The installed daemon opens an initialized database before collection.
            // Reopen establishes its validated frontier rather than repeatedly
            // scanning all history through the fresh-initialize fixture handle.
            drop(store);
            store = Store::open(&path).unwrap();
            let case = format!("identities-{cardinality}");
            let mut controls = Vec::new(); // Exactly two small intake inputs, not all identities.
            for cycle in 0..2 {
                let started = std::time::Instant::now();
                for number in 0..cardinality {
                    assert!(
                        std::time::Instant::now() < deadline,
                        "finite qualification deadline"
                    );
                    let suffix = format!("q{cycle}-{number:04}");
                    let receipt = if cycle == 0 {
                        TIME
                    } else {
                        "2100-01-02T00:00:00Z"
                    };
                    let collection = retention_collection(&mut store, &profile, &suffix, receipt);
                    assert!(collection.intake.raw_bytes.len() <= 1024);
                    if number == 0 {
                        controls.push(collection.intake.clone());
                    }
                    commit_admitted_fixture(&mut store, collection).unwrap();
                    if (number + 1) % 128 == 0 {
                        retention_qualification_phase(
                            &store,
                            &case,
                            &format!("populate-cycle-{cycle}-committed-{}", number + 1),
                            started,
                        );
                    }
                }
                retention_qualification_phase(&store, &case, "populate", started);
                let started = std::time::Instant::now();
                let cutoff = if cycle == 0 {
                    "2100-01-01T00:00:00Z"
                } else {
                    "2100-01-03T00:00:00Z"
                };
                let expiry = store.expire_ordinary_before(cutoff).unwrap();
                assert!(expiry.deleted_rows > 0);
                assert_eq!(admitted_report_count(&store), 1);
                assert_eq!(
                    expiry.boundary.report_floor,
                    ((cycle + 1) * cardinality - 1) as i64
                );
                retention_qualification_phase(&store, &case, "retire", started);
                let started = std::time::Instant::now();
                // Full validation recomputes every retired identity commitment digest.
                store.validate().unwrap();
                retention_qualification_phase(&store, &case, "validate", started);
                drop(store);
                store = Store::open(&path).unwrap();
                store.validate().unwrap();
                for original in &controls {
                    assert!(matches!(
                        store.preflight_provider_intake(original),
                        Err(StoreError::HistoricalEvidenceExpired(_))
                    ));
                    let mut changed = original.clone();
                    changed.received_at = "2100-01-04T00:00:00Z".into();
                    changed.raw_bytes = b"changed original identity".to_vec();
                    assert!(matches!(
                        store.preflight_provider_intake(&changed),
                        Err(StoreError::ReplayConflict(_))
                    ));
                }
                let (total, retired): (i64, i64) = store
                    .connection
                    .query_row(
                        "SELECT COUNT(*), SUM(history_expired) FROM provider_intake_attempts",
                        [],
                        |r| Ok((r.get(0)?, r.get(1)?)),
                    )
                    .unwrap();
                assert_eq!(total, ((cycle + 1) * cardinality) as i64);
                assert_eq!(retired, total - 1);
                retention_qualification_phase(&store, &case, "reopen-and-replay", started);
            }
        }
    }

    #[test]
    #[ignore = "bounded configured capture qualification; root admits durable serialized runner"]
    fn eight_one_mib_captures_store_custody_expiry_qualification() {
        let root = tempdir().unwrap();
        let path = root.path().join("captures.db");
        // 64 MiB aggregate explicitly accommodates duplicate raw custody and WAL.
        let mut store = Store::initialize_with_capacity(
            &path,
            604800,
            Some(64 * 1024 * 1024),
            Some(1024 * 1024),
            Some(1024 * 1024),
        )
        .unwrap();
        let profile = append_fixture_descriptor(&mut store);
        let started = std::time::Instant::now();
        let mut original = None;
        for number in 0..8 {
            let suffix = format!("capture-{number}");
            let receipt = if number == 7 {
                "2100-01-02T00:00:00Z"
            } else {
                TIME
            };
            let collection = retention_collection_with_raw(
                &mut store,
                &profile,
                &suffix,
                receipt,
                vec![b' '; 1024 * 1024],
            );
            if number == 0 {
                original = Some(collection.intake.clone());
            }
            commit_admitted_fixture(&mut store, collection).unwrap();
        }
        store.validate().unwrap();
        let raw_bytes: i64 = store
            .connection
            .query_row(
                "SELECT SUM(length(raw_bytes)) FROM provider_intake_attempts",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(raw_bytes, 8 * 1024 * 1024);
        retention_qualification_phase(&store, "eight-one-mib", "populate-and-validate", started);
        let started = std::time::Instant::now();
        assert!(
            store
                .expire_ordinary_before("2100-01-01T00:00:00Z")
                .unwrap()
                .deleted_rows
                > 0
        );
        assert_eq!(admitted_report_count(&store), 1);
        store.verify_admitted_snapshot("report-capture-7").unwrap();
        store.validate().unwrap();
        drop(store);
        let store = Store::open(&path).unwrap();
        store.validate().unwrap();
        let original = original.unwrap();
        assert!(matches!(
            store.preflight_provider_intake(&original),
            Err(StoreError::HistoricalEvidenceExpired(_))
        ));
        let mut changed = original;
        changed.received_at = "2100-01-02T00:00:00Z".into();
        changed.raw_bytes = b"changed capture".to_vec();
        assert!(matches!(
            store.preflight_provider_intake(&changed),
            Err(StoreError::ReplayConflict(_))
        ));
        let raw_bytes: i64 = store
            .connection
            .query_row(
                "SELECT SUM(length(raw_bytes)) FROM provider_intake_attempts",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(raw_bytes, 1024 * 1024);
        retention_qualification_phase(&store, "eight-one-mib", "retire-validate-reopen", started);
    }

    #[test]
    fn expired_provider_identity_refuses_exact_replay_and_changed_bytes_with_new_receipt() {
        let (mut store, profile) = configured_store();
        let first = retention_collection(&mut store, &profile, "identity-old", TIME);
        let original = first.intake.clone();
        commit_admitted_fixture(&mut store, first).unwrap();
        let newer = retention_collection(&mut store, &profile, "identity-new", TIME);
        commit_admitted_fixture(&mut store, newer).unwrap();
        assert!(
            store
                .expire_ordinary_before("2100-01-01T00:00:00Z")
                .unwrap()
                .deleted_rows
                > 0
        );
        assert!(matches!(
            store.preflight_provider_intake(&original),
            Err(StoreError::HistoricalEvidenceExpired(_))
        ));
        let mut replacement = original.clone();
        replacement.received_at = "2100-01-02T00:00:00Z".into();
        replacement.raw_bytes = b"changed bytes under same original attempt".to_vec();
        assert!(matches!(
            store.preflight_provider_intake(&replacement),
            Err(StoreError::ReplayConflict(_))
        ));
        assert!(matches!(
            store.provider_intake_raw_bytes(&original.intake_id),
            Err(StoreError::HistoricalEvidenceExpired(_))
        ));
        store
            .validate()
            .expect("identity commitments and retained evidence validate");
    }

    #[test]
    fn old_source_with_fresh_arrival_keeps_full_retention_window() {
        let (mut store, profile) = configured_store();
        let delayed = retention_collection(&mut store, &profile, "delayed", "2100-01-02T00:00:00Z");
        commit_admitted_fixture(&mut store, delayed).unwrap();
        let newer = retention_collection(&mut store, &profile, "later", "2100-01-02T00:00:01Z");
        commit_admitted_fixture(&mut store, newer).unwrap();
        assert_eq!(
            store
                .expire_ordinary_before("2100-01-01T00:00:00Z")
                .unwrap()
                .deleted_rows,
            0
        );
        store.verify_admitted_snapshot("report-delayed")
            .expect("fresh-arrival report retains verified canonical evidence");
    }

    // This exercises real atomic Store collection/evaluation commits. Its
    // detector documents are store fixtures, not native engine semantics.
    fn commit_ordinary_evaluated_for_crash(store: &mut Store, profile: &str, suffix: &str) {
        commit_ordinary_evaluated_received(store, profile, suffix, TIME);
    }

    /// [`commit_ordinary_evaluated_for_crash`] received at `received_at`.
    fn commit_ordinary_evaluated_received(store: &mut Store, profile: &str, suffix: &str, received_at: &str) {
        let detector = digest("crash-detector");
        let evaluator = typed_digest("crash-evaluator");
        let mut identity = fixture_identity();
        identity.detector_identity_digest = detector_suite_identity_digest([detector.as_str()]).unwrap();
        identity.evaluator_artifact_digest = evaluator.clone();
        let admission = format!("admission-crash-{suffix}");
        append_fixture_admission_with_identity(store, profile, "fixture-a", &admission, identity);
        let mut bound = run("fixture-a", suffix, profile);
        bound.admission_id = Some(admission);
        let run_id = bound.run_id.clone();
        let report_id = format!("report-{suffix}");
        let collection = fixture_collection(store, bound, Some(SubmissionInput {
            submission_id: format!("submission-{suffix}"),
            raw_bytes: suffix.as_bytes().to_vec(), received_at: received_at.into(),
            protocol_outcome: "valid_report".into(),
            disposition: SubmissionDisposition::Admitted(report_at("fixture-a", suffix, profile,
                document(json!({"state":"healthy"})), received_at)),
        }));
        store.commit_admitted_collection(&collection, |_view, receipt| {
            let detail = json!({"result":"absent"});
            Ok::<_, StoreError>(AdmittedCollectionCompletion {
                value: (), diagnostic_artifact: None,
                evaluations: vec![EvaluationCommitInput {
                    evaluation: EvaluationInput {
                        evaluation_id: format!("evaluation-{suffix}"), trigger_run_id: Some(run_id.clone()),
                        detector_id: "fixture.detector".into(), detector_version: "1".into(),
                        detector_digest: detector.clone(), evaluator_artifact_digest: evaluator.as_str().into(),
                        started_at: TIME.into(), evaluated_at: TIME.into(),
                        outcome: "condition_explicitly_absent".into(), detail: document(detail.clone()),
                        profile: evaluation_profile(profile),
                        watermarks: vec![EvaluationWatermark { instance_id: "fixture-a".into(),
                            max_report_sequence: receipt.report_sequence.unwrap(), watermark_received_at: Some(received_at.into()) }],
                        refusal: None,
                    }, finding: None,
                }],
                status: StatusEventInput { status_event_id: format!("status-crash-{suffix}"),
                    component_kind: "instance".into(), component_id: "fixture-a".into(),
                    state: "healthy".into(), code: "report_complete".into(), observed_at: TIME.into(),
                    detail: document(json!({"schema":"nq.collection_outcome.v2", "instance_id":"fixture-a",
                        "run_id":run_id, "result":{"outcome":"admitted", "report_id":report_id,
                        "report_status":"complete", "semantic_digest":receipt.semantic_digest, "evaluations":[detail]}})),
                },
            })
        }).expect("ordinary evaluated collection");
    }

    #[test]
    #[ignore = "invoked only by expiry_crash_restarts_preserve_old_or_new_state"]
    fn retention_crash_child() {
        let path = std::env::var_os("NQ_RETENTION_CRASH_DATABASE").expect("explicit child database");
        let mut store = Store::open(PathBuf::from(path)).expect("child opens admitted fixture");
        if std::env::var("NQ_RETENTION_CRASH_PHASE").unwrap().starts_with("after_lookup") {
            store.expire_ordinary_before_promoting(
                "2100-01-01T00:00:00Z", "fixture-engine-rules", Some(64),
                |_, _, _| Ok::<_, StoreError>(SemanticCertification::NotEstablished),
                None::<fn(&Store, &ExpiryCandidates) -> Result<(), StoreError>>,
            ).expect("indexed expiry reaches requested phase");
        } else {
            store.expire_ordinary_before("2100-01-01T00:00:00Z").expect("expiry reaches requested phase");
        }
        panic!("requested abrupt-exit phase was not reached");
    }

    #[test]
    fn expiry_crash_restarts_preserve_old_or_new_state() {
        for (phase, code, committed) in [
            ("before_mutations", 71, false), ("inside_transaction", 72, false), ("after_commit", 73, true),
            ("after_lookup_creation", 74, false), ("after_lookup_drop", 75, false),
        ] {
            let root = tempfile::tempdir().expect("owned crash fixture");
            let path = root.path().join("state.db");
            let mut store = Store::initialize_with_capacity(&path, 604800,
                Some(16 * 1024 * 1024), Some(1024 * 1024), Some(1024 * 1024)).expect("small admitted file store");
            let profile = append_fixture_descriptor(&mut store);
            for suffix in ["crash-a", "crash-b", "crash-c"] {
                commit_ordinary_evaluated_for_crash(&mut store, &profile, suffix);
            }
            let (protected_run, artifact, result) = commit_diagnostic_artifact_fixture(
                &mut store, "crash-protected", &profile, "evaluation-crash-protected");
            result.expect("protected diagnostic closure");
            store.validate().expect("pre-crash evaluated fixture validates");
            let old_boundary = store.retention_boundary().unwrap();
            let original_intake = store.provider_intakes_bounded(32, None).unwrap()
                .into_iter().find(|row| row.run_id == "run-crash-a").expect("original intake");
            let original_key = original_intake.idempotency_key.clone();
            let old_reports = admitted_report_count(&store);
            let old_evaluations = store.latest_evaluation_sequence().unwrap();
            drop(store);
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "tests::retention_crash_child", "--ignored", "--nocapture"])
                .env("NQ_RETENTION_CRASH_DATABASE", &path)
                .env("NQ_RETENTION_CRASH_PHASE", phase)
                .output().expect("run bounded abrupt-exit child");
            assert_eq!(output.status.code(), Some(code), "{phase}: {}", String::from_utf8_lossy(&output.stderr));
            let restarted = Store::open(&path).expect("recover original file without restarting producer");
            restarted.validate().expect("recovered closure and marker validate");
            let boundary = restarted.retention_boundary().unwrap();
            if committed {
                assert!(boundary.generation > old_boundary.generation);
                assert!(admitted_report_count(&restarted) < old_reports);
                assert!(boundary.evaluation_floor > 0);
                assert!(matches!(restarted.provider_intake_raw_bytes(&original_intake.intake_id),
                    Err(StoreError::HistoricalEvidenceExpired(_))));
            } else {
                assert_eq!(boundary, old_boundary);
                assert_eq!(admitted_report_count(&restarted), old_reports);
                assert!(restarted.provider_intake_raw_bytes(&original_intake.intake_id).is_ok());
            }
            // Identity commitment remains in both states; deleted evidence
            // cannot make the same idempotency identity fresh again.
            let identities: i64 = restarted.connection.query_row(
                "SELECT COUNT(*) FROM provider_intake_attempts WHERE idempotency_key=?1",
                [&original_key], |r| r.get(0)).unwrap();
            assert_eq!(identities, 1);
            assert_eq!(restarted.latest_evaluation_sequence().unwrap(), old_evaluations);
            assert!(restarted.verify_admitted_snapshot("report-crash-protected").is_ok());
            assert_eq!(restarted.diagnostic_artifact_id_for_run(&protected_run).unwrap(), Some(artifact));
            let enabled: i64 = restarted.connection.query_row(
                "SELECT delete_enabled FROM retention_state WHERE singleton=1", [], |r| r.get(0)).unwrap();
            assert_eq!(enabled, 0);
        }
    }

    /// A crash fixture whose writer handle recorded a validation watermark.
    pub(super) fn certified_crash_fixture(path: &Path) -> RetentionBoundary {
        let mut store = Store::initialize_with_capacity(path, 604800,
            Some(16 * 1024 * 1024), Some(1024 * 1024), Some(1024 * 1024)).expect("small admitted file store");
        store
            .append_genesis(&GenesisInput {
                genesis_id: "genesis-carry".to_owned(),
                legacy_manifest_digest: None,
                created_at: TIME.to_owned(),
                detail: document(json!({"source": "test"})),
            })
            .expect("sole genesis");
        let profile = append_fixture_descriptor(&mut store);
        for suffix in ["crash-a", "crash-b", "crash-c"] {
            commit_ordinary_evaluated_for_crash(&mut store, &profile, suffix);
        }
        let boundary = store.retention_boundary().unwrap();
        drop(store);
        let store = Store::open(path).expect("writer open");
        store
            .record_validation_watermark(SemanticCertification::NotEstablished, "fixture-engine-rules")
            .expect("record")
            .expect("writable sole-genesis handle records");
        boundary
    }

    fn sidecar(path: &Path) -> ValidationWatermark {
        serde_json::from_slice(&std::fs::read(history_scope::watermark_path(path)).unwrap()).unwrap()
    }

    #[test]
    fn full_snapshot_reuses_provider_intake_proof_only_while_reading() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("full-snapshot-intake.db");
        certified_crash_fixture(&path);
        let outside = Store::open_read_only(&path).unwrap();
        let rows = outside.provider_intakes_bounded(10, None).unwrap();
        assert_eq!(rows.len(), 3);
        let prove_and_read = |store: &Store| {
            start_sql_work_count();
            store.count_sql_work_on_this_handle();
            store.validate_provider_intake_history_invariants().unwrap();
            for row in &rows {
                assert_eq!(
                    store.provider_intake(&row.intake_id).unwrap().as_ref(),
                    Some(row),
                );
            }
            stop_sql_work_count().unwrap()
        };
        let outside_work = prove_and_read(&outside);
        start_sql_work_count();
        outside.count_sql_work_on_this_handle();
        for row in &rows {
            assert_eq!(outside.retention_generation().unwrap(), 0);
            assert_eq!(
                outside
                    .provider_intake_rows(1, Some(&row.intake_id), true)
                    .unwrap(),
                std::slice::from_ref(row),
            );
        }
        let exact_reads = stop_sql_work_count().unwrap();
        drop(outside);
        let recovery_work = std::cell::Cell::new(0);
        let result = Store::validate_full_snapshot(
            &path,
            "fixture-engine-rules",
            |store| {
                Ok::<_, StoreError>((prove_and_read(store), SemanticCertification::NotEstablished))
            },
            |store| {
                recovery_work.set(prove_and_read(store));
                Ok(true)
            },
        )
        .unwrap();
        assert!(result.watermark.is_some());
        assert_eq!(recovery_work.get(), outside_work);
        eprintln!(
            "provider-intake VM work: snapshot {}, separate read {outside_work}",
            result.value,
        );
        assert_eq!(
            result.value, exact_reads,
            "the snapshot reopens each intake without repeating the Store-law pass",
        );
    }

    #[test]
    fn full_snapshot_validation_certifies_a_stable_store() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("full-snapshot-stable.db");
        certified_crash_fixture(&path);
        let prior = sidecar(&path);
        let result = Store::validate_full_snapshot(
            &path,
            "fixture-engine-rules",
            |store| {
                assert_eq!(store.prior_certification(), "compared");
                Ok::<_, StoreError>(((), SemanticCertification::NotEstablished))
            },
            |_| Ok(true),
        ).unwrap();
        let written = result.watermark.expect("an unchanged sole-genesis store records");
        assert_eq!(written.frontier, prior.frontier);
        assert_eq!(sidecar(&path).commitment_digest, written.commitment_digest);
        assert_eq!(result.prior_certification, "compared");
    }

    #[test]
    fn full_snapshot_validation_allows_a_writer_and_does_not_publish_a_stale_proof() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("full-snapshot-writer.db");
        certified_crash_fixture(&path);
        let prior_bytes = std::fs::read(watermark_path(&path)).unwrap();
        let result = Store::validate_full_snapshot(
            &path,
            "fixture-engine-rules",
            |store| {
                let before: i64 = store.connection.query_row(
                    "SELECT COUNT(*) FROM status_events", [], |row| row.get(0))?;
                let writer_path = path.clone();
                std::thread::spawn(move || {
                    let mut writer = Store::open(&writer_path)?;
                    writer.record_status(&StatusEventInput {
                        status_event_id: "during-full-validation".into(),
                        component_kind: "daemon".into(), component_id: "fixture".into(),
                        state: "healthy".into(), code: "observed".into(),
                        detail: document(json!({})), observed_at: TIME.into(),
                    })?;
                    let error = writer.checkpoint_wal()
                        .expect_err("the pinned snapshot retains the existing WAL checkpoint bound");
                    assert!(error.is_refusal(), "{error}");
                    Ok::<_, StoreError>(())
                }).join().unwrap().expect("a normal writer completes while validation is paused");
                let after: i64 = store.connection.query_row(
                    "SELECT COUNT(*) FROM status_events", [], |row| row.get(0))?;
                assert_eq!(before, after, "all reads stay on the original snapshot");
                Ok::<_, StoreError>((before, SemanticCertification::NotEstablished))
            },
            |_| Ok(true),
        ).unwrap();
        assert!(result.watermark.is_none(), "a concurrent commit invalidates publication");
        assert_eq!(std::fs::read(watermark_path(&path)).unwrap(), prior_bytes);
        let current = Store::open(&path).unwrap();
        let now: i64 = current.connection.query_row(
            "SELECT COUNT(*) FROM status_events", [], |row| row.get(0)).unwrap();
        assert_eq!(now, result.value + 1);
    }

    #[test]
    fn changed_full_snapshot_declines_without_writer_admission_and_still_refuses_foreign_sidecars() {
        for foreign in [false, true] {
            let root = tempfile::tempdir().unwrap();
            let path = root.path().join("changed-full-snapshot.db");
            certified_crash_fixture(&path);
            let original = std::fs::read(watermark_path(&path)).unwrap();
            let held = std::cell::RefCell::new(None);
            let result = Store::validate_full_snapshot(
                &path, "fixture-engine-rules",
                |_| {
                    let mut writer = Store::open(&path)?;
                    writer.record_status(&StatusEventInput {
                        status_event_id: "invalidate-full-proof".into(),
                        component_kind: "daemon".into(), component_id: "fixture".into(),
                        state: "healthy".into(), code: "observed".into(),
                        detail: document(json!({})), observed_at: TIME.into(),
                    })?;
                    Ok::<_, StoreError>(((), SemanticCertification::NotEstablished))
                },
                |_| {
                    *held.borrow_mut() = Some(capacity::operation_guard(&path)?);
                    if foreign {
                        let mut sidecar = sidecar(&path);
                        sidecar.genesis_id = "different-genesis".into();
                        sidecar.commitment_digest = sidecar.computed_commitment();
                        std::fs::write(watermark_path(&path), serde_json::to_vec(&sidecar).unwrap())?;
                    }
                    Ok(true)
                },
            );
            if foreign {
                let error = result.err().expect("foreign sidecars still refuse on the changed-state path");
                assert!(error.to_string().contains("does not belong to this database"), "{error}");
                assert_eq!(sidecar(&path).genesis_id, "different-genesis");
            } else {
                let full = result.ok().expect("a known-invalidated proof needs no writer admission");
                assert!(full.watermark.is_none());
                assert_eq!(std::fs::read(watermark_path(&path)).unwrap(), original);
            }
            drop(held);
        }
    }

    #[test]
    fn full_snapshot_stable_proof_keeps_contention_refusal_and_incomplete_recovery_needs_no_guard() {
        for recovered in [true, false] {
            let root = tempfile::tempdir().unwrap();
            let path = root.path().join("stable-full-snapshot.db");
            certified_crash_fixture(&path);
            let original = std::fs::read(watermark_path(&path)).unwrap();
            let held = std::cell::RefCell::new(None);
            let result = Store::validate_full_snapshot(
                &path, "fixture-engine-rules",
                |_| Ok::<_, StoreError>(((), SemanticCertification::NotEstablished)),
                |_| {
                    *held.borrow_mut() = Some(capacity::operation_guard(&path)?);
                    Ok(recovered)
                },
            );
            if recovered {
                let error = result.err().expect("an otherwise valid proof still needs writer admission");
                assert!(error.to_string().contains("concurrent writer owns operation guard"), "{error}");
            } else {
                let full = result.ok().expect("incomplete recovery rules out publication before writer admission");
                assert!(full.watermark.is_none());
            }
            assert_eq!(std::fs::read(watermark_path(&path)).unwrap(), original);
            drop(held);
        }
    }

    #[test]
    fn full_snapshot_validation_does_not_certify_recovery_writes() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("full-snapshot-recovery.db");
        certified_crash_fixture(&path);
        let prior = std::fs::read(watermark_path(&path)).unwrap();
        let result = Store::validate_full_snapshot(
            &path, "fixture-engine-rules",
            |_| Ok::<_, StoreError>(((), SemanticCertification::NotEstablished)),
            |store| {
                store.connection.execute(
                    "INSERT INTO status_events (status_event_id, component_kind,
                     component_id, state, code, detail_json, observed_at)
                     VALUES ('recovered', 'daemon', 'fixture', 'healthy', 'observed', X'7B7D', ?1)",
                    [TIME],
                )?;
                store.connection.execute(
                    "INSERT INTO status_current (component_kind, component_id, latest_status_event_id)
                     VALUES ('daemon', 'fixture', 'recovered')
                     ON CONFLICT(component_kind, component_id)
                     DO UPDATE SET latest_status_event_id=excluded.latest_status_event_id", [],
                )?;
                Ok(true)
            },
        ).unwrap();
        assert!(result.watermark.is_none());
        assert_eq!(std::fs::read(watermark_path(&path)).unwrap(), prior);
        let result = Store::validate_full_snapshot(
            &path, "fixture-engine-rules",
            |_| Ok::<_, StoreError>(((), SemanticCertification::NotEstablished)),
            |_| Ok(true),
        ).unwrap();
        assert!(result.watermark.is_some(), "the next stable pass includes recovery");
    }

    #[test]
    fn full_snapshot_validation_is_query_only_and_releases_on_error() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("full-snapshot-error.db");
        certified_crash_fixture(&path);
        let result = Store::validate_full_snapshot(
            &path, "fixture-engine-rules",
            |store| {
                let error = store.connection.execute("DELETE FROM status_events", [])
                    .expect_err("validation cannot write");
                assert!(error.to_string().contains("readonly"), "{error}");
                Err::<((), SemanticCertification), _>(StoreError::Invariant("fixture read failure".into()))
            },
            |_| panic!("recovery does not run after failed validation"),
        );
        assert!(result.err().unwrap().to_string().contains("fixture read failure"));
        let mut writer = Store::open(&path).unwrap();
        writer.record_status(&StatusEventInput {
            status_event_id: "after-error".into(), component_kind: "daemon".into(),
            component_id: "fixture".into(), state: "healthy".into(), code: "observed".into(),
            detail: document(json!({})), observed_at: TIME.into(),
        }).expect("reader and guard released after error");
    }

    #[test]
    fn full_snapshot_validation_keeps_retention_and_certification_in_one_view() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("full-snapshot-expiry.db");
        let original = certified_crash_fixture(&path);
        let carried = std::cell::RefCell::new(Vec::new());
        let result = Store::validate_full_snapshot(
            &path, "fixture-engine-rules",
            |store| {
                let mut writer = Store::open(&path)?;
                let expired = writer.expire_ordinary_before("2100-01-01T00:00:00Z")?;
                assert!(expired.deleted_rows > 0);
                assert!(expired.boundary.generation > original.generation);
                *carried.borrow_mut() = std::fs::read(watermark_path(&path))?;
                assert_eq!(store.retention_boundary()?.generation, original.generation);
                Ok::<_, StoreError>(((), SemanticCertification::NotEstablished))
            },
            |_| Ok(true),
        ).unwrap();
        assert_eq!(result.retention.generation, original.generation);
        assert!(result.watermark.is_none());
        assert_eq!(std::fs::read(watermark_path(&path)).unwrap(), *carried.borrow());
    }

    #[test]
    fn full_snapshot_validation_refuses_foreign_sidecar_at_publication() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("full-snapshot-foreign.db");
        certified_crash_fixture(&path);
        let mut foreign = sidecar(&path);
        foreign.genesis_id = "different-genesis".into();
        foreign.commitment_digest = foreign.computed_commitment();
        let bytes = serde_json::to_vec(&foreign).unwrap();
        let result = Store::validate_full_snapshot(
            &path, "fixture-engine-rules",
            |_| Ok::<_, StoreError>(((), SemanticCertification::NotEstablished)),
            |_| { std::fs::write(watermark_path(&path), &bytes)?; Ok(true) },
        );
        let error = result.err().unwrap();
        assert!(error.to_string().contains("does not belong to this database"), "{error}");
        assert_eq!(std::fs::read(watermark_path(&path)).unwrap(), bytes);
    }

    #[test]
    fn full_snapshot_validation_refuses_path_replacement_before_recovery() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("full-snapshot-before-recovery.db");
        certified_crash_fixture(&path);
        let recovery_called = std::cell::Cell::new(false);
        let result = Store::validate_full_snapshot(
            &path, "fixture-engine-rules",
            |_| {
                let moved = path.with_extension("original");
                std::fs::rename(&path, &moved)?;
                std::fs::copy(&moved, &path)?;
                Ok::<_, StoreError>(((), SemanticCertification::NotEstablished))
            },
            |_| { recovery_called.set(true); Ok(true) },
        );
        assert!(result.err().unwrap().to_string().contains("database path changed"));
        assert!(!recovery_called.get(), "replacement refuses before writable recovery");
    }

    #[test]
    fn full_snapshot_validation_refuses_replaced_database_at_publication() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("full-snapshot-replaced.db");
        certified_crash_fixture(&path);
        let prior = std::fs::read(watermark_path(&path)).unwrap();
        let result = Store::validate_full_snapshot(
            &path, "fixture-engine-rules",
            |_| Ok::<_, StoreError>(((), SemanticCertification::NotEstablished)),
            |_| {
                let moved = path.with_extension("original");
                std::fs::rename(&path, &moved)?;
                std::fs::copy(&moved, &path)?;
                Ok(true)
            },
        );
        assert!(result.err().unwrap().to_string().contains("database path changed"));
        assert_eq!(std::fs::read(watermark_path(&path)).unwrap(), prior);
    }

    #[test]
    fn full_snapshot_validation_recomputes_prior_chains() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("full-snapshot-prior.db");
        certified_crash_fixture(&path);
        let mut forged = sidecar(&path);
        forged.frontier.tables.get_mut("watcher_runs").unwrap().accumulator = "0".repeat(64);
        forged.commitment_digest = forged.computed_commitment();
        let bytes = serde_json::to_vec(&forged).unwrap();
        std::fs::write(watermark_path(&path), &bytes).unwrap();
        let result = Store::validate_full_snapshot(
            &path, "fixture-engine-rules",
            |_| Ok::<_, StoreError>(((), SemanticCertification::NotEstablished)),
            |_| panic!("recovery does not run after chain refusal"),
        );
        let error = result.err().expect("full chains must compare with prior");
        assert!(error.to_string().contains("changed at or below the frontier"), "{error}");
        assert_eq!(std::fs::read(watermark_path(&path)).unwrap(), bytes);
    }

    #[test]
    fn full_snapshot_validation_preserves_non_wal_refusal_order() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("full-snapshot-non-wal.db");
        certified_crash_fixture(&path);
        let connection = Connection::open(&path).unwrap();
        connection.pragma_update(None, "journal_mode", "DELETE").unwrap();
        connection.pragma_update(None, "application_id", 0).unwrap();
        drop(connection);
        let result = Store::validate_full_snapshot(
            &path, "fixture-engine-rules",
            |_| Ok::<_, StoreError>(((), SemanticCertification::NotEstablished)),
            |_| Ok(true),
        );
        assert!(matches!(result, Err(StoreError::ApplicationIdMismatch { .. })));
        let connection = Connection::open(&path).unwrap();
        let journal: String = connection.query_row("PRAGMA journal_mode", [], |r| r.get(0)).unwrap();
        assert_eq!(journal, "delete", "a refused store is not converted");
    }

    #[test]
    fn watermark_publication_with_a_reader_preserves_database_and_writer_refusal() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("metadata-publication.db");
        certified_crash_fixture(&path);
        let mut writer = Store::open(&path).unwrap();
        let status = StatusEventInput {
            status_event_id: "metadata-publication".into(),
            component_kind: "daemon".into(),
            component_id: "fixture".into(),
            state: "healthy".into(),
            code: "observed".into(),
            detail: document(json!({})),
            observed_at: TIME.into(),
        };
        writer.record_status(&status).unwrap();
        drop(writer);
        let store = Store::open(&path).unwrap();
        store
            .connection
            .busy_timeout(std::time::Duration::from_millis(10))
            .unwrap();
        let reader = Connection::open_with_flags(&path, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
        reader.execute_batch("BEGIN").unwrap();
        let _: i64 = reader
            .query_row("SELECT COUNT(*) FROM status_events", [], |row| row.get(0))
            .unwrap();
        let wal = PathBuf::from(format!("{}-wal", path.display()));
        let before_main = std::fs::read(&path).unwrap();
        let before_wal = std::fs::read(&wal).unwrap();
        assert!(!before_wal.is_empty());
        let recorded = store
            .record_validation_watermark(
                SemanticCertification::NotEstablished,
                "fixture-engine-rules",
            )
            .expect("publishing a sidecar must not require a SQLite write checkpoint")
            .expect("a validated writable handle records its frontier");
        assert_eq!(std::fs::read(&path).unwrap(), before_main);
        assert_eq!(std::fs::read(&wal).unwrap(), before_wal);
        assert_eq!(sidecar(&path).commitment_digest, recorded.commitment_digest);
        let error = store
            .checkpoint_wal()
            .expect_err("actual SQLite write admission still refuses a held reader");
        assert!(
            matches!(error, StoreError::Refused(Refusal::Contention(_))),
            "{error}"
        );
        reader.execute_batch("ROLLBACK").unwrap();
        drop(reader);
        store.checkpoint_wal().unwrap();
    }

    /// NQ #27 Phase 8 B2 (reviewer probe A): a long-lived handle (the
    /// daemon's collector) opens at N collections; another handle appends M
    /// more and a short-lived handle records a fresh sidecar; then the
    /// collector expires. It promotes its validation of the history appended
    /// since its open into its certification before carrying it, so the
    /// carried sidecar covers the current frontier and the next ordinary open
    /// is incremental with work independent of M.
    #[test]
    fn long_lived_handle_expiry_carries_the_current_frontier() {
        let mut next_open_work = Vec::new();
        for appended in [2usize, 8] {
            let root = tempfile::tempdir().unwrap();
            let path = root.path().join("long-lived.db");
            {
                let mut store = Store::initialize_with_capacity(&path, 604800,
                    Some(16 * 1024 * 1024), Some(1024 * 1024), Some(1024 * 1024)).unwrap();
                store
                    .append_genesis(&GenesisInput {
                        genesis_id: "genesis-long-lived".to_owned(),
                        legacy_manifest_digest: None,
                        created_at: TIME.to_owned(),
                        detail: document(json!({"source": "test"})),
                    })
                    .unwrap();
                let profile = append_fixture_descriptor(&mut store);
                // Two aged collections (the expiry candidates), then the one
                // that bounds the collector's open frontier (it survives).
                for (suffix, received) in [("aged-a", TIME), ("aged-b", TIME), ("open", "2026-07-17T12:00:00.000Z")] {
                    commit_ordinary_evaluated_received(&mut store, &profile, suffix, received);
                }
            }
            Store::open(&path)
                .unwrap()
                .record_validation_watermark(SemanticCertification::NotEstablished, "fixture-engine-rules")
                .unwrap()
                .unwrap();
            let mut collector = Store::open(&path).unwrap();
            assert!(matches!(collector.open_validation(), OpenValidation::SinceWatermark(_)));
            {
                let mut other = Store::open(&path).unwrap();
                let profile = fixture_descriptor_digest();
                for index in 0..appended {
                    commit_ordinary_evaluated_received(
                        &mut other,
                        &profile,
                        &format!("later-{index}"),
                        "2026-07-18T12:00:00.000Z",
                    );
                }
            }
            let fresh = Store::open(&path).unwrap();
            fresh
                .record_validation_watermark(SemanticCertification::NotEstablished, "fixture-engine-rules")
                .unwrap()
                .unwrap();
            drop(fresh);
            crate::start_sql_work_count();
            drop(Store::open(&path).unwrap());
            let baseline = crate::stop_sql_work_count().unwrap_or(0);
            let before = sidecar(&path);
            let result = collector
                .expire_ordinary_before_promoting(
                    "2026-07-17T00:00:00Z",
                    "fixture-engine-rules",
                    None,
                    |_, _, _| Ok::<_, StoreError>(SemanticCertification::NotEstablished),
                    None::<fn(&Store, &ExpiryCandidates) -> Result<(), StoreError>>,
                )
                .unwrap();
            assert!(result.deleted_rows > 0, "{result:?}");
            let carried = sidecar(&path);
            assert_eq!(carried.retention, collector.retention_witness().unwrap());
            assert_eq!(
                carried.frontier.evaluation_sequence, before.frontier.evaluation_sequence,
                "the carried sidecar covers the current frontier, not the collector's open"
            );
            let current = HistoryFrontier::capture_bounds(&collector.connection).unwrap();
            for (table, frontier) in &carried.frontier.tables {
                assert_eq!(frontier.max_rowid, current.max_rowid(table), "{table}");
            }
            drop(collector);
            crate::start_sql_work_count();
            let next = Store::open(&path).unwrap();
            let work = crate::stop_sql_work_count().unwrap_or(0);
            println!("B2 appended={appended} baseline_open_ticks={baseline} next_open_ticks={work}");
            // Under a regressed carry (the collector's open frontier) this
            // open revalidates every appended collection: about 3,000 more
            // ticks at 2 and 10,000 more at 8 in this fixture.
            assert!(
                work <= baseline + 500,
                "the next open does about the work of an open under the fresh sidecar ({work} vs {baseline})"
            );
            next_open_work.push(work);
            assert!(
                matches!(next.open_validation(), OpenValidation::SinceWatermark(_)),
                "the next ordinary open is incremental"
            );
            drop(next);
            let full = Store::open_validating_fully(&path).unwrap();
            assert_eq!(full.prior_certification(), "compared", "the carried accumulators are exact");
        }
        // The remaining growth is the per-admission digest check every open
        // performs (one admission per appended collection in this fixture),
        // not revalidation of the appended history.
        assert!(
            next_open_work[1] - next_open_work[0] < 200 * 6,
            "next-open work does not revalidate the history appended since the collector opened: {next_open_work:?}"
        );
    }

    /// NQ #27 Phase 8 m3: a handle that observes another handle's expiry
    /// re-anchors its frontiers (each bound to the highest surviving rowid at
    /// or below it) before they scope validation, so a rowid reused after the
    /// expiry deleted a table's highest rows is not inside its validated
    /// range; its later commits validate and succeed.
    #[test]
    fn foreign_expiry_reanchors_a_long_lived_handles_frontier() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("reanchor.db");
        certified_crash_fixture(&path);
        let mut long_lived = Store::open(&path).unwrap();
        let before = long_lived.store_validated_frontier().cloned().expect("validated frontier");
        {
            let mut other = Store::open(&path).unwrap();
            let result = other.expire_ordinary_before("2026-07-17T00:00:00Z").unwrap();
            assert!(result.deleted_rows > 0);
        }
        let expected: Vec<(String, Option<i64>)> = before
            .tables
            .iter()
            .map(|(table, frontier)| {
                let bound = frontier.max_rowid.map(|bound| {
                    long_lived
                        .connection
                        .query_row(&format!("SELECT MAX(rowid) FROM {table} WHERE rowid <= ?1"), [bound], |r| r.get::<_, Option<i64>>(0))
                        .unwrap()
                });
                (table.clone(), bound.flatten())
            })
            .collect();
        // (This fixture's expiry keeps every table's newest row, the latest
        // collection being protected; the rule is asserted as stated.)
        long_lived.observe_retention_boundary().unwrap();
        let after = long_lived.store_validated_frontier().cloned().unwrap();
        for (table, bound) in &expected {
            assert_eq!(after.max_rowid(table), *bound, "{table}");
        }
        let profile = fixture_descriptor_digest();
        commit_ordinary_evaluated_received(&mut long_lived, &profile, "after-foreign-expiry", "2026-07-18T12:00:00.000Z");
        drop(long_lived);
        drop(Store::open_validating_fully(&path).unwrap());
    }

    /// A handle never moves the shared sidecar's frontier backwards under the
    /// same retention boundary: an older handle's record after a newer one is
    /// refused (logged), and the newer sidecar stays.
    #[test]
    fn an_older_handle_never_regresses_the_shared_sidecar() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("regress.db");
        certified_crash_fixture(&path);
        let older = Store::open(&path).unwrap();
        {
            let mut other = Store::open(&path).unwrap();
            let profile = fixture_descriptor_digest();
            commit_ordinary_evaluated_received(&mut other, &profile, "newer", TIME);
        }
        let newer = Store::open(&path).unwrap();
        newer
            .record_validation_watermark(SemanticCertification::NotEstablished, "fixture-engine-rules")
            .unwrap()
            .unwrap();
        drop(newer);
        let shared = sidecar(&path);
        let own = older
            .record_validation_watermark(SemanticCertification::NotEstablished, "fixture-engine-rules")
            .unwrap()
            .expect("the older handle still holds its own certification");
        assert!(own.frontier.evaluation_sequence < shared.frontier.evaluation_sequence);
        assert_eq!(sidecar(&path), shared, "the shared sidecar was not moved backwards");
    }

    #[test]
    fn expired_citation_lookup_is_bounded_by_current_references() {
        use std::sync::{Arc, atomic::{AtomicUsize, Ordering}};
        fn probe(sql: &str, reports: usize, history: usize, mode: u8) -> (Vec<Vec<rusqlite::types::Value>>, usize) {
            let c = Connection::open_in_memory().unwrap();
            // Isolated query fixture with the production lookup keys/indexes;
            // not an admitted Store or a historical validation verdict.
            c.execute_batch("CREATE TABLE admitted_reports(report_sequence INTEGER PRIMARY KEY,report_id TEXT UNIQUE,instance_id TEXT,profile_id TEXT,profile_version TEXT,profile_digest TEXT,observed_at TEXT,received_at TEXT,report_status TEXT,canonical_json BLOB,semantic_digest TEXT,source_expired INTEGER,UNIQUE(report_id,semantic_digest)); CREATE INDEX admitted_reports_by_instance ON admitted_reports(instance_id,report_sequence); CREATE INDEX admitted_reports_by_semantic_digest ON admitted_reports(semantic_digest); CREATE TABLE finding_current(finding_id TEXT PRIMARY KEY,latest_event_id TEXT UNIQUE); CREATE TABLE finding_evidence(event_id TEXT,ordinal INTEGER,report_id TEXT,report_semantic_digest TEXT,PRIMARY KEY(event_id,ordinal)); CREATE INDEX finding_evidence_by_report ON finding_evidence(report_id);").unwrap();
            for n in (0..reports+5).rev() {
                c.execute("INSERT INTO admitted_reports VALUES(?1,?2,?3,'profile','1','digest','observed','received','complete',X'7B7D','semantic',?4)",params![n as i64+1,format!("r{n}"),if n==2 {"other"} else {"wanted"},if n<4 {1} else {0}]).unwrap();
            }
            for n in 0..history {
                // Repeated old events all cite the same compact identity.
                c.execute("INSERT INTO finding_evidence VALUES(?1,0,'r0','semantic')",[format!("old-{n}")]).unwrap();
            }
            if mode!=2 { c.execute_batch("INSERT INTO finding_current VALUES('f','now');").unwrap(); }
            if mode==0 {
                c.execute_batch("INSERT INTO finding_evidence VALUES('now',0,'r1','semantic'),('now',1,'r0','semantic'),('now',2,'r0','semantic'),('now',3,'r2','semantic'),('now',4,'r3','wrong-digest'),('now',5,'r4','semantic');").unwrap();
            } else {
                // Current findings exist in mode1 but no current compact
                // citation matches. Mode2 has no current findings at all.
                c.execute_batch("INSERT INTO finding_evidence VALUES('now',0,'r2','semantic'),('now',1,'r4','semantic');").unwrap();
            }
            let work=Arc::new(AtomicUsize::new(0));let observed=work.clone();c.progress_handler(100,Some(move || {observed.fetch_add(1,Ordering::Relaxed);false}));
            let rows=c.prepare(sql).unwrap().query_map(["wanted"],|r|(0..11).map(|col|r.get(col)).collect::<rusqlite::Result<Vec<rusqlite::types::Value>>>()).unwrap().collect::<Result<Vec<_>,_>>().unwrap();
            (rows,work.load(Ordering::Relaxed))
        }
        let legacy=EXPIRED_CITATIONS_SQL.replace("CROSS JOIN", "JOIN");
        for mode in 0..3 {
            let (small,small_work)=probe(EXPIRED_CITATIONS_SQL,32,32,mode);
            let (reports,reports_work)=probe(EXPIRED_CITATIONS_SQL,4096,32,mode);
            let (citations,citations_work)=probe(EXPIRED_CITATIONS_SQL,32,4096,mode);
            let (old_rows,old_work)=probe(&legacy,4096,4096,mode);
            assert_eq!(reports,small);assert_eq!(citations,small);assert_eq!(old_rows,small,"complete rows preserve all legacy predicates");
            if mode==0 {
                assert_eq!(small.len(),2);
                assert_eq!(small[0][1],rusqlite::types::Value::Text("r0".into()));
                assert_eq!(small[1][1],rusqlite::types::Value::Text("r1".into()));
                assert!(old_work>small_work*10+10,"negative control must exercise history fanout");
            } else { assert!(small.is_empty()); }
            println!("expired citation mode={mode} small={small_work} reports={reports_work} citations={citations_work} legacy={old_work}");
            assert!(reports_work<=small_work*2+4 && citations_work<=small_work*2+4,"current-reference lookup rescans history");
        }
    }

    #[test]
    fn expiry_lookup_noop_rolls_back_the_early_index() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("lookup-noop.db");
        let before = certified_crash_fixture(&path);
        let mut store = Store::open(&path).unwrap();
        let fingerprint = schema_fingerprint(&store.connection).unwrap();
        let result = store.expire_ordinary_before_promoting(
            "2100-01-01T00:00:00Z", "fixture-engine-rules", Some(0),
            |_,_,_| Ok::<_,StoreError>(SemanticCertification::NotEstablished),
            Some(|_: &Store,_: &ExpiryCandidates| -> Result<(),StoreError> { panic!("no-op plan has no candidate callback") }),
        ).unwrap();
        assert_eq!(result.deleted_rows,0);
        assert_eq!(result.boundary,before);
        assert!(store.connection.is_autocommit());
        assert_eq!(schema_fingerprint(&store.connection).unwrap(),fingerprint);
        store.validate().unwrap();
    }

    #[test]
    fn expiry_lookup_capacity_failure_retries_scalar_with_identical_proof() {
        use rusqlite::hooks::{AuthAction, AuthContext, Authorization};
        use std::sync::{Arc, atomic::{AtomicUsize, Ordering}};
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("lookup-capacity.db");
        certified_crash_fixture(&path);
        let mut store = Store::open(&path).unwrap();
        let fingerprint = schema_fingerprint(&store.connection).unwrap();
        let indexes = Arc::new(AtomicUsize::new(0));
        let observed = indexes.clone();
        store.connection.authorizer(Some(move |context: AuthContext<'_>| {
            if matches!(context.action, AuthAction::CreateIndex { index_name: "expiry_evaluation_runs_trigger_lookup", .. }) {
                observed.fetch_add(1, Ordering::SeqCst);
            }
            Authorization::Allow
        }));
        retention::EXPIRY_TEST_HOOK.with(|slot| *slot.borrow_mut() = Some(("before_lookup_creation", Box::new(|connection| {
            let pages: i64 = connection.query_row("PRAGMA page_count", [], |r| r.get(0))?;
            let free: i64 = connection.query_row("PRAGMA freelist_count", [], |r| r.get(0))?;
            assert_eq!(free, 0, "fixture leaves no free index pages");
            connection.pragma_update(None, "max_page_count", pages)?;
            Ok(())
        }))));
        let mut validations = 0;
        let result = store.expire_ordinary_before_promoting(
            "2100-01-01T00:00:00Z", "fixture-engine-rules", Some(64),
            |_, _, _| Ok::<_, StoreError>(SemanticCertification::NotEstablished),
            Some(|snapshot: &Store, _: &ExpiryCandidates| {
                validations += 1;
                let lookup: i64 = snapshot.connection.query_row("SELECT COUNT(*) FROM sqlite_schema WHERE name='expiry_evaluation_runs_trigger_lookup'", [], |r|r.get(0))?;
                assert_eq!(lookup, 0, "allocation failed before candidate validation; only the scalar retry calls it");
                Ok::<_, StoreError>(())
            }),
        ).expect("scalar retry after real index allocation exhaustion");
        assert_eq!(indexes.load(Ordering::SeqCst), 1, "indexed attempt precedes scalar fallback");
        assert_eq!(validations, 1, "same proven candidates validated once");
        assert!(result.deleted_rows > 0);
        assert_eq!(schema_fingerprint(&store.connection).unwrap(), fingerprint);
        assert!(store.connection.is_autocommit());
        store.validate().unwrap();
        drop(store);
        Store::open_validating_fully(&path).unwrap().validate().unwrap();
    }

    #[test]
    fn expiry_lookup_preserves_readers_and_candidate_refusal() {
        for reject in [false, true] {
            let root = tempfile::tempdir().unwrap();
            let path = root.path().join("lookup-reader.db");
            let old_boundary = certified_crash_fixture(&path);
            let mut store = Store::open(&path).unwrap();
            let fingerprint = schema_fingerprint(&store.connection).unwrap();
            let reader = Connection::open_with_flags(&path, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
            reader.execute_batch("BEGIN").unwrap();
            let mut statement = reader.prepare("SELECT COUNT(*) FROM watcher_runs").unwrap();
            let old_runs: i64 = statement.query_row([], |r| r.get(0)).unwrap();
            let result = store.expire_ordinary_before_promoting(
                "2100-01-01T00:00:00Z", "fixture-engine-rules", Some(64),
                |_, _, _| Ok::<_, StoreError>(SemanticCertification::NotEstablished),
                Some(|_: &Store, _: &ExpiryCandidates| {
                    if reject { Err(StoreError::Integrity("candidate negative control".into())) }
                    else { Ok(()) }
                }),
            );
            if reject {
                assert!(matches!(result, Err(StoreError::Integrity(ref message)) if message == "candidate negative control"));
                assert_eq!(store.retention_boundary().unwrap(), old_boundary);
            } else {
                assert!(result.unwrap().deleted_rows > 0);
            }
            assert_eq!(schema_fingerprint(&store.connection).unwrap(), fingerprint);
            assert_eq!(statement.query_row([], |r| r.get::<_, i64>(0)).unwrap(), old_runs);
            assert_eq!(schema_fingerprint(&reader).unwrap(), fingerprint);
            reader.execute_batch("ROLLBACK").unwrap();
            let current_runs: i64 = statement.query_row([], |r| r.get(0)).unwrap();
            assert_eq!(current_runs == old_runs, reject);
            store.validate().unwrap();
            drop(store);
            Store::open_validating_fully(&path).unwrap().validate().unwrap();
        }
    }

    #[test]
    fn expiry_lookup_retry_preserves_rollback_and_commit_boundary() {
        for (phase, contention) in [("after_mutation", false), ("after_mutation", true), ("commit_boundary", false)] {
            let root = tempfile::tempdir().unwrap();
            let path = root.path().join("lookup-fault.db");
            let old = certified_crash_fixture(&path);
            let baseline_path = root.path().join("scalar.db");
            certified_crash_fixture(&baseline_path);
            let mut baseline = Store::open(&baseline_path).unwrap();
            let expected = baseline.expire_ordinary_before("2100-01-01T00:00:00Z").unwrap();
            let mut store = Store::open(&path).unwrap();
            let fingerprint = schema_fingerprint(&store.connection).unwrap();
            retention::EXPIRY_TEST_HOOK.with(|slot| *slot.borrow_mut() = Some((phase, Box::new(move |connection| {
                assert!(!connection.is_autocommit());
                let enabled: i64 = connection.query_row("SELECT delete_enabled FROM retention_state", [], |r| r.get(0))?;
                assert_eq!(enabled, if phase == "after_mutation" { 1 } else { 0 });
                if contention { Err(StoreError::Refused(Refusal::Contention("injected held-WAL exhaustion".into()))) }
                else { Err(StoreError::Sqlite(rusqlite::Error::SqliteFailure(rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_FULL), None))) }
            }))));
            let mut validations = 0;
            let result = store.expire_ordinary_before_promoting(
                "2100-01-01T00:00:00Z", "fixture-engine-rules", Some(64),
                |_, _, _| Ok::<_, StoreError>(SemanticCertification::NotEstablished),
                Some(|_: &Store, _: &ExpiryCandidates| { validations += 1; Ok::<_, StoreError>(()) }),
            );
            assert_eq!(validations, 1);
            if phase == "commit_boundary" {
                assert!(matches!(result, Err(StoreError::Sqlite(_))), "commit-boundary failure must not retry");
                assert_eq!(store.retention_boundary().unwrap(), old);
            } else {
                assert_eq!(result.unwrap(), expected);
                assert_eq!(admitted_report_count(&store), admitted_report_count(&baseline));
                assert_eq!(store.latest_evaluation_sequence().unwrap(), baseline.latest_evaluation_sequence().unwrap());
            }
            assert!(retention::EXPIRY_TEST_HOOK.with(|slot| slot.borrow().is_none()));
            assert!(store.connection.is_autocommit());
            assert_eq!(schema_fingerprint(&store.connection).unwrap(), fingerprint);
            store.validate().unwrap();
            drop(store);
            Store::open_validating_fully(&path).unwrap().validate().unwrap();
        }
    }

    #[test]
    fn expiry_lookup_retry_refuses_concurrent_commit() {
        for early in [true,false] {
            let root = tempfile::tempdir().unwrap();
            let path = root.path().join("lookup-concurrent.db");
            let old = certified_crash_fixture(&path);
            let mut store = Store::open(&path).unwrap();
            let fingerprint = schema_fingerprint(&store.connection).unwrap();
            let foreign_path = path.clone();
            let phase = if early { "before_lookup_creation" } else { "after_mutation" };
            retention::EXPIRY_TEST_HOOK.with(|slot| *slot.borrow_mut() = Some((phase, Box::new(move |connection| {
                retention::EXPIRY_TEST_HOOK.with(|slot| *slot.borrow_mut() = Some(("before_scalar_retry", Box::new(move |connection| {
                    assert!(connection.is_autocommit());
                    let mut other = Store::open(&foreign_path)?;
                    other.record_status(&StatusEventInput {
                        status_event_id: "between-expiry-attempts".into(), component_kind: "daemon".into(),
                        component_id: "fixture".into(), state: "healthy".into(), code: "observed".into(),
                        detail: document(json!({})), observed_at: TIME.into(),
                    })?;
                    Ok(())
                }))));
                if early {
                    let pages: i64 = connection.query_row("PRAGMA page_count", [], |r| r.get(0))?;
                    connection.pragma_update(None, "max_page_count", pages)?;
                    Ok(())
                } else {
                    Err(StoreError::Sqlite(rusqlite::Error::SqliteFailure(rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_FULL),None)))
                }
            }))));
            let mut validations = 0;
            let result = store.expire_ordinary_before_promoting(
                "2100-01-01T00:00:00Z", "fixture-engine-rules", Some(64),
                |_, _, _| Ok::<_, StoreError>(SemanticCertification::NotEstablished),
                Some(|_: &Store, _: &ExpiryCandidates| { validations += 1; Ok::<_, StoreError>(()) }),
            );
            assert!(matches!(result, Err(StoreError::Refused(Refusal::HistoryChanged("after")))));
            assert_eq!(validations, if early {0} else {1}, "pending and already successful candidate validation both require the original proof");
            assert_eq!(store.retention_boundary().unwrap(), old);
            let foreign: i64 = store.connection.query_row("SELECT COUNT(*) FROM status_events WHERE status_event_id='between-expiry-attempts'", [], |r| r.get(0)).unwrap();
            assert_eq!(foreign, 1);
            assert!(retention::EXPIRY_TEST_HOOK.with(|slot| slot.borrow().is_none()));
            assert!(store.connection.is_autocommit());
            assert_eq!(schema_fingerprint(&store.connection).unwrap(), fingerprint);
            store.validate().unwrap();
        }
    }

    /// An expiry by a handle that verified the watermark at open carries it
    /// forward to the new boundary: the next open is incremental, and a full
    /// recomputation of every accumulator agrees with the carried one.
    #[test]
    fn expiry_carries_the_watermark_forward_without_a_full_open() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("carry.db");
        let old = certified_crash_fixture(&path);
        let mut store = Store::open(&path).unwrap();
        assert!(matches!(store.open_validation(), OpenValidation::SinceWatermark(_)));
        let result = store.expire_ordinary_before("2100-01-01T00:00:00Z").unwrap();
        assert!(result.boundary.generation > old.generation);
        assert!(result.deleted_rows > 0);
        let carried = sidecar(&path);
        assert_eq!(carried.retention, store.retention_witness().unwrap());
        assert!(matches!(store.open_validation(), OpenValidation::SinceWatermark(_)));
        drop(store);
        let reopened = Store::open(&path).unwrap();
        assert!(
            matches!(reopened.open_validation(), OpenValidation::SinceWatermark(_)),
            "a generation transition costs no full open"
        );
        drop(reopened);
        let full = Store::open_validating_fully(&path).unwrap();
        assert_eq!(full.prior_certification(), "compared");
        let recomputed = full
            .record_validation_watermark(SemanticCertification::NotEstablished, "fixture-engine-rules")
            .unwrap()
            .unwrap();
        for (table, frontier) in &carried.frontier.tables {
            let fresh = &recomputed.frontier.tables[table];
            assert_eq!(fresh.max_rowid.max(frontier.max_rowid), fresh.max_rowid, "{table}");
            if fresh.max_rowid == frontier.max_rowid {
                assert_eq!(fresh, frontier, "{table}: carried accumulator equals the full recomputation");
            }
        }
    }

    /// A process exit between the expiry COMMIT and the carried watermark
    /// leaves the old certification, which no longer applies: exactly one
    /// full open follows, then opens are incremental again. An exit before
    /// COMMIT leaves the old boundary and the old watermark still applies.
    #[test]
    fn expiry_crash_after_commit_costs_exactly_one_full_open() {
        for (phase, code, committed) in [("inside_transaction", 72, false), ("after_commit", 73, true)] {
            let root = tempfile::tempdir().unwrap();
            let path = root.path().join("crash.db");
            let old = certified_crash_fixture(&path);
            let before = sidecar(&path);
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "tests::retention_crash_child", "--ignored", "--nocapture"])
                .env("NQ_RETENTION_CRASH_DATABASE", &path)
                .env("NQ_RETENTION_CRASH_PHASE", phase)
                .output()
                .expect("run abrupt-exit child");
            assert_eq!(output.status.code(), Some(code), "{phase}: {}", String::from_utf8_lossy(&output.stderr));
            assert_eq!(sidecar(&path), before, "{phase}: the sidecar was not rewritten");
            let first = Store::open(&path).unwrap();
            if committed {
                assert!(first.retention_boundary().unwrap().generation > old.generation);
                assert_eq!(
                    first.open_validation(),
                    &OpenValidation::Full(FullValidationReason::InapplicableWatermark),
                    "{phase}: the stale-retention watermark refuses the shortcut"
                );
                first
                    .record_validation_watermark(SemanticCertification::NotEstablished, "fixture-engine-rules")
                    .unwrap()
                    .unwrap();
            } else {
                assert_eq!(first.retention_boundary().unwrap(), old);
                assert!(matches!(first.open_validation(), OpenValidation::SinceWatermark(_)));
            }
            drop(first);
            let second = Store::open(&path).unwrap();
            assert!(
                matches!(second.open_validation(), OpenValidation::SinceWatermark(_)),
                "{phase}: exactly one full open"
            );
        }
    }

    /// A resealed watermark whose accumulator disagrees with its covered rows
    /// passes the bounded open (only bounding rows are read) but explicit
    /// full validation recomputes every accumulator and refuses.
    #[test]
    fn full_validation_detects_a_tampered_covered_row_and_an_inconsistent_accumulator() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("tamper.db");
        certified_crash_fixture(&path);
        let mut forged = sidecar(&path);
        let table = forged.frontier.tables.get_mut("watcher_runs").unwrap();
        table.accumulator = "0".repeat(64);
        forged.commitment_digest = forged.computed_commitment();
        std::fs::write(history_scope::watermark_path(&path), serde_json::to_vec(&forged).unwrap()).unwrap();
        assert!(matches!(Store::open(&path).unwrap().open_validation(), OpenValidation::SinceWatermark(_)));
        let full = Store::open_validating_fully(&path).unwrap();
        let error = full
            .record_validation_watermark(SemanticCertification::NotEstablished, "fixture-engine-rules")
            .expect_err("accumulator mismatch refuses");
        assert!(error.to_string().contains("changed at or below the frontier"), "{error}");
        drop(full);
        // A covered (non-bounding) row rewritten under a consistent watermark,
        // with the append-only trigger restored byte-for-byte afterwards.
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("tamper-row.db");
        certified_crash_fixture(&path);
        let connection = Connection::open(&path).unwrap();
        let trigger: String = connection
            .query_row("SELECT sql FROM sqlite_schema WHERE type='trigger' AND name='immutable_status_events_update'", [], |r| r.get(0))
            .unwrap();
        connection.execute_batch("DROP TRIGGER immutable_status_events_update").unwrap();
        let changed = connection
            .execute("UPDATE status_events SET code=code||'-tampered' WHERE rowid=(SELECT MIN(rowid) FROM status_events)", [])
            .unwrap();
        assert_eq!(changed, 1);
        connection.execute_batch(&trigger).unwrap();
        drop(connection);
        let bounded = Store::open(&path).expect("the bounded open reads only bounding rows");
        assert!(matches!(bounded.open_validation(), OpenValidation::SinceWatermark(_)));
        drop(bounded);
        let detected = Store::open_validating_fully(&path).and_then(|full| {
            full.record_validation_watermark(SemanticCertification::NotEstablished, "fixture-engine-rules")
                .map(|_| ())
        });
        let error = detected.expect_err("full validation detects the rewritten covered row");
        assert!(
            error.to_string().contains("history table status_events changed at or below the frontier"),
            "{error}"
        );
    }

    /// A watermark certified under another retention boundary (resealed with
    /// a consistent commitment) refuses the shortcut and the open validates
    /// in full.
    #[test]
    fn stale_retention_in_a_watermark_falls_back_to_full_validation() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("stale.db");
        certified_crash_fixture(&path);
        let mut stale = sidecar(&path);
        stale.retention.generation += 1;
        stale.commitment_digest = stale.computed_commitment();
        std::fs::write(history_scope::watermark_path(&path), serde_json::to_vec(&stale).unwrap()).unwrap();
        let store = Store::open(&path).unwrap();
        assert_eq!(
            store.open_validation(),
            &OpenValidation::Full(FullValidationReason::InapplicableWatermark)
        );
        drop(store);
        assert_eq!(Store::open_validating_fully(&path).unwrap().prior_certification(), "superseded_by_generation");
    }

    #[test]
    fn age_only_raw_dependency_deletion_is_rejected_by_existing_reader() {
        let (mut store, profile) = configured_store();
        let (run, _, result) = commit_diagnostic_artifact_fixture(
            &mut store, "age-negative", &profile, "evaluation-age-negative");
        result.expect("protected fixture");
        assert!(store.verify_admitted_snapshot("report-age-negative").is_ok());
        // Exact deterministic negative control: bypass only the local fixture's
        // raw-deletion guard and remove a protected source dependency by age.
        // Product expiry never executes this mutation or drops a schema guard.
        store.connection.execute_batch("PRAGMA foreign_keys=OFF; DROP TRIGGER immutable_raw_submissions_delete;").unwrap();
        store.connection.execute("DELETE FROM raw_submissions WHERE run_id=?1", [&run]).unwrap();
        assert!(matches!(store.verify_admitted_snapshot("report-age-negative"),
            Err(SnapshotVerificationError::BindingBroken(_))));
        assert!(store.validate().is_err());
    }

    #[test]
    fn age_only_expiry_cannot_delete_diagnostic_dependency() {
        let (mut store, profile) = configured_store();
        let (run, artifact, result) = commit_diagnostic_artifact_fixture(
            &mut store,
            "protected",
            &profile,
            "evaluation-protected",
        );
        result.expect("diagnostic commit");
        commit_admitted(
            &mut store,
            "fixture-a",
            "newer",
            &profile,
            document(json!({"state":"healthy"})),
            b"newer".to_vec(),
        );
        let outcome = store
            .expire_ordinary_before("2100-01-01T00:00:00Z")
            .expect("dependency prevents reclamation");
        assert_eq!(outcome.deleted_rows, 0);
        assert!(store.watcher_run_outcome(&run).unwrap().is_some());
        assert!(store.diagnostic_artifact_id_for_run(&run).unwrap() == Some(artifact));
        store.validate().expect("protected store unchanged");
    }

    #[test]
    fn retention_boundary_loss_and_ordinary_direct_delete_fail_closed() {
        let (mut store, profile) = configured_store();
        commit_admitted(
            &mut store,
            "fixture-a",
            "keep",
            &profile,
            document(json!({"state":"healthy"})),
            b"keep".to_vec(),
        );
        assert!(
            store
                .connection
                .execute("DELETE FROM raw_submissions", [])
                .is_err()
        );
        assert!(
            store
                .connection
                .execute("DELETE FROM retention_state", [])
                .is_err()
        );
        assert!(store.expire_ordinary_before("invalid-time").is_err());
        assert_eq!(store.retention_generation().unwrap(), 0);
    }

    fn fixture_descriptor_digest() -> String {
        document(json!({
            "profile_id": "fixture.health",
            "profile_version": "1",
            "observation_kinds": ["fixture.state"]
        }))
        .digest()
        .to_owned()
    }

    fn append_fixture_descriptor(store: &mut Store) -> String {
        let descriptor = document(json!({
            "profile_id": "fixture.health",
            "profile_version": "1",
            "observation_kinds": ["fixture.state"]
        }));
        let profile_digest = descriptor.digest().to_owned();
        store
            .append_profile_descriptor(&ProfileDescriptorInput {
                profile_id: "fixture.health".to_owned(),
                profile_version: "1".to_owned(),
                descriptor,
                recorded_at: TIME.to_owned(),
            })
            .expect("descriptor appends");
        profile_digest
    }

    fn typed_digest(label: &str) -> Sha256Digest {
        nq_protocol::sha256_bytes(label.as_bytes())
    }

    fn fixture_identity() -> AdmissionIdentity {
        AdmissionIdentity {
            profile_semantic_id: typed_digest("profile-semantic"),
            detector_identity_digest: detector_suite_identity_digest(Vec::<String>::new())
                .expect("empty fixture detector suite identity"),
            evaluator_source_digest: typed_digest("evaluator-source"),
            evaluator_artifact_digest: typed_digest("evaluator-artifact"),
            helper_artifact_digest: typed_digest("helper-executable"),
            config_digest: typed_digest("config"),
            protocol_version: "1.0".to_owned(),
            target_triple: "x86_64-unknown-linux-gnu".to_owned(),
            artifact_identity_method: "fixture".to_owned(),
            platform_runtime_version: "test".to_owned(),
        }
    }

    fn append_fixture_admission(
        store: &mut Store,
        profile_digest: &str,
        instance_id: &str,
        admission_id: &str,
    ) {
        append_fixture_admission_with_identity(
            store,
            profile_digest,
            instance_id,
            admission_id,
            fixture_identity(),
        );
    }

    fn append_fixture_admission_with_identity(
        store: &mut Store,
        profile_digest: &str,
        instance_id: &str,
        admission_id: &str,
        identity: AdmissionIdentity,
    ) {
        store
            .append_admission(&AdmissionInput {
                admission_id: admission_id.to_owned(),
                instance_id: instance_id.to_owned(),
                identity,
                execution_chain: document(json!({"artifacts": []})),
                profile_id: "fixture.health".to_owned(),
                profile_version: "1".to_owned(),
                profile_digest: profile_digest.to_owned(),
                capability_grant: document(json!([])),
                conformance: document(json!({"passed": true})),
                lock: document(json!({
                    "schema": "fixture.admission",
                    "admission_id": admission_id,
                    "instance_id": instance_id,
                })),
                admitted_at: TIME.to_owned(),
                operator_identity: document(json!({"uid": 991})),
            })
            .expect("fixture admission appends");
    }

    fn run(instance_id: &str, suffix: &str, profile_digest: &str) -> RunInput {
        RunInput {
            run_id: format!("run-{suffix}"),
            request_id: format!("request-{suffix}"),
            instance_id: instance_id.to_owned(),
            admission_id: None,
            binding_digest: digest(&format!("binding-{instance_id}")),
            checkpoint_contract_digest: digest(&format!("checkpoint-{instance_id}")),
            profile_id: "fixture.health".to_owned(),
            profile_version: "1".to_owned(),
            profile_digest: profile_digest.to_owned(),
            carrier: "stdio".to_owned(),
            started_at: TIME.to_owned(),
            deadline_at: "2026-07-16T12:00:10.000Z".to_owned(),
            finished_at: TIME.to_owned(),
            acquisition_outcome: "response".to_owned(),
            execution_identity: document(json!({"uid": 991})),
            resource_outcome: document(json!({
                "schema": "nq.run_resource_outcome.v1",
                "duration_ms": 1,
                "exit_code": 0,
                "hard_limits": {
                    "address_space_bytes_per_process": 1,
                    "cpu_seconds_per_process": 1,
                    "processes_per_execution_uid": 1,
                    "open_files_per_process": 1,
                    "file_bytes_per_regular_file": 1,
                    "core_bytes": 0
                },
                "stdout_bytes_retained": 0,
                "stderr_bytes_retained": 0,
                "stderr_hex": "",
                "outcome": {"outcome": "response"}
            })),
        }
    }

    fn activate_fixture_provider(store: &mut Store, run: &RunInput, provider_admission_id: &str) {
        let transaction = store
            .immediate_transaction()
            .expect("fixture binding writer");
        let binding_event_id = uuid::Uuid::new_v4().to_string();
        let operation_id = uuid::Uuid::new_v4().to_string();
        insert_binding_event(
            &transaction,
            &BindingEventInput {
                binding_event_id: binding_event_id.clone(),
                instance_id: run.instance_id.clone(),
                event_kind: "activate".to_owned(),
                admission_id: Some(provider_admission_id.to_owned()),
                binding_digest: run.binding_digest.clone(),
                occurred_at: TIME.to_owned(),
                reason_code: Some("provider_intake_fixture".to_owned()),
                detail: document(json!({"fixture": true})),
            },
        )
        .expect("fixture provider binding inserts");
        for phase in ["intent", "completed"] {
            insert_materialization_event(
                &transaction,
                &BindingMaterializationInput {
                    materialization_event_id: uuid::Uuid::new_v4().to_string(),
                    operation_id: operation_id.clone(),
                    instance_id: run.instance_id.clone(),
                    binding_event_id: binding_event_id.clone(),
                    phase: phase.to_owned(),
                    occurred_at: TIME.to_owned(),
                    detail: document(json!({"fixture": true, "phase": phase})),
                },
            )
            .expect("fixture provider materialization inserts");
        }
        transaction
            .commit()
            .expect("fixture provider binding commits");
    }

    fn fixture_collection(
        store: &mut Store,
        mut run: RunInput,
        submission: Option<SubmissionInput>,
    ) -> CollectionInput {
        let source_admission_id = run
            .admission_id
            .as_deref()
            .expect("live fixture run has provider admission")
            .to_owned();
        let admission = store
            .admission(&source_admission_id)
            .expect("fixture admission query")
            .expect("fixture admission exists");
        run.binding_digest = CanonicalDocument::from_canonical_bytes(admission.lock_json.clone())
            .expect("fixture source lock canonical")
            .digest()
            .to_owned();
        let execution_identity_bytes: Vec<u8> = store
            .connection
            .query_row(
                "SELECT execution_chain_json FROM admission_records WHERE admission_id = ?1",
                [&source_admission_id],
                |row| row.get(0),
            )
            .expect("fixture source execution identity");
        run.execution_identity = CanonicalDocument::from_canonical_bytes(execution_identity_bytes)
            .expect("fixture execution identity canonical");
        activate_fixture_provider(store, &run, &source_admission_id);
        let provider_admission = store
            .provider_admission_for_source(&source_admission_id)
            .expect("fixture provider admission query")
            .expect("fixture provider admission exists");
        let conformance_bytes: Vec<u8> = store
            .connection
            .query_row(
                "SELECT conformance_json FROM admission_records WHERE admission_id = ?1",
                [&source_admission_id],
                |row| row.get(0),
            )
            .expect("fixture conformance");
        let conformance = CanonicalDocument::from_canonical_bytes(conformance_bytes)
            .expect("fixture conformance canonical");
        let raw_bytes = submission
            .as_ref()
            .map_or_else(Vec::new, |submission| submission.raw_bytes.clone());
        let received_at = submission.as_ref().map_or_else(
            || run.finished_at.clone(),
            |submission| submission.received_at.clone(),
        );
        let (interpretation_kind, interpretation) = match submission.as_ref() {
            Some(SubmissionInput {
                protocol_outcome,
                disposition: SubmissionDisposition::Admitted(report),
                ..
            }) if protocol_outcome == "valid_report" => (
                "candidate_report".to_owned(),
                report.canonical_report.clone(),
            ),
            Some(SubmissionInput {
                raw_bytes,
                protocol_outcome,
                disposition: SubmissionDisposition::Rejected { .. },
                ..
            }) if protocol_outcome == "valid_report" => (
                "candidate_report".to_owned(),
                document(json!({
                    "schema": "fixture.candidate_report.v1",
                    "raw_sha256": sha256_digest(raw_bytes),
                })),
            ),
            Some(SubmissionInput {
                protocol_outcome,
                disposition: SubmissionDisposition::Rejected { refusal },
                ..
            }) if protocol_outcome == "valid_refusal" => (
                "provider_refusal".to_owned(),
                document(json!({
                    "schema": "fixture.provider_interpretation.v1",
                    "refusal_id": refusal.refusal_id,
                    "source_kind": refusal.source_kind,
                    "code": refusal.code,
                    "detail": serde_json::from_slice::<Value>(refusal.detail.as_bytes())
                        .expect("fixture refusal detail JSON"),
                })),
            ),
            Some(SubmissionInput {
                protocol_outcome,
                disposition: SubmissionDisposition::Rejected { refusal },
                ..
            }) if protocol_outcome == "rejected" => (
                "protocol_rejected".to_owned(),
                document(json!({
                    "schema": "fixture.provider_interpretation.v1",
                    "refusal_id": refusal.refusal_id,
                    "source_kind": refusal.source_kind,
                    "code": refusal.code,
                    "detail": serde_json::from_slice::<Value>(refusal.detail.as_bytes())
                        .expect("fixture refusal detail JSON"),
                })),
            ),
            Some(SubmissionInput {
                protocol_outcome,
                disposition: SubmissionDisposition::Rejected { .. },
                ..
            }) if protocol_outcome == "not_validated" => {
                ("unavailable".to_owned(), document(Value::Null))
            }
            None => ("unavailable".to_owned(), document(Value::Null)),
            Some(submission) => panic!(
                "fixture submission has unsupported protocol outcome {}",
                submission.protocol_outcome
            ),
        };
        let intake_id = format!("intake-{}", run.run_id);
        let attempt_id = format!("attempt-{}", run.run_id);
        let provider_admission_id = provider_admission.provider_admission_id;
        let idempotency_key = provider_idempotency_key(&provider_admission_id, &attempt_id)
            .expect("fixture provider idempotency identity");
        let intake = ProviderIntakeInput {
            intake_id,
            attempt_id,
            idempotency_key,
            request_id: run.request_id.clone(),
            provider_admission_id,
            source_admission_id,
            provider_sequence: None,
            origin_carrier: run.carrier.clone(),
            deadline_at: run.deadline_at.clone(),
            checkpoint_contract_digest: run.checkpoint_contract_digest.clone(),
            execution_identity_digest: Sha256Digest::parse(
                run.execution_identity.digest().to_owned(),
            )
            .expect("fixture execution identity digest"),
            admission_context_digest: Sha256Digest::parse(admission.admission_context_digest)
                .expect("fixture admission context digest"),
            provider_semantic_id: local_provider_semantic_id(
                &admission.protocol_version,
                &conformance,
            )
            .expect("fixture provider semantic identity"),
            provider_artifact_digest: Sha256Digest::parse(admission.helper_artifact_digest)
                .expect("fixture helper artifact digest"),
            provider_protocol_identity: admission.protocol_version,
            provider_config_digest: Sha256Digest::parse(admission.config_digest)
                .expect("fixture config digest"),
            binding_digest: run.binding_digest.clone(),
            instance_id: run.instance_id.clone(),
            profile_id: run.profile_id.clone(),
            profile_version: run.profile_version.clone(),
            profile_digest: run.profile_digest.clone(),
            profile_semantic_id: Sha256Digest::parse(admission.profile_semantic_id)
                .expect("fixture profile semantic identity"),
            evaluator_artifact_digest: Sha256Digest::parse(admission.evaluator_artifact_digest)
                .expect("fixture evaluator artifact digest"),
            context: document(json!({
                "schema": "fixture.provider_intake_context.v1",
                "subject": format!("fixture:{}", run.instance_id),
                "scope": {"kind": "fixture", "instance": run.instance_id},
                "vantage": {"kind": "local"},
                "requested_capabilities": [],
                "declared_coverage": [],
                "incomplete": false,
            })),
            interpretation_kind,
            interpretation,
            native_outcome_kind: run.acquisition_outcome.clone(),
            native_outcome: run.resource_outcome.clone(),
            raw_bytes,
            started_at: run.started_at.clone(),
            finished_at: run.finished_at.clone(),
            received_at,
        };
        CollectionInput {
            intake,
            run,
            submission,
        }
    }

    fn bound_fixture_run(
        store: &mut Store,
        instance_id: &str,
        suffix: &str,
        profile_digest: &str,
    ) -> RunInput {
        let admission_id = format!("admission-provider-{suffix}");
        append_fixture_admission(store, profile_digest, instance_id, &admission_id);
        let mut run = run(instance_id, suffix, profile_digest);
        run.admission_id = Some(admission_id);
        run
    }

    fn rejected_fixture_collection(
        store: &mut Store,
        instance_id: &str,
        suffix: &str,
        profile_digest: &str,
    ) -> CollectionInput {
        let run = bound_fixture_run(store, instance_id, suffix, profile_digest);
        fixture_collection(
            store,
            run,
            Some(SubmissionInput {
                submission_id: format!("submission-{suffix}"),
                raw_bytes: format!("rejected-{suffix}\n").into_bytes(),
                received_at: TIME.to_owned(),
                protocol_outcome: "rejected".to_owned(),
                disposition: SubmissionDisposition::Rejected {
                    refusal: RefusalInput {
                        refusal_id: format!("refusal-{suffix}"),
                        source_kind: "protocol".to_owned(),
                        responsible_instance_id: instance_id.to_owned(),
                        boundary: "response".to_owned(),
                        code: "invalid_response".to_owned(),
                        profile_semantic_id: None,
                        detail: document(json!({"fixture": suffix})),
                        created_at: TIME.to_owned(),
                    },
                },
            }),
        )
    }

    fn committed_parts<T>(commit: ProviderIntakeCommit<T>) -> (CollectionReceipt, T) {
        match commit {
            ProviderIntakeCommit::Committed { receipt, value, .. } => (receipt, value),
            ProviderIntakeCommit::Replayed { .. } => {
                panic!("fresh fixture unexpectedly replayed provider intake")
            }
        }
    }

    fn evaluation_profile(profile_digest: &str) -> EvaluationProfileBinding {
        EvaluationProfileBinding {
            profile_id: "fixture.health".to_owned(),
            profile_version: "1".to_owned(),
            profile_digest: profile_digest.to_owned(),
            profile_semantic_id: typed_digest("profile-semantic"),
        }
    }

    fn non_success_status(run_id: &str, instance_id: &str, suffix: &str) -> RunResultStatusInput {
        RunResultStatusInput {
            run_id: run_id.to_owned(),
            status: StatusEventInput {
                status_event_id: format!("status-{suffix}"),
                component_kind: "instance".to_owned(),
                component_id: instance_id.to_owned(),
                state: "failed".to_owned(),
                code: "collection_failed".to_owned(),
                detail: document(json!({"run_id": run_id})),
                observed_at: TIME.to_owned(),
            },
        }
    }

    fn run_only_diagnostic_artifact(
        collection: &CollectionInput,
        suffix: &str,
    ) -> DiagnosticArtifactCommitInput {
        let artifact_id = typed_digest(&format!("run-only-diagnostic-artifact-{suffix}"));
        DiagnosticArtifactCommitInput {
            artifact_id: artifact_id.clone(),
            contract_schema: "nq.diagnostic_execution.v1".to_owned(),
            canonical_bytes: document(json!({
                "schema": "nq.diagnostic_execution.v1",
                "artifact_id": artifact_id.as_str(),
                "run_id": collection.run.run_id,
                "request_id": collection.run.request_id,
                "profile": {
                    "id": collection.run.profile_id,
                    "version": collection.run.profile_version,
                    "digest": collection.run.profile_digest,
                },
                "completed_at": TIME,
                "fixture": suffix,
            })),
            local_origin: DiagnosticArtifactLocalOriginInput {
                run_id: collection.run.run_id.clone(),
                evaluation_id: None,
                completed_at: TIME.to_owned(),
            },
        }
    }

    /// Seed a historical row through the internal primitives, deliberately
    /// bypassing the public atomic commit API while retaining a canonical
    /// run-linked result. Hostile tests can then isolate the intended defect.
    fn append_historical_run_with_result(store: &mut Store, run: &RunInput) {
        let transaction = store.immediate_transaction().expect("historical writer");
        insert_run(&transaction, run).expect("historical run insert");
        insert_fixture_legacy_intake_gap(&transaction, &run.run_id);
        insert_status_event(
            &transaction,
            &StatusEventInput {
                status_event_id: format!("status-historical-{}", run.run_id),
                component_kind: "instance".to_owned(),
                component_id: run.instance_id.clone(),
                state: "failed".to_owned(),
                code: "collection_failed".to_owned(),
                detail: document(json!({"run_id": &run.run_id})),
                observed_at: TIME.to_owned(),
            },
            Some(&run.run_id),
        )
        .expect("historical result insert");
        transaction.commit().expect("historical run commit");
    }

    fn insert_fixture_legacy_intake_gap(transaction: &Transaction<'_>, run_id: &str) {
        transaction
            .execute(
                "INSERT INTO legacy_v3_watcher_run_intake_gaps (
                    run_id, source_schema_version, source_schema_artifact_digest,
                    limitation_code, detail_json, migrated_at
                 ) VALUES (?1, 3, ?2, 'provider_intake_not_recorded', ?3, ?4)",
                params![
                    run_id,
                    SCHEMA_V3_ARTIFACT_DIGEST,
                    document(json!({
                        "schema": "nq.legacy_provider_intake_gap.v1",
                        "provider_intake_synthesized": false,
                    }))
                    .as_bytes(),
                    TIME,
                ],
            )
            .expect("fixture legacy provider-intake gap");
    }

    fn report(
        instance_id: &str,
        suffix: &str,
        profile_digest: &str,
        canonical_report: CanonicalDocument,
    ) -> ReportInput {
        report_at(instance_id, suffix, profile_digest, canonical_report, TIME)
    }

    /// [`report`] observed, received and admitted at `time`.
    fn report_at(
        instance_id: &str,
        suffix: &str,
        profile_digest: &str,
        canonical_report: CanonicalDocument,
        time: &str,
    ) -> ReportInput {
        let fixture_payload: Value =
            serde_json::from_slice(canonical_report.as_bytes()).expect("fixture payload JSON");
        let subject =
            nq_protocol::SubjectId::new(format!("fixture:{instance_id}")).expect("fixture subject");
        let protocol_report = nq_protocol::EvidenceReport {
            schema: nq_protocol::EVIDENCE_REPORT_SCHEMA.to_owned(),
            profile: nq_protocol::ProfileBinding {
                id: nq_protocol::ProfileId::new("fixture.health").expect("profile id"),
                version: nq_protocol::ProfileVersion::new("1").expect("profile version"),
                digest: Sha256Digest::parse(profile_digest.to_owned()).expect("profile digest"),
            },
            binding: nq_protocol::SubjectBinding {
                subject: subject.clone(),
                scope: nq_protocol::ScopeBinding {
                    kind: nq_protocol::ScopeKind::new("fixture").expect("scope kind"),
                    value: json!({"instance": instance_id}),
                },
                vantage: nq_protocol::VantageBinding {
                    kind: nq_protocol::VantageKind::new("local").expect("vantage kind"),
                    value: json!({}),
                },
            },
            observed_at: chrono::DateTime::parse_from_rfc3339(time)
                .expect("fixture time")
                .with_timezone(&Utc),
            status: nq_protocol::ReportStatus::Complete,
            coverage: vec![nq_protocol::CoverageDeclaration {
                kind: nq_protocol::CoverageKind::new("inventory").expect("coverage kind"),
                subject: None,
                state: nq_protocol::CoverageState::Complete,
                detail: None,
            }],
            observations: vec![nq_protocol::Observation {
                ordinal: 0,
                kind: nq_protocol::ObservationKind::new("fixture.state").expect("observation kind"),
                subject: subject.clone(),
                observed_at: chrono::DateTime::parse_from_rfc3339(time)
                    .expect("fixture time")
                    .with_timezone(&Utc),
                payload: fixture_payload,
            }],
            errors: Vec::new(),
            used_capabilities: Vec::new(),
            backend: nq_protocol::BackendProvenance {
                implementation: nq_protocol::BackendIdentity {
                    name: nq_protocol::ImplementationName::new("fixture").expect("implementation"),
                    version: Some("1".to_owned()),
                    digest: None,
                },
                tools: Vec::new(),
            },
            next_checkpoint: None,
        };
        nq_protocol::validate_report(&protocol_report).expect("fixture report");
        let canonical_report =
            CanonicalDocument::from_serializable(&protocol_report).expect("canonical report");
        let report_digest = canonical_report.digest().to_owned();
        ReportInput {
            report_id: format!("report-{suffix}"),
            instance_id: instance_id.to_owned(),
            profile_id: "fixture.health".to_owned(),
            profile_version: "1".to_owned(),
            profile_digest: profile_digest.to_owned(),
            observed_at: time.to_owned(),
            received_at: time.to_owned(),
            report_status: "complete".to_owned(),
            canonical_report,
            validated_report: document(json!({
                "schema": "fixture.validated_report.v1",
                "instance_id": instance_id,
                "report_digest": report_digest,
                "profile": {"id": "fixture.health", "version": 1},
                "profile_digest": profile_digest,
                "status": "complete",
                "observed_at": time,
                "received_at": time,
            })),
            next_checkpoint: None,
            admitted_at: time.to_owned(),
            observations: vec![ObservationInput {
                ordinal: 0,
                kind: "fixture.state".to_owned(),
                subject: document(json!(subject.to_string())),
                observed_at: time.to_owned(),
                payload: document(protocol_report.observations[0].payload.clone()),
                coverage: vec![CoverageInput {
                    ordinal: 0,
                    coverage_kind: "inventory".to_owned(),
                    coverage_state: "complete".to_owned(),
                    detail: document(Value::Null),
                }],
            }],
            coverage: vec![CoverageInput {
                ordinal: 0,
                coverage_kind: "inventory".to_owned(),
                coverage_state: "complete".to_owned(),
                detail: document(json!({"subject": null, "detail": null})),
            }],
            errors: Vec::new(),
        }
    }

    fn commit_admitted(
        store: &mut Store,
        instance_id: &str,
        suffix: &str,
        profile_digest: &str,
        canonical_report: CanonicalDocument,
        raw_bytes: Vec<u8>,
    ) -> CollectionReceipt {
        // An admitted report requires a run bound to a recorded admission.
        let admission_id = format!("admission-{suffix}");
        append_fixture_admission(store, profile_digest, instance_id, &admission_id);
        let mut bound_run = run(instance_id, suffix, profile_digest);
        bound_run.admission_id = Some(admission_id);
        let collection = fixture_collection(
            store,
            bound_run,
            Some(SubmissionInput {
                submission_id: format!("submission-{suffix}"),
                raw_bytes,
                received_at: TIME.to_owned(),
                protocol_outcome: "valid_report".to_owned(),
                disposition: SubmissionDisposition::Admitted(report(
                    instance_id,
                    suffix,
                    profile_digest,
                    canonical_report,
                )),
            }),
        );
        commit_admitted_fixture(store, collection).expect("collection commits")
    }

    fn commit_admitted_fixture(
        store: &mut Store,
        collection: CollectionInput,
    ) -> Result<CollectionReceipt, StoreError> {
        let run_id = collection.run.run_id.clone();
        let instance_id = collection.run.instance_id.clone();
        let (report_id, report_status) = match &collection
            .submission
            .as_ref()
            .expect("admitted fixture submission")
            .disposition
        {
            SubmissionDisposition::Admitted(report) => {
                (report.report_id.clone(), report.report_status.clone())
            }
            SubmissionDisposition::Rejected { .. } => panic!("admitted fixture disposition"),
        };
        let (receipt, ()) = committed_parts(store.commit_admitted_collection(
            &collection,
            |_view, receipt| {
                Ok::<_, StoreError>(AdmittedCollectionCompletion {
                    value: (),
                    evaluations: Vec::new(),
                    diagnostic_artifact: None,
                    status: StatusEventInput {
                        status_event_id: format!("status-{run_id}"),
                        component_kind: "instance".to_owned(),
                        component_id: instance_id.clone(),
                        state: "healthy".to_owned(),
                        code: "report_complete".to_owned(),
                        detail: document(json!({
                            "schema": "nq.collection_outcome.v2",
                            "instance_id": instance_id,
                            "run_id": run_id,
                            "result": {
                                "outcome": "admitted",
                                "report_id": report_id,
                                "report_status": report_status,
                                "semantic_digest": receipt.semantic_digest,
                                "evaluations": [],
                            },
                        })),
                        observed_at: TIME.to_owned(),
                    },
                })
            },
        )?);
        Ok(receipt)
    }

    fn commit_diagnostic_artifact_fixture(
        store: &mut Store,
        suffix: &str,
        profile_digest: &str,
        artifact_evaluation_id: &str,
    ) -> (
        String,
        Sha256Digest,
        Result<ProviderIntakeCommit<()>, StoreError>,
    ) {
        let detector_digest = digest(&format!("diagnostic-detector-{suffix}"));
        let evaluator_digest = typed_digest(&format!("diagnostic-evaluator-{suffix}"));
        let mut identity = fixture_identity();
        identity.detector_identity_digest =
            detector_suite_identity_digest([detector_digest.as_str()])
                .expect("diagnostic detector suite");
        identity.evaluator_artifact_digest = evaluator_digest.clone();
        let admission_id = format!("admission-diagnostic-{suffix}");
        append_fixture_admission_with_identity(
            store,
            profile_digest,
            "fixture-a",
            &admission_id,
            identity,
        );
        let mut bound_run = run("fixture-a", suffix, profile_digest);
        bound_run.admission_id = Some(admission_id);
        let run_id = bound_run.run_id.clone();
        let evaluation_id = format!("evaluation-{suffix}");
        let report_id = format!("report-{suffix}");
        let collection = fixture_collection(
            store,
            bound_run,
            Some(SubmissionInput {
                submission_id: format!("submission-{suffix}"),
                raw_bytes: format!("diagnostic {suffix}").into_bytes(),
                received_at: TIME.to_owned(),
                protocol_outcome: "valid_report".to_owned(),
                disposition: SubmissionDisposition::Admitted(report(
                    "fixture-a",
                    suffix,
                    profile_digest,
                    document(json!({"diagnostic": suffix})),
                )),
            }),
        );
        let artifact_id = typed_digest(&format!("diagnostic-artifact-{suffix}"));
        let artifact_document = document(json!({
            "schema": "nq.diagnostic_execution.v1",
            "artifact_id": artifact_id.as_str(),
            "run_id": run_id,
            "request_id": collection.run.request_id,
            "profile": {
                "id": collection.run.profile_id,
                "version": collection.run.profile_version,
                "digest": collection.run.profile_digest,
            },
            "completed_at": TIME,
            "fixture": suffix,
        }));
        let result = store.commit_admitted_collection(&collection, |_view, receipt| {
            let report_sequence = receipt.report_sequence.expect("pending report sequence");
            Ok::<_, StoreError>(AdmittedCollectionCompletion {
                value: (),
                evaluations: vec![EvaluationCommitInput {
                    evaluation: EvaluationInput {
                        evaluation_id: evaluation_id.clone(),
                        trigger_run_id: Some(run_id.clone()),
                        detector_id: "fixture.detector".to_owned(),
                        detector_version: "1".to_owned(),
                        detector_digest: detector_digest.clone(),
                        evaluator_artifact_digest: evaluator_digest.as_str().to_owned(),
                        started_at: TIME.to_owned(),
                        evaluated_at: TIME.to_owned(),
                        outcome: "condition_explicitly_absent".to_owned(),
                        detail: document(json!({"result": "absent"})),
                        profile: evaluation_profile(profile_digest),
                        watermarks: vec![EvaluationWatermark {
                            instance_id: "fixture-a".to_owned(),
                            max_report_sequence: report_sequence,
                            watermark_received_at: Some(TIME.to_owned()),
                        }],
                        refusal: None,
                    },
                    finding: None,
                }],
                diagnostic_artifact: Some(DiagnosticArtifactCommitInput {
                    artifact_id: artifact_id.clone(),
                    contract_schema: "nq.diagnostic_execution.v1".to_owned(),
                    canonical_bytes: artifact_document.clone(),
                    local_origin: DiagnosticArtifactLocalOriginInput {
                        run_id: run_id.clone(),
                        evaluation_id: Some(artifact_evaluation_id.to_owned()),
                        completed_at: TIME.to_owned(),
                    },
                }),
                status: StatusEventInput {
                    status_event_id: format!("status-{suffix}"),
                    component_kind: "instance".to_owned(),
                    component_id: "fixture-a".to_owned(),
                    state: "healthy".to_owned(),
                    code: "report_complete".to_owned(),
                    detail: document(json!({
                        "schema": "nq.collection_outcome.v2",
                        "instance_id": "fixture-a",
                        "run_id": run_id,
                        "result": {
                            "outcome": "admitted",
                            "report_id": report_id,
                            "report_status": "complete",
                            "semantic_digest": receipt.semantic_digest,
                            "evaluations": [{"result": "absent"}],
                        },
                    })),
                    observed_at: TIME.to_owned(),
                },
            })
        });
        (run_id, artifact_id, result)
    }

    fn commit_rejected(
        store: &mut Store,
        suffix: &str,
        profile_digest: &str,
        refusal_id: &str,
        code: &str,
        detail: CanonicalDocument,
    ) -> CollectionReceipt {
        let admission_id = format!("admission-{suffix}");
        append_fixture_admission(store, profile_digest, "fixture-a", &admission_id);
        let mut bound_run = run("fixture-a", suffix, profile_digest);
        bound_run.admission_id = Some(admission_id);
        let collection = fixture_collection(
            store,
            bound_run,
            Some(SubmissionInput {
                submission_id: format!("submission-{suffix}"),
                raw_bytes: format!("raw-{suffix}\n").into_bytes(),
                received_at: TIME.to_owned(),
                protocol_outcome: "rejected".to_owned(),
                disposition: SubmissionDisposition::Rejected {
                    refusal: RefusalInput {
                        refusal_id: refusal_id.to_owned(),
                        source_kind: "protocol".to_owned(),
                        responsible_instance_id: "fixture-a".to_owned(),
                        boundary: "collection".to_owned(),
                        code: code.to_owned(),
                        profile_semantic_id: None,
                        detail,
                        created_at: TIME.to_owned(),
                    },
                },
            }),
        );
        let result = non_success_status(&collection.run.run_id, "fixture-a", suffix);
        committed_parts(
            store
                .commit_non_success_collection(&collection, &result)
                .expect("rejected collection commits"),
        )
        .0
    }

    #[derive(Clone, Copy)]
    enum HistoricalRefusalDefect {
        WrongRun,
        WrongInstance,
        WrongProfileId,
        WrongProfileVersion,
        WrongProfileDigest,
        WrongCode,
        NonCanonicalDetail,
    }

    /// Model rows written outside the typed Store API. The physical schema can
    /// represent them, but semantic reopening must refuse any association that
    /// cannot prove its exact typed refusal linkage.
    fn historical_rejection_with(defect: HistoricalRefusalDefect) -> Store {
        let (mut store, profile_digest) = configured_store();
        let suffix = "historical";
        append_historical_run_with_result(&mut store, &run("fixture-a", suffix, &profile_digest));
        if matches!(defect, HistoricalRefusalDefect::WrongRun) {
            append_historical_run_with_result(
                &mut store,
                &run("fixture-b", "other", &profile_digest),
            );
        }

        let raw = b"historical rejected bytes\n";
        store
            .connection
            .execute(
                "INSERT INTO raw_submissions (
                    submission_id, run_id, raw_bytes, raw_sha256, received_at,
                    protocol_outcome, admission_outcome, rejection_code
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'rejected', ?7)",
                params![
                    "submission-historical",
                    "run-historical",
                    raw,
                    sha256_digest(raw),
                    TIME,
                    "valid_refusal",
                    "collection_failed",
                ],
            )
            .expect("historical custody appends");

        let refusal_run = if matches!(defect, HistoricalRefusalDefect::WrongRun) {
            "run-other"
        } else {
            "run-historical"
        };
        let responsible = if matches!(defect, HistoricalRefusalDefect::WrongInstance) {
            "fixture-b"
        } else {
            "fixture-a"
        };
        let profile_id = if matches!(defect, HistoricalRefusalDefect::WrongProfileId) {
            "other.profile"
        } else {
            "fixture.health"
        };
        let profile_version = if matches!(defect, HistoricalRefusalDefect::WrongProfileVersion) {
            "2"
        } else {
            "1"
        };
        let refusal_profile_digest =
            if matches!(defect, HistoricalRefusalDefect::WrongProfileDigest) {
                digest("other-profile")
            } else {
                profile_digest
            };
        let refusal_code = if matches!(defect, HistoricalRefusalDefect::WrongCode) {
            "other_code"
        } else {
            "collection_failed"
        };
        let detail: &[u8] = if matches!(defect, HistoricalRefusalDefect::NonCanonicalDetail) {
            br#"{ "retriable": true, "details": {"attempt": 1} }"#
        } else {
            br#"{"details":{"attempt":1},"retriable":true}"#
        };
        store
            .connection
            .execute(
                "INSERT INTO refusals (
                    refusal_id, source_kind, responsible_instance_id, boundary,
                    code, run_id, submission_id, evaluation_id, profile_id,
                    profile_version, profile_digest, detail_json, created_at
                 ) VALUES (?1, 'protocol', ?2, 'collection', ?3, ?4, ?5,
                           NULL, ?6, ?7, ?8, ?9, ?10)",
                params![
                    "refusal-historical",
                    responsible,
                    refusal_code,
                    refusal_run,
                    "submission-historical",
                    profile_id,
                    profile_version,
                    refusal_profile_digest,
                    detail,
                    TIME,
                ],
            )
            .expect("historical refusal appends");
        store
    }

    #[test]
    fn initialization_is_explicit_and_version_gated() {
        let directory = tempdir().expect("temp dir");
        let missing = directory.path().join("missing.db");
        assert!(matches!(
            Store::open(&missing),
            Err(StoreError::NotInitialized(_))
        ));

        let path = directory.path().join("nq.db");
        let store = Store::initialize(&path).expect("explicit init works");
        assert!(matches!(
            Store::initialize(&path),
            Err(StoreError::AlreadyInitialized { .. })
        ));
        store
            .connection
            .pragma_update(None, "user_version", 2)
            .expect("mark fixture as an incompatible v2 store");
        drop(store);
        let v2_bytes = std::fs::read(&path).expect("read v2 sentinel");
        let v2_digest = nq_protocol::sha256_bytes(&v2_bytes);
        assert!(matches!(
            Store::open(&path),
            Err(StoreError::SchemaVersionMismatch {
                found: 2,
                supported: SCHEMA_VERSION
            })
        ));
        let after_open = std::fs::read(&path).expect("reread refused v2 sentinel");
        assert_eq!(
            after_open, v2_bytes,
            "failed open must not rewrite v2 bytes"
        );
        assert_eq!(
            nq_protocol::sha256_bytes(&after_open),
            v2_digest,
            "failed open must preserve the exact v2 file identity"
        );

        let empty_path = directory.path().join("empty.db");
        std::fs::File::create(&empty_path).expect("empty file");
        Store::initialize(&empty_path).expect("zero-byte placeholder can be initialized");
    }

    #[test]
    fn immutable_open_preserves_prepared_archive_bytes_and_file_inventory() {
        let directory = tempdir().expect("temp dir");
        let path = directory.path().join("sealed.db");
        let store = Store::initialize(&path).expect("initialize sealed store");
        store
            .prepare_archive_copy()
            .expect("checkpoint and freeze archive copy");
        drop(store);
        let inventory = || {
            let mut names = std::fs::read_dir(directory.path())
                .expect("read inventory")
                .map(|entry| {
                    entry
                        .expect("inventory entry")
                        .file_name()
                        .to_string_lossy()
                        .into_owned()
                })
                .collect::<Vec<_>>();
            names.sort();
            names
        };
        let before_inventory = inventory();
        let before = std::fs::read(&path).expect("read sealed database");
        let before_digest = nq_protocol::sha256_bytes(&before);

        for _ in 0..2 {
            let store = Store::open_immutable(&path).expect("immutable reopen");
            store.validate().expect("immutable validation");
            drop(store);
        }

        let after = std::fs::read(&path).expect("reread sealed database");
        assert_eq!(
            after, before,
            "read-only verification changed database bytes"
        );
        assert_eq!(nq_protocol::sha256_bytes(&after), before_digest);
        assert_eq!(
            inventory(),
            before_inventory,
            "read-only verification created or removed a SQLite sidecar"
        );
    }

    #[test]
    fn raw_submission_is_byte_exact_and_rejected_evidence_is_isolated() {
        let (mut store, profile_digest) = configured_store();
        let raw = vec![0, 0xff, b'\n', b'{', b'}', 0];
        let bound_run = bound_fixture_run(&mut store, "fixture-a", "rejected", &profile_digest);
        let collection = fixture_collection(
            &mut store,
            bound_run,
            Some(SubmissionInput {
                submission_id: "submission-rejected".to_owned(),
                raw_bytes: raw.clone(),
                received_at: TIME.to_owned(),
                protocol_outcome: "rejected".to_owned(),
                disposition: SubmissionDisposition::Rejected {
                    refusal: RefusalInput {
                        refusal_id: "refusal-rejected".to_owned(),
                        source_kind: "protocol".to_owned(),
                        responsible_instance_id: "fixture-a".to_owned(),
                        boundary: "response_frame".to_owned(),
                        code: "malformed_json".to_owned(),
                        profile_semantic_id: None,
                        detail: document(json!({"offset": 1})),
                        created_at: TIME.to_owned(),
                    },
                },
            }),
        );
        let result = non_success_status(&collection.run.run_id, "fixture-a", "rejected");
        let (receipt, ()) = committed_parts(
            store
                .commit_non_success_collection(&collection, &result)
                .expect("rejected custody commits"),
        );
        assert_eq!(
            receipt.raw_sha256,
            Some(nq_protocol::sha256_bytes(&raw).into_string())
        );
        assert_eq!(
            store
                .raw_submission_bytes("submission-rejected")
                .expect("raw query"),
            Some(raw)
        );
        assert_eq!(
            store
                .report_id_for_submission("submission-rejected")
                .expect("report query"),
            None
        );

        let malicious_insert = store.connection.execute(
            "INSERT INTO admitted_reports (
                report_id, submission_id, instance_id, profile_id, profile_version,
                profile_digest, observed_at, received_at, report_status, canonical_json,
                semantic_digest, admitted_at
             ) VALUES ('bad-report', 'submission-rejected', 'fixture-a',
                'fixture.health', '1', ?1, ?2, ?2, 'failed', '{}', ?3, ?2)",
            params![profile_digest, TIME, digest("bad-report")],
        );
        assert!(malicious_insert.is_err());
    }

    #[test]
    fn non_success_commit_is_atomic_and_ordinary_path_fails_closed() {
        let (mut store, profile_digest) = configured_store();
        let incomplete_run = bound_fixture_run(
            &mut store,
            "fixture-a",
            "incomplete-response",
            &profile_digest,
        );
        let incomplete = fixture_collection(&mut store, incomplete_run, None);
        assert!(matches!(
            store.commit_collection(&incomplete),
            Err(StoreError::Invariant(message))
                if message.contains("completed response requires an exact pre-admission interpretation")
        ));

        let ordinary =
            rejected_fixture_collection(&mut store, "fixture-a", "ordinary", &profile_digest);
        assert!(matches!(
            store.commit_collection(&ordinary),
            Err(StoreError::Invariant(message))
                if message.contains("commit_non_success_collection")
        ));

        store
            .record_status(&StatusEventInput {
                status_event_id: "status-duplicate".to_owned(),
                component_kind: "database".to_owned(),
                component_id: "primary".to_owned(),
                state: "healthy".to_owned(),
                code: "ok".to_owned(),
                detail: document(json!({})),
                observed_at: TIME.to_owned(),
            })
            .expect("seed duplicate status identity");
        let atomic =
            rejected_fixture_collection(&mut store, "fixture-a", "rollback", &profile_digest);
        let mut result = non_success_status(&atomic.run.run_id, "fixture-a", "rollback");
        result.status.status_event_id = "status-duplicate".to_owned();
        assert!(
            store
                .commit_non_success_collection(&atomic, &result)
                .is_err()
        );

        for (table, column, identity) in [
            ("watcher_runs", "run_id", "run-rollback"),
            (
                "provider_intake_attempts",
                "intake_id",
                "intake-run-rollback",
            ),
            ("provider_intake_acknowledgments", "run_id", "run-rollback"),
            ("raw_submissions", "submission_id", "submission-rollback"),
            ("refusals", "refusal_id", "refusal-rollback"),
        ] {
            let count: i64 = store
                .connection
                .query_row(
                    &format!("SELECT COUNT(*) FROM {table} WHERE {column} = ?1"),
                    [identity],
                    |row| row.get(0),
                )
                .expect("count rolled-back row");
            assert_eq!(count, 0, "{table} survived failed atomic commit");
        }
        assert_eq!(
            store
                .connection
                .query_row("SELECT COUNT(*) FROM watcher_runs", [], |row| {
                    row.get::<_, i64>(0)
                })
                .expect("count all runs"),
            0,
            "ordinary and failed atomic paths must leave no watcher run"
        );
    }

    #[test]
    fn historical_response_run_without_result_fails_closed() {
        let (mut store, profile_digest) = configured_store();
        let historical = run("fixture-a", "historical-resultless", &profile_digest);
        let transaction = store.immediate_transaction().expect("historical writer");
        insert_run(&transaction, &historical).expect("insert resultless historical run");
        insert_fixture_legacy_intake_gap(&transaction, &historical.run_id);
        transaction
            .commit()
            .expect("commit resultless historical run");

        assert!(matches!(
            store.validate(),
            Err(StoreError::Integrity(message))
                if message.contains("exactly one canonical run-linked result")
        ));
    }

    #[test]
    fn admitted_detector_suite_and_evaluator_binding_fail_atomically() {
        let required_detector = digest("suite-required-detector");
        let extra_detector = digest("suite-extra-detector");
        let expected_evaluator = typed_digest("suite-evaluator");
        let cases = [
            (
                "omitted",
                Vec::<String>::new(),
                expected_evaluator.as_str().to_owned(),
                "detector suite identity",
            ),
            (
                "duplicate",
                vec![required_detector.clone(), required_detector.clone()],
                expected_evaluator.as_str().to_owned(),
                "evaluates a detector more than once",
            ),
            (
                "extra",
                vec![required_detector.clone(), extra_detector],
                expected_evaluator.as_str().to_owned(),
                "detector suite identity",
            ),
            (
                "wrong-evaluator",
                vec![required_detector.clone()],
                digest("suite-substituted-evaluator"),
                "uses evaluator artifact",
            ),
        ];

        for (suffix, actual_detectors, actual_evaluator, expected_error) in cases {
            let (mut store, profile_digest) = configured_store();
            let admission_id = format!("admission-suite-{suffix}");
            let mut identity = fixture_identity();
            identity.detector_identity_digest =
                detector_suite_identity_digest([required_detector.as_str()])
                    .expect("required detector suite identity");
            identity.evaluator_artifact_digest = expected_evaluator.clone();
            append_fixture_admission_with_identity(
                &mut store,
                &profile_digest,
                "fixture-a",
                &admission_id,
                identity,
            );
            let mut admitted_run = run("fixture-a", suffix, &profile_digest);
            admitted_run.admission_id = Some(admission_id);
            let run_id = admitted_run.run_id.clone();
            let report_id = format!("report-{suffix}");
            let collection = fixture_collection(
                &mut store,
                admitted_run,
                Some(SubmissionInput {
                    submission_id: format!("submission-{suffix}"),
                    raw_bytes: format!("suite {suffix}").into_bytes(),
                    received_at: TIME.to_owned(),
                    protocol_outcome: "valid_report".to_owned(),
                    disposition: SubmissionDisposition::Admitted(report(
                        "fixture-a",
                        suffix,
                        &profile_digest,
                        document(json!({"suite": suffix})),
                    )),
                }),
            );
            let error = store
                .commit_admitted_collection(&collection, |_view, receipt| {
                    let report_sequence = receipt.report_sequence.expect("pending report");
                    let mut evaluation_documents = Vec::new();
                    let evaluations = actual_detectors
                        .iter()
                        .enumerate()
                        .map(|(ordinal, detector_digest)| {
                            let detail = json!({"case": suffix, "ordinal": ordinal});
                            evaluation_documents.push(detail.clone());
                            EvaluationCommitInput {
                                evaluation: EvaluationInput {
                                    evaluation_id: format!("evaluation-{suffix}-{ordinal}"),
                                    trigger_run_id: Some(run_id.clone()),
                                    detector_id: format!("fixture.detector.{ordinal}"),
                                    detector_version: "1".to_owned(),
                                    detector_digest: detector_digest.clone(),
                                    evaluator_artifact_digest: actual_evaluator.clone(),
                                    started_at: TIME.to_owned(),
                                    evaluated_at: TIME.to_owned(),
                                    outcome: "condition_explicitly_absent".to_owned(),
                                    detail: document(detail),
                                    profile: evaluation_profile(&profile_digest),
                                    watermarks: vec![EvaluationWatermark {
                                        instance_id: "fixture-a".to_owned(),
                                        max_report_sequence: report_sequence,
                                        watermark_received_at: Some(TIME.to_owned()),
                                    }],
                                    refusal: None,
                                },
                                finding: None,
                            }
                        })
                        .collect();
                    Ok::<_, StoreError>(AdmittedCollectionCompletion {
                        value: (),
                        evaluations,
                        diagnostic_artifact: None,
                        status: StatusEventInput {
                            status_event_id: format!("status-suite-{suffix}"),
                            component_kind: "instance".to_owned(),
                            component_id: "fixture-a".to_owned(),
                            state: "healthy".to_owned(),
                            code: "report_complete".to_owned(),
                            detail: document(json!({
                                "schema": "nq.collection_outcome.v2",
                                "instance_id": "fixture-a",
                                "run_id": run_id,
                                "result": {
                                    "outcome": "admitted",
                                    "report_id": report_id,
                                    "report_status": "complete",
                                    "semantic_digest": receipt.semantic_digest,
                                    "evaluations": evaluation_documents,
                                },
                            })),
                            observed_at: TIME.to_owned(),
                        },
                    })
                })
                .expect_err("inexact admitted judging mechanism must roll back");
            assert!(
                error.to_string().contains(expected_error),
                "unexpected {suffix} error: {error}"
            );
            for (table, predicate, identity) in [
                ("watcher_runs", "run_id", run_id.as_str()),
                ("raw_submissions", "run_id", run_id.as_str()),
                ("admitted_reports", "report_id", report_id.as_str()),
                ("evaluation_runs", "trigger_run_id", run_id.as_str()),
                ("status_events", "run_id", run_id.as_str()),
            ] {
                let count: i64 = store
                    .connection
                    .query_row(
                        &format!("SELECT COUNT(*) FROM {table} WHERE {predicate} = ?1"),
                        [identity],
                        |row| row.get(0),
                    )
                    .expect("count rolled-back suite row");
                assert_eq!(count, 0, "{table} survived {suffix} suite rollback");
            }
            store
                .validate()
                .expect("failed atomic suite leaves valid store");
        }
    }

    #[test]
    fn admitted_report_evaluations_and_result_rollback_as_one_unit() {
        let (mut store, profile_digest) = configured_store();
        let atomic_detector = digest("atomic-detector");
        let atomic_evaluator = typed_digest("atomic-evaluator");
        let mut identity = fixture_identity();
        identity.detector_identity_digest =
            detector_suite_identity_digest([atomic_detector.as_str()])
                .expect("atomic detector suite identity");
        identity.evaluator_artifact_digest = atomic_evaluator.clone();
        append_fixture_admission_with_identity(
            &mut store,
            &profile_digest,
            "fixture-a",
            "admission-atomic-admitted",
            identity,
        );
        store
            .record_status(&StatusEventInput {
                status_event_id: "status-collision".to_owned(),
                component_kind: "database".to_owned(),
                component_id: "primary".to_owned(),
                state: "healthy".to_owned(),
                code: "ok".to_owned(),
                detail: document(json!({})),
                observed_at: TIME.to_owned(),
            })
            .expect("seed status identity collision");
        let mut admitted_run = run("fixture-a", "atomic-admitted", &profile_digest);
        admitted_run.admission_id = Some("admission-atomic-admitted".to_owned());
        let run_id = admitted_run.run_id.clone();
        let collection = fixture_collection(
            &mut store,
            admitted_run,
            Some(SubmissionInput {
                submission_id: "submission-atomic-admitted".to_owned(),
                raw_bytes: b"atomic admitted".to_vec(),
                received_at: TIME.to_owned(),
                protocol_outcome: "valid_report".to_owned(),
                disposition: SubmissionDisposition::Admitted(report(
                    "fixture-a",
                    "atomic-admitted",
                    &profile_digest,
                    document(json!({"fixture": "atomic-admitted"})),
                )),
            }),
        );
        let error = store
            .commit_admitted_collection(&collection, |_view, receipt| {
                let report_sequence = receipt.report_sequence.expect("pending report sequence");
                let evaluation_detail = document(json!({"result": "absent"}));
                Ok::<_, StoreError>(AdmittedCollectionCompletion {
                    value: (),
                    evaluations: vec![EvaluationCommitInput {
                        evaluation: EvaluationInput {
                            evaluation_id: "evaluation-atomic-admitted".to_owned(),
                            trigger_run_id: Some(run_id.clone()),
                            detector_id: "fixture.detector".to_owned(),
                            detector_version: "1".to_owned(),
                            detector_digest: atomic_detector.clone(),
                            evaluator_artifact_digest: atomic_evaluator.as_str().to_owned(),
                            started_at: TIME.to_owned(),
                            evaluated_at: TIME.to_owned(),
                            outcome: "condition_explicitly_absent".to_owned(),
                            detail: evaluation_detail,
                            profile: evaluation_profile(&profile_digest),
                            watermarks: vec![EvaluationWatermark {
                                instance_id: "fixture-a".to_owned(),
                                max_report_sequence: report_sequence,
                                watermark_received_at: Some(TIME.to_owned()),
                            }],
                            refusal: None,
                        },
                        finding: None,
                    }],
                    diagnostic_artifact: None,
                    status: StatusEventInput {
                        status_event_id: "status-collision".to_owned(),
                        component_kind: "instance".to_owned(),
                        component_id: "fixture-a".to_owned(),
                        state: "healthy".to_owned(),
                        code: "report_complete".to_owned(),
                        detail: document(json!({
                            "schema": "nq.collection_outcome.v2",
                            "instance_id": "fixture-a",
                            "run_id": run_id,
                            "result": {
                                "outcome": "admitted",
                                "report_id": "report-atomic-admitted",
                                "report_status": "complete",
                                "semantic_digest": receipt.semantic_digest,
                                "evaluations": [{"result": "absent"}],
                            },
                        })),
                        observed_at: TIME.to_owned(),
                    },
                })
            })
            .expect_err("late status failure rolls the admitted transaction back");
        assert!(matches!(error, StoreError::Sqlite(_)));
        for (table, column, identity) in [
            ("watcher_runs", "run_id", "run-atomic-admitted"),
            (
                "provider_intake_attempts",
                "intake_id",
                "intake-run-atomic-admitted",
            ),
            (
                "provider_intake_acknowledgments",
                "run_id",
                "run-atomic-admitted",
            ),
            (
                "raw_submissions",
                "submission_id",
                "submission-atomic-admitted",
            ),
            ("admitted_reports", "report_id", "report-atomic-admitted"),
            (
                "evaluation_runs",
                "evaluation_id",
                "evaluation-atomic-admitted",
            ),
        ] {
            let count: i64 = store
                .connection
                .query_row(
                    &format!("SELECT COUNT(*) FROM {table} WHERE {column} = ?1"),
                    [identity],
                    |row| row.get(0),
                )
                .expect("count rolled-back admitted row");
            assert_eq!(count, 0, "{table} survived failed admitted completion");
        }
        store.validate().expect("preexisting store remains valid");
    }

    #[test]
    fn historical_reopen_rejects_reordered_admitted_evaluation_sequence() {
        let directory = tempdir().expect("temporary directory");
        let live = directory.path().join("ordered-evaluations.db");
        let backup = directory.path().join("ordered-evaluations-backup.db");
        let mut store = Store::initialize(&live).expect("ordered store initializes");
        let profile_digest = append_fixture_descriptor(&mut store);
        let first_detector = digest("ordered-detector-a");
        let second_detector = digest("ordered-detector-b");
        let evaluator = typed_digest("ordered-evaluator");
        let mut identity = fixture_identity();
        identity.detector_identity_digest =
            detector_suite_identity_digest([first_detector.as_str(), second_detector.as_str()])
                .expect("ordered detector suite identity");
        identity.evaluator_artifact_digest = evaluator.clone();
        append_fixture_admission_with_identity(
            &mut store,
            &profile_digest,
            "fixture-a",
            "admission-ordered-evaluations",
            identity,
        );

        let mut admitted_run = run("fixture-a", "ordered-evaluations", &profile_digest);
        admitted_run.admission_id = Some("admission-ordered-evaluations".to_owned());
        let run_id = admitted_run.run_id.clone();
        let collection = fixture_collection(
            &mut store,
            admitted_run,
            Some(SubmissionInput {
                submission_id: "submission-ordered-evaluations".to_owned(),
                raw_bytes: b"ordered evaluations".to_vec(),
                received_at: TIME.to_owned(),
                protocol_outcome: "valid_report".to_owned(),
                disposition: SubmissionDisposition::Admitted(report(
                    "fixture-a",
                    "ordered-evaluations",
                    &profile_digest,
                    document(json!({"fixture": "ordered-evaluations"})),
                )),
            }),
        );
        let first_detail = json!({
            "code": "cannot_evaluate",
            "order": "first",
            "payload": {"phase": "exchange-timeout"},
        });
        let second_detail = json!({
            "code": "cannot_evaluate",
            "order": "second",
            "payload": {"phase": "helper-collection"},
        });
        let expected_sequence = vec![first_detail.clone(), second_detail.clone()];
        store
            .commit_admitted_collection(&collection, |_view, receipt| {
                let report_sequence = receipt.report_sequence.expect("pending report sequence");
                let evaluations = [
                    ("a", first_detector.clone(), first_detail.clone()),
                    ("b", second_detector.clone(), second_detail.clone()),
                ]
                .into_iter()
                .map(|(ordinal, detector_digest, detail)| EvaluationCommitInput {
                    evaluation: EvaluationInput {
                        evaluation_id: format!("evaluation-ordered-{ordinal}"),
                        trigger_run_id: Some(run_id.clone()),
                        detector_id: format!("fixture.detector.{ordinal}"),
                        detector_version: "1".to_owned(),
                        detector_digest,
                        evaluator_artifact_digest: evaluator.as_str().to_owned(),
                        started_at: TIME.to_owned(),
                        evaluated_at: TIME.to_owned(),
                        outcome: "condition_explicitly_absent".to_owned(),
                        detail: document(detail),
                        profile: evaluation_profile(&profile_digest),
                        watermarks: vec![EvaluationWatermark {
                            instance_id: "fixture-a".to_owned(),
                            max_report_sequence: report_sequence,
                            watermark_received_at: Some(TIME.to_owned()),
                        }],
                        refusal: None,
                    },
                    finding: None,
                })
                .collect();
                Ok::<_, StoreError>(AdmittedCollectionCompletion {
                    value: (),
                    evaluations,
                    diagnostic_artifact: None,
                    status: StatusEventInput {
                        status_event_id: "status-ordered-evaluations".to_owned(),
                        component_kind: "instance".to_owned(),
                        component_id: "fixture-a".to_owned(),
                        state: "healthy".to_owned(),
                        code: "report_complete".to_owned(),
                        detail: document(json!({
                            "schema": "nq.collection_outcome.v2",
                            "instance_id": "fixture-a",
                            "run_id": run_id,
                            "result": {
                                "outcome": "admitted",
                                "report_id": "report-ordered-evaluations",
                                "report_status": "complete",
                                "semantic_digest": receipt.semantic_digest,
                                "evaluations": expected_sequence,
                            },
                        })),
                        observed_at: TIME.to_owned(),
                    },
                })
            })
            .expect("ordered admitted evaluation sequence commits");
        store.validate().expect("original sequence validates");
        store
            .backup_verified(&backup)
            .expect("ordered sequence creates a verified backup");

        let reorder = |connection: &Connection| {
            let immutable_trigger: String = connection
                .query_row(
                    "SELECT sql FROM sqlite_schema
                     WHERE type = 'trigger'
                       AND name = 'immutable_evaluation_runs_update'",
                    [],
                    |row| row.get(0),
                )
                .expect("read exact immutable trigger definition");
            connection
                .execute_batch(
                    "DROP TRIGGER immutable_evaluation_runs_update;
                     UPDATE evaluation_runs
                     SET evaluation_sequence = evaluation_sequence + 100
                     WHERE trigger_run_id = 'run-ordered-evaluations';
                     UPDATE evaluation_runs
                     SET evaluation_sequence = CASE evaluation_id
                         WHEN 'evaluation-ordered-a' THEN 2
                         WHEN 'evaluation-ordered-b' THEN 1
                         ELSE evaluation_sequence
                     END
                     WHERE trigger_run_id = 'run-ordered-evaluations';",
                )
                .expect("hostile writer reverses persisted sequence");
            connection
                .execute_batch(&immutable_trigger)
                .expect("restore the byte-exact immutable trigger definition");
        };

        reorder(&store.connection);
        let live_validation = store.validate();
        assert!(
            matches!(
                live_validation,
                Err(StoreError::Integrity(ref message))
                    if message.contains("exact persisted trigger sequence")
            ),
            "reordered live sequence reopened: {live_validation:?}"
        );
        drop(store);
        let live_reopen = Store::open(&live).err();
        assert!(
            matches!(
                live_reopen,
                Some(StoreError::Integrity(ref message))
                    if message.contains("exact persisted trigger sequence")
            ),
            "unexpected reordered live reopen result: {live_reopen:?}"
        );

        let hostile_backup = Connection::open(&backup).expect("open backup for hostile reorder");
        reorder(&hostile_backup);
        drop(hostile_backup);
        let backup_reopen = Store::open_immutable(&backup).err();
        assert!(
            matches!(
                backup_reopen,
                Some(StoreError::Integrity(ref message))
                    if message.contains("exact persisted trigger sequence")
            ),
            "unexpected reordered immutable backup reopen result: {backup_reopen:?}"
        );
    }

    #[test]
    fn historical_admitted_report_without_run_result_fails_closed() {
        let (mut store, profile_digest) = configured_store();
        append_fixture_admission(
            &mut store,
            &profile_digest,
            "fixture-a",
            "admission-historical-admitted",
        );
        let mut admitted_run = run("fixture-a", "historical-admitted", &profile_digest);
        admitted_run.admission_id = Some("admission-historical-admitted".to_owned());
        let collection = fixture_collection(
            &mut store,
            admitted_run,
            Some(SubmissionInput {
                submission_id: "submission-historical-admitted".to_owned(),
                raw_bytes: b"historical admitted".to_vec(),
                received_at: TIME.to_owned(),
                protocol_outcome: "valid_report".to_owned(),
                disposition: SubmissionDisposition::Admitted(report(
                    "fixture-a",
                    "historical-admitted",
                    &profile_digest,
                    document(json!({"fixture": "historical-admitted"})),
                )),
            }),
        );
        let transaction = store.immediate_transaction().expect("historical writer");
        insert_collection(&transaction, &collection).expect("insert historical partial chain");
        transaction
            .commit()
            .expect("commit historical partial chain");
        assert!(matches!(
            store.validate(),
            Err(StoreError::Integrity(message))
                if message.contains("durable acknowledgment")
                    || message.contains("exactly one canonical run-linked result")
        ));
    }

    #[test]
    fn historical_reopen_rejects_omitted_admission_detector_suite() {
        let directory = tempdir().expect("temporary directory");
        let path = directory.path().join("omitted-suite.db");
        let mut store = Store::initialize(&path).expect("historical store");
        let profile_digest = append_fixture_descriptor(&mut store);
        let required_detector = digest("historical-required-detector");
        let mut identity = fixture_identity();
        identity.detector_identity_digest =
            detector_suite_identity_digest([required_detector.as_str()])
                .expect("required detector suite identity");
        append_fixture_admission_with_identity(
            &mut store,
            &profile_digest,
            "fixture-a",
            "admission-historical-omitted-suite",
            identity,
        );
        let mut admitted_run = run("fixture-a", "historical-omitted-suite", &profile_digest);
        admitted_run.admission_id = Some("admission-historical-omitted-suite".to_owned());
        let run_id = admitted_run.run_id.clone();
        let collection = fixture_collection(
            &mut store,
            admitted_run,
            Some(SubmissionInput {
                submission_id: "submission-historical-omitted-suite".to_owned(),
                raw_bytes: b"historical omitted suite".to_vec(),
                received_at: TIME.to_owned(),
                protocol_outcome: "valid_report".to_owned(),
                disposition: SubmissionDisposition::Admitted(report(
                    "fixture-a",
                    "historical-omitted-suite",
                    &profile_digest,
                    document(json!({"historical": "omitted-suite"})),
                )),
            }),
        );
        let transaction = store.immediate_transaction().expect("historical writer");
        let receipt = insert_collection(&transaction, &collection).expect("historical collection");
        let status = StatusEventInput {
            status_event_id: "status-historical-omitted-suite".to_owned(),
            component_kind: "instance".to_owned(),
            component_id: "fixture-a".to_owned(),
            state: "healthy".to_owned(),
            code: "report_complete".to_owned(),
            detail: document(json!({
                "schema": "nq.collection_outcome.v2",
                "instance_id": "fixture-a",
                "run_id": run_id,
                "result": {
                    "outcome": "admitted",
                    "report_id": "report-historical-omitted-suite",
                    "report_status": "complete",
                    "semantic_digest": receipt.semantic_digest,
                    "evaluations": [],
                },
            })),
            observed_at: TIME.to_owned(),
        };
        insert_status_event(&transaction, &status, Some(&run_id))
            .expect("historical canonical result");
        insert_provider_acknowledgment(&transaction, &collection.intake, &run_id, &status)
            .expect("historical provider acknowledgment");
        transaction.commit().expect("historical partial commit");
        drop(store);

        assert!(matches!(
            Store::open(&path),
            Err(StoreError::Integrity(message))
                if message.contains("detector suite identity")
        ));
    }

    #[test]
    fn historical_reopen_rejects_substituted_admission_evaluator_artifact() {
        let directory = tempdir().expect("temporary directory");
        let path = directory.path().join("substituted-evaluator.db");
        let mut store = Store::initialize(&path).expect("historical store");
        let profile_digest = append_fixture_descriptor(&mut store);
        let required_detector = digest("historical-evaluator-detector");
        let expected_evaluator = typed_digest("historical-expected-evaluator");
        let mut identity = fixture_identity();
        identity.detector_identity_digest =
            detector_suite_identity_digest([required_detector.as_str()])
                .expect("required detector suite identity");
        identity.evaluator_artifact_digest = expected_evaluator;
        append_fixture_admission_with_identity(
            &mut store,
            &profile_digest,
            "fixture-a",
            "admission-historical-substituted-evaluator",
            identity,
        );
        let mut admitted_run = run(
            "fixture-a",
            "historical-substituted-evaluator",
            &profile_digest,
        );
        admitted_run.admission_id = Some("admission-historical-substituted-evaluator".to_owned());
        let run_id = admitted_run.run_id.clone();
        let collection = fixture_collection(
            &mut store,
            admitted_run,
            Some(SubmissionInput {
                submission_id: "submission-historical-substituted-evaluator".to_owned(),
                raw_bytes: b"historical substituted evaluator".to_vec(),
                received_at: TIME.to_owned(),
                protocol_outcome: "valid_report".to_owned(),
                disposition: SubmissionDisposition::Admitted(report(
                    "fixture-a",
                    "historical-substituted-evaluator",
                    &profile_digest,
                    document(json!({"historical": "substituted-evaluator"})),
                )),
            }),
        );
        let evaluation_value = json!({"historical": "wrong-evaluator"});
        let evaluation_detail = document(evaluation_value.clone());
        let transaction = store.immediate_transaction().expect("historical writer");
        let receipt = insert_collection(&transaction, &collection).expect("historical collection");
        let report_sequence = receipt.report_sequence.expect("historical report sequence");
        transaction
            .execute(
                "INSERT INTO evaluation_runs (
                    evaluation_id, evaluation_sequence, trigger_run_id,
                    detector_id, detector_version, detector_digest,
                    evaluator_artifact_digest, profile_id, profile_version,
                    profile_digest, profile_semantic_id, evaluation_revision,
                    started_at, evaluated_at, outcome, detail_json
                 ) VALUES (?1, 1, ?2, 'fixture.detector', '1', ?3, ?4,
                           'fixture.health', '1', ?5, ?6, 1, ?7, ?7,
                           'condition_explicitly_absent', ?8)",
                params![
                    "evaluation-historical-substituted-evaluator",
                    run_id,
                    required_detector,
                    digest("historical-wrong-evaluator"),
                    profile_digest,
                    typed_digest("profile-semantic").as_str(),
                    TIME,
                    evaluation_detail.as_bytes(),
                ],
            )
            .expect("raw historical evaluation");
        transaction
            .execute(
                "INSERT INTO evaluation_watermarks (
                    evaluation_id, instance_id, max_report_sequence,
                    watermark_received_at
                 ) VALUES ('evaluation-historical-substituted-evaluator',
                           'fixture-a', ?1, ?2)",
                params![report_sequence, TIME],
            )
            .expect("raw historical evaluation watermark");
        let status = StatusEventInput {
            status_event_id: "status-historical-substituted-evaluator".to_owned(),
            component_kind: "instance".to_owned(),
            component_id: "fixture-a".to_owned(),
            state: "healthy".to_owned(),
            code: "report_complete".to_owned(),
            detail: document(json!({
                "schema": "nq.collection_outcome.v2",
                "instance_id": "fixture-a",
                "run_id": run_id,
                "result": {
                    "outcome": "admitted",
                    "report_id": "report-historical-substituted-evaluator",
                    "report_status": "complete",
                    "semantic_digest": receipt.semantic_digest,
                    "evaluations": [evaluation_value],
                },
            })),
            observed_at: TIME.to_owned(),
        };
        insert_status_event(&transaction, &status, Some(&run_id))
            .expect("historical canonical result");
        insert_provider_acknowledgment(&transaction, &collection.intake, &run_id, &status)
            .expect("historical provider acknowledgment");
        transaction.commit().expect("historical partial commit");
        drop(store);

        assert!(matches!(
            Store::open(&path),
            Err(StoreError::Integrity(message))
                if message.contains("uses evaluator artifact")
        ));
    }

    #[test]
    fn historical_partial_evaluation_set_cannot_reopen_as_admitted_result() {
        let (mut store, profile_digest) = configured_store();
        let receipt = commit_admitted(
            &mut store,
            "fixture-a",
            "historical-partial-evaluation",
            &profile_digest,
            document(json!({"fixture": "historical-partial-evaluation"})),
            b"historical partial evaluation".to_vec(),
        );
        let report_sequence = receipt.report_sequence.expect("report sequence");
        store
            .connection
            .execute(
                "INSERT INTO evaluation_runs (
                    evaluation_id, evaluation_sequence, trigger_run_id,
                    detector_id, detector_version, detector_digest,
                    evaluator_artifact_digest, profile_id, profile_version,
                    profile_digest, profile_semantic_id, evaluation_revision,
                    started_at, evaluated_at, outcome, detail_json
                 ) VALUES (?1, 1, ?2, ?3, '1', ?4, ?5, 'fixture.health', '1',
                           ?6, ?7, 1, ?8, ?8, 'condition_explicitly_absent', ?9)",
                params![
                    "evaluation-historical-partial",
                    "run-historical-partial-evaluation",
                    "fixture.detector",
                    digest("historical-partial-detector"),
                    digest("historical-partial-evaluator"),
                    profile_digest,
                    typed_digest("profile-semantic").as_str(),
                    TIME,
                    document(json!({"result": "unsealed-late-evaluation"})).as_bytes(),
                ],
            )
            .expect("historical writer appends a late evaluation");
        store
            .connection
            .execute(
                "INSERT INTO evaluation_watermarks (
                    evaluation_id, instance_id, max_report_sequence,
                    watermark_received_at
                 ) VALUES (?1, 'fixture-a', ?2, ?3)",
                params!["evaluation-historical-partial", report_sequence, TIME],
            )
            .expect("historical writer appends the late watermark");
        assert!(matches!(
            store.validate(),
            Err(StoreError::Integrity(message))
                if message.contains("detector suite identity")
        ));
    }

    /// Release regression: a historical/raw writer cannot append rejected
    /// custody without the typed testimony required for reopening.
    #[test]
    fn forcing_rejected_submission_requires_typed_refusal() {
        let (mut store, profile_digest) = configured_store();
        let raw = b"malformed helper response\n";
        append_historical_run_with_result(
            &mut store,
            &run("fixture-a", "missing-refusal", &profile_digest),
        );
        store
            .connection
            .execute(
                "INSERT INTO raw_submissions (
                    submission_id, run_id, raw_bytes, raw_sha256, received_at,
                    protocol_outcome, admission_outcome, rejection_code
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'rejected', ?7)",
                params![
                    "submission-missing-refusal",
                    "run-missing-refusal",
                    raw,
                    sha256_digest(raw),
                    TIME,
                    "rejected",
                    "invalid_response",
                ],
            )
            .expect("physical schema permits the historical hostile row");
        let result = store.validate();
        assert!(
            matches!(
                result,
                Err(StoreError::Integrity(ref message))
                    if message.contains("typed refusal")
            ),
            "rejected custody without typed refusal reopened: {result:?}"
        );
    }

    #[test]
    fn same_code_refusal_payloads_and_links_survive_backup_and_reopen() {
        let directory = tempdir().expect("temp dir");
        let live = directory.path().join("live.db");
        let backup = directory.path().join("backup.db");
        let mut store = Store::initialize(&live).expect("store initializes");
        let profile_digest = append_fixture_descriptor(&mut store);

        let transient_detail = document(json!({
            "responsible_instance_id": "fixture-a",
            "boundary": "collection",
            "code": "collection_failed",
            "message": "backend collection failed",
            "retriable": true,
            "details": {"attempt": 1, "errno": "EAGAIN"},
        }));
        let permanent_detail = document(json!({
            "responsible_instance_id": "fixture-a",
            "boundary": "collection",
            "code": "collection_failed",
            "message": "backend collection failed",
            "retriable": false,
            "details": {"device": "nvme0", "errno": "ENODEV"},
        }));
        let transient = commit_rejected(
            &mut store,
            "a-transient",
            &profile_digest,
            "refusal-transient",
            "collection_failed",
            transient_detail,
        );
        let permanent = commit_rejected(
            &mut store,
            "b-permanent",
            &profile_digest,
            "refusal-permanent",
            "collection_failed",
            permanent_detail,
        );
        assert_eq!(transient.refusal_id.as_deref(), Some("refusal-transient"));
        assert_eq!(permanent.refusal_id.as_deref(), Some("refusal-permanent"));

        let live_rows = store.rejected_custody(10).expect("enumerate live custody");
        assert_eq!(live_rows.len(), 2);
        assert_eq!(live_rows[0].code, live_rows[1].code);
        assert_eq!(live_rows[0].code, "collection_failed");
        assert_ne!(live_rows[0].refusal_id, live_rows[1].refusal_id);
        assert_ne!(live_rows[0].detail_json, live_rows[1].detail_json);
        let first: Value = serde_json::from_slice(&live_rows[0].detail_json).expect("first detail");
        let second: Value =
            serde_json::from_slice(&live_rows[1].detail_json).expect("second detail");
        assert_eq!(first["retriable"], true);
        assert_eq!(second["retriable"], false);
        assert_eq!(first["details"]["errno"], "EAGAIN");
        assert_eq!(second["details"]["errno"], "ENODEV");

        let first_page = store
            .rejected_custody_bounded(1, None)
            .expect("first custody page");
        assert_eq!(first_page, live_rows[..1]);
        let second_page = store
            .rejected_custody_bounded(1, Some(&first_page[0].submission_id))
            .expect("second custody page");
        assert_eq!(second_page, live_rows[1..]);
        assert!(
            store
                .rejected_custody_bounded(1, Some(&second_page[0].submission_id))
                .expect("custody exhausted")
                .is_empty()
        );

        store.backup_verified(&backup).expect("verified backup");
        drop(store);
        let reopened = Store::open(&backup).expect("backup reopens");
        assert_eq!(
            reopened.rejected_custody(10).expect("reopened custody"),
            live_rows
        );
        assert_eq!(
            reopened
                .raw_submission_bytes("submission-a-transient")
                .expect("reopened raw bytes"),
            Some(b"raw-a-transient\n".to_vec())
        );
    }

    #[test]
    fn refusal_linkage_validation_rejects_duplicate_and_admitted_links() {
        let (mut duplicate, profile_digest) = configured_store();
        commit_rejected(
            &mut duplicate,
            "duplicate",
            &profile_digest,
            "refusal-first",
            "collection_failed",
            document(json!({"details": {"attempt": 1}, "retriable": true})),
        );
        duplicate
            .connection
            .execute(
                "INSERT INTO refusals (
                    refusal_id, source_kind, responsible_instance_id, boundary,
                    code, run_id, submission_id, evaluation_id, profile_id,
                    profile_version, profile_digest, detail_json, created_at
                 ) VALUES (?1, 'protocol', 'fixture-a', 'collection',
                           'collection_failed', 'run-duplicate',
                           'submission-duplicate', NULL, 'fixture.health', '1',
                           ?2, ?3, ?4)",
                params![
                    "refusal-second",
                    profile_digest,
                    br#"{"details":{"attempt":2},"retriable":false}"#,
                    TIME,
                ],
            )
            .expect("physical schema permits duplicate historical linkage");
        assert!(matches!(
            duplicate.validate(),
            Err(StoreError::Integrity(message))
                if message.contains("exactly one typed refusal") && message.contains("found 2")
        ));

        let (mut admitted, admitted_profile_digest) = configured_store();
        commit_admitted(
            &mut admitted,
            "fixture-a",
            "admitted-link",
            &admitted_profile_digest,
            document(json!({"report": "admitted-link"})),
            b"admitted bytes".to_vec(),
        );
        admitted
            .connection
            .execute(
                "INSERT INTO refusals (
                    refusal_id, source_kind, responsible_instance_id, boundary,
                    code, run_id, submission_id, evaluation_id, profile_id,
                    profile_version, profile_digest, detail_json, created_at
                 ) VALUES (?1, 'protocol', 'fixture-a', 'collection',
                           'collection_failed', 'run-admitted-link',
                           'submission-admitted-link', NULL, 'fixture.health', '1',
                           ?2, ?3, ?4)",
                params![
                    "refusal-on-admitted",
                    admitted_profile_digest,
                    br#"{"details":{},"retriable":false}"#,
                    TIME,
                ],
            )
            .expect("physical schema permits hostile admitted linkage");
        assert!(matches!(
            admitted.validate(),
            Err(StoreError::Integrity(message))
                if message.contains("admitted custody") && message.contains("typed refusal")
        ));
    }

    #[test]
    fn historical_refusal_mismatches_and_noncanonical_detail_fail_closed() {
        for defect in [
            HistoricalRefusalDefect::WrongRun,
            HistoricalRefusalDefect::WrongInstance,
            HistoricalRefusalDefect::WrongProfileId,
            HistoricalRefusalDefect::WrongProfileVersion,
            HistoricalRefusalDefect::WrongProfileDigest,
            HistoricalRefusalDefect::WrongCode,
        ] {
            let store = historical_rejection_with(defect);
            assert!(matches!(
                store.validate(),
                Err(StoreError::Integrity(message)) if message.contains("does not match")
            ));
        }

        let noncanonical = historical_rejection_with(HistoricalRefusalDefect::NonCanonicalDetail);
        assert!(matches!(
            noncanonical.validate(),
            Err(StoreError::Integrity(message))
                if message.contains("not exact canonical JSON")
        ));
    }

    #[test]
    fn unknown_profile_submission_remains_queryable_quarantine() {
        let (mut store, profile_digest) = configured_store();
        let bound_run = bound_fixture_run(&mut store, "fixture-a", "unknown", &profile_digest);
        let collection = fixture_collection(
            &mut store,
            bound_run,
            Some(SubmissionInput {
                submission_id: "submission-unknown".to_owned(),
                raw_bytes: b"{\"claimed_profile\":\"unknown.profile\"}\n".to_vec(),
                received_at: TIME.to_owned(),
                protocol_outcome: "valid_report".to_owned(),
                disposition: SubmissionDisposition::Rejected {
                    refusal: RefusalInput {
                        refusal_id: "refusal-unknown".to_owned(),
                        // An unknown profile has no compiled profile
                        // semantic identity; retain it as upstream protocol
                        // quarantine rather than inventing profile meaning.
                        source_kind: "protocol".to_owned(),
                        responsible_instance_id: "fixture-a".to_owned(),
                        boundary: "profile_registry".to_owned(),
                        code: "unknown_profile".to_owned(),
                        profile_semantic_id: None,
                        detail: document(json!({"profile_id": "unknown.profile"})),
                        created_at: TIME.to_owned(),
                    },
                },
            }),
        );
        let result = non_success_status(&collection.run.run_id, "fixture-a", "unknown");
        committed_parts(
            store
                .commit_non_success_collection(&collection, &result)
                .expect("unknown claimed profile is retained as rejected custody"),
        );
        assert!(
            store
                .raw_submission_bytes("submission-unknown")
                .expect("query")
                .is_some()
        );
        assert_eq!(
            store
                .report_id_for_submission("submission-unknown")
                .expect("query"),
            None
        );
    }

    #[test]
    fn canonical_digest_is_stable_across_object_key_order() {
        let first = CanonicalDocument::from_serializable(&json!({
            "z": {"b": 2, "a": 1}, "a": [3, 2, 1]
        }))
        .expect("canonical document");
        let second = CanonicalDocument::from_serializable(&json!({
            "a": [3, 2, 1], "z": {"a": 1, "b": 2}
        }))
        .expect("canonical document");
        assert_eq!(first, second);
        assert!(CanonicalDocument::from_canonical_bytes(br#"{"z":1,"a":2}"#.to_vec()).is_err());
    }

    #[test]
    fn same_profile_instances_remain_distinct_and_renewal_is_immutable() {
        let (mut store, profile_digest) = configured_store();
        let semantic = document(json!({"status": "healthy"}));
        let first = commit_admitted(
            &mut store,
            "fixture-a",
            "a-1",
            &profile_digest,
            semantic.clone(),
            b"first raw response\n".to_vec(),
        );
        let renewal = commit_admitted(
            &mut store,
            "fixture-a",
            "a-2",
            &profile_digest,
            semantic,
            b"second raw response\n".to_vec(),
        );
        commit_admitted(
            &mut store,
            "fixture-b",
            "b-1",
            &profile_digest,
            document(json!({"status": "healthy"})),
            b"third raw response\n".to_vec(),
        );
        assert_eq!(first.semantic_digest, renewal.semantic_digest);
        assert_ne!(first.report_sequence, renewal.report_sequence);

        let snapshot = store
            .evidence_snapshot(&["fixture-a".to_owned(), "fixture-b".to_owned()])
            .expect("evidence snapshot");
        assert_eq!(snapshot.reports.len(), 3);
        assert_eq!(
            snapshot
                .reports
                .iter()
                .filter(|report| report.instance_id == "fixture-a")
                .count(),
            2
        );
        assert!(
            store
                .connection
                .execute(
                    "UPDATE admitted_reports SET observed_at = ?1 WHERE report_id = 'report-a-1'",
                    ["2099-01-01T00:00:00Z"],
                )
                .is_err()
        );
    }

    /// Seed `rounds` evaluations per lineage over three lineages, mixing
    /// plain evaluations, refusal-only evaluations, finding events with and
    /// without a refusal, and run-level refusals that name no evaluation.
    fn seed_association_history(store: &mut Store, profile_digest: &str, rounds: usize) {
        let collection = commit_admitted(
            store,
            "fixture-a",
            "associations",
            profile_digest,
            document(json!({"status": "unhealthy"})),
            b"unhealthy\n".to_vec(),
        );
        let report_digest = collection.semantic_digest.expect("semantic digest");
        let snapshot = store
            .evidence_snapshot(&["fixture-a".to_owned()])
            .expect("snapshot");
        let refusal = |id: String| RefusalInput {
            refusal_id: id,
            source_kind: "profile".to_owned(),
            responsible_instance_id: "fixture-a".to_owned(),
            boundary: "detector".to_owned(),
            code: "evidence_stale".to_owned(),
            profile_semantic_id: Some(typed_digest("profile-semantic").into_string()),
            detail: document(json!({"boundary": "detector", "code": "evidence_stale"})),
            created_at: TIME.to_owned(),
        };
        for round in 0..rounds {
            for lineage in 0..3 {
                let detector = format!("fixture.lineage-{lineage}");
                let evaluation_id = format!("evaluation-{lineage}-{round}");
                let refused = round % 3 == 1;
                let evaluation = EvaluationInput {
                    evaluation_id: evaluation_id.clone(),
                    trigger_run_id: None,
                    detector_id: detector.clone(),
                    detector_version: "1".to_owned(),
                    detector_digest: digest("detector-v1"),
                    evaluator_artifact_digest: digest("evaluator-artifact"),
                    started_at: TIME.to_owned(),
                    evaluated_at: TIME.to_owned(),
                    outcome: if refused {
                        "cannot_evaluate"
                    } else {
                        "condition_present"
                    }
                    .to_owned(),
                    detail: document(json!({"round": round})),
                    profile: evaluation_profile(profile_digest),
                    watermarks: snapshot.watermarks.clone(),
                    refusal: refused.then(|| refusal(format!("refusal-{evaluation_id}"))),
                };
                // Lineage 0 opens its finding in round 0 and updates it on
                // every even round (stale with a refusal on refused rounds);
                // the other lineages carry no finding.
                let finding =
                    (lineage == 0 && (round == 0 || round % 2 == 0 || refused)).then(|| {
                        FindingEventInput {
                            event_id: format!("event-{evaluation_id}"),
                            finding_id: "finding-associations".to_owned(),
                            event_kind: if round == 0 { "opened" } else { "updated" }.to_owned(),
                            instance_id: "fixture-a".to_owned(),
                            profile_id: "fixture.health".to_owned(),
                            profile_version: "1".to_owned(),
                            profile_digest: profile_digest.to_owned(),
                            subject: document(json!({"fixture": "associations"})),
                            condition_name: detector.clone(),
                            condition_state: "present".to_owned(),
                            visibility_state: if refused { "stale" } else { "sufficient" }
                                .to_owned(),
                            operator_work_state: "unacknowledged".to_owned(),
                            severity: "warning".to_owned(),
                            summary: "Fixture is unhealthy".to_owned(),
                            limitations: document(json!([])),
                            safe_next_checks: document(json!(["inspect fixture"])),
                            freshness: document(
                                json!({"state": if refused { "stale" } else { "current" }}),
                            ),
                            basis: document(json!({"profile": "fixture.health"})),
                            refusal: refused.then(|| {
                                document(json!({"boundary": "detector", "code": "evidence_stale"}))
                            }),
                            origin_mode: "native".to_owned(),
                            historical_refs: document(json!([])),
                            observed_at: Some(TIME.to_owned()),
                            received_at: Some(TIME.to_owned()),
                            created_at: TIME.to_owned(),
                            evidence: vec![FindingEvidenceInput {
                                ordinal: 0,
                                report_id: "report-associations".to_owned(),
                                report_semantic_digest: report_digest.clone(),
                                observation_ordinal: Some(0),
                                observed_at: TIME.to_owned(),
                                received_at: TIME.to_owned(),
                            }],
                        }
                    });
                store
                    .commit_evaluation(&evaluation, finding.as_ref())
                    .expect("seeded evaluation commits");
            }
        }
    }

    fn association_pages(
        store: &Store,
        page_size: u32,
        after: Option<i64>,
        through: i64,
        reference: Option<&HistoryFrontier>,
        counts: AssociationCounts,
    ) -> Vec<EvaluationRefusalHistoryRow> {
        let mut rows = Vec::new();
        let mut cursor = after;
        loop {
            let page = store
                .evaluation_refusal_history_page(page_size, cursor, through, reference, counts)
                .expect("history page");
            let length = page.len();
            cursor = page.last().map(|row| row.evaluation_sequence).or(cursor);
            rows.extend(page);
            if length < page_size as usize {
                return rows;
            }
        }
    }

    /// The grouped association counts return exactly the rows of the
    /// correlated subqueries they replace: over every page size, resume
    /// point, and reference frontier, including an evaluation carrying two
    /// refusal rows (which the evaluation laws later refuse) and run-level
    /// refusals that name no evaluation.
    #[test]
    fn grouped_association_counts_equal_the_correlated_subqueries() {
        let (mut store, profile_digest) = configured_store();
        seed_association_history(&mut store, &profile_digest, 20);
        let bound_run = bound_fixture_run(&mut store, "fixture-a", "rejected", &profile_digest);
        let collection = fixture_collection(
            &mut store,
            bound_run,
            Some(SubmissionInput {
                submission_id: "submission-rejected".to_owned(),
                raw_bytes: b"{}\n".to_vec(),
                received_at: TIME.to_owned(),
                protocol_outcome: "valid_report".to_owned(),
                disposition: SubmissionDisposition::Rejected {
                    refusal: RefusalInput {
                        refusal_id: "refusal-run-level".to_owned(),
                        source_kind: "protocol".to_owned(),
                        responsible_instance_id: "fixture-a".to_owned(),
                        boundary: "profile_registry".to_owned(),
                        code: "unknown_profile".to_owned(),
                        profile_semantic_id: None,
                        detail: document(json!({"profile_id": "unknown.profile"})),
                        created_at: TIME.to_owned(),
                    },
                },
            }),
        );
        let result = non_success_status(&collection.run.run_id, "fixture-a", "rejected");
        committed_parts(
            store
                .commit_non_success_collection(&collection, &result)
                .expect("run-level refusal"),
        );
        let middle = HistoryFrontier::capture_bounds(&store.connection).expect("bounds");
        seed_association_history_more(&mut store, &profile_digest);
        let latest: i64 = store
            .connection
            .query_row(
                "SELECT MAX(evaluation_sequence) FROM evaluation_runs",
                [],
                |row| row.get(0),
            )
            .expect("latest");
        assert!(latest > middle.evaluation_sequence && middle.evaluation_sequence > 30);
        let all = association_pages(&store, 1000, None, latest, None, AssociationCounts::Grouped);
        assert_eq!(all.len(), usize::try_from(latest).expect("count"));
        assert!(
            all.iter()
                .any(|row| row.refusal_count == 1 && row.finding_event_count == 1)
        );
        assert!(
            all.iter()
                .any(|row| row.refusal_count == 0 && row.finding_event_count == 1)
        );
        assert!(
            all.iter()
                .any(|row| row.refusal_count == 1 && row.finding_event_count == 0)
        );
        assert!(
            all.iter()
                .any(|row| row.refusal_count == 0 && row.finding_event_count == 0)
        );
        for page_size in [1u32, 7, 1000] {
            for after in [
                None,
                Some(5),
                Some(middle.evaluation_sequence),
                Some(latest - 1),
            ] {
                for through in [latest, latest - 1, middle.evaluation_sequence] {
                    if after.is_some_and(|after| after > through) {
                        continue;
                    }
                    for reference in [None, Some(&middle)] {
                        let grouped = association_pages(
                            &store,
                            page_size,
                            after,
                            through,
                            reference,
                            AssociationCounts::Grouped,
                        );
                        let correlated = association_pages(
                            &store,
                            page_size,
                            after,
                            through,
                            reference,
                            AssociationCounts::Correlated,
                        );
                        assert_eq!(
                            grouped,
                            correlated,
                            "page {page_size} after {after:?} through {through} reference {}",
                            reference.is_some()
                        );
                    }
                }
            }
        }

        // Two refusal rows for one evaluation: both forms return one joined
        // row per refusal, each counting two (the order of tied rows is
        // unspecified, so they are compared sorted).
        store
            .connection
            .execute(
                "INSERT INTO refusals (refusal_id, source_kind, responsible_instance_id,
                     boundary, code, run_id, submission_id, evaluation_id, profile_id,
                     profile_version, profile_digest, profile_semantic_id, detail_json,
                     created_at)
                 SELECT 'refusal-duplicate', source_kind, responsible_instance_id, boundary,
                        code, run_id, submission_id, evaluation_id, profile_id,
                        profile_version, profile_digest, profile_semantic_id, detail_json,
                        created_at
                 FROM refusals WHERE evaluation_id = 'evaluation-1-1'",
                [],
            )
            .expect("a second refusal row for one evaluation");
        for reference in [None, Some(&middle)] {
            let sorted = |counts| {
                let mut rows = association_pages(&store, 1000, None, latest, reference, counts);
                rows.sort_by(|left, right| {
                    (left.evaluation_sequence, &left.refusal_id)
                        .cmp(&(right.evaluation_sequence, &right.refusal_id))
                });
                rows
            };
            let grouped = sorted(AssociationCounts::Grouped);
            assert_eq!(grouped.len(), usize::try_from(latest).expect("count") + 1);
            assert_eq!(
                grouped.iter().filter(|row| row.refusal_count == 2).count(),
                2
            );
            assert_eq!(grouped, sorted(AssociationCounts::Correlated));
        }
    }

    fn seed_association_history_more(store: &mut Store, profile_digest: &str) {
        let refused = EvaluationInput {
            evaluation_id: "evaluation-after-middle".to_owned(),
            trigger_run_id: None,
            detector_id: "fixture.lineage-1".to_owned(),
            detector_version: "1".to_owned(),
            detector_digest: digest("detector-v1"),
            evaluator_artifact_digest: digest("evaluator-artifact"),
            started_at: TIME.to_owned(),
            evaluated_at: TIME.to_owned(),
            outcome: "cannot_evaluate".to_owned(),
            detail: document(json!({"round": "after-middle"})),
            profile: evaluation_profile(profile_digest),
            watermarks: store
                .evidence_snapshot(&["fixture-a".to_owned()])
                .expect("snapshot")
                .watermarks,
            refusal: Some(RefusalInput {
                refusal_id: "refusal-after-middle".to_owned(),
                source_kind: "profile".to_owned(),
                responsible_instance_id: "fixture-a".to_owned(),
                boundary: "detector".to_owned(),
                code: "evidence_stale".to_owned(),
                profile_semantic_id: Some(typed_digest("profile-semantic").into_string()),
                detail: document(json!({"boundary": "detector", "code": "evidence_stale"})),
                created_at: TIME.to_owned(),
            }),
        };
        store
            .commit_evaluation(&refused, None)
            .expect("evaluation beyond the middle frontier");
        let plain = EvaluationInput {
            evaluation_id: "evaluation-after-middle-plain".to_owned(),
            outcome: "condition_present".to_owned(),
            refusal: None,
            ..refused
        };
        store
            .commit_evaluation(&plain, None)
            .expect("plain evaluation beyond the middle frontier");
    }

    #[test]
    fn stale_refusal_retains_active_condition_and_evidence_until_explicit_resolution() {
        let (mut store, profile_digest) = configured_store();
        let collection = commit_admitted(
            &mut store,
            "fixture-a",
            "finding",
            &profile_digest,
            document(json!({"status": "unhealthy"})),
            b"unhealthy\n".to_vec(),
        );
        let snapshot = store
            .evidence_snapshot(&["fixture-a".to_owned()])
            .expect("snapshot");
        let report_digest = collection.semantic_digest.expect("semantic digest");
        let evaluation = EvaluationInput {
            evaluation_id: "evaluation-open".to_owned(),
            trigger_run_id: None,
            detector_id: "fixture.unhealthy".to_owned(),
            detector_version: "1".to_owned(),
            detector_digest: digest("detector-v1"),
            evaluator_artifact_digest: digest("evaluator-artifact"),
            started_at: TIME.to_owned(),
            evaluated_at: TIME.to_owned(),
            outcome: "condition_present".to_owned(),
            detail: document(json!({})),
            profile: evaluation_profile(&profile_digest),
            watermarks: snapshot.watermarks.clone(),
            refusal: None,
        };
        let opened = FindingEventInput {
            event_id: "event-open".to_owned(),
            finding_id: "finding-opaque".to_owned(),
            event_kind: "opened".to_owned(),
            instance_id: "fixture-a".to_owned(),
            profile_id: "fixture.health".to_owned(),
            profile_version: "1".to_owned(),
            profile_digest: profile_digest.clone(),
            subject: document(json!({"fixture": "finding"})),
            condition_name: "fixture.unhealthy".to_owned(),
            condition_state: "present".to_owned(),
            visibility_state: "sufficient".to_owned(),
            operator_work_state: "unacknowledged".to_owned(),
            severity: "warning".to_owned(),
            summary: "Fixture is unhealthy".to_owned(),
            limitations: document(json!([])),
            safe_next_checks: document(json!(["inspect fixture"])),
            freshness: document(json!({"state": "current"})),
            basis: document(json!({"profile": "fixture.health"})),
            refusal: None,
            origin_mode: "native".to_owned(),
            historical_refs: document(json!([])),
            observed_at: Some(TIME.to_owned()),
            received_at: Some(TIME.to_owned()),
            created_at: TIME.to_owned(),
            evidence: vec![FindingEvidenceInput {
                ordinal: 0,
                report_id: "report-finding".to_owned(),
                report_semantic_digest: report_digest.clone(),
                observation_ordinal: Some(0),
                observed_at: TIME.to_owned(),
                received_at: TIME.to_owned(),
            }],
        };
        let opened_receipt = store
            .commit_evaluation(&evaluation, Some(&opened))
            .expect("finding opens");
        assert_eq!(opened_receipt.evaluation_revision, 1);

        let mut substituted_semantics = evaluation.clone();
        substituted_semantics.evaluation_id = "evaluation-substituted-semantics".to_owned();
        substituted_semantics.profile.profile_semantic_id = typed_digest("other-semantics");
        let mut substituted_lineage = opened.clone();
        substituted_lineage.event_id = "event-substituted-semantics".to_owned();
        substituted_lineage.event_kind = "updated".to_owned();
        let error = store
            .commit_evaluation(&substituted_semantics, Some(&substituted_lineage))
            .expect_err("same descriptor with different semantics cannot reuse a finding");
        assert!(matches!(error, StoreError::Invariant(message)
            if message.contains("immutable detector, profile, subject, or condition lineage")));

        let stale_refusal = document(json!({
            "boundary": "detector",
            "code": "evidence_stale",
            "responsible_instance_id": "fixture-a"
        }));
        let refused_evaluation = EvaluationInput {
            evaluation_id: "evaluation-refused".to_owned(),
            trigger_run_id: None,
            detector_id: "fixture.unhealthy".to_owned(),
            detector_version: "1".to_owned(),
            detector_digest: digest("detector-v1"),
            evaluator_artifact_digest: digest("evaluator-artifact"),
            started_at: TIME.to_owned(),
            evaluated_at: TIME.to_owned(),
            outcome: "cannot_evaluate".to_owned(),
            detail: document(json!({})),
            profile: evaluation_profile(&profile_digest),
            watermarks: snapshot.watermarks.clone(),
            refusal: Some(RefusalInput {
                refusal_id: "evaluation-refusal".to_owned(),
                source_kind: "profile".to_owned(),
                responsible_instance_id: "fixture-a".to_owned(),
                boundary: "detector".to_owned(),
                code: "evidence_stale".to_owned(),
                profile_semantic_id: Some(typed_digest("profile-semantic").into_string()),
                detail: stale_refusal.clone(),
                created_at: TIME.to_owned(),
            }),
        };
        let mut stale_update = opened.clone();
        stale_update.event_id = "event-stale".to_owned();
        stale_update.event_kind = "updated".to_owned();
        stale_update.visibility_state = "stale".to_owned();
        stale_update.freshness = document(json!({"state": "stale"}));
        stale_update.refusal = Some(stale_refusal);
        let mut substituted_condition = stale_update.clone();
        substituted_condition.event_id = "event-substituted-condition".to_owned();
        substituted_condition.condition_state = "explicitly_absent".to_owned();
        let error = store
            .commit_evaluation(&refused_evaluation, Some(&substituted_condition))
            .expect_err("a refusal cannot substitute prior condition state");
        assert!(matches!(error, StoreError::Invariant(message)
            if message.contains("retain the prior finding condition state")));

        let mut sufficient_refusal = stale_update.clone();
        sufficient_refusal.event_id = "event-sufficient-refusal".to_owned();
        sufficient_refusal.visibility_state = "sufficient".to_owned();
        let error = store
            .commit_evaluation(&refused_evaluation, Some(&sufficient_refusal))
            .expect_err("a refusal cannot claim sufficient visibility");
        assert!(matches!(error, StoreError::Invariant(message)
            if message.contains("cannot claim sufficient")));

        let stale_receipt = store
            .commit_evaluation(&refused_evaluation, Some(&stale_update))
            .expect("staleness updates visibility without negating the condition");
        assert_eq!(stale_receipt.evaluation_revision, 2);

        let stale_public = store.finding_snapshots().expect("public view");
        assert_eq!(stale_public.len(), 1);
        assert_eq!(stale_public[0].condition_name, "fixture.unhealthy");
        assert_eq!(stale_public[0].condition_state, "present");
        assert_eq!(stale_public[0].visibility_state, "stale");
        assert!(stale_public[0].refusal_json.is_some());
        let stale_evidence: serde_json::Value =
            serde_json::from_str(&stale_public[0].evidence_json).expect("evidence JSON");
        assert_eq!(stale_evidence.as_array().map(Vec::len), Some(1));
        assert_eq!(stale_evidence[0]["report_id"], "report-finding");
        assert_eq!(stale_evidence[0]["semantic_digest"], report_digest);
        assert_eq!(stale_evidence[0]["observation_ordinal"], 0);

        let resolution_refusal = document(json!({
            "boundary": "detector",
            "code": "evidence_stale",
            "responsible_instance_id": "fixture-a",
            "attempt": "resolution"
        }));
        let refused_resolution_evaluation = EvaluationInput {
            evaluation_id: "evaluation-refused-resolution".to_owned(),
            trigger_run_id: None,
            detector_id: "fixture.unhealthy".to_owned(),
            detector_version: "1".to_owned(),
            detector_digest: digest("detector-v1"),
            evaluator_artifact_digest: digest("evaluator-artifact"),
            started_at: TIME.to_owned(),
            evaluated_at: TIME.to_owned(),
            outcome: "cannot_evaluate".to_owned(),
            detail: document(json!({})),
            profile: evaluation_profile(&profile_digest),
            watermarks: snapshot.watermarks.clone(),
            refusal: Some(RefusalInput {
                refusal_id: "evaluation-refusal-resolution".to_owned(),
                source_kind: "profile".to_owned(),
                responsible_instance_id: "fixture-a".to_owned(),
                boundary: "detector".to_owned(),
                code: "evidence_stale".to_owned(),
                profile_semantic_id: Some(typed_digest("profile-semantic").into_string()),
                detail: resolution_refusal.clone(),
                created_at: TIME.to_owned(),
            }),
        };
        let mut invalid_resolution = stale_update.clone();
        invalid_resolution.event_id = "event-invalid-resolution".to_owned();
        invalid_resolution.event_kind = "resolved".to_owned();
        invalid_resolution.condition_state = "explicitly_absent".to_owned();
        invalid_resolution.visibility_state = "sufficient".to_owned();
        invalid_resolution.refusal = Some(resolution_refusal);
        let error = store
            .commit_evaluation(&refused_resolution_evaluation, Some(&invalid_resolution))
            .expect_err("a refusal cannot resolve an active finding");
        assert!(matches!(error, StoreError::Invariant(message)
            if message.contains("only explicit absence")));
        let after_refusal = store.finding_snapshots().expect("public view");
        assert_eq!(after_refusal[0].condition_state, "present");
        assert_eq!(after_refusal[0].visibility_state, "stale");
        assert_eq!(
            after_refusal[0].evidence_json,
            stale_public[0].evidence_json
        );

        let absence = EvaluationInput {
            evaluation_id: "evaluation-resolve".to_owned(),
            trigger_run_id: None,
            detector_id: "fixture.unhealthy".to_owned(),
            detector_version: "1".to_owned(),
            detector_digest: digest("detector-v1"),
            evaluator_artifact_digest: digest("evaluator-artifact"),
            started_at: TIME.to_owned(),
            evaluated_at: TIME.to_owned(),
            outcome: "condition_explicitly_absent".to_owned(),
            detail: document(json!({})),
            profile: evaluation_profile(&profile_digest),
            watermarks: snapshot.watermarks,
            refusal: None,
        };
        let mut resolved = stale_update;
        resolved.event_id = "event-resolved".to_owned();
        resolved.event_kind = "resolved".to_owned();
        resolved.condition_state = "explicitly_absent".to_owned();
        resolved.visibility_state = "sufficient".to_owned();
        resolved.freshness = document(json!({"state": "current"}));
        resolved.refusal = None;
        let resolved_receipt = store
            .commit_evaluation(&absence, Some(&resolved))
            .expect("sufficient explicit absence resolves");
        assert_eq!(
            resolved_receipt.evaluation_revision, 3,
            "the failed transaction must not consume a durable revision"
        );
        let public = store.finding_snapshots().expect("public view");
        assert_eq!(public.len(), 1);
        assert_eq!(public[0].condition_state, "explicitly_absent");
        assert_eq!(public[0].visibility_state, "sufficient");
        assert!(public[0].refusal_json.is_none());
        assert_eq!(public[0].finding_id, "finding-opaque");

        let event_count: i64 = store
            .connection
            .query_row("SELECT COUNT(*) FROM finding_events", [], |row| row.get(0))
            .expect("event count");
        assert_eq!(event_count, 3);
        let event_revisions: Vec<i64> = store
            .connection
            .prepare(
                "SELECT event_revision FROM finding_events
                 WHERE finding_id = 'finding-opaque'
                 ORDER BY event_revision",
            )
            .expect("prepare event revision query")
            .query_map([], |row| row.get(0))
            .expect("query event revisions")
            .collect::<Result<_, _>>()
            .expect("read event revisions");
        assert_eq!(event_revisions, vec![1, 2, 3]);

        let mut historical_evaluation = absence;
        historical_evaluation.evaluation_id = "evaluation-hostile-lineage".to_owned();
        let historical_receipt = store
            .commit_evaluation(&historical_evaluation, None)
            .expect("append evaluation for hostile historical event");
        assert_eq!(historical_receipt.evaluation_revision, 4);
        store
            .connection
            .execute(
                "INSERT INTO finding_events (
                    event_id, finding_id, event_revision, event_kind, evaluation_id,
                    instance_id, detector_id, detector_version, detector_digest,
                    evaluator_artifact_digest, evaluation_revision, profile_id,
                    profile_version, profile_digest, subject_json, condition_name,
                    condition_state, visibility_state, operator_work_state, severity,
                    summary, limitations_json, safe_next_checks_json, freshness_json,
                    basis_json, refusal_json, origin_mode, historical_refs_json,
                    observed_at, received_at, evaluated_at, created_at
                 )
                 SELECT 'event-hostile-lineage', finding_id, 4, 'updated',
                        'evaluation-hostile-lineage', instance_id, detector_id,
                        detector_version, detector_digest, evaluator_artifact_digest,
                        4, profile_id, profile_version, profile_digest,
                        CAST('{\"fixture\":\"substituted\"}' AS BLOB), condition_name,
                        condition_state, visibility_state, operator_work_state, severity,
                        summary, limitations_json, safe_next_checks_json, freshness_json,
                        basis_json, refusal_json, origin_mode, historical_refs_json,
                        observed_at, received_at, evaluated_at, created_at
                 FROM finding_events WHERE event_id = 'event-resolved'",
                [],
            )
            .expect("schema permits hostile historical lineage for validator regression");
        assert!(matches!(
            store.validate(),
            Err(StoreError::Integrity(message))
                if message.contains("substitutes immutable finding lineage")
        ));
    }

    #[test]
    fn status_history_is_append_only_while_public_projection_advances() {
        let (mut store, _) = configured_store();
        for (event, state) in [("status-1", "starting"), ("status-2", "healthy")] {
            store
                .record_status(&StatusEventInput {
                    status_event_id: event.to_owned(),
                    component_kind: "database".to_owned(),
                    component_id: "primary".to_owned(),
                    state: state.to_owned(),
                    code: "ok".to_owned(),
                    detail: document(json!({})),
                    observed_at: TIME.to_owned(),
                })
                .expect("status event appends");
        }
        let status = store.status_snapshots().expect("status view");
        assert_eq!(status[0].state, "healthy");
        let first_page = store
            .status_history_bounded(1, None)
            .expect("first history page");
        assert_eq!(first_page.len(), 1);
        assert_eq!(first_page[0].status_event_id, "status-1");
        assert_eq!(first_page[0].state, "starting");
        let second_page = store
            .status_history_bounded(1, Some(first_page[0].status_sequence))
            .expect("second history page");
        assert_eq!(second_page.len(), 1);
        assert_eq!(second_page[0].status_event_id, "status-2");
        assert_eq!(second_page[0].state, "healthy");
        assert!(
            store
                .status_history_bounded(1, Some(second_page[0].status_sequence))
                .expect("history exhausted")
                .is_empty()
        );
        assert!(matches!(
            store.status_history_bounded(1, Some(-1)),
            Err(StoreError::Invariant(_))
        ));
        assert!(matches!(
            store.status_snapshots_bounded(MAX_PUBLIC_QUERY_ROWS + 1, None),
            Err(StoreError::Invariant(_))
        ));
        let event_count: i64 = store
            .connection
            .query_row("SELECT COUNT(*) FROM status_events", [], |row| row.get(0))
            .expect("count");
        assert_eq!(event_count, 2);

        store
            .connection
            .execute(
                "UPDATE status_current SET latest_status_event_id = 'status-1'",
                [],
            )
            .expect("test damages projection");
        assert!(matches!(store.validate(), Err(StoreError::Integrity(_))));
        store
            .rebuild_current_projections()
            .expect("projection rebuilds from events");
        assert_eq!(
            store.status_snapshots().expect("rebuilt view")[0].state,
            "healthy"
        );
    }

    #[test]
    fn binding_event_and_recovery_intent_are_atomic_and_survive_process_restart() {
        let directory = tempdir().expect("temp dir");
        let database = directory.path().join("binding.db");
        let mut store = Store::initialize(&database).expect("initialize");
        let descriptor = document(json!({
            "profile_id": "fixture.health",
            "profile_version": "1",
        }));
        let profile_digest = descriptor.digest().to_owned();
        store
            .append_profile_descriptor(&ProfileDescriptorInput {
                profile_id: "fixture.health".to_owned(),
                profile_version: "1".to_owned(),
                descriptor,
                recorded_at: TIME.to_owned(),
            })
            .expect("descriptor");
        append_fixture_admission(&mut store, &profile_digest, "fixture-a", ADMISSION_A);

        let event = BindingEventInput {
            binding_event_id: BINDING_A.to_owned(),
            instance_id: "fixture-a".to_owned(),
            event_kind: "activate".to_owned(),
            admission_id: Some(ADMISSION_A.to_owned()),
            binding_digest: digest("binding-a"),
            occurred_at: TIME.to_owned(),
            reason_code: Some("test".to_owned()),
            detail: document(json!({})),
        };
        let mut intent = BindingMaterializationInput {
            materialization_event_id: INTENT_A.to_owned(),
            operation_id: OPERATION_A.to_owned(),
            instance_id: "fixture-a".to_owned(),
            binding_event_id: BINDING_A.to_owned(),
            phase: "intent".to_owned(),
            occurred_at: TIME.to_owned(),
            detail: document(json!({"desired": "active"})),
        };

        let mut mismatched = intent.clone();
        mismatched.binding_event_id = BINDING_B.to_owned();
        assert!(matches!(
            store.begin_binding_transition(&event, &mismatched),
            Err(StoreError::Invariant(_))
        ));
        let mut malformed_id = intent.clone();
        malformed_id.materialization_event_id = "not-a-uuid".to_owned();
        assert!(matches!(
            store.begin_binding_transition(&event, &malformed_id),
            Err(StoreError::Invariant(_))
        ));
        let mut unsafe_instance = intent.clone();
        unsafe_instance.instance_id = "../escape".to_owned();
        assert!(matches!(
            store.begin_binding_transition(&event, &unsafe_instance),
            Err(StoreError::Invariant(_))
        ));
        let mut malformed_time = intent.clone();
        malformed_time.occurred_at = "not-rfc3339".to_owned();
        assert!(matches!(
            store.begin_binding_transition(&event, &malformed_time),
            Err(StoreError::Invariant(_))
        ));
        assert!(store.latest_binding("fixture-a").expect("latest").is_none());

        store
            .begin_binding_transition(&event, &intent)
            .expect("binding and intent commit together");
        assert_eq!(
            store
                .latest_binding("fixture-a")
                .expect("latest")
                .expect("binding")
                .binding_event_id,
            BINDING_A
        );
        assert!(
            store
                .pending_binding_materialization("fixture-a")
                .expect("pending")
                .is_some()
        );

        // Simulate process death after the authoritative DB transaction but
        // before filesystem materialization/completion.
        drop(store);
        let mut recovered = Store::open(&database).expect("restart opens store");
        let pending = recovered
            .pending_binding_materialization("fixture-a")
            .expect("pending query")
            .expect("intent survives restart");
        assert_eq!(pending.operation_id, OPERATION_A);

        // A hostile second mutation cannot overtake the unfinished one.
        let second_event = BindingEventInput {
            binding_event_id: BINDING_B.to_owned(),
            ..event.clone()
        };
        intent.materialization_event_id = INTENT_B.to_owned();
        intent.operation_id = OPERATION_B.to_owned();
        intent.binding_event_id = BINDING_B.to_owned();
        assert!(matches!(
            recovered.begin_binding_transition(&second_event, &intent),
            Err(StoreError::Invariant(message)) if message.contains("pending")
        ));
        assert_eq!(
            recovered
                .latest_binding("fixture-a")
                .expect("latest")
                .expect("binding")
                .binding_event_id,
            BINDING_A,
            "rejected overtaking transition must not partially append"
        );

        recovered
            .complete_binding_materialization(&BindingMaterializationInput {
                materialization_event_id: COMPLETE_A.to_owned(),
                operation_id: OPERATION_A.to_owned(),
                instance_id: "fixture-a".to_owned(),
                binding_event_id: BINDING_A.to_owned(),
                phase: "completed".to_owned(),
                occurred_at: TIME.to_owned(),
                detail: document(json!({"durable": true})),
            })
            .expect("completion appends");
        assert!(
            recovered
                .pending_binding_materialization("fixture-a")
                .expect("pending after completion")
                .is_none()
        );
        for mutation in [
            "UPDATE binding_materialization_events SET occurred_at = 'forged'",
            "DELETE FROM binding_materialization_events",
        ] {
            let error = recovered
                .connection
                .execute(mutation, [])
                .expect_err("materialization history is append-only");
            assert!(error.to_string().contains("append-only table"));
        }
        let oversized = BindingMaterializationInput {
            materialization_event_id: OVERSIZED.to_owned(),
            operation_id: OPERATION_A.to_owned(),
            instance_id: "fixture-a".to_owned(),
            binding_event_id: BINDING_A.to_owned(),
            phase: "completed".to_owned(),
            occurred_at: TIME.to_owned(),
            detail: document(json!("x".repeat(MAX_BINDING_MATERIALIZATION_BYTES + 1))),
        };
        assert!(matches!(
            recovered.complete_binding_materialization(&oversized),
            Err(StoreError::Invariant(message)) if message.contains("materialization detail")
        ));
    }

    #[test]
    fn checkpoint_lookup_is_isolated_by_exact_contract_digest() {
        let (mut store, profile_digest) = configured_store();
        for (suffix, contract, cursor) in [
            ("contract-a", digest("contract-a"), "cursor-a"),
            ("contract-b", digest("contract-b"), "cursor-b"),
        ] {
            let admission_id = format!("admission-{suffix}");
            append_fixture_admission(&mut store, &profile_digest, "fixture-a", &admission_id);
            let mut run = run("fixture-a", suffix, &profile_digest);
            run.checkpoint_contract_digest = contract;
            run.admission_id = Some(admission_id);
            let mut admitted = report(
                "fixture-a",
                suffix,
                &profile_digest,
                document(json!({"report": suffix})),
            );
            admitted.next_checkpoint = Some(document(json!({"cursor": cursor})));
            let collection = fixture_collection(
                &mut store,
                run,
                Some(SubmissionInput {
                    submission_id: format!("submission-{suffix}"),
                    raw_bytes: suffix.as_bytes().to_vec(),
                    received_at: TIME.to_owned(),
                    protocol_outcome: "valid_report".to_owned(),
                    disposition: SubmissionDisposition::Admitted(admitted),
                }),
            );
            commit_admitted_fixture(&mut store, collection).expect("admitted checkpoint");
        }

        let cursor_a: Value = serde_json::from_slice(
            &store
                .latest_checkpoint("fixture-a", &digest("contract-a"))
                .expect("query a")
                .expect("cursor a"),
        )
        .expect("decode a");
        let cursor_b: Value = serde_json::from_slice(
            &store
                .latest_checkpoint("fixture-a", &digest("contract-b"))
                .expect("query b")
                .expect("cursor b"),
        )
        .expect("decode b");
        assert_eq!(cursor_a, json!({"cursor": "cursor-a"}));
        assert_eq!(cursor_b, json!({"cursor": "cursor-b"}));
        assert!(
            store
                .latest_checkpoint("fixture-a", &digest("unknown-contract"))
                .expect("unknown query")
                .is_none()
        );
    }

    #[test]
    fn acknowledgment_insert_failure_rolls_back_checkpoint_and_complete_intake() {
        let (mut store, profile_digest) = configured_store();
        let admission_id = "admission-ack-checkpoint-rollback";
        append_fixture_admission(&mut store, &profile_digest, "fixture-a", admission_id);
        let mut run = run("fixture-a", "ack-checkpoint-rollback", &profile_digest);
        run.admission_id = Some(admission_id.to_owned());
        let checkpoint_contract = run.checkpoint_contract_digest.clone();
        let mut admitted = report(
            "fixture-a",
            "ack-checkpoint-rollback",
            &profile_digest,
            document(json!({"report": "ack-checkpoint-rollback"})),
        );
        admitted.next_checkpoint = Some(document(json!({"cursor": "must-not-advance"})));
        let collection = fixture_collection(
            &mut store,
            run,
            Some(SubmissionInput {
                submission_id: "submission-ack-checkpoint-rollback".to_owned(),
                raw_bytes: b"ack-checkpoint-rollback".to_vec(),
                received_at: TIME.to_owned(),
                protocol_outcome: "valid_report".to_owned(),
                disposition: SubmissionDisposition::Admitted(admitted),
            }),
        );
        store
            .connection
            .execute_batch(
                "CREATE TRIGGER hostile_acknowledgment_insert_failure
                 BEFORE INSERT ON provider_intake_acknowledgments
                 BEGIN
                   SELECT RAISE(ABORT, 'hostile acknowledgment insert failure');
                 END;",
            )
            .expect("install hostile acknowledgment trigger");

        let error = commit_admitted_fixture(&mut store, collection)
            .expect_err("an acknowledgment failure must abort the admitted commit");
        assert!(
            error
                .to_string()
                .contains("hostile acknowledgment insert failure"),
            "unexpected acknowledgment failure: {error}"
        );
        assert!(
            store
                .latest_checkpoint("fixture-a", &checkpoint_contract)
                .expect("checkpoint lookup after rollback")
                .is_none(),
            "checkpoint became visible without a durable acknowledgment"
        );
        for (table, column, identity) in [
            (
                "provider_intake_attempts",
                "intake_id",
                "intake-run-ack-checkpoint-rollback",
            ),
            ("watcher_runs", "run_id", "run-ack-checkpoint-rollback"),
            (
                "raw_submissions",
                "submission_id",
                "submission-ack-checkpoint-rollback",
            ),
            (
                "admitted_reports",
                "report_id",
                "report-ack-checkpoint-rollback",
            ),
            (
                "provider_intake_acknowledgments",
                "run_id",
                "run-ack-checkpoint-rollback",
            ),
        ] {
            let count: i64 = store
                .connection
                .query_row(
                    &format!("SELECT COUNT(*) FROM {table} WHERE {column} = ?1"),
                    [identity],
                    |row| row.get(0),
                )
                .expect("count rolled-back acknowledged collection row");
            assert_eq!(count, 0, "{table} survived acknowledgment failure");
        }
    }

    #[test]
    fn schema_shape_and_backup_are_verified() {
        let directory = tempdir().expect("temp dir");
        let source = directory.path().join("source.db");
        let backup = directory.path().join("backup.db");
        let store = Store::initialize(&source).expect("initialize");
        let artifact = store.backup_verified(&backup).expect("verified backup");
        assert_eq!(artifact.path, backup);
        assert!(artifact.size_bytes > 0);
        validate_digest("backup", &artifact.sha256).expect("qualified backup digest");
        drop(Store::open(&backup).expect("backup reopens"));

        store
            .connection
            .execute_batch("DROP VIEW public_status_snapshot_v1")
            .expect("test damages schema");
        drop(store);
        assert!(matches!(
            Store::open(&source),
            Err(StoreError::Integrity(message)) if message.contains("public_status_snapshot_v1")
        ));

        let altered = directory.path().join("altered.db");
        let altered_store = Store::initialize(&altered).expect("initialize altered fixture");
        altered_store
            .connection
            .execute_batch(
                "DROP VIEW public_status_snapshot_v1;
                 CREATE VIEW public_status_snapshot_v1 AS SELECT 'forged' AS schema",
            )
            .expect("replace required view under the same name");
        drop(altered_store);
        assert!(matches!(
            Store::open(&altered),
            Err(StoreError::Integrity(message)) if message.contains("schema definition fingerprint")
        ));
    }

    #[test]
    fn admitted_report_persists_context_bound_recomputable_judgment() {
        let (mut store, profile_digest) = configured_store();
        commit_admitted(
            &mut store,
            "fixture-a",
            "a",
            &profile_digest,
            document(json!({"report": "a"})),
            b"raw-a".to_vec(),
        );

        // The store derives admission_context_digest from the constituents, so
        // 3B can recompute it from the persisted admission row alone.
        let expected_context = fixture_identity().context_digest().expect("context digest");
        let admission = store
            .admission("admission-a")
            .expect("query admission")
            .expect("admission row");
        assert_eq!(admission.admission_context_digest, expected_context);

        // The report copies exactly that context and stores a versioned,
        // byte-lossless judgment whose digest recomputes over schema + context +
        // report bytes.
        let (validated_json, schema_version, judgment, report_context): (
            Vec<u8>,
            String,
            String,
            String,
        ) = store
            .connection
            .query_row(
                "SELECT validated_report_json, judgment_schema_version, judgment_digest,
                        admission_context_digest
                 FROM admitted_reports WHERE report_id = 'report-a'",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )
            .expect("admitted report row");
        assert_eq!(
            report_context, expected_context,
            "report binds the admission context"
        );
        assert_eq!(schema_version, JUDGMENT_SCHEMA_VERSION);
        let validated = CanonicalDocument::from_canonical_bytes(validated_json)
            .expect("validated report is canonical");
        let recomputed =
            judgment_digest(&expected_context, validated.digest()).expect("judgment digest");
        assert_eq!(
            judgment, recomputed,
            "judgment digest binds schema version, admission context, and report bytes"
        );
        // Tamper detection substrate: a different judgment context yields a
        // different digest, so a swapped context cannot pass a later re-check.
        let foreign = judgment_digest(&digest("other-context"), validated.digest())
            .expect("foreign judgment digest");
        assert_ne!(judgment, foreign);
    }

    #[test]
    fn admitted_report_requires_a_run_bound_to_an_admission() {
        let (mut store, profile_digest) = configured_store();
        // A run with no admission cannot carry an admitted report, and the
        // failed commit leaves neither the run nor the submission behind.
        let bound = bound_fixture_run(&mut store, "fixture-a", "a", &profile_digest);
        let mut collection = fixture_collection(
            &mut store,
            bound,
            Some(SubmissionInput {
                submission_id: "submission-a".to_owned(),
                raw_bytes: b"raw".to_vec(),
                received_at: TIME.to_owned(),
                protocol_outcome: "valid_report".to_owned(),
                disposition: SubmissionDisposition::Admitted(report(
                    "fixture-a",
                    "a",
                    &profile_digest,
                    document(json!({"report": "a"})),
                )),
            }),
        );
        collection.run.admission_id = None;
        let error = commit_admitted_fixture(&mut store, collection)
            .expect_err("an admitted report requires a run bound to an admission");
        assert!(matches!(error, StoreError::Invariant(message)
                if message.contains("provider intake identity")
                    || message.contains("bound to an admission")));
        let runs: i64 = store
            .connection
            .query_row("SELECT COUNT(*) FROM watcher_runs", [], |row| row.get(0))
            .expect("count runs");
        assert_eq!(runs, 0, "the atomic commit rolled back the run");
    }

    #[test]
    fn admission_context_binding_trigger_rejects_a_forged_report_context() {
        let (mut store, profile_digest) = configured_store();
        append_fixture_admission(&mut store, &profile_digest, "fixture-a", "admission-a");
        let context = fixture_identity().context_digest().expect("context digest");

        // Build a run + admitted submission graph directly, then attempt to bind
        // a report to a context that is not the one reached through its run. The
        // database trigger must refuse it regardless of what the writer claims.
        store
            .connection
            .execute_batch(
                "INSERT INTO watcher_runs (
                    run_id, request_id, instance_id, admission_id, binding_digest,
                    checkpoint_contract_digest, profile_id, profile_version, profile_digest,
                    carrier, started_at, deadline_at, finished_at, acquisition_outcome,
                    execution_identity_json, resource_outcome_json
                 ) VALUES (
                    'run-a', 'request-a', 'fixture-a', 'admission-a',
                    'sha256:0000000000000000000000000000000000000000000000000000000000000000',
                    'sha256:1111111111111111111111111111111111111111111111111111111111111111',
                    'fixture.health', '1', 'unused-profile-digest', 'stdio',
                    '2026-07-16T12:00:00.000Z', '2026-07-16T12:00:10.000Z',
                    '2026-07-16T12:00:01.000Z', 'response',
                    CAST('{}' AS BLOB), CAST('{}' AS BLOB)
                 );
                 INSERT INTO raw_submissions (
                    submission_id, run_id, raw_bytes, raw_sha256, received_at,
                    protocol_outcome, admission_outcome, rejection_code
                 ) VALUES (
                    'submission-a', 'run-a', X'6162',
                    'sha256:2222222222222222222222222222222222222222222222222222222222222222',
                    '2026-07-16T12:00:01.000Z', 'valid_exchange', 'admitted', NULL
                 );",
            )
            .expect("run and admitted submission graph");

        let insert_report_with_context = |context_digest: &str| {
            store.connection.execute(
                "INSERT INTO admitted_reports (
                    report_id, submission_id, instance_id, profile_id, profile_version,
                    profile_digest, observed_at, received_at, report_status, canonical_json,
                    semantic_digest, validated_report_json, judgment_schema_version,
                    judgment_digest, admission_context_digest, next_checkpoint_json, admitted_at
                 ) VALUES (
                    'report-a', 'submission-a', 'fixture-a', 'fixture.health', '1',
                    ?1, '2026-07-16T12:00:00.000Z', '2026-07-16T12:00:01.000Z', 'complete',
                    CAST('{}' AS BLOB),
                    'sha256:3333333333333333333333333333333333333333333333333333333333333333',
                    CAST('{}' AS BLOB), ?2,
                    'sha256:4444444444444444444444444444444444444444444444444444444444444444',
                    ?3, NULL, '2026-07-16T12:00:01.000Z'
                 )",
                params![profile_digest, JUDGMENT_SCHEMA_VERSION, context_digest],
            )
        };

        let forged = digest("forged-context");
        let refusal = insert_report_with_context(&forged)
            .expect_err("a forged admission context must be refused by the trigger");
        assert!(refusal.to_string().contains("bind the admission context"));

        insert_report_with_context(&context).expect("the correct admission context is accepted");
    }

    #[test]
    fn a_database_from_a_different_schema_artifact_is_refused() {
        let directory = tempdir().expect("temp dir");
        let path = directory.path().join("stale.db");
        // Hand-craft a database whose stored schema artifact digest belongs to a
        // different schema.sql revision. The immutable triggers block in-place
        // edits, so a stale candidate arises only at creation — model that here.
        {
            let connection = Connection::open(&path).expect("open raw database");
            connection.execute_batch(SCHEMA).expect("apply schema");
            connection
                .execute(
                    "INSERT INTO schema_metadata (
                        singleton, product, schema_version, schema_artifact_digest, initialized_at
                     ) VALUES (1, 'nq-ng', ?1, ?2, ?3)",
                    params![
                        SCHEMA_VERSION,
                        "sha256:9999999999999999999999999999999999999999999999999999999999999999",
                        TIME
                    ],
                )
                .expect("insert stale metadata");
        }
        assert!(matches!(
            Store::open(&path),
            Err(StoreError::Integrity(message))
                if message.contains("stale candidate") && message.contains("recreated")
        ));
    }

    #[test]
    fn a_run_cannot_borrow_another_instances_admission_context() {
        let (mut store, profile_digest) = configured_store();
        append_fixture_admission(&mut store, &profile_digest, "instance-a", "admission-a");

        // A run for instance-b names instance-a's admission. The store must
        // refuse to bind the report to a context that does not govern its run.
        let mut foreign = run("instance-b", "b", &profile_digest);
        foreign.admission_id = Some("admission-a".to_owned());
        let collection = fixture_collection(
            &mut store,
            foreign,
            Some(SubmissionInput {
                submission_id: "submission-b".to_owned(),
                raw_bytes: b"raw".to_vec(),
                received_at: TIME.to_owned(),
                protocol_outcome: "valid_report".to_owned(),
                disposition: SubmissionDisposition::Admitted(report(
                    "instance-b",
                    "b",
                    &profile_digest,
                    document(json!({"report": "b"})),
                )),
            }),
        );
        let error = commit_admitted_fixture(&mut store, collection)
            .expect_err("a run cannot borrow another instance's admission");
        assert!(matches!(error, StoreError::Invariant(message)
                if message.contains("provider intake identity")
                    || message.contains("cannot bind admission")));

        let mut substituted_profile = run("instance-a", "profile-substitution", &profile_digest);
        substituted_profile.admission_id = Some("admission-a".to_owned());
        substituted_profile.profile_digest = digest("substituted-profile-descriptor");
        let transaction = store
            .immediate_transaction()
            .expect("profile hostile writer");
        let error = insert_run(&transaction, &substituted_profile)
            .expect_err("a run cannot substitute its admission profile digest");
        assert!(matches!(error, StoreError::Invariant(message)
            if message.contains("cannot bind admission")));
    }

    #[test]
    fn a_replace_cannot_invalidate_an_append_only_row() {
        let store = Store::initialize_in_memory().expect("store initializes");
        // With recursive triggers enabled, the implicit delete of INSERT OR
        // REPLACE fires the immutability trigger, so a parent row an admitted
        // report depends on cannot be silently swapped out from under it.
        let error = store
            .connection
            .execute(
                "INSERT OR REPLACE INTO schema_metadata (
                    singleton, product, schema_version, schema_artifact_digest, initialized_at
                 ) VALUES (1, 'nq-ng', ?1, ?2, ?3)",
                params![SCHEMA_VERSION, schema_artifact_digest(), TIME],
            )
            .expect_err("INSERT OR REPLACE must fire the immutability trigger");
        assert!(error.to_string().contains("append-only table"));
    }

    #[test]
    fn a_database_missing_the_schema_artifact_column_is_refused_actionably() {
        let directory = tempdir().expect("temp dir");
        let path = directory.path().join("pre_column.db");
        // Model a database created by the earlier provisional schema, before the
        // schema_artifact_digest column existed.
        {
            let connection = Connection::open(&path).expect("open raw database");
            connection.execute_batch(SCHEMA).expect("apply schema");
            connection
                .execute(
                    "INSERT INTO schema_metadata (
                        singleton, product, schema_version, schema_artifact_digest, initialized_at
                     ) VALUES (1, 'nq-ng', ?1, ?2, ?3)",
                    params![SCHEMA_VERSION, schema_artifact_digest(), TIME],
                )
                .expect("insert metadata");
            connection
                .execute_batch("ALTER TABLE schema_metadata DROP COLUMN schema_artifact_digest")
                .expect("drop the column to model the older schema");
        }
        assert!(matches!(
            Store::open(&path),
            Err(StoreError::Integrity(message))
                if message.contains("stale candidate") && message.contains("recreated")
        ));
    }

    fn admitted_report_count(store: &Store) -> i64 {
        store
            .connection
            .query_row("SELECT COUNT(*) FROM admitted_reports", [], |row| {
                row.get(0)
            })
            .expect("count admitted reports")
    }

    #[test]
    fn verify_admitted_snapshot_authenticates_and_carries_stored_identity() {
        let (mut store, profile_digest) = configured_store();
        commit_admitted(
            &mut store,
            "instance-a",
            "a",
            &profile_digest,
            document(json!({"report": "a"})),
            b"raw-a".to_vec(),
        );
        let snapshot = store
            .verify_admitted_snapshot("report-a")
            .expect("a valid report authenticates");
        assert_eq!(snapshot.admission_id, "admission-a");
        assert_eq!(snapshot.instance_id, "instance-a");
        assert_eq!(snapshot.judgment_schema_version, JUDGMENT_SCHEMA_VERSION);
        // The snapshot carries the evaluator identity as recorded at admission,
        // for the caller to compare against a freshly observed one.
        assert_eq!(
            snapshot.evaluator_artifact_digest,
            typed_digest("evaluator-artifact").into_string()
        );
        assert_eq!(snapshot.artifact_identity_method, "fixture");
        assert_eq!(snapshot.platform_runtime_version, "test");
    }

    #[test]
    fn verify_admitted_snapshot_reports_an_unknown_report() {
        let (store, _profile_digest) = configured_store();
        assert!(matches!(
            store.verify_admitted_snapshot("no-such-report"),
            Err(SnapshotVerificationError::ReportNotFound(id)) if id == "no-such-report"
        ));
    }

    #[test]
    fn verify_admitted_snapshot_detects_a_corrupted_constituent() {
        let (mut store, profile_digest) = configured_store();
        commit_admitted(
            &mut store,
            "instance-a",
            "a",
            &profile_digest,
            document(json!({"report": "a"})),
            b"raw-a".to_vec(),
        );
        store
            .verify_admitted_snapshot("report-a")
            .expect("valid before tampering");
        let before = admitted_report_count(&store);
        // Simulate external tampering: edit a stored constituent without
        // recomputing the context digest, bypassing the immutability guard.
        store
            .connection
            .execute_batch(
                "DROP TRIGGER immutable_admission_records_update;
                 UPDATE admission_records
                    SET evaluator_artifact_digest =
                        'sha256:0000000000000000000000000000000000000000000000000000000000000000'
                  WHERE admission_id = 'admission-a';",
            )
            .expect("tamper with a constituent");
        assert!(matches!(
            store.verify_admitted_snapshot("report-a"),
            Err(SnapshotVerificationError::AdmissionContextCorrupt(_))
        ));
        assert_eq!(
            admitted_report_count(&store),
            before,
            "verification never mutates the store"
        );
    }

    #[test]
    fn verify_admitted_snapshot_detects_a_substituted_report_context() {
        let (mut store, profile_digest) = configured_store();
        commit_admitted(
            &mut store,
            "instance-a",
            "a",
            &profile_digest,
            document(json!({"report": "a"})),
            b"raw-a".to_vec(),
        );
        // Point the report at a different context than its run's admission.
        store
            .connection
            .execute_batch(
                "DROP TRIGGER immutable_admitted_reports_update;
                 UPDATE admitted_reports
                    SET admission_context_digest =
                        'sha256:1111111111111111111111111111111111111111111111111111111111111111'
                  WHERE report_id = 'report-a';",
            )
            .expect("substitute the report context");
        assert!(matches!(
            store.verify_admitted_snapshot("report-a"),
            Err(SnapshotVerificationError::BindingBroken(_))
        ));
    }

    #[test]
    fn verify_admitted_snapshot_detects_a_tampered_judgment() {
        let (mut store, profile_digest) = configured_store();
        commit_admitted(
            &mut store,
            "instance-a",
            "a",
            &profile_digest,
            document(json!({"report": "a"})),
            b"raw-a".to_vec(),
        );
        // Replace the persisted judgment bytes; the stored judgment digest no
        // longer recomputes.
        store
            .connection
            .execute_batch(
                "DROP TRIGGER immutable_admitted_reports_update;
                 UPDATE admitted_reports
                    SET validated_report_json = CAST('{\"tampered\":true}' AS BLOB)
                  WHERE report_id = 'report-a';",
            )
            .expect("tamper with the judgment");
        assert!(matches!(
            store.verify_admitted_snapshot("report-a"),
            Err(SnapshotVerificationError::JudgmentCorrupt(_))
        ));
    }

    #[test]
    fn validate_recomputes_stored_content_digests() {
        let (store, _profile_digest) = configured_store();
        store.validate().expect("valid before tampering");
        // Append a raw custody row whose recorded digest does not match its
        // bytes. Appending is allowed (the immutability triggers only block
        // edits), so the schema fingerprint stays intact and the byte-digest
        // recompute — not schema/FK/quick_check — is what must catch it.
        store
            .connection
            .execute_batch(
                "INSERT INTO watcher_runs (
                    run_id, request_id, instance_id, admission_id, binding_digest,
                    checkpoint_contract_digest, profile_id, profile_version, profile_digest,
                    carrier, started_at, deadline_at, finished_at, acquisition_outcome,
                    execution_identity_json, resource_outcome_json
                 ) VALUES (
                    'run-x', 'req-x', 'inst-x', NULL,
                    'sha256:0000000000000000000000000000000000000000000000000000000000000000',
                    'sha256:1111111111111111111111111111111111111111111111111111111111111111',
                    'fixture.health', '1', 'unused', 'stdio',
                    '2026-07-16T12:00:00.000Z', '2026-07-16T12:00:10.000Z',
                    '2026-07-16T12:00:01.000Z', 'transport_error',
                    CAST('{}' AS BLOB), CAST('{}' AS BLOB)
                 );
                 INSERT INTO raw_submissions (
                    submission_id, run_id, raw_bytes, raw_sha256, received_at,
                    protocol_outcome, admission_outcome, rejection_code
                 ) VALUES (
                    'sub-x', 'run-x', X'78',
                    'sha256:2222222222222222222222222222222222222222222222222222222222222222',
                    '2026-07-16T12:00:01.000Z', 'protocol_error', 'rejected', 'bad'
                 );",
            )
            .expect("append a raw custody row with a wrong digest");
        assert!(matches!(
            store.validate(),
            Err(StoreError::Integrity(message)) if message.contains("bytes hash to")
        ));
    }

    #[test]
    fn an_incompatible_database_can_be_backed_up_before_it_is_refused() {
        let directory = tempdir().expect("temp dir");
        let path = directory.path().join("incompatible.db");
        // A database open() refuses (stale schema artifact digest).
        {
            let connection = Connection::open(&path).expect("open raw database");
            connection.execute_batch(SCHEMA).expect("apply schema");
            connection
                .execute(
                    "INSERT INTO schema_metadata (
                        singleton, product, schema_version, schema_artifact_digest, initialized_at
                     ) VALUES (1, 'nq-ng', ?1, ?2, ?3)",
                    params![
                        SCHEMA_VERSION,
                        "sha256:9999999999999999999999999999999999999999999999999999999999999999",
                        TIME
                    ],
                )
                .expect("insert stale metadata");
        }
        assert!(matches!(Store::open(&path), Err(StoreError::Integrity(_))));
        // It can still be preserved before recreation — backup is not gated
        // behind passing validation.
        let backup = directory.path().join("preserved.db");
        let artifact =
            Store::backup_incompatible(&path, &backup).expect("incompatible database backs up");
        assert_eq!(artifact.path, backup);
        assert!(artifact.sha256.starts_with("sha256:"));
        assert!(backup.is_file());
    }

    #[test]
    fn provider_admission_is_derived_distinct_and_does_not_admit_a_report() {
        let (mut store, profile_digest) = configured_store();
        let source_admission_id = uuid::Uuid::new_v4().to_string();
        append_fixture_admission(
            &mut store,
            &profile_digest,
            "fixture-a",
            &source_admission_id,
        );
        let provider = store
            .provider_admission_for_source(&source_admission_id)
            .expect("provider admission query")
            .expect("derived provider admission");
        assert_ne!(provider.provider_admission_id, source_admission_id);
        assert_eq!(provider.provider_admission_id, provider.contract_digest);
        assert_eq!(provider.source_admission_id, source_admission_id);
        assert_eq!(provider.source_admitted_at, TIME);
        assert_eq!(provider.derivation_kind, "admission_append");
        chrono::DateTime::parse_from_rfc3339(&provider.derived_at)
            .expect("provider derivation time is exact RFC 3339");
        let contract: serde_json::Value =
            serde_json::from_slice(&provider.contract_json).expect("provider contract JSON");
        assert!(contract.get("source_admitted_at").is_none());
        assert!(contract.get("derived_at").is_none());
        assert!(contract.get("derivation_kind").is_none());
        assert!(
            store
                .evidence_snapshot(&[])
                .expect("empty evidence")
                .reports
                .is_empty()
        );
        store
            .validate()
            .expect("derived provider admission validates");
    }

    #[test]
    fn provider_intake_metadata_pages_never_read_raw_capture_column() {
        use rusqlite::hooks::{AuthAction, AuthContext, Authorization};

        let (mut store, profile_digest) = configured_store();
        for number in 0..3 {
            let suffix = format!("metadata-raw-{number}");
            let run = bound_fixture_run(&mut store, "fixture-a", &suffix, &profile_digest);
            // Construct custody and all digests through the existing fixture path.
            let submission = SubmissionInput {
                submission_id: format!("submission-{suffix}"),
                raw_bytes: vec![b' '; 128 * 1024],
                received_at: TIME.to_owned(),
                protocol_outcome: "rejected".to_owned(),
                disposition: SubmissionDisposition::Rejected {
                    refusal: RefusalInput {
                        refusal_id: format!("refusal-{suffix}"),
                        source_kind: "protocol".to_owned(),
                        responsible_instance_id: "fixture-a".to_owned(),
                        boundary: "response".to_owned(),
                        code: "invalid_response".to_owned(),
                        profile_semantic_id: None,
                        detail: document(json!({"fixture": suffix})),
                        created_at: TIME.to_owned(),
                    },
                },
            };
            let collection = fixture_collection(&mut store, run, Some(submission));
            let status = non_success_status(&collection.run.run_id, "fixture-a", &suffix);
            store
                .commit_non_success_collection(&collection, &status)
                .expect("bounded capture commits");
        }
        store.validate().expect("full raw custody validates");
        let expected = store.provider_intakes_bounded(10, None).unwrap();
        assert_eq!(expected.len(), 3);
        for row in &expected {
            assert_eq!(
                store
                    .provider_intake_raw_bytes(&row.intake_id)
                    .unwrap()
                    .unwrap()
                    .len(),
                128 * 1024
            );
        }
        store
            .connection
            .authorizer(Some(|context: AuthContext<'_>| {
                if matches!(
                    context.action,
                    AuthAction::Read {
                        table_name: "provider_intake_attempts",
                        column_name: "raw_bytes",
                    }
                ) {
                    Authorization::Deny
                } else {
                    Authorization::Allow
                }
            }));
        let first = store.provider_intakes_bounded(2, None).unwrap();
        let second = store
            .provider_intakes_bounded(2, Some(&first.last().unwrap().intake_id))
            .unwrap();
        assert_eq!([first, second].concat(), expected);
        // Negative controls prove the guard detects actual raw reads, including
        // the shared invariant reader whose custody semantics must be preserved.
        assert!(
            store
                .provider_intake_raw_bytes(&expected[0].intake_id)
                .is_err()
        );
        assert!(store.validate_provider_intake_history_invariants().is_err());
        store
            .connection
            .authorizer(None::<fn(AuthContext<'_>) -> Authorization>);
        store
            .validate()
            .expect("raw invariant reader remains intact");
        assert_eq!(store.provider_intakes_bounded(10, None).unwrap(), expected);
    }

    #[test]
    fn provider_interpretation_cannot_disagree_with_raw_protocol_outcome() {
        let (mut store, profile_digest) = configured_store();
        let mut collection =
            rejected_fixture_collection(&mut store, "fixture-a", "cross-plane", &profile_digest);
        assert_eq!(collection.intake.interpretation_kind, "protocol_rejected");
        collection
            .submission
            .as_mut()
            .expect("rejected raw submission")
            .protocol_outcome = "valid_refusal".to_owned();
        let result = non_success_status(&collection.run.run_id, "fixture-a", "cross-plane");
        assert!(matches!(
            store.commit_non_success_collection(&collection, &result),
            Err(StoreError::Invariant(message))
                if message.contains("interpretation does not match")
        ));
        assert!(
            store
                .provider_intakes_bounded(10, None)
                .expect("provider intake query")
                .is_empty(),
            "a cross-plane mismatch must fail before durable custody"
        );
    }

    #[test]
    fn provider_replay_is_exact_and_revocation_blocks_live_retry_not_history() {
        let (mut store, profile_digest) = configured_store();
        let collection =
            rejected_fixture_collection(&mut store, "fixture-a", "replay", &profile_digest);
        let result = non_success_status(&collection.run.run_id, "fixture-a", "replay");
        let first = store
            .commit_non_success_collection(&collection, &result)
            .expect("initial provider intake commits");
        let ProviderIntakeCommit::Committed {
            acknowledgment: first_ack,
            ..
        } = first
        else {
            panic!("initial provider intake replayed");
        };
        let replay = store
            .commit_non_success_collection(&collection, &result)
            .expect("identical provider intake replays");
        let ProviderIntakeCommit::Replayed {
            acknowledgment: replay_ack,
            ..
        } = replay
        else {
            panic!("identical provider intake was re-evaluated");
        };
        assert_eq!(replay_ack, first_ack);

        let mut changed_bytes = collection.clone();
        changed_bytes.intake.raw_bytes.push(b'!');
        changed_bytes
            .submission
            .as_mut()
            .expect("rejected submission")
            .raw_bytes
            .push(b'!');
        assert!(matches!(
            store.commit_non_success_collection(&changed_bytes, &result),
            Err(StoreError::ReplayConflict(_))
        ));
        for (field, value) in [
            ("subject", json!({"subject": "substituted"})),
            ("scope", json!({"scope": {"kind": "other"}})),
            ("vantage", json!({"vantage": {"kind": "remote"}})),
            (
                "unsupported_capability",
                json!({"granted_capabilities": ["external_actuation"]}),
            ),
        ] {
            let mut changed_context = collection.clone();
            changed_context.intake.context = document(json!({
                "schema": "fixture.provider_intake_context.v1",
                "mutated_field": field,
                "request": value,
            }));
            assert!(matches!(
                store.commit_non_success_collection(&changed_context, &result),
                Err(StoreError::ReplayConflict(_))
            ));
        }
        let mut changed_sequence = collection.clone();
        changed_sequence.intake.provider_sequence = Some("provider-sequence-2".to_owned());
        assert!(matches!(
            store.commit_non_success_collection(&changed_sequence, &result),
            Err(StoreError::Invariant(message)) if message.contains("provider sequence")
        ));
        let mut changed_profile = collection.clone();
        changed_profile.intake.profile_semantic_id = typed_digest("substituted-profile");
        assert!(matches!(
            store.commit_non_success_collection(&changed_profile, &result),
            Err(StoreError::Invariant(_))
        ));
        let mut changed_evaluator = collection.clone();
        changed_evaluator.intake.evaluator_artifact_digest = typed_digest("substituted-evaluator");
        assert!(matches!(
            store.commit_non_success_collection(&changed_evaluator, &result),
            Err(StoreError::Invariant(_))
        ));

        let replacement_source = uuid::Uuid::new_v4().to_string();
        append_fixture_admission(
            &mut store,
            &profile_digest,
            "fixture-a",
            &replacement_source,
        );
        let mut replacement_run = collection.run.clone();
        replacement_run.admission_id = Some(replacement_source);
        let replacement =
            fixture_collection(&mut store, replacement_run, collection.submission.clone());
        assert_ne!(
            replacement.intake.provider_admission_id,
            collection.intake.provider_admission_id
        );
        assert!(matches!(
            store.preflight_provider_intake(&collection.intake),
            Err(StoreError::Invariant(message)) if message.contains("not the current")
        ));
        let historical_after_replacement = store
            .provider_intake_acknowledgment(&collection.intake.idempotency_key)
            .expect("historical acknowledgment after provider replacement")
            .expect("replaced provider history remains reopenable");
        assert_eq!(historical_after_replacement.0, first_ack);
        assert!(matches!(
            store.commit_non_success_collection(&replacement, &result),
            Err(StoreError::ReplayConflict(_))
        ));

        let transaction = store.immediate_transaction().expect("revocation writer");
        let binding_event_id = uuid::Uuid::new_v4().to_string();
        let operation_id = uuid::Uuid::new_v4().to_string();
        insert_binding_event(
            &transaction,
            &BindingEventInput {
                binding_event_id: binding_event_id.clone(),
                instance_id: collection.run.instance_id.clone(),
                event_kind: "revoke".to_owned(),
                admission_id: None,
                binding_digest: collection.run.binding_digest.clone(),
                occurred_at: TIME.to_owned(),
                reason_code: Some("hostile_replay_test".to_owned()),
                detail: document(json!({})),
            },
        )
        .expect("revocation inserts");
        for phase in ["intent", "completed"] {
            insert_materialization_event(
                &transaction,
                &BindingMaterializationInput {
                    materialization_event_id: uuid::Uuid::new_v4().to_string(),
                    operation_id: operation_id.clone(),
                    instance_id: collection.run.instance_id.clone(),
                    binding_event_id: binding_event_id.clone(),
                    phase: phase.to_owned(),
                    occurred_at: TIME.to_owned(),
                    detail: document(json!({"phase": phase})),
                },
            )
            .expect("revocation materialization inserts");
        }
        transaction.commit().expect("revocation commits");
        assert!(matches!(
            store.preflight_provider_intake(&collection.intake),
            Err(StoreError::Invariant(message)) if message.contains("not the current")
        ));
        let historical = store
            .provider_intake_acknowledgment(&collection.intake.idempotency_key)
            .expect("historical acknowledgment query")
            .expect("historical acknowledgment remains");
        assert_eq!(historical.0, first_ack);
    }

    #[test]
    fn lossy_native_outcome_retains_partial_outer_bytes_without_report_admission() {
        let (mut store, profile_digest) = configured_store();
        let mut failed_run =
            bound_fixture_run(&mut store, "fixture-a", "partial-loss", &profile_digest);
        failed_run.acquisition_outcome = "output_too_large".to_owned();
        failed_run.resource_outcome = document(json!({
            "schema": "nq.run_resource_outcome.v1",
            "duration_ms": 7,
            "exit_code": null,
            "hard_limits": {
                "address_space_bytes_per_process": 1,
                "cpu_seconds_per_process": 1,
                "processes_per_execution_uid": 1,
                "open_files_per_process": 1,
                "file_bytes_per_regular_file": 1,
                "core_bytes": 0
            },
            "stdout_bytes_retained": 4,
            "stderr_bytes_retained": 2,
            "stderr_hex": "6f6b",
            "outcome": {"outcome": "output_too_large"},
        }));
        let mut collection = fixture_collection(&mut store, failed_run, None);
        collection.intake.raw_bytes = b"part".to_vec();
        let result = non_success_status(&collection.run.run_id, "fixture-a", "partial-loss");
        committed_parts(
            store
                .commit_non_success_collection(&collection, &result)
                .expect("lossy attempt commits exact intake"),
        );
        let row = store
            .provider_intake(&collection.intake.intake_id)
            .expect("provider intake query")
            .expect("provider intake exists");
        assert_eq!(row.native_outcome_kind, "output_too_large");
        let native: serde_json::Value =
            serde_json::from_slice(&row.native_outcome_json).expect("typed native outcome JSON");
        assert_eq!(
            native.pointer("/outcome/outcome").and_then(Value::as_str),
            Some("output_too_large")
        );
        assert_eq!(
            native.get("stdout_bytes_retained").and_then(Value::as_u64),
            Some(4)
        );
        assert_eq!(
            native.get("stderr_hex").and_then(Value::as_str),
            Some("6f6b")
        );
        assert!(native.get("incomplete").is_none());
        assert!(native.get("loss").is_none());
        assert_eq!(row.interpretation_kind, "unavailable");
        assert_eq!(
            store
                .provider_intake_raw_bytes(&collection.intake.intake_id)
                .expect("raw provider bytes"),
            Some(b"part".to_vec())
        );
        assert!(row.context_digest.starts_with("sha256:"));
        assert!(
            store
                .evidence_snapshot(&[])
                .expect("evidence query")
                .reports
                .is_empty()
        );
    }

    #[test]
    fn v3_upgrade_refuses_an_unrelated_valid_backup_with_a_different_logical_state() {
        let directory = tempdir().expect("temporary directory");
        let source_a = directory.path().join("schema-v3-a.db");
        let source_b = directory.path().join("schema-v3-b.db");
        let backup = directory.path().join("schema-v3-a.backup.db");
        write_empty_exact_v3(&source_a);
        write_empty_exact_v3(&source_b);

        // A and B are independently valid exact-v3 stores. The extra durable
        // fact makes their logical states different without corrupting B.
        let connection = Connection::open(&source_b).expect("reopen v3 source B");
        connection
            .execute(
                "INSERT INTO retention_tombstones (
                    tombstone_id, target_kind, target_id, target_digest,
                    reason_code, detail_json, created_at
                 ) VALUES ('after-backup', 'fixture', 'new-state', NULL,
                           'fixture_change', CAST('{}' AS BLOB), ?1)",
                [TIME],
            )
            .expect("append a valid source-B fact");
        drop(connection);
        drop(
            Store::open_v3_upgrade_source_read_only(&source_a).expect("source A is valid exact v3"),
        );
        drop(
            Store::open_v3_upgrade_source_read_only(&source_b).expect("source B is valid exact v3"),
        );
        let backup =
            Store::backup_v3_verified(&source_a, &backup).expect("verified backup of source A");

        let error = Store::upgrade_v3_to_v4(&source_b, &exact_v3_to_v4_receipt(&backup))
            .expect_err("source A's valid backup cannot authorize migration of source B");
        assert!(matches!(
            error,
            StoreError::Invariant(message) if message.contains("logical state")
        ));
        assert_eq!(Store::database_schema_version(&source_a).unwrap(), 3);
        assert_eq!(Store::database_schema_version(&source_b).unwrap(), 3);
        assert_eq!(Store::database_schema_version(&backup.path).unwrap(), 3);
    }

    #[test]
    fn v3_upgrade_receipt_has_closed_vocabulary_and_ordered_rfc3339_times() {
        let directory = tempdir().expect("temporary directory");
        let source = directory.path().join("schema-v3.db");
        let backup_path = directory.path().join("schema-v3.backup.db");
        write_empty_exact_v3(&source);
        let backup = Store::backup_v3_verified(&source, &backup_path).expect("verified v3 backup");
        let receipt = exact_v3_to_v4_receipt(&backup);

        let aliased_backup_path = directory.path().join("schema-v3.alias.db");
        std::fs::hard_link(&source, &aliased_backup_path).expect("hard-link source alias");
        let mut aliased_backup = receipt.clone();
        aliased_backup.backup_location = aliased_backup_path.to_string_lossy().into_owned();
        aliased_backup.backup_digest = sha256_file(&aliased_backup_path).unwrap();
        assert!(matches!(
            Store::upgrade_v3_to_v4(&source, &aliased_backup),
            Err(StoreError::Invariant(message)) if message.contains("distinct from the source")
        ));
        std::fs::remove_file(&aliased_backup_path).expect("remove hard-link fixture");

        let mut wrong_migration = receipt.clone();
        wrong_migration.migrations = document(json!(["schema_v3_to_v4_provider.sql"]));
        assert!(matches!(
            Store::upgrade_v3_to_v4(&source, &wrong_migration),
            Err(StoreError::Invariant(message)) if message.contains("migration vocabulary")
        ));

        let mut wrong_result = receipt.clone();
        wrong_result.result = "success".to_owned();
        assert!(matches!(
            Store::upgrade_v3_to_v4(&source, &wrong_result),
            Err(StoreError::Invariant(message)) if message.contains("exactly migrated")
        ));
        let mut current = Store::initialize_in_memory().expect("current store");
        assert!(matches!(
            current.append_upgrade_receipt(&wrong_result),
            Err(StoreError::Invariant(message)) if message.contains("exactly migrated")
        ));
        let forged_receipts: i64 = current
            .connection
            .query_row("SELECT COUNT(*) FROM upgrade_receipts", [], |row| {
                row.get(0)
            })
            .expect("count rejected receipt writes");
        assert_eq!(forged_receipts, 0);

        let mut omitted_verification = receipt.clone();
        omitted_verification.verification = document(json!({
            "integrity": "ok",
            "source_schema_version": 3,
            "source_schema_artifact_digest": SCHEMA_V3_ARTIFACT_DIGEST,
            "backup_reopened": true,
            "historical_provider_intake": "explicit_gap_only",
            "provider_intakes_synthesized": false,
        }));
        assert!(matches!(
            Store::upgrade_v3_to_v4(&source, &omitted_verification),
            Err(StoreError::Invariant(message)) if message.contains("closed vocabulary")
        ));

        let mut extended_verification = receipt.clone();
        extended_verification.verification = document(json!({
            "integrity": "ok",
            "source_schema_version": 3,
            "source_schema_artifact_digest": SCHEMA_V3_ARTIFACT_DIGEST,
            "backup_reopened": true,
            "historical_provider_intake": "explicit_gap_only",
            "provider_intakes_synthesized": false,
            "acknowledgments_synthesized": false,
            "waived": true,
        }));
        assert!(matches!(
            Store::upgrade_v3_to_v4(&source, &extended_verification),
            Err(StoreError::Invariant(message)) if message.contains("closed vocabulary")
        ));

        let mut malformed_time = receipt.clone();
        malformed_time.started_at = "not-a-time".to_owned();
        assert!(matches!(
            Store::upgrade_v3_to_v4(&source, &malformed_time),
            Err(StoreError::Invariant(message)) if message.contains("RFC 3339")
        ));

        let mut reversed_time = receipt;
        reversed_time.started_at = "2026-07-22T12:00:02Z".to_owned();
        reversed_time.finished_at = "2026-07-22T12:00:01Z".to_owned();
        assert!(matches!(
            Store::upgrade_v3_to_v4(&source, &reversed_time),
            Err(StoreError::Invariant(message)) if message.contains("precedes")
        ));
        assert_eq!(
            Store::database_schema_version(&source).unwrap(),
            3,
            "hostile receipts cannot partially migrate the source"
        );
    }

    #[test]
    fn exact_v3_upgrade_derives_provider_authority_but_not_intake_evidence() {
        let directory = tempdir().expect("temporary directory");
        let source = directory.path().join("schema-v3.db");
        let backup = directory.path().join("schema-v3.backup.db");
        let source_admission_id = uuid::Uuid::new_v4().to_string();
        let descriptor = document(json!({
            "profile_id": "fixture.health",
            "profile_version": "1",
        }));
        let profile_digest = descriptor.digest().to_owned();
        let admission = AdmissionInput {
            admission_id: source_admission_id.clone(),
            instance_id: "fixture-a".to_owned(),
            identity: fixture_identity(),
            execution_chain: document(json!({"artifacts": []})),
            profile_id: "fixture.health".to_owned(),
            profile_version: "1".to_owned(),
            profile_digest: profile_digest.clone(),
            capability_grant: document(json!([])),
            conformance: document(json!({"passed": true})),
            lock: document(json!({"source": "qualified-v3"})),
            admitted_at: TIME.to_owned(),
            operator_identity: document(json!({"uid": 991})),
        };
        {
            let mut connection = Connection::open(&source).expect("open v3 fixture");
            configure_connection(&connection, true).expect("configure v3 fixture");
            let transaction = connection.transaction().expect("v3 fixture transaction");
            transaction
                .execute_batch(SCHEMA_V3)
                .expect("apply exact v3 schema");
            transaction
                .execute(
                    "INSERT INTO schema_metadata (
                        singleton, product, schema_version,
                        schema_artifact_digest, initialized_at
                     ) VALUES (1, 'nq-ng', 3, ?1, ?2)",
                    params![SCHEMA_V3_ARTIFACT_DIGEST, TIME],
                )
                .expect("v3 metadata");
            transaction
                .execute(
                    "INSERT INTO profile_descriptor_snapshots (
                        profile_id, profile_version, profile_digest,
                        descriptor_json, recorded_at
                     ) VALUES ('fixture.health', '1', ?1, ?2, ?3)",
                    params![profile_digest, descriptor.as_bytes(), TIME],
                )
                .expect("v3 descriptor");
            let identity = &admission.identity;
            transaction
                .execute(
                    "INSERT INTO admission_records (
                        admission_id, instance_id, config_digest,
                        helper_artifact_digest, profile_semantic_id,
                        detector_identity_digest, evaluator_source_digest,
                        evaluator_artifact_digest, admission_context_digest,
                        execution_chain_json, profile_id, profile_version,
                        profile_digest, protocol_version, target_triple,
                        artifact_identity_method, platform_runtime_version,
                        capability_grant_json, conformance_json, lock_json,
                        admitted_at, operator_identity_json
                     ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10,
                               ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19,
                               ?20, ?21, ?22)",
                    params![
                        admission.admission_id,
                        admission.instance_id,
                        identity.config_digest.as_str(),
                        identity.helper_artifact_digest.as_str(),
                        identity.profile_semantic_id.as_str(),
                        identity.detector_identity_digest.as_str(),
                        identity.evaluator_source_digest.as_str(),
                        identity.evaluator_artifact_digest.as_str(),
                        identity.context_digest().expect("v3 admission context"),
                        admission.execution_chain.as_bytes(),
                        admission.profile_id,
                        admission.profile_version,
                        admission.profile_digest,
                        identity.protocol_version,
                        identity.target_triple,
                        identity.artifact_identity_method,
                        identity.platform_runtime_version,
                        admission.capability_grant.as_bytes(),
                        admission.conformance.as_bytes(),
                        admission.lock.as_bytes(),
                        admission.admitted_at,
                        admission.operator_identity.as_bytes(),
                    ],
                )
                .expect("v3 admission");
            let mut historical_run = run("fixture-a", "migrated-v3", &profile_digest);
            historical_run.admission_id = Some(source_admission_id.clone());
            insert_run(&transaction, &historical_run).expect("v3 watcher run");
            let mut historical_report = report(
                "fixture-a",
                "migrated-v3",
                &profile_digest,
                document(json!({"source": "qualified-v3"})),
            );
            historical_report.next_checkpoint =
                Some(document(json!({"cursor": "historical-v3-only"})));
            let raw_bytes = historical_report.canonical_report.as_bytes().to_vec();
            transaction
                .execute(
                    "INSERT INTO raw_submissions (
                        submission_id, run_id, raw_bytes, raw_sha256, received_at,
                        protocol_outcome, admission_outcome, rejection_code
                     ) VALUES (?1, ?2, ?3, ?4, ?5, 'valid_report', 'admitted', NULL)",
                    params![
                        "submission-migrated-v3",
                        historical_run.run_id,
                        raw_bytes,
                        sha256_digest(historical_report.canonical_report.as_bytes()),
                        TIME,
                    ],
                )
                .expect("v3 raw admitted submission");
            let admission_context_digest = admission
                .identity
                .context_digest()
                .expect("v3 admission context");
            insert_report(
                &transaction,
                "submission-migrated-v3",
                &historical_report,
                &admission_context_digest,
            )
            .expect("v3 admitted report with historical checkpoint");
            insert_status_event(
                &transaction,
                &StatusEventInput {
                    status_event_id: "status-migrated-v3".to_owned(),
                    component_kind: "instance".to_owned(),
                    component_id: "fixture-a".to_owned(),
                    state: "healthy".to_owned(),
                    code: "report_complete".to_owned(),
                    detail: document(json!({
                        "schema": "nq.collection_outcome.v2",
                        "instance_id": "fixture-a",
                        "run_id": historical_run.run_id,
                        "result": {
                            "outcome": "admitted",
                            "report_id": historical_report.report_id,
                            "report_status": historical_report.report_status,
                            "semantic_digest": historical_report.canonical_report.digest(),
                            "evaluations": [],
                        },
                    })),
                    observed_at: TIME.to_owned(),
                },
                Some(&historical_run.run_id),
            )
            .expect("v3 run result");
            transaction.commit().expect("commit exact v3 fixture");
        }
        assert_eq!(
            Store::database_schema_version(&source).expect("v3 version"),
            3
        );
        let backup_artifact =
            Store::backup_v3_verified(&source, &backup).expect("verified v3 backup");
        let receipt = UpgradeReceiptInput {
            receipt_id: "upgrade-v3-v4-provider".to_owned(),
            from_schema_version: 3,
            to_schema_version: 4,
            migrations: document(json!(["schema_v3_to_v4_provider_intake"])),
            binary_digest: digest("migration-binary"),
            backup_digest: backup_artifact.sha256.clone(),
            backup_location: backup.to_string_lossy().into_owned(),
            started_at: TIME.to_owned(),
            finished_at: TIME.to_owned(),
            result: "migrated".to_owned(),
            operator_identity: document(json!({"uid": 991})),
            verification: document(json!({
                "integrity": "ok",
                "source_schema_version": 3,
                "source_schema_artifact_digest": SCHEMA_V3_ARTIFACT_DIGEST,
                "backup_reopened": true,
                "historical_provider_intake": "explicit_gap_only",
                "provider_intakes_synthesized": false,
                "acknowledgments_synthesized": false,
            })),
        };
        Store::upgrade_v3_to_v4(&source, &receipt).expect("exact v3 upgrades to v4");
        let migrated =
            Store::open_v4_upgrade_source_read_only(&source).expect("migrated v4 reopens");
        assert_eq!(
            Store::database_schema_version(&source).expect("v4 version"),
            4
        );
        assert_eq!(
            Store::database_schema_version(&backup).expect("backup version"),
            3
        );
        let provider = migrated
            .provider_admission_for_source(&source_admission_id)
            .expect("migrated provider query")
            .expect("migrated provider admission derived");
        assert_ne!(provider.provider_admission_id, source_admission_id);
        assert_eq!(provider.provider_admission_id, provider.contract_digest);
        assert_eq!(provider.source_admitted_at, TIME);
        assert_eq!(provider.derivation_kind, "schema_v3_migration");
        chrono::DateTime::parse_from_rfc3339(&provider.derived_at)
            .expect("migration derivation time is exact RFC 3339");
        let contract: serde_json::Value =
            serde_json::from_slice(&provider.contract_json).expect("provider contract JSON");
        assert!(contract.get("source_admitted_at").is_none());
        assert!(contract.get("derived_at").is_none());
        assert!(contract.get("derivation_kind").is_none());
        assert!(
            migrated
                .provider_intakes_bounded(10, None)
                .expect("intakes")
                .is_empty()
        );
        let gaps = migrated
            .legacy_provider_intake_gaps_bounded(10, None)
            .expect("legacy gaps");
        assert_eq!(gaps.len(), 1);
        assert_eq!(gaps[0].run_id, "run-migrated-v3");
        assert_eq!(provider.derived_at, gaps[0].migrated_at);
        let acknowledgment_count: i64 = migrated
            .connection
            .query_row(
                "SELECT COUNT(*) FROM provider_intake_acknowledgments",
                [],
                |row| row.get(0),
            )
            .expect("acknowledgment count");
        assert_eq!(acknowledgment_count, 0);
        let historical_checkpoint: Vec<u8> = migrated
            .connection
            .query_row(
                "SELECT next_checkpoint_json FROM admitted_reports
                 WHERE report_id = 'report-migrated-v3'",
                [],
                |row| row.get(0),
            )
            .expect("historical v3 checkpoint remains preserved");
        assert_eq!(
            serde_json::from_slice::<Value>(&historical_checkpoint)
                .expect("decode preserved historical checkpoint"),
            json!({"cursor": "historical-v3-only"})
        );
        assert!(
            migrated
                .latest_checkpoint("fixture-a", &digest("checkpoint-fixture-a"))
                .expect("query migrated v3 checkpoint eligibility")
                .is_none(),
            "a migrated checkpoint without a real provider acknowledgment cannot advance live intake"
        );
        validate_v4_upgrade_source_connection(&migrated.connection).expect("migrated v4 validates");
    }

    #[test]
    fn diagnostic_artifact_import_preserves_commitment_availability_and_corruption_states() {
        let directory = tempdir().expect("temporary directory");
        let database = directory.path().join("artifact.db");
        let mut store = Store::initialize(&database).expect("store initializes");
        let artifact_id = typed_digest("artifact-identity-not-full-byte-digest");
        let artifact = document(json!({
            "schema": "nq.diagnostic_execution.v1",
            "artifact_id": artifact_id.as_str(),
            "outcome": "fixture",
        }));
        assert_ne!(artifact_id.as_str(), artifact.digest());
        let receipt = store
            .import_diagnostic_artifact(&DiagnosticArtifactImportInput {
                import_id: "import-initial".to_owned(),
                artifact_id: artifact_id.clone(),
                contract_schema: "nq.diagnostic_execution.v1".to_owned(),
                canonical_bytes: artifact.clone(),
                imported_at: TIME.to_owned(),
            })
            .expect("exact artifact import commits");
        assert_eq!(
            receipt.disposition,
            DiagnosticArtifactImportDisposition::Committed
        );
        assert_eq!(receipt.canonical_bytes_sha256.as_str(), artifact.digest());
        let replay = store
            .import_diagnostic_artifact(&DiagnosticArtifactImportInput {
                import_id: "import-initial".to_owned(),
                artifact_id: artifact_id.clone(),
                contract_schema: "nq.diagnostic_execution.v1".to_owned(),
                canonical_bytes: artifact.clone(),
                imported_at: "2026-07-28T12:00:30Z".to_owned(),
            })
            .expect("same import operation reopens its first committed receipt");
        assert_eq!(replay, receipt);
        drop(store);

        let mut store = Store::open(&database).expect("store reopens after restart");
        let DiagnosticArtifactLookup::Found(access) = store
            .diagnostic_artifact(&artifact_id, &["nq.diagnostic_execution.v1"])
            .expect("artifact lookup")
        else {
            panic!("artifact commitment disappeared");
        };
        assert_eq!(
            access.schema_support,
            DiagnosticArtifactSchemaSupport::Supported
        );
        assert_eq!(
            access.commitment.canonical_bytes_sha256.as_str(),
            artifact.digest()
        );
        assert!(matches!(
            access.byte_state,
            DiagnosticArtifactByteState::VerifiedAvailable { canonical_bytes }
                if canonical_bytes == artifact
        ));
        let DiagnosticArtifactLookup::Found(unsupported) = store
            .diagnostic_artifact(&artifact_id, &[])
            .expect("unsupported-schema lookup")
        else {
            panic!("artifact commitment disappeared");
        };
        assert!(matches!(
            unsupported.schema_support,
            DiagnosticArtifactSchemaSupport::Unsupported { contract_schema }
                if contract_schema == "nq.diagnostic_execution.v1"
        ));
        assert!(matches!(
            unsupported.byte_state,
            DiagnosticArtifactByteState::VerifiedAvailable { .. }
        ));

        // Simulate loss below the typed API while restoring the exact schema
        // definition. The commitment remains valid and lookup must not invent
        // bytes or report NotFound.
        let delete_trigger: String = store
            .connection
            .query_row(
                "SELECT sql FROM sqlite_schema
                 WHERE type = 'trigger'
                   AND name = 'immutable_diagnostic_artifact_payloads_delete'",
                [],
                |row| row.get(0),
            )
            .expect("capture exact delete trigger");
        store
            .connection
            .execute_batch(
                "DROP TRIGGER immutable_diagnostic_artifact_payloads_delete;
                 DELETE FROM diagnostic_artifact_payloads;",
            )
            .expect("simulate payload loss");
        store
            .connection
            .execute_batch(&delete_trigger)
            .expect("restore exact delete trigger");
        store.validate().expect("commitment-only store validates");
        let DiagnosticArtifactLookup::Found(unavailable) = store
            .diagnostic_artifact(&artifact_id, &["nq.diagnostic_execution.v1"])
            .expect("unavailable lookup")
        else {
            panic!("artifact commitment disappeared");
        };
        assert_eq!(
            unavailable.byte_state,
            DiagnosticArtifactByteState::CommittedUnavailable
        );
        let rematerialized = store
            .import_diagnostic_artifact(&DiagnosticArtifactImportInput {
                import_id: "import-rematerialize".to_owned(),
                artifact_id: artifact_id.clone(),
                contract_schema: "nq.diagnostic_execution.v1".to_owned(),
                canonical_bytes: artifact.clone(),
                imported_at: "2026-07-28T12:01:00Z".to_owned(),
            })
            .expect("matching exact bytes rematerialize");
        assert_eq!(
            rematerialized.disposition,
            DiagnosticArtifactImportDisposition::Rematerialized
        );

        let corrupt_id = typed_digest("corrupt-artifact-identity");
        let corrupt = document(json!({
            "schema": "nq.diagnostic_execution.v1",
            "artifact_id": corrupt_id.as_str(),
            "outcome": "fixture",
        }));
        store
            .import_diagnostic_artifact(&DiagnosticArtifactImportInput {
                import_id: "import-corrupt".to_owned(),
                artifact_id: corrupt_id.clone(),
                contract_schema: "nq.diagnostic_execution.v1".to_owned(),
                canonical_bytes: corrupt,
                imported_at: TIME.to_owned(),
            })
            .expect("second artifact commits");
        let update_trigger: String = store
            .connection
            .query_row(
                "SELECT sql FROM sqlite_schema
                 WHERE type = 'trigger'
                   AND name = 'immutable_diagnostic_artifact_payloads_update'",
                [],
                |row| row.get(0),
            )
            .expect("capture exact update trigger");
        store
            .connection
            .execute_batch(
                "DROP TRIGGER immutable_diagnostic_artifact_payloads_update;
                 UPDATE diagnostic_artifact_payloads
                 SET canonical_bytes = CAST(
                    '{\"schema\":\"nq.diagnostic_execution.v1\"}' AS BLOB
                 )
                 WHERE artifact_id = (SELECT artifact_id
                    FROM imported_diagnostic_artifact_origins
                    WHERE import_id = 'import-corrupt');",
            )
            .expect("simulate corrupt bytes");
        store
            .connection
            .execute_batch(&update_trigger)
            .expect("restore exact update trigger");
        store
            .validate()
            .expect("corruption remains an access state");
        let DiagnosticArtifactLookup::Found(corrupt_access) = store
            .diagnostic_artifact(&corrupt_id, &["nq.diagnostic_execution.v1"])
            .expect("corrupt lookup")
        else {
            panic!("corrupt artifact commitment disappeared");
        };
        assert!(matches!(
            corrupt_access.byte_state,
            DiagnosticArtifactByteState::Corrupt { .. }
        ));
    }

    #[test]
    fn unavailable_import_is_custody_only_and_exact_import_rematerializes_it() {
        let mut store = Store::initialize_in_memory().expect("store initializes");
        let artifact_id = typed_digest("unavailable-artifact");
        let artifact = document(json!({
            "schema": "nq.diagnostic_execution.v1",
            "artifact_id": artifact_id.as_str(),
        }));
        let commitment = store
            .import_unavailable_diagnostic_artifact(&UnavailableDiagnosticArtifactImportInput {
                import_id: "unavailable-import".to_owned(),
                artifact_id: artifact_id.clone(),
                contract_schema: "nq.diagnostic_execution.v1".to_owned(),
                canonical_bytes_sha256: Sha256Digest::parse(artifact.digest().to_owned())
                    .expect("typed full-byte digest"),
                canonical_bytes_length: u64::try_from(artifact.as_bytes().len())
                    .expect("fixture length"),
                imported_at: TIME.to_owned(),
            })
            .expect("unavailable commitment imports");
        assert_eq!(
            commitment.disposition,
            DiagnosticArtifactImportDisposition::CommittedUnavailable
        );
        let DiagnosticArtifactLookup::Found(unavailable) = store
            .diagnostic_artifact(&artifact_id, &["nq.diagnostic_execution.v1"])
            .expect("unavailable lookup")
        else {
            panic!("unavailable commitment missing");
        };
        assert!(matches!(
            unavailable.commitment.origin,
            DiagnosticArtifactOrigin::Imported { import_id, .. }
                if import_id == "unavailable-import"
        ));
        assert_eq!(
            unavailable.byte_state,
            DiagnosticArtifactByteState::CommittedUnavailable
        );
        assert!(
            store
                .diagnostic_artifact_id_for_run("run-that-never-existed")
                .expect("local lookup")
                .is_none(),
            "custody-only import became a local execution origin"
        );
        let rematerialized = store
            .import_diagnostic_artifact(&DiagnosticArtifactImportInput {
                import_id: "available-import".to_owned(),
                artifact_id: artifact_id.clone(),
                contract_schema: "nq.diagnostic_execution.v1".to_owned(),
                canonical_bytes: artifact,
                imported_at: "2026-07-28T12:01:00Z".to_owned(),
            })
            .expect("exact bytes rematerialize");
        assert_eq!(
            rematerialized.disposition,
            DiagnosticArtifactImportDisposition::Rematerialized
        );
    }

    #[test]
    fn imported_receipts_reject_hostile_cross_links_and_field_substitution_after_restart() {
        let mutations = [
            "artifact_cross_link",
            "contract",
            "digest",
            "length",
            "time",
            "outcome",
        ];
        for mutation in mutations {
            let directory = tempdir().expect("temporary directory");
            let database = directory.path().join(format!("{mutation}.db"));
            let mut store = Store::initialize(&database).expect("store initializes");
            let primary_artifact_id = typed_digest(&format!("{mutation}-artifact-a"));
            let artifact_a = document(json!({
                "schema": "nq.diagnostic_execution.v1",
                "artifact_id": primary_artifact_id.as_str(),
            }));
            store
                .import_diagnostic_artifact(&DiagnosticArtifactImportInput {
                    import_id: "import-a".to_owned(),
                    artifact_id: primary_artifact_id,
                    contract_schema: "nq.diagnostic_execution.v1".to_owned(),
                    canonical_bytes: artifact_a,
                    imported_at: TIME.to_owned(),
                })
                .expect("first import");
            let cross_link_target_id = typed_digest(&format!("{mutation}-artifact-b"));
            let artifact_b = document(json!({
                "schema": "nq.diagnostic_execution.v1",
                "artifact_id": cross_link_target_id.as_str(),
            }));
            store
                .import_diagnostic_artifact(&DiagnosticArtifactImportInput {
                    import_id: "import-b".to_owned(),
                    artifact_id: cross_link_target_id.clone(),
                    contract_schema: "nq.diagnostic_execution.v1".to_owned(),
                    canonical_bytes: artifact_b,
                    imported_at: "2026-07-28T12:01:00Z".to_owned(),
                })
                .expect("second import");
            let trigger: String = store
                .connection
                .query_row(
                    "SELECT sql FROM sqlite_schema
                     WHERE type = 'trigger'
                       AND name = 'immutable_diagnostic_artifact_import_events_update'",
                    [],
                    |row| row.get(0),
                )
                .expect("capture receipt update trigger");
            store
                .connection
                .execute_batch("DROP TRIGGER immutable_diagnostic_artifact_import_events_update;")
                .expect("drop receipt trigger below typed API");
            match mutation {
                "artifact_cross_link" => {
                    store
                        .connection
                        .execute(
                            "UPDATE diagnostic_artifact_import_events
                             SET artifact_id = ?1 WHERE import_id = 'import-a'",
                            [cross_link_target_id.as_str()],
                        )
                        .expect("cross-link receipt");
                }
                "contract" => {
                    store
                        .connection
                        .execute(
                            "UPDATE diagnostic_artifact_import_events
                             SET contract_schema = 'nq.hostile.v1'
                             WHERE import_id = 'import-a'",
                            [],
                        )
                        .expect("substitute contract");
                }
                "digest" => {
                    store
                        .connection
                        .execute(
                            "UPDATE diagnostic_artifact_import_events
                             SET canonical_bytes_sha256 = ?1
                             WHERE import_id = 'import-a'",
                            [typed_digest("hostile-receipt-digest").as_str()],
                        )
                        .expect("substitute digest");
                }
                "length" => {
                    store
                        .connection
                        .execute(
                            "UPDATE diagnostic_artifact_import_events
                             SET canonical_bytes_length = canonical_bytes_length + 1
                             WHERE import_id = 'import-a'",
                            [],
                        )
                        .expect("substitute length");
                }
                "time" => {
                    store
                        .connection
                        .execute(
                            "UPDATE diagnostic_artifact_import_events
                             SET imported_at = '2026-07-28T13:00:00Z'
                             WHERE import_id = 'import-a'",
                            [],
                        )
                        .expect("substitute time");
                }
                "outcome" => {
                    store
                        .connection
                        .execute(
                            "UPDATE diagnostic_artifact_import_events
                             SET outcome = 'committed_unavailable'
                             WHERE import_id = 'import-a'",
                            [],
                        )
                        .expect("substitute outcome");
                }
                _ => unreachable!(),
            }
            store
                .connection
                .execute_batch(&trigger)
                .expect("restore receipt trigger");
            drop(store);

            assert!(matches!(
                Store::open(&database),
                Err(StoreError::Integrity(message))
                    if message.contains("does not exactly correspond")
            ));
        }
    }

    #[test]
    fn local_artifact_completion_accepts_equivalent_rfc3339_spelling_only() {
        let directory = tempdir().expect("temporary directory");
        let database = directory.path().join("equivalent-completion-time.db");
        let mut store = Store::initialize(&database).expect("store initializes");
        let profile_digest = append_fixture_descriptor(&mut store);
        let collection =
            rejected_fixture_collection(&mut store, "fixture-a", "exact-second", &profile_digest);
        let result = non_success_status(&collection.run.run_id, "fixture-a", "exact-second");
        let mut artifact = run_only_diagnostic_artifact(&collection, "exact-second");

        let mut shifted = artifact.clone();
        shifted.canonical_bytes = document(json!({
            "schema": "nq.diagnostic_execution.v1",
            "artifact_id": shifted.artifact_id.as_str(),
            "run_id": collection.run.run_id,
            "request_id": collection.run.request_id,
            "profile": {
                "id": collection.run.profile_id,
                "version": collection.run.profile_version,
                "digest": collection.run.profile_digest,
            },
            "completed_at": "2026-07-16T12:00:00.001Z",
            "fixture": "exact-second",
        }));
        assert!(matches!(
            store.commit_non_success_collection_with_artifact(
                &collection,
                &result,
                Some(&shifted),
            ),
            Err(StoreError::Invariant(message))
                if message.contains("completion time differs")
        ));

        artifact.canonical_bytes = document(json!({
            "schema": "nq.diagnostic_execution.v1",
            "artifact_id": artifact.artifact_id.as_str(),
            "run_id": collection.run.run_id,
            "request_id": collection.run.request_id,
            "profile": {
                "id": collection.run.profile_id,
                "version": collection.run.profile_version,
                "digest": collection.run.profile_digest,
            },
            "completed_at": "2026-07-16T12:00:00Z",
            "fixture": "exact-second",
        }));
        store
            .commit_non_success_collection_with_artifact(&collection, &result, Some(&artifact))
            .expect("equivalent exact-second completion spellings commit");
        store.validate().expect("exact-second artifact validates");
    }

    #[test]
    fn run_only_diagnostic_artifact_preserves_provenance_and_replay_identity() {
        let directory = tempdir().expect("temporary directory");
        let database = directory.path().join("run-only-artifact.db");
        let mut store = Store::initialize(&database).expect("store initializes");
        let profile_digest = append_fixture_descriptor(&mut store);
        let collection =
            rejected_fixture_collection(&mut store, "fixture-a", "run-only", &profile_digest);
        let result = non_success_status(&collection.run.run_id, "fixture-a", "run-only");
        let artifact = run_only_diagnostic_artifact(&collection, "run-only");

        let mut future_completion = artifact.clone();
        future_completion.local_origin.completed_at = "2099-01-01T00:00:00Z".to_owned();
        future_completion.canonical_bytes = document(json!({
            "schema": "nq.diagnostic_execution.v1",
            "artifact_id": future_completion.artifact_id.as_str(),
            "run_id": collection.run.run_id,
            "request_id": collection.run.request_id,
            "profile": {
                "id": collection.run.profile_id,
                "version": collection.run.profile_version,
                "digest": collection.run.profile_digest,
            },
            "completed_at": future_completion.local_origin.completed_at,
            "fixture": "run-only",
        }));
        assert!(matches!(
            store.commit_non_success_collection_with_artifact(
                &collection,
                &result,
                Some(&future_completion),
            ),
            Err(StoreError::Integrity(message))
                if message.contains("completes after its custody commitment")
        ));

        let mut falsely_evaluated = artifact.clone();
        falsely_evaluated.local_origin.evaluation_id = Some("evaluation-that-never-ran".to_owned());
        assert!(matches!(
            store.commit_non_success_collection_with_artifact(
                &collection,
                &result,
                Some(&falsely_evaluated),
            ),
            Err(StoreError::Invariant(message))
                if message.contains("cannot claim an evaluation origin")
        ));

        let mut substituted = artifact.clone();
        substituted.canonical_bytes = document(json!({
            "schema": "nq.diagnostic_execution.v1",
            "artifact_id": substituted.artifact_id.as_str(),
            "run_id": collection.run.run_id,
            "request_id": "request-substituted",
            "profile": {
                "id": collection.run.profile_id,
                "version": collection.run.profile_version,
                "digest": collection.run.profile_digest,
            },
            "completed_at": TIME,
        }));
        assert!(matches!(
            store.commit_non_success_collection_with_artifact(
                &collection,
                &result,
                Some(&substituted),
            ),
            Err(StoreError::Invariant(message))
                if message.contains("run, request, or profile provenance")
        ));
        assert_eq!(
            store
                .diagnostic_artifact_id_for_run(&collection.run.run_id)
                .expect("failed provenance lookup"),
            None
        );

        let committed = store
            .commit_non_success_collection_with_artifact(&collection, &result, Some(&artifact))
            .expect("run-only diagnostic artifact commits");
        assert_eq!(
            committed.diagnostic_artifact_id,
            Some(artifact.artifact_id.clone())
        );
        assert!(matches!(
            committed.intake,
            ProviderIntakeCommit::Committed { .. }
        ));
        let DiagnosticArtifactLookup::Found(access) = store
            .diagnostic_artifact(&artifact.artifact_id, &["nq.diagnostic_execution.v1"])
            .expect("run-only artifact lookup")
        else {
            panic!("run-only artifact commitment is missing")
        };
        assert!(matches!(
            access.commitment.origin,
            DiagnosticArtifactOrigin::Local {
                run_id,
                evaluation_id: None,
                completed_at,
            } if run_id == collection.run.run_id && completed_at == TIME
        ));
        assert!(matches!(
            access.byte_state,
            DiagnosticArtifactByteState::VerifiedAvailable { canonical_bytes }
                if canonical_bytes == artifact.canonical_bytes
        ));
        assert_eq!(
            store
                .collection_result_for_run(&collection.run.run_id)
                .expect("run result lookup"),
            Some(result.status.detail.clone())
        );
        store.validate().expect("run-only artifact validates");
        drop(store);

        let mut reopened = Store::open(&database).expect("store reopens");
        let replayed = reopened
            .commit_non_success_collection_with_artifact(&collection, &result, Some(&artifact))
            .expect("exact non-success intake replays");
        assert_eq!(
            replayed.diagnostic_artifact_id,
            Some(artifact.artifact_id.clone())
        );
        assert!(matches!(
            replayed.intake,
            ProviderIntakeCommit::Replayed { .. }
        ));

        let historical =
            rejected_fixture_collection(&mut reopened, "fixture-a", "no-artifact", &profile_digest);
        let historical_result =
            non_success_status(&historical.run.run_id, "fixture-a", "no-artifact");
        assert!(matches!(
            reopened
                .commit_non_success_collection(&historical, &historical_result)
                .expect("historical non-success commits without artifact"),
            ProviderIntakeCommit::Committed { .. }
        ));
        let candidate = run_only_diagnostic_artifact(&historical, "no-artifact");
        let replay_without_synthesis = reopened
            .commit_non_success_collection_with_artifact(
                &historical,
                &historical_result,
                Some(&candidate),
            )
            .expect("historical non-success replays");
        assert_eq!(replay_without_synthesis.diagnostic_artifact_id, None);
        assert!(matches!(
            replay_without_synthesis.intake,
            ProviderIntakeCommit::Replayed { .. }
        ));
        assert_eq!(
            reopened
                .diagnostic_artifact(&candidate.artifact_id, &["nq.diagnostic_execution.v1"])
                .expect("candidate lookup"),
            DiagnosticArtifactLookup::NotFound
        );
    }

    #[test]
    fn run_only_artifact_failure_after_insertion_rolls_back_every_row() {
        let (mut store, profile_digest) = configured_store();
        let collection =
            rejected_fixture_collection(&mut store, "fixture-a", "rollback", &profile_digest);
        let result = non_success_status(&collection.run.run_id, "fixture-a", "rollback");
        let artifact = run_only_diagnostic_artifact(&collection, "rollback");

        FAIL_NON_SUCCESS_AFTER_ARTIFACT_INSERT.with(|fail| fail.set(true));
        assert!(matches!(
            store.commit_non_success_collection_with_artifact(
                &collection,
                &result,
                Some(&artifact),
            ),
            Err(StoreError::Invariant(message))
                if message.contains("injected failure after non-success")
        ));

        let identities = [
            (
                "provider_intake_attempts",
                "intake_id",
                collection.intake.intake_id.as_str(),
            ),
            (
                "local_watcher_provider_intakes",
                "run_id",
                collection.run.run_id.as_str(),
            ),
            ("watcher_runs", "run_id", collection.run.run_id.as_str()),
            ("raw_submissions", "run_id", collection.run.run_id.as_str()),
            ("refusals", "run_id", collection.run.run_id.as_str()),
            (
                "diagnostic_artifact_commitments",
                "artifact_id",
                artifact.artifact_id.as_str(),
            ),
            (
                "diagnostic_artifact_payloads",
                "artifact_id",
                artifact.artifact_id.as_str(),
            ),
            (
                "local_diagnostic_artifact_origins",
                "artifact_id",
                artifact.artifact_id.as_str(),
            ),
            ("status_events", "run_id", collection.run.run_id.as_str()),
            (
                "provider_intake_acknowledgments",
                "run_id",
                collection.run.run_id.as_str(),
            ),
        ];
        for (table, column, identity) in identities {
            let count: i64 = store
                .connection
                .query_row(
                    &format!("SELECT COUNT(*) FROM {table} WHERE {column} = ?1"),
                    [identity],
                    |row| row.get(0),
                )
                .unwrap_or_else(|error| panic!("count {table}.{column}: {error}"));
            assert_eq!(count, 0, "{table}.{column} survived rollback");
        }
        assert_eq!(
            store
                .diagnostic_artifact(&artifact.artifact_id, &["nq.diagnostic_execution.v1"])
                .expect("rolled-back artifact lookup"),
            DiagnosticArtifactLookup::NotFound
        );
        store.validate().expect("rolled-back store remains valid");
    }

    #[test]
    fn local_diagnostic_artifact_is_atomic_with_its_run_and_evaluation() {
        let (mut store, profile_digest) = configured_store();
        let (failed_run, failed_artifact, failed) = commit_diagnostic_artifact_fixture(
            &mut store,
            "diagnostic-mismatch",
            &profile_digest,
            "evaluation-not-in-this-completion",
        );
        assert!(matches!(
            failed,
            Err(StoreError::Invariant(message))
                if message.contains("exactly one evaluation in the same completion")
        ));
        let failed_run_count: i64 = store
            .connection
            .query_row(
                "SELECT COUNT(*) FROM watcher_runs WHERE run_id = ?1",
                [&failed_run],
                |row| row.get(0),
            )
            .expect("failed run count");
        assert_eq!(failed_run_count, 0);
        assert_eq!(
            store
                .diagnostic_artifact(&failed_artifact, &["nq.diagnostic_execution.v1"])
                .expect("failed artifact lookup"),
            DiagnosticArtifactLookup::NotFound
        );

        let expected_evaluation = "evaluation-diagnostic-atomic";
        let (run_id, artifact_id, committed) = commit_diagnostic_artifact_fixture(
            &mut store,
            "diagnostic-atomic",
            &profile_digest,
            expected_evaluation,
        );
        assert!(matches!(
            committed,
            Ok(ProviderIntakeCommit::Committed { .. })
        ));
        assert_eq!(
            store
                .diagnostic_artifact_id_for_run(&run_id)
                .expect("artifact-by-run lookup"),
            Some(artifact_id.clone())
        );
        let DiagnosticArtifactLookup::Found(access) = store
            .diagnostic_artifact(&artifact_id, &["nq.diagnostic_execution.v1"])
            .expect("local artifact lookup")
        else {
            panic!("local artifact commitment missing");
        };
        assert!(matches!(
            access.commitment.origin,
            DiagnosticArtifactOrigin::Local {
                run_id: origin_run,
                evaluation_id,
                completed_at,
            } if origin_run == run_id
                && evaluation_id.as_deref() == Some(expected_evaluation)
                && completed_at == TIME
        ));
        assert!(matches!(
            access.byte_state,
            DiagnosticArtifactByteState::VerifiedAvailable { .. }
        ));
        let origin = store
            .evaluation_origin(expected_evaluation)
            .expect("evaluation origin lookup")
            .expect("evaluation origin");
        assert_eq!(origin.evaluation_id, expected_evaluation);
        assert!(origin.evaluation_sequence > 0);
        assert_eq!(origin.trigger_run_id, Some(run_id));
        store.validate().expect("atomic artifact store validates");
    }

    #[test]
    fn local_artifact_provenance_rejects_swapped_run_and_evaluation_origins() {
        let (mut store, profile_digest) = configured_store();
        let (run_a, artifact_a, committed_a) = commit_diagnostic_artifact_fixture(
            &mut store,
            "origin-a",
            &profile_digest,
            "evaluation-origin-a",
        );
        let (run_b, artifact_b, committed_b) = commit_diagnostic_artifact_fixture(
            &mut store,
            "origin-b",
            &profile_digest,
            "evaluation-origin-b",
        );
        assert!(matches!(
            (committed_a, committed_b),
            (
                Ok(ProviderIntakeCommit::Committed { .. }),
                Ok(ProviderIntakeCommit::Committed { .. })
            )
        ));

        let delete_trigger: String = store
            .connection
            .query_row(
                "SELECT sql FROM sqlite_schema
                 WHERE type = 'trigger'
                   AND name = 'immutable_local_diagnostic_artifact_origins_delete'",
                [],
                |row| row.get(0),
            )
            .expect("capture local-origin delete trigger");
        store
            .connection
            .execute_batch(
                "DROP TRIGGER immutable_local_diagnostic_artifact_origins_delete;
                 DELETE FROM local_diagnostic_artifact_origins;",
            )
            .expect("remove origins below the typed API");
        store
            .connection
            .execute(
                "INSERT INTO local_diagnostic_artifact_origins (
                    artifact_id, run_id, evaluation_id, completed_at
                 ) VALUES (?1, ?2, 'evaluation-origin-b', ?3)",
                params![artifact_a.as_str(), run_b, TIME],
            )
            .expect("substitute artifact A origin");
        store
            .connection
            .execute(
                "INSERT INTO local_diagnostic_artifact_origins (
                    artifact_id, run_id, evaluation_id, completed_at
                 ) VALUES (?1, ?2, 'evaluation-origin-a', ?3)",
                params![artifact_b.as_str(), run_a, TIME],
            )
            .expect("substitute artifact B origin");
        store
            .connection
            .execute_batch(&delete_trigger)
            .expect("restore local-origin delete trigger");

        assert!(matches!(
            store.validate(),
            Err(StoreError::Integrity(message))
                if message.contains("provenance is invalid")
                    && message.contains("run, request, or profile provenance")
        ));
    }

    #[test]
    fn local_artifact_provenance_rejects_substituted_completion_time() {
        let (mut store, profile_digest) = configured_store();
        let (_, artifact_id, committed) = commit_diagnostic_artifact_fixture(
            &mut store,
            "completion-time",
            &profile_digest,
            "evaluation-completion-time",
        );
        assert!(matches!(
            committed,
            Ok(ProviderIntakeCommit::Committed { .. })
        ));
        let trigger: String = store
            .connection
            .query_row(
                "SELECT sql FROM sqlite_schema
                 WHERE type = 'trigger'
                   AND name = 'immutable_local_diagnostic_artifact_origins_update'",
                [],
                |row| row.get(0),
            )
            .expect("capture local-origin update trigger");
        store
            .connection
            .execute_batch("DROP TRIGGER immutable_local_diagnostic_artifact_origins_update;")
            .expect("drop local-origin update trigger");
        store
            .connection
            .execute(
                "UPDATE local_diagnostic_artifact_origins
                 SET completed_at = '2026-07-28T13:00:00Z'
                 WHERE artifact_id = ?1",
                [artifact_id.as_str()],
            )
            .expect("substitute completion time below typed API");
        store
            .connection
            .execute_batch(&trigger)
            .expect("restore local-origin update trigger");

        assert!(matches!(
            store.validate(),
            Err(StoreError::Integrity(message))
                if message.contains("provenance is invalid")
                    && message.contains("completion time")
        ));
    }

    #[test]
    fn exact_v4_upgrade_adds_empty_artifact_custody_without_synthesis() {
        let directory = tempdir().expect("temporary directory");
        let source = directory.path().join("source-v4.db");
        let backup_path = directory.path().join("backup-v4.db");
        write_empty_exact_v4(&source);
        let backup = Store::backup_v4_verified(&source, &backup_path).expect("verified v4 backup");
        let receipt = exact_v4_to_v5_receipt(&backup);
        let migrated = Store::upgrade_v4_to_v5(&source, &receipt).expect("exact v4 upgrades to v5");
        assert_eq!(
            Store::database_schema_version(&source).expect("source version"),
            5
        );
        assert_eq!(
            Store::database_schema_version(&backup_path).expect("backup version"),
            4
        );
        let commitment_count: i64 = migrated
            .connection
            .query_row(
                "SELECT COUNT(*) FROM diagnostic_artifact_commitments",
                [],
                |row| row.get(0),
            )
            .expect("artifact commitment count");
        assert_eq!(
            commitment_count, 0,
            "migration synthesized artifacts from schema-v4 absence"
        );
        validate_v5_public_upgrade_source_connection(&migrated.connection)
            .expect("migrated v5 remains the pinned intermediate");
    }

    fn write_empty_exact_v5(path: &Path) {
        let v5_schema = SCHEMA_V12
            .split("-- Keep this fresh-store suffix exactly aligned with schema_v5_to_v12_local_checks_notifications.sql.")
            .next()
            .expect("pinned v12 schema has v5-to-v12 suffix")
            .replacen("PRAGMA user_version = 12;", "PRAGMA user_version = 5;", 1)
            .replacen("schema_version INTEGER NOT NULL CHECK (schema_version = 12)", "schema_version INTEGER NOT NULL CHECK (schema_version = 5)", 1);
        let connection = Connection::open(path).expect("open v5 fixture");
        connection
            .execute_batch(&v5_schema)
            .expect("create exact v5 fixture schema");
        connection.execute("INSERT INTO schema_metadata (singleton, product, schema_version, schema_artifact_digest, initialized_at) VALUES (1, 'nq-ng', 5, ?1, ?2)", params![SCHEMA_V5_ARTIFACT_DIGEST, TIME]).expect("seed v5 metadata");
    }

    fn exact_v5_to_v12_receipt(backup: &BackupArtifact) -> UpgradeReceiptInput {
        UpgradeReceiptInput {
            receipt_id: "upgrade-v5-v12-local-checks-notifications".to_owned(),
            from_schema_version: 5,
            to_schema_version: 12,
            migrations: document(json!(["schema_v5_to_v12_local_checks_notifications"])),
            binary_digest: digest("migration-binary-v12"),
            backup_digest: backup.sha256.clone(),
            backup_location: backup.path.to_string_lossy().into_owned(),
            started_at: TIME.to_owned(),
            finished_at: "2026-07-16T12:00:01.000Z".to_owned(),
            result: "migrated".to_owned(),
            operator_identity: document(json!({"operator": "fixture"})),
            verification: document(
                json!({"integrity":"ok","source_schema_version":5,"source_schema_artifact_digest":SCHEMA_V5_ARTIFACT_DIGEST,"backup_reopened":true,"historical_saved_checks":"absent_not_synthesized","historical_notification_delivery":"absent_not_synthesized"}),
            ),
        }
    }

    fn exact_v12_to_v13_receipt(backup: &BackupArtifact) -> UpgradeReceiptInput {
        UpgradeReceiptInput {
            receipt_id: "upgrade-v12-v13-local-successor".to_owned(),
            from_schema_version: 12,
            to_schema_version: 13,
            migrations: document(json!(["schema_v12_to_v13_local_successor"])),
            binary_digest: digest("migration-binary-v13"),
            backup_digest: backup.sha256.clone(),
            backup_location: backup.path.to_string_lossy().into_owned(),
            started_at: TIME.to_owned(),
            finished_at: "2026-07-16T12:00:02.000Z".to_owned(),
            result: "migrated".to_owned(),
            operator_identity: document(json!({"operator": "fixture"})),
            verification: document(json!({
                "integrity":"ok",
                "source_schema_version":12,
                "source_schema_artifact_digest":SCHEMA_V12_ARTIFACT_DIGEST,
                "backup_reopened":true,
                "historical_local_successor":"absent_not_synthesized"
            })),
        }
    }

    fn write_exact_v12_from_v5(path: &Path, backup_path: &Path) {
        write_empty_exact_v5(path);
        let backup = Store::backup_v5_verified(path, backup_path).expect("verified v5 backup");
        let legacy = Store::upgrade_v5_to_v12(path, &exact_v5_to_v12_receipt(&backup))
            .expect("exact v5 upgrades to v12");
        legacy.validate().expect("legacy v12 validates");
    }

    #[test]
    fn exact_public_v5_backup_and_direct_v12_upgrade_preserve_source() {
        let directory = tempdir().expect("temporary directory");
        let source = directory.path().join("source-v5.db");
        let backup_path = directory.path().join("backup-v5.db");
        write_empty_exact_v5(&source);
        let before = sha256_file(&source).expect("source digest");
        let backup = Store::backup_v5_verified(&source, &backup_path).expect("verified v5 backup");
        let mut migrated = Store::upgrade_v5_to_v12(&source, &exact_v5_to_v12_receipt(&backup))
            .expect("direct public upgrade");
        assert_eq!(
            sha256_file(&backup_path).expect("backup remains"),
            backup.sha256
        );
        assert_ne!(sha256_file(&source).expect("source migrated"), before);
        migrated.validate().expect("v12 validates");
        assert_eq!(Store::database_schema_version(&source).unwrap(), 12);
        assert!(matches!(
            migrated.immediate_transaction(),
            Err(StoreError::SchemaVersionMismatch {
                found: 12,
                supported: SCHEMA_VERSION
            })
        ));
    }

    #[test]
    fn exact_v12_backup_and_direct_v13_upgrade_preserve_logical_source() {
        let directory = tempdir().expect("temporary directory");
        let source = directory.path().join("source-v12.db");
        let v5_backup = directory.path().join("backup-v5.db");
        let v12_backup = directory.path().join("backup-v12.db");
        write_exact_v12_from_v5(&source, &v5_backup);
        let backup = Store::backup_v12_verified(&source, &v12_backup).expect("verified v12 backup");
        let migrated = Store::upgrade_v12_to_v13(&source, &exact_v12_to_v13_receipt(&backup))
            .expect("exact v12 upgrades to v13");
        migrated.validate().expect("current v13 validates");
        assert_eq!(Store::database_schema_version(&source).unwrap(), 13);
        assert_eq!(Store::database_schema_version(&v12_backup).unwrap(), 12);
        assert_eq!(sha256_file(&v12_backup).unwrap(), backup.sha256);
    }

    fn exact_upgrade_receipt(
        backup: &BackupArtifact,
        from: u32,
        to: u32,
        migration: &str,
    ) -> UpgradeReceiptInput {
        UpgradeReceiptInput {
            receipt_id: format!("upgrade-v{from}-v{to}"),
            from_schema_version: from,
            to_schema_version: to,
            migrations: document(json!([migration])),
            binary_digest: digest("migration-binary-v15"),
            backup_digest: backup.sha256.clone(),
            backup_location: backup.path.to_string_lossy().into_owned(),
            started_at: TIME.to_owned(),
            finished_at: "2026-07-16T12:00:02.000Z".to_owned(),
            result: "migrated".to_owned(),
            operator_identity: document(json!({"operator": "fixture"})),
            verification: document(json!({"integrity":"ok","source_schema_version":from})),
        }
    }

    /// The declared-holes migration runs on a store produced by the existing
    /// v13-to-v14 path, under the persisted envelope unchanged, through its
    /// own verified backup; the v14 source never opens as current storage.
    #[test]
    fn v13_to_v14_store_upgrades_to_v15_with_unchanged_envelope() {
        let directory = tempdir().expect("temporary directory");
        let source = directory.path().join("source.db");
        write_exact_v12_from_v5(&source, &directory.path().join("backup-v5.db"));
        let v12 = Store::backup_v12_verified(&source, directory.path().join("backup-v12.db"))
            .expect("verified v12 backup");
        drop(
            Store::upgrade_v12_to_v13(&source, &exact_v12_to_v13_receipt(&v12))
                .expect("v12 upgrades to v13"),
        );
        let v13 = Store::backup_v13_verified(&source, directory.path().join("backup-v13.db"))
            .expect("verified v13 backup");
        let legacy = Store::upgrade_v13_to_v14(
            &source,
            &exact_upgrade_receipt(&v13, 13, 14, "schema_v13_to_v14_bounded_retention"),
        )
        .expect("v13 upgrades to v14");
        legacy.validate().expect("legacy v14 validates");
        drop(legacy);
        assert_eq!(Store::database_schema_version(&source).unwrap(), 14);
        assert!(matches!(
            Store::open(&source),
            Err(StoreError::SchemaVersionMismatch { found: 14, supported: SCHEMA_VERSION })
        ));
        let envelope: Vec<u8> = Connection::open(&source)
            .unwrap()
            .query_row("SELECT capacity_json FROM retention_state WHERE singleton=1", [], |r| r.get(0))
            .unwrap();
        // The v13 backup is not the v14 source's backup.
        assert!(Store::upgrade_v14_to_v15(
            &source,
            &exact_upgrade_receipt(&v13, 14, 15, "schema_v14_to_v15_declared_holes"),
        )
        .is_err());
        let v14 = Store::backup_v14_verified(&source, directory.path().join("backup-v14.db"))
            .expect("verified v14 backup");
        let current = Store::upgrade_v14_to_v15(
            &source,
            &exact_upgrade_receipt(&v14, 14, 15, "schema_v14_to_v15_declared_holes"),
        )
        .expect("v14 upgrades to v15");
        current.validate().expect("current v15 validates");
        drop(current);
        assert_eq!(Store::database_schema_version(&source).unwrap(), SCHEMA_VERSION);
        assert_eq!(Store::database_schema_version(&v14.path).unwrap(), 14);
        assert_eq!(sha256_file(&v14.path).unwrap(), v14.sha256);
        let after: Vec<u8> = Connection::open(&source)
            .unwrap()
            .query_row("SELECT capacity_json FROM retention_state WHERE singleton=1", [], |r| r.get(0))
            .unwrap();
        assert_eq!(after, envelope, "persisted envelope unchanged");
        let mut reopened = Store::open(&source).expect("current store opens");
        reopened.validate().expect("reopened v15 validates");
        assert_eq!(reopened.retention_generation().unwrap(), 0);
        reopened
            .append_genesis(&GenesisInput {
                genesis_id: "genesis-migrated".to_owned(),
                legacy_manifest_digest: None,
                created_at: TIME.to_owned(),
                detail: document(json!({"source": "test"})),
            })
            .expect("identify the migrated fixture");
        // The migration changed the schema: the first open validates in
        // full and records; later opens are incremental.
        assert!(matches!(reopened.open_validation(), OpenValidation::Full(_)));
        reopened
            .record_validation_watermark(SemanticCertification::NotEstablished, "fixture-engine-rules")
            .expect("record after migration")
            .expect("migrated store with a sole genesis records");
        drop(reopened);
        // Rows appended after the recording open are validated by the next
        // open beyond the watermark.
        let reopened = Store::open(&source).unwrap();
        assert!(matches!(reopened.open_validation(), OpenValidation::SinceWatermark(_)));
        drop(reopened);
        assert!(matches!(
            Store::open(&source).unwrap().open_validation(),
            OpenValidation::SinceWatermark(_)
        ));
    }

    #[test]
    fn v12_to_v13_refuses_a_different_valid_v12_backup() {
        let directory = tempdir().expect("temporary directory");
        let source = directory.path().join("source-v12.db");
        let source_v5_backup = directory.path().join("source-v5-backup.db");
        let unrelated = directory.path().join("unrelated-v12.db");
        let unrelated_v5_backup = directory.path().join("unrelated-v5-backup.db");
        write_exact_v12_from_v5(&source, &source_v5_backup);
        write_exact_v12_from_v5(&unrelated, &unrelated_v5_backup);
        Connection::open(&unrelated)
            .unwrap()
            .execute(
                "INSERT INTO genesis_records (genesis_id, legacy_manifest_digest, created_at, detail_json) VALUES ('unrelated-v12-genesis', NULL, ?1, ?2)",
                params![TIME, document(json!({"fixture":"unrelated-v12"})).as_bytes()],
            )
            .unwrap();
        let unrelated_backup = BackupArtifact {
            path: unrelated.clone(),
            sha256: sha256_file(&unrelated).unwrap(),
            size_bytes: std::fs::metadata(&unrelated).unwrap().len(),
        };
        assert!(matches!(
            Store::upgrade_v12_to_v13(&source, &exact_v12_to_v13_receipt(&unrelated_backup)),
            Err(StoreError::Invariant(message)) if message.contains("logical state differs")
        ));
    }

    #[test]
    fn v5_to_v12_refuses_private_lineage_and_wrong_backup() {
        let directory = tempdir().expect("temporary directory");
        let source = directory.path().join("source-v5.db");
        let backup_path = directory.path().join("backup-v5.db");
        write_empty_exact_v5(&source);
        let backup = Store::backup_v5_verified(&source, &backup_path).expect("backup");
        let receipt = exact_v5_to_v12_receipt(&backup);
        Connection::open(&source)
            .unwrap()
            .pragma_update(None, "user_version", 6)
            .unwrap();
        assert!(matches!(
            Store::upgrade_v5_to_v12(&source, &receipt),
            Err(StoreError::SchemaVersionMismatch {
                found: 6,
                supported: 5
            })
        ));
        let mut wrong = receipt;
        wrong.backup_digest = digest("other backup");
        assert!(Store::upgrade_v5_to_v12(&backup_path, &wrong).is_err());
    }

    #[test]
    fn v5_to_v12_refuses_a_different_valid_public_v5_backup() {
        let directory = tempdir().expect("temporary directory");
        let source = directory.path().join("source-v5.db");
        let unrelated = directory.path().join("unrelated-v5.db");
        write_empty_exact_v5(&source);
        write_empty_exact_v5(&unrelated);
        Connection::open(&unrelated).unwrap().execute(
            "INSERT INTO genesis_records (genesis_id, legacy_manifest_digest, created_at, detail_json) VALUES ('unrelated-genesis', NULL, ?1, ?2)",
            params![TIME, document(json!({"fixture":"unrelated"})).as_bytes()],
        ).unwrap();
        let unrelated_backup = BackupArtifact {
            path: unrelated.clone(),
            sha256: sha256_file(&unrelated).unwrap(),
            size_bytes: std::fs::metadata(&unrelated).unwrap().len(),
        };
        let receipt = exact_v5_to_v12_receipt(&unrelated_backup);
        assert!(
            matches!(Store::upgrade_v5_to_v12(&source, &receipt), Err(StoreError::Invariant(message)) if message.contains("logical state differs"))
        );
    }

    #[test]
    fn local_check_custody_replays_exact_bindings_and_marks_unsettled_delivery_unknown() {
        let mut store = Store::initialize_in_memory().expect("store initializes");
        let definition = SavedCheckDefinitionInput {
            definition_id: "check-a".into(),
            stable_reference: "saved-check:a".into(),
            definition_digest: digest("definition-a"),
            definition: document(json!({"schema":"nq.saved_check.v1"})),
            installed_at: TIME.into(),
        };
        store.install_saved_check(&definition).unwrap();
        store.install_saved_check(&definition).unwrap();
        let claim = document(json!({"binding":{"observation":"one"}}));
        assert!(
            store
                .claim_saved_check_evaluation("check-a", "eval-a", TIME, &claim)
                .unwrap()
        );
        assert!(
            !store
                .claim_saved_check_evaluation("check-a", "eval-a", TIME, &claim)
                .unwrap()
        );
        let result = SavedCheckEventInput {
            definition_id: "check-a".into(),
            event_number: 9,
            occurred_at: TIME.into(),
            outcome: "passed".into(),
            detail: document(json!({"binding":{"observation":"one"},"result":"passed"})),
            evaluation_id: Some("eval-a".into()),
        };
        store.append_saved_check_event(&result).unwrap();
        store.append_saved_check_event(&result).unwrap();
        let changed = SavedCheckEventInput {
            detail: document(json!({"binding":{"observation":"two"},"result":"passed"})),
            ..result
        };
        assert!(store.append_saved_check_event(&changed).is_err());
        let notification = NotificationInput {
            notification_id: "notification-a".into(),
            idempotency_key: "key-a".into(),
            finding_event_id: None,
            destination_kind: "fixture".into(),
            payload: document(json!({"body":"bounded"})),
            available_at: TIME.into(),
            max_attempts: 1,
            created_at: TIME.into(),
        };
        let intent = NotificationDeliveryIntentInput {
            notification_id: "notification-a".into(),
            stable_event_id: "event-a".into(),
            attention_kind: "operator_assertion".into(),
            attention_receipt_digest: None,
            attention_policy_id: "policy-a".into(),
            attention_policy_digest: digest("policy-a"),
            transition_id: "transition-a".into(),
            route_reference: "route-a".into(),
            destination_identity: "destination-a".into(),
            content_digest: digest("content-a"),
            intent: document(json!({"message":"bounded"})),
            created_at: TIME.into(),
        };
        assert!(matches!(
            store
                .retain_notification_delivery(&notification, &intent)
                .unwrap(),
            NotificationDeliveryRetention::Inserted
        ));
        assert_eq!(
            store
                .notification_delivery_intent_by_identity("event-a", "destination-a")
                .unwrap()
                .unwrap()
                .as_bytes(),
            intent.intent.as_bytes()
        );
        assert!(
            store
                .notification_delivery_intent_by_identity("missing", "destination-a")
                .unwrap()
                .is_none()
        );
        store
            .append_notification_delivery_event(&NotificationDeliveryEventInput {
                notification_id: "notification-a".into(),
                event_number: 1,
                occurred_at: TIME.into(),
                outcome: "claimed".into(),
                detail: document(json!({"transport":"fixture"})),
            })
            .unwrap();
        assert_eq!(
            store
                .notification_delivery_by_identity("event-a", "destination-a")
                .unwrap()
                .unwrap()
                .delivery_state,
            "unknown"
        );
    }

    #[test]
    fn local_history_readers_page_without_materializing_complete_histories() {
        let mut store = Store::initialize_in_memory().expect("store initializes");
        for id in ["check-a", "check-b"] {
            store
                .install_saved_check(&SavedCheckDefinitionInput {
                    definition_id: id.into(),
                    stable_reference: format!("reference-{id}"),
                    definition_digest: digest(id),
                    definition: document(json!({"fixture": id})),
                    installed_at: TIME.into(),
                })
                .expect("install fixture definition");
        }
        let first = store
            .saved_check_definitions_bounded(1, None)
            .expect("first definition page");
        assert_eq!(first.len(), 1);
        let second = store
            .saved_check_definitions_bounded(1, Some(&first[0].definition_id))
            .expect("second definition page");
        assert_eq!(second.len(), 1);
        assert_ne!(first[0].definition_id, second[0].definition_id);
        assert_eq!(
            store
                .saved_check_events_bounded(&first[0].definition_id, 1, None)
                .expect("installation page")
                .len(),
            1
        );
        assert!(
            store
                .maintenance_declarations_bounded(1, Some(TIME), None)
                .is_err()
        );
    }

    #[test]
    fn maintenance_carry_pairs_new_declaration_with_exact_lineage_idempotently() {
        let mut store = Store::initialize_in_memory().expect("store");
        store
            .append_genesis(&GenesisInput {
                genesis_id: "carry-fixture-genesis".into(),
                legacy_manifest_digest: None,
                created_at: TIME.into(),
                detail: document(json!({"source":"maintenance-carry-test"})),
            })
            .expect("append exact fixture genesis");
        let declaration = document(json!({
            "schema":"nq.maintenance-declaration/v1",
            "maintenance_id":"successor-maintenance",
            "component":"fixture",
            "kind":"fixture",
            "subject":"fixture",
            "declared_by":"fixture",
            "reason":"carry",
            "start_at":"2026-07-16T12:00:00Z",
            "end_at":"2026-07-16T12:05:00Z"
        }));
        let input = MaintenanceDeclarationInput {
            maintenance_id: "successor-maintenance".into(),
            declaration_digest: declaration.digest().to_owned(),
            declaration,
            declared_at: TIME.into(),
        };
        let reference = LegacyReferenceInput {
            legacy_reference_id: "rollover-maintenance-successor".into(),
            genesis_id: store.sole_genesis_id().expect("genesis"),
            reference_uri: "legacy-nq://archive/maintenance/source-maintenance".into(),
            artifact_digest: Some(digest("source-maintenance")),
            detail: document(json!({"schema":"nq.rollover_maintenance_carry.v1"})),
            created_at: TIME.into(),
        };
        let mut wrong_digest = input.clone();
        wrong_digest.declaration_digest = digest("not-the-canonical-maintenance");
        assert!(
            store
                .carry_maintenance_with_legacy_reference(&wrong_digest, &reference)
                .is_err(),
            "a carry never accepts a declared digest that differs from canonical bytes"
        );
        assert!(
            store
                .carry_maintenance_with_legacy_reference(&input, &reference)
                .expect("first carry")
        );
        assert!(
            !store
                .carry_maintenance_with_legacy_reference(&input, &reference)
                .expect("exact replay")
        );
        let mut conflicting_reference = reference.clone();
        conflicting_reference.artifact_digest = Some(digest("other-source-maintenance"));
        assert!(
            store
                .carry_maintenance_with_legacy_reference(&input, &conflicting_reference)
                .is_err(),
            "an existing carried declaration refuses a lineage receipt conflict"
        );
        let mut conflicting = input.clone();
        conflicting.declaration_digest = digest("different-maintenance");
        assert!(
            store
                .carry_maintenance_with_legacy_reference(&conflicting, &reference)
                .is_err()
        );
    }

    #[test]
    fn local_successor_fence_is_exact_and_pending_is_visible() {
        let mut store = Store::initialize_in_memory().expect("store");
        let input = LocalSuccessorAcquisitionIntentInput {
            acquisition_id: "successor-a".into(),
            watcher_instance_id: "host-local".into(),
            watcher_semantic_digest: digest("watcher-a"),
            selection_digest: digest("selection-a"),
            run_id: "run-successor-a".into(),
            intake_id: "intake-successor-a".into(),
            intent: document(
                json!({"schema":"nq.local_successor_acquisition_intent.v1","acquisition_id":"successor-a"}),
            ),
        };
        store
            .commit_local_successor_dispatch(&input)
            .expect("fence");
        assert_eq!(
            store
                .local_successor_acquisition_phases("successor-a")
                .expect("phases"),
            ["provider_invocation_started"]
        );
        assert_eq!(
            store
                .local_successor_acquisitions_bounded(1, None)
                .expect("page")
                .len(),
            1
        );
        let mut changed = input.clone();
        changed.selection_digest = digest("selection-b");
        assert!(store.commit_local_successor_dispatch(&changed).is_err());
        let artifact = Sha256Digest::parse(digest("artifact-a")).expect("digest");
        assert!(
            store
                .complete_local_successor_acquisition("successor-a", &artifact)
                .is_err(),
            "an unrelated artifact cannot terminalize the named run"
        );
    }
}
