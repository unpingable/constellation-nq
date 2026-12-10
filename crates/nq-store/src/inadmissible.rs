//! Append-only dispositions of authentic diagnostic artifacts that cannot be
//! admitted.
//!
//! A disposition names exactly one committed artifact. It never changes or
//! removes the artifact, its run, intake, acquisition fence or admission; it
//! records why the artifact cannot support an admitted conclusion and pins
//! the exact historical facts that justify setting it aside. The table is an
//! optional schema extension installed by the first disposition, so a store
//! that never needed one keeps the base schema fingerprint.
//!
//! The predicate is judged over persisted bytes only. The document stores the
//! two build preimages as the exact text that was hashed, so a later
//! evaluator re-verifies the same historical claim instead of re-deriving it
//! under whatever build encoding it then uses. Nothing here reads the running
//! kernel release, the running evaluator or any other ambient identity.

use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{CanonicalDocument, Store, StoreError, sha256_digest};

/// Document schema of one disposition.
pub const INADMISSIBLE_DISPOSITION_SCHEMA: &str = "nq.inadmissible_artifact_disposition.v1";
/// The only classification this mechanism records.
pub const INADMISSIBLE_CLASSIFICATION: &str = "authentic_artifact_from_unadmitted_producer_build";
/// The only admissibility predicate this mechanism evaluates.
pub const PRODUCER_BUILD_PREDICATE: &str =
    "nq.inadmissible.producer_build_platform_runtime_only.v1";
/// How a pinned preimage maps to its digest: SHA-256 of the stored text.
pub const PREIMAGE_DIGEST_METHOD: &str = "sha256-of-exact-utf8-preimage-text";
/// Build identity the pinned preimages belong to.
pub const PINNED_BUILD_ID: &str = "nq.evaluator_build";
/// Version of that build identity.
pub const PINNED_BUILD_VERSION: &str = "2";
/// Preimage schema of that build identity.
pub const PINNED_BUILD_PREIMAGE_SCHEMA: &str = "nq.evaluator_build.v2";
/// The one preimage field allowed to differ.
pub const DIFFERING_FIELD: &str = "platform_runtime_version";
/// Fields of the pinned preimage, exactly.
pub const PINNED_BUILD_FIELDS: [&str; 6] = [
    "artifact_digest",
    "artifact_identity_method",
    "evaluator_source_digest",
    "platform_runtime_version",
    "schema",
    "target_triple",
];
/// Uses an excluded artifact is refused for.
pub const EXCLUDED_FROM: [&str; 5] = [
    "support",
    "qualification",
    "replay_as_admitted",
    "purpose_support",
    "admitted_conclusion",
];
/// What the exclusion leaves in place.
pub const PRESERVED: [&str; 5] = [
    "artifact_bytes_and_commitment",
    "run_intake_and_raw_custody",
    "acquisition_identity_and_fence",
    "source_admission",
    "inspect_and_export_with_disclosure",
];

pub(super) const SCHEMA: &str = "
CREATE TABLE inadmissible_artifact_dispositions (
    disposition_sequence INTEGER PRIMARY KEY CHECK (disposition_sequence > 0),
    disposition_id TEXT NOT NULL UNIQUE CHECK (length(disposition_id) = 71 AND substr(disposition_id, 1, 7) = 'sha256:'),
    artifact_id TEXT NOT NULL UNIQUE REFERENCES diagnostic_artifact_commitments(artifact_id),
    disposition_json BLOB NOT NULL CHECK (length(disposition_json) <= 32768 AND json_valid(CAST(disposition_json AS TEXT))),
    recorded_at TEXT NOT NULL
) STRICT;
CREATE TRIGGER immutable_inadmissible_artifact_dispositions_update BEFORE UPDATE ON inadmissible_artifact_dispositions BEGIN SELECT RAISE(ABORT, 'append-only table'); END;
CREATE TRIGGER immutable_inadmissible_artifact_dispositions_delete BEFORE DELETE ON inadmissible_artifact_dispositions BEGIN SELECT RAISE(ABORT, 'append-only table'); END;
";

pub(super) fn has_schema(connection: &Connection) -> Result<bool, StoreError> {
    Ok(connection.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name='inadmissible_artifact_dispositions')",
        [],
        |row| row.get(0),
    )?)
}

/// The pinned historical comparison: the build the source admission derived
/// and the build the artifact recorded, each as the exact text that hashes
/// to it.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProducerBuildPredicateV1 {
    pub id: String,
    pub build_identity_id: String,
    pub build_identity_version: String,
    pub preimage_digest_method: String,
    pub differing_field: String,
    pub admitted_build_preimage: String,
    pub admitted_build_digest: String,
    pub recorded_build_preimage: String,
    pub recorded_build_digest: String,
}

/// The fields of one pinned preimage after the predicate verified.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PinnedBuildFields {
    pub artifact_digest: String,
    pub artifact_identity_method: String,
    pub evaluator_source_digest: String,
    pub platform_runtime_version: String,
    pub target_triple: String,
}

fn pinned_fields(label: &str, text: &str) -> Result<PinnedBuildFields, String> {
    let value: Value = serde_json::from_str(text)
        .map_err(|error| format!("{label} build preimage is not JSON: {error}"))?;
    let object = value
        .as_object()
        .ok_or_else(|| format!("{label} build preimage is not a JSON object"))?;
    let mut keys = object.keys().map(String::as_str).collect::<Vec<_>>();
    keys.sort_unstable();
    if keys != PINNED_BUILD_FIELDS {
        return Err(format!(
            "{label} build preimage does not have exactly the {PINNED_BUILD_PREIMAGE_SCHEMA} fields"
        ));
    }
    let field = |name: &str| {
        object[name]
            .as_str()
            .map(str::to_owned)
            .ok_or_else(|| format!("{label} build preimage field {name} is not a string"))
    };
    if field("schema")? != PINNED_BUILD_PREIMAGE_SCHEMA {
        return Err(format!(
            "{label} build preimage is not {PINNED_BUILD_PREIMAGE_SCHEMA}"
        ));
    }
    Ok(PinnedBuildFields {
        artifact_digest: field("artifact_digest")?,
        artifact_identity_method: field("artifact_identity_method")?,
        evaluator_source_digest: field("evaluator_source_digest")?,
        platform_runtime_version: field("platform_runtime_version")?,
        target_triple: field("target_triple")?,
    })
}

impl ProducerBuildPredicateV1 {
    /// Verify the pinned comparison from the document alone: each preimage
    /// hashes to its digest, both are the pinned build schema, and they
    /// differ in `platform_runtime_version` and nothing else. Returns the
    /// admitted and recorded fields for comparison with the persisted
    /// admission and artifact.
    ///
    /// # Errors
    ///
    /// Returns the first way in which the pinned comparison fails.
    pub fn verify_pinned(&self) -> Result<(PinnedBuildFields, PinnedBuildFields), String> {
        if self.id != PRODUCER_BUILD_PREDICATE
            || self.build_identity_id != PINNED_BUILD_ID
            || self.build_identity_version != PINNED_BUILD_VERSION
            || self.preimage_digest_method != PREIMAGE_DIGEST_METHOD
            || self.differing_field != DIFFERING_FIELD
        {
            return Err("predicate is not the one supported producer-build comparison".into());
        }
        if sha256_digest(self.admitted_build_preimage.as_bytes()) != self.admitted_build_digest {
            return Err("admitted build preimage does not hash to the admitted build digest".into());
        }
        if sha256_digest(self.recorded_build_preimage.as_bytes()) != self.recorded_build_digest {
            return Err("recorded build preimage does not hash to the recorded build digest".into());
        }
        let admitted = pinned_fields("admitted", &self.admitted_build_preimage)?;
        let recorded = pinned_fields("recorded", &self.recorded_build_preimage)?;
        if admitted.platform_runtime_version == recorded.platform_runtime_version
            || self.admitted_build_digest == self.recorded_build_digest
        {
            return Err("recorded build does not differ from the admitted build".into());
        }
        if (PinnedBuildFields {
            platform_runtime_version: admitted.platform_runtime_version.clone(),
            ..recorded.clone()
        }) != admitted
        {
            return Err(format!(
                "recorded build differs from the admitted build in more than {DIFFERING_FIELD}"
            ));
        }
        Ok((admitted, recorded))
    }
}

/// Where and by whom the disposition was recorded. Receipt only: validation
/// never compares it with the validating process.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DispositionRecorderV1 {
    pub uid: u32,
    pub gid: u32,
    pub login_hint: Option<String>,
    pub nq_version: String,
    pub evaluator_artifact_digest: Option<String>,
    pub platform_runtime_version: Option<String>,
}

/// One disposition document. Its canonical bytes hash to the disposition id.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InadmissibleArtifactDispositionV1 {
    pub schema: String,
    pub sequence: u64,
    /// The preceding disposition of this store, or `None` for the first.
    pub previous_disposition_id: Option<String>,
    pub store_genesis_id: String,
    pub artifact_id: String,
    pub artifact_canonical_bytes_sha256: String,
    pub run_id: String,
    pub provider_intake_id: String,
    /// The local successor acquisition that owns the artifact's run, when
    /// one exists. It stays fenced.
    pub acquisition_id: Option<String>,
    pub admission_id: String,
    pub classification: String,
    pub predicate: ProducerBuildPredicateV1,
    pub excluded_from: Vec<String>,
    pub preserved: Vec<String>,
    pub reason: String,
    pub authorization: String,
    pub recorder: DispositionRecorderV1,
    pub recorded_at: String,
}

/// One stored disposition whose row, digest and chain position verified.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InadmissibleArtifactDisposition {
    pub disposition_id: String,
    pub document: InadmissibleArtifactDispositionV1,
    pub canonical: CanonicalDocument,
}

fn integrity(message: impl Into<String>) -> StoreError {
    StoreError::Integrity(format!(
        "inadmissible-artifact disposition: {}",
        message.into()
    ))
}

fn bounded_text(label: &str, value: &str) -> Result<(), StoreError> {
    if value.trim().is_empty() || value.len() > 2048 || value.chars().any(char::is_control) {
        return Err(StoreError::Invariant(format!(
            "disposition {label} must be 1 to 2048 bytes of printable text"
        )));
    }
    Ok(())
}

/// Digest of the stored disposition chain as the validation watermark binds
/// it: every row's sequence, identity, artifact and document digest, in
/// order. `None` when the store carries no disposition (no extension, or an
/// emptied one), which is also what a watermark written before any
/// disposition records. Raw rows are hashed, so any edit, removal or addition
/// changes it whether or not the chain still decodes.
pub(crate) fn chain_binding(connection: &Connection) -> Result<Option<String>, StoreError> {
    Ok(chain_bindings(connection)?.pop())
}

/// Whether the stored chain is `earlier` plus at least one appended
/// disposition: `earlier` binds a strict prefix of the stored rows (`None`
/// binds the empty chain). An edited, removed or reordered row never
/// satisfies this, because every prefix binding covers the raw rows before
/// it.
pub(crate) fn chain_extends(
    connection: &Connection,
    earlier: Option<&str>,
) -> Result<bool, StoreError> {
    let mut bindings = chain_bindings(connection)?;
    if bindings.pop().is_none() {
        return Ok(false);
    }
    Ok(match earlier {
        None => true,
        Some(earlier) => bindings.iter().any(|binding| binding == earlier),
    })
}

/// The binding of every nonempty prefix of the stored chain, shortest first;
/// the last entry binds the whole chain.
fn chain_bindings(connection: &Connection) -> Result<Vec<String>, StoreError> {
    if !has_schema(connection)? {
        return Ok(Vec::new());
    }
    let mut statement = connection.prepare(
        "SELECT disposition_sequence, disposition_id, artifact_id, disposition_json, recorded_at
         FROM inadmissible_artifact_dispositions ORDER BY disposition_sequence",
    )?;
    let mut rows = statement.query([])?;
    let mut text = String::from("nq.inadmissible_disposition_chain.v1\n");
    let mut bindings = Vec::new();
    while let Some(row) = rows.next()? {
        text.push_str(&format!(
            "{}\t{}\t{}\t{}\t{}\n",
            row.get::<_, i64>(0)?,
            sha256_digest(row.get::<_, String>(1)?.as_bytes()),
            sha256_digest(row.get::<_, String>(2)?.as_bytes()),
            sha256_digest(&row.get::<_, Vec<u8>>(3)?),
            sha256_digest(row.get::<_, String>(4)?.as_bytes()),
        ));
        bindings.push(sha256_digest(text.as_bytes()));
    }
    Ok(bindings)
}

fn decode(
    sequence: u64,
    disposition_id: &str,
    artifact_id: &str,
    bytes: Vec<u8>,
    recorded_at: &str,
    previous: Option<&str>,
    genesis_id: &str,
) -> Result<InadmissibleArtifactDisposition, StoreError> {
    let canonical = CanonicalDocument::from_canonical_bytes(bytes)
        .map_err(|error| integrity(format!("{disposition_id} is not canonical: {error}")))?;
    if canonical.digest() != disposition_id {
        return Err(integrity(format!(
            "{disposition_id} does not match its document digest {}",
            canonical.digest()
        )));
    }
    let document: InadmissibleArtifactDispositionV1 = serde_json::from_slice(canonical.as_bytes())
        .map_err(|error| integrity(format!("{disposition_id} does not decode: {error}")))?;
    if document.schema != INADMISSIBLE_DISPOSITION_SCHEMA
        || document.classification != INADMISSIBLE_CLASSIFICATION
        || document.excluded_from != EXCLUDED_FROM
        || document.preserved != PRESERVED
    {
        return Err(integrity(format!(
            "{disposition_id} is not the supported disposition form"
        )));
    }
    if document.sequence != sequence
        || document.artifact_id != artifact_id
        || document.recorded_at != recorded_at
    {
        return Err(integrity(format!(
            "{disposition_id} row columns differ from its document"
        )));
    }
    if document.previous_disposition_id.as_deref() != previous {
        return Err(integrity(format!(
            "{disposition_id} does not chain to the preceding disposition"
        )));
    }
    if document.store_genesis_id != genesis_id {
        return Err(integrity(format!(
            "{disposition_id} was recorded for another store"
        )));
    }
    Ok(InadmissibleArtifactDisposition {
        disposition_id: disposition_id.to_owned(),
        document,
        canonical,
    })
}

fn read_all(
    connection: &Connection,
    genesis_id: &str,
) -> Result<Vec<InadmissibleArtifactDisposition>, StoreError> {
    if !has_schema(connection)? {
        return Ok(Vec::new());
    }
    let mut statement = connection.prepare(
        "SELECT disposition_sequence, disposition_id, artifact_id, disposition_json, recorded_at
         FROM inadmissible_artifact_dispositions ORDER BY disposition_sequence",
    )?;
    let rows = statement
        .query_map([], |row| {
            Ok((
                row.get::<_, u64>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, Vec<u8>>(3)?,
                row.get::<_, String>(4)?,
            ))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    let mut dispositions: Vec<InadmissibleArtifactDisposition> = Vec::with_capacity(rows.len());
    for (index, (sequence, id, artifact_id, bytes, recorded_at)) in rows.into_iter().enumerate() {
        if sequence != index as u64 + 1 {
            return Err(integrity(format!(
                "sequence {sequence} breaks the chain: a disposition was removed or reordered"
            )));
        }
        let previous = dispositions.last().map(|last| last.disposition_id.clone());
        dispositions.push(decode(
            sequence,
            &id,
            &artifact_id,
            bytes,
            &recorded_at,
            previous.as_deref(),
            genesis_id,
        )?);
    }
    Ok(dispositions)
}

impl Store {
    /// Every disposition of this store in chain order, after verifying each
    /// row against its digest, its document and its predecessor. Empty when
    /// the store never recorded one.
    ///
    /// # Errors
    ///
    /// Returns an integrity error when any row was edited, removed from the
    /// middle of the chain, reordered or written for another store.
    pub fn inadmissible_artifact_dispositions(
        &self,
    ) -> Result<Vec<InadmissibleArtifactDisposition>, StoreError> {
        if !has_schema(&self.connection)? {
            return Ok(Vec::new());
        }
        read_all(&self.connection, &self.sole_genesis_id()?)
    }

    /// The verified disposition naming exactly `artifact_id`, if any. The
    /// whole chain is verified first; it is administration-scale.
    ///
    /// # Errors
    ///
    /// As [`Store::inadmissible_artifact_dispositions`].
    pub fn inadmissible_artifact_disposition(
        &self,
        artifact_id: &str,
    ) -> Result<Option<InadmissibleArtifactDisposition>, StoreError> {
        Ok(self
            .inadmissible_artifact_dispositions()?
            .into_iter()
            .find(|disposition| disposition.document.artifact_id == artifact_id))
    }

    /// Append one disposition. The caller has already evaluated the
    /// admissibility predicate; the store checks the document's form, its
    /// place at the head of the chain and that the artifact is committed with
    /// the named bytes and not already disposed.
    ///
    /// # Errors
    ///
    /// Refuses a malformed document, a stale chain head, a second disposition
    /// of one artifact or an artifact that is not committed as named.
    pub fn record_inadmissible_artifact_disposition(
        &mut self,
        document: &InadmissibleArtifactDispositionV1,
    ) -> Result<InadmissibleArtifactDisposition, StoreError> {
        self.record_inadmissible_artifact_disposition_with(
            |_| Ok::<_, StoreError>(document.clone()),
            |_, _| Ok(()),
        )
    }

    /// Plan, append and verify one disposition inside a single immediate
    /// transaction. `plan` evaluates the predicate against this store and
    /// returns the document; `verify` sees the store with the row in place.
    /// Nothing is durable unless both succeed and the commit does.
    ///
    /// # Errors
    ///
    /// Whatever `plan` or `verify` refuse, or as
    /// [`Store::record_inadmissible_artifact_disposition`].
    pub fn record_inadmissible_artifact_disposition_with<E: From<StoreError>>(
        &mut self,
        plan: impl FnOnce(&Store) -> Result<InadmissibleArtifactDispositionV1, E>,
        verify: impl FnOnce(&Store, &InadmissibleArtifactDisposition) -> Result<(), E>,
    ) -> Result<InadmissibleArtifactDisposition, E> {
        // Dropping the transaction on any early return rolls it back.
        let transaction = self.shared_immediate_transaction()?;
        let document = plan(self)?;
        let recorded = append(&transaction, &self.sole_genesis_id()?, &document)?;
        verify(self, &recorded)?;
        transaction.commit().map_err(StoreError::from)?;
        Ok(recorded)
    }
}

/// The operator text every disposition must carry. Shared by the preview and
/// the append so a preview cannot approve what recording refuses.
///
/// # Errors
///
/// Returns an invariant error for a blank, oversized or non-printable value.
pub fn validate_disposition_text(reason: &str, authorization: &str) -> Result<(), StoreError> {
    bounded_text("reason", reason)?;
    bounded_text("authorization", authorization)
}

fn append(
    transaction: &Connection,
    genesis_id: &str,
    document: &InadmissibleArtifactDispositionV1,
) -> Result<InadmissibleArtifactDisposition, StoreError> {
    validate_disposition_text(&document.reason, &document.authorization)?;
    let canonical = CanonicalDocument::from_serializable(document)?;
    if !has_schema(transaction)? {
        transaction.execute_batch(SCHEMA)?;
    }
    let existing = read_all(transaction, genesis_id)?;
    let previous = existing.last().map(|last| last.disposition_id.clone());
    let sequence = existing.len() as u64 + 1;
    // The same decoding validation applies before the row exists.
    let recorded = decode(
        sequence,
        canonical.digest(),
        &document.artifact_id,
        canonical.as_bytes().to_vec(),
        &document.recorded_at,
        previous.as_deref(),
        genesis_id,
    )
    .map_err(|error| StoreError::Invariant(error.to_string()))?;
    let committed: Option<String> = transaction
        .query_row(
            "SELECT canonical_bytes_sha256 FROM diagnostic_artifact_commitments WHERE artifact_id = ?1",
            [&document.artifact_id],
            |row| row.get(0),
        )
        .optional()?;
    if committed.as_deref() != Some(document.artifact_canonical_bytes_sha256.as_str()) {
        return Err(StoreError::Invariant(format!(
            "diagnostic artifact {} is not committed with the named canonical bytes",
            document.artifact_id
        )));
    }
    transaction.execute(
        "INSERT INTO inadmissible_artifact_dispositions
            (disposition_sequence, disposition_id, artifact_id, disposition_json, recorded_at)
         VALUES (?1, ?2, ?3, ?4, ?5)",
        params![
            sequence,
            recorded.disposition_id,
            document.artifact_id,
            canonical.as_bytes(),
            document.recorded_at,
        ],
    )?;
    Ok(recorded)
}

/// Store-level law: every stored disposition verifies against its digest,
/// document and chain, whatever the validation scope.
pub(super) fn validate(store: &Store) -> Result<(), StoreError> {
    store.inadmissible_artifact_dispositions().map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn predicate(admitted_release: &str, recorded: &str) -> ProducerBuildPredicateV1 {
        let admitted = format!(
            r#"{{"artifact_digest":"sha256:aa","artifact_identity_method":"m","evaluator_source_digest":"sha256:bb","platform_runtime_version":"{admitted_release}","schema":"nq.evaluator_build.v2","target_triple":"t"}}"#
        );
        ProducerBuildPredicateV1 {
            id: PRODUCER_BUILD_PREDICATE.into(),
            build_identity_id: PINNED_BUILD_ID.into(),
            build_identity_version: PINNED_BUILD_VERSION.into(),
            preimage_digest_method: PREIMAGE_DIGEST_METHOD.into(),
            differing_field: DIFFERING_FIELD.into(),
            admitted_build_digest: sha256_digest(admitted.as_bytes()),
            admitted_build_preimage: admitted,
            recorded_build_digest: sha256_digest(recorded.as_bytes()),
            recorded_build_preimage: recorded.to_owned(),
        }
    }

    #[test]
    fn pinned_predicate_accepts_only_a_platform_runtime_difference() {
        let good = r#"{"artifact_digest":"sha256:aa","artifact_identity_method":"m","evaluator_source_digest":"sha256:bb","platform_runtime_version":"208","schema":"nq.evaluator_build.v2","target_triple":"t"}"#;
        let (admitted, recorded) = predicate("194", good).verify_pinned().expect("platform only");
        assert_eq!(admitted.platform_runtime_version, "194");
        assert_eq!(recorded.platform_runtime_version, "208");
        for (case, text) in [
            ("same release", good.replace("208", "194")),
            ("other binary", good.replace("sha256:aa", "sha256:cc")),
            ("other source", good.replace("sha256:bb", "sha256:cc")),
            ("other target", good.replace(r#""target_triple":"t""#, r#""target_triple":"u""#)),
            ("other method", good.replace(r#""artifact_identity_method":"m""#, r#""artifact_identity_method":"n""#)),
            ("other schema", good.replace("evaluator_build.v2", "evaluator_build.v3")),
            ("extra field", good.replace(r#"{"artifact_digest""#, r#"{"a":"b","artifact_digest""#)),
            ("not json", "nope".to_owned()),
        ] {
            assert!(predicate("194", &text).verify_pinned().is_err(), "{case}");
        }
        let mut edited = predicate("194", good);
        edited.recorded_build_preimage = good.replace("208", "209");
        assert!(edited.verify_pinned().is_err(), "preimage edited under its digest");
        let mut relabelled = predicate("194", good);
        relabelled.differing_field = "artifact_digest".into();
        assert!(relabelled.verify_pinned().is_err(), "another predicate");
    }
}
