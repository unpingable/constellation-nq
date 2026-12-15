//! Sealed cold archive — the beta-1 lineage obligation.
//!
//! An archive preserves enough material to verify a historical nq-ng system
//! independently of the live installation: the evidence database (WAL-consistent
//! backup), the exact verifier binary, interpretation config, schema identity,
//! canonical manifests, and per-file plus archive-level digests. It is a plain
//! inspectable directory, not an opaque or encrypted blob.
//!
//! Verification confirms historical integrity; it establishes no current
//! standing and no executable admission. Replay of history cannot mint present
//! authority (the beta-1 historical-admission guarantee).

use std::fs;
use std::io::Read;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use nq_core::config::NqConfig;
use nq_protocol::Sha256Digest;
use nq_store::{CanonicalDocument, Store};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Archive format identity. A verifier that does not recognize this refuses.
pub const ARCHIVE_FORMAT: &str = "nq.cold_archive.v1";

const SEAL_FILE: &str = "SEAL";
const ARCHIVE_FILE: &str = "ARCHIVE.json";
const MANIFEST_FILE: &str = "MANIFEST.sha256";
/// Content files covered by the manifest, in canonical order.
const CONTENT_FILES: &[&str] = &["VERIFY.md", "bin/nq", "config/nq.toml", "db/nq.db"];

/// Archive-level metadata. `SEAL` binds these exact bytes; `manifest_sha256`
/// binds `MANIFEST.sha256`, which binds every content file.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ArchiveMetadata {
    archive_format: String,
    created_at: String,
    tool_version: String,
    tool_binary_digest: String,
    /// Exact store schema version supported by the sealed verifier binary.
    schema_version: i64,
    /// Digest of the exact schema artifact supported by the sealed verifier.
    schema_artifact_digest: String,
    /// Whether the source database opened and validated as a current store. When
    /// false, the database was preserved but its historical meaning cannot be
    /// verified by this format — that claim fails closed.
    source_openable: bool,
    /// Whether the sealed database holds its complete original history.
    /// `false` once retention expired any history (generation > 0); `None`
    /// when the source was not openable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    complete_history: Option<bool>,
    /// The retention boundary the sealed database was cut at, declared so the
    /// archive never presents expired history as continuous. `None` when the
    /// source was not openable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    retention: Option<ArchiveRetention>,
    manifest_sha256: String,
}

/// Expired-through floors of the sealed database.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArchiveRetentionFloors {
    /// Evaluations expired through this sequence.
    pub evaluation: i64,
    /// Admitted reports expired through this sequence.
    pub report: i64,
    /// Provider intakes expired through this sequence.
    pub intake: i64,
    /// Status events expired through this sequence.
    pub status: i64,
}

/// Records kept at or below the floors only as compact commitments.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArchiveCompactCounts {
    /// Source-expired evaluation decision records.
    pub evaluations: i64,
    /// Source-expired report evidence records.
    pub reports: i64,
    /// Retired provider-intake identity commitments.
    pub intake_commitments: i64,
}

/// The retention boundary an archive declares: what was expired, which
/// protected islands survive below the floors (by root kind), and which
/// compact records remain. Derived from the sealed database and re-derived by
/// verification; a mismatch refuses.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArchiveRetention {
    /// Expiry generation; 0 means nothing was ever expired.
    pub generation: i64,
    /// Expired-through floors.
    pub floors: ArchiveRetentionFloors,
    /// Arrival-time cutoff of the last expiry.
    pub cutoff: Option<String>,
    /// Declared islands below the floors, per root kind.
    pub islands_by_root: std::collections::BTreeMap<String, i64>,
    /// Compact records below the floors.
    pub compact_counts: ArchiveCompactCounts,
}

fn retention_declaration(store: &Store) -> Result<ArchiveRetention> {
    let report = store
        .retention_report()
        .context("read the retention boundary to declare")?;
    Ok(ArchiveRetention {
        generation: report.generation,
        floors: ArchiveRetentionFloors {
            evaluation: report.evaluation_floor,
            report: report.report_floor,
            intake: report.intake_floor,
            status: report.status_floor,
        },
        cutoff: report.cutoff,
        islands_by_root: report.islands_by_root,
        compact_counts: ArchiveCompactCounts {
            evaluations: report.compact_evaluations,
            reports: report.compact_reports,
            intake_commitments: report.retired_intake_commitments,
        },
    })
}

/// Re-derive the declaration from `store` and require the sealed one to be
/// exact. A complete-history claim is checked against the store itself, so
/// an expired database can never be sealed or verified as continuous.
fn verify_retention_declaration(
    store: &Store,
    complete_history: Option<bool>,
    declared: Option<&ArchiveRetention>,
) -> Result<ArchiveRetention> {
    let (Some(complete_history), Some(declared)) = (complete_history, declared) else {
        bail!("archive does not declare the retention boundary of its database");
    };
    let actual = retention_declaration(store)?;
    if &actual != declared {
        bail!(
            "archive retention declaration disagrees with its database: declared generation {} \
             floors {:?}, database generation {} floors {:?}",
            declared.generation,
            declared.floors,
            actual.generation,
            actual.floors
        );
    }
    if complete_history {
        store
            .require_complete_history()
            .context("archive declares complete history")?;
    } else if actual.generation == 0 {
        bail!("archive declares incomplete history for a database that never expired any");
    }
    Ok(actual)
}

/// Outcome of a successful archive creation.
#[derive(Debug, Serialize)]
pub struct ArchiveReport {
    /// The sealed archive directory.
    pub archive: PathBuf,
    /// Archive format identity.
    pub archive_format: String,
    /// Whether the source database validated as a current store.
    pub source_openable: bool,
    /// The archive seal (digest of the sealed metadata).
    pub seal: String,
}

/// Largest verification receipt its consumers read
/// ([`reopen_verified_history`]). A report that would print larger is refused
/// rather than emitted.
pub const VERIFY_RECEIPT_LIMIT: usize = 65_536;

/// Dispositions a verification receipt is tested to carry within
/// [`VERIFY_RECEIPT_LIMIT`] when the archive path is at most 4,096 bytes of
/// characters JSON prints unescaped. This is tested capacity, not a promise:
/// a path with escaped bytes, a larger retention declaration or more
/// dispositions can exceed the limit. The store sets no limit on
/// dispositions. Whatever exceeds the limit is verified, and its receipt is
/// refused.
pub const VERIFY_RECEIPT_DISPOSITIONS_SUPPORTED: usize = 200;

/// One verified inadmissible-artifact disposition as an archive verification
/// report names it: fixed-size identity, no operator text. The reason,
/// authorization and pinned predicate are read with `nq diagnostics inspect`
/// or `nq admin validate --full` against the archived database.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArchivedDisposition {
    /// Position in the store's disposition chain.
    pub sequence: u64,
    /// The disposition's identity: the sha256 of its canonical record.
    pub disposition_id: String,
    /// The one artifact it sets aside.
    pub artifact_id: String,
}

impl VerifyReport {
    /// Refuse a report whose printed receipt its consumers could not read.
    /// The pretty form is the larger of the two the command prints.
    ///
    /// # Errors
    ///
    /// Returns when the receipt would exceed [`VERIFY_RECEIPT_LIMIT`].
    pub fn ensure_receipt_consumable(&self) -> Result<()> {
        let bytes = serde_json::to_string_pretty(self)?.len() + 1;
        if bytes > VERIFY_RECEIPT_LIMIT {
            bail!(
                "archive verified, but its verification receipt would be {bytes} bytes with {} \
                 inadmissible-artifact dispositions; consumers read at most \
                 {VERIFY_RECEIPT_LIMIT}. No receipt is emitted. Use the archive without a \
                 receipt (`observations export --archive … --archive-seal …` verifies it again)",
                self.historical_inadmissible_artifact_dispositions
                    .as_ref()
                    .map_or(0, Vec::len),
            );
        }
        Ok(())
    }
}

/// Outcome of archive verification. Carries integrity facts only; never standing.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerifyReport {
    /// The verified archive directory.
    pub archive: PathBuf,
    /// Archive format identity.
    pub archive_format: String,
    /// Exact digest of the verified `SEAL` control file.  Consumers that retain
    /// a derivative record can bind it to this sealed archive identity without
    /// treating the archive pathname alone as evidence.
    pub archive_seal: String,
    /// Digest of the exact `db/nq.db` bytes covered by the verified manifest.
    pub database_digest: String,
    /// Whether the seal, manifest, per-file, and file-set checks all held.
    pub integrity_verified: bool,
    /// Whether the preserved database opened and validated under this verifier.
    /// `None` when the archive records the source as un-openable (fails closed).
    pub historical_database_verified: Option<bool>,
    /// Whether every admitted report reopened through its exact canonical
    /// judgment and complete submission/run/admission/materialization chain.
    /// `None` when history is un-openable.
    pub historical_admitted_report_semantics_verified: Option<bool>,
    /// Exact number of admitted reports reopened by the historical verifier.
    pub historical_admitted_reports_verified: Option<usize>,
    /// Whether every immutable status event reopened through the versioned,
    /// typed collection-result reader. `None` when history is un-openable.
    pub historical_status_semantics_verified: Option<bool>,
    /// Exact number of immutable status events reopened by the typed verifier.
    pub historical_status_events_verified: Option<usize>,
    /// Whether every rejected-custody row reopened through the versioned, typed
    /// refusal reader. `None` when history is un-openable.
    pub historical_rejected_custody_semantics_verified: Option<bool>,
    /// Exact number of immutable rejected-custody rows reopened by the typed
    /// verifier.
    pub historical_rejected_custody_records_verified: Option<usize>,
    /// Whether every immutable evaluation and any linked finding refusal
    /// reopened through the typed historical verifier.
    pub historical_evaluation_refusal_semantics_verified: Option<bool>,
    /// Exact number of immutable evaluation rows checked together with their
    /// finding/refusal linkage.
    pub historical_evaluation_records_verified: Option<usize>,
    /// Whether every schema-v4 provider intake reopened through its exact
    /// identity, raw-byte custody, local-run origin, and durable acknowledgment,
    /// and every migrated schema-v3 run remained an explicit limitation rather
    /// than synthetic intake evidence. `None` when history is un-openable.
    pub historical_provider_intake_semantics_verified: Option<bool>,
    /// Exact number of real schema-v4 provider-intake records reopened.
    pub historical_provider_intake_records_verified: Option<usize>,
    /// Exact number of durable provider-intake acknowledgments reopened and
    /// matched to their canonical downstream result.
    pub historical_provider_intake_acknowledgments_verified: Option<usize>,
    /// Exact number of schema-v3 watcher runs reopened as explicit provider-
    /// intake gaps. These are limitations, never synthesized evidence.
    pub historical_legacy_provider_intake_gaps_verified: Option<usize>,
    /// Whether every diagnostic-artifact commitment was classified, every
    /// available current-schema artifact reopened strictly, and no corrupt
    /// payload was present.
    pub historical_diagnostic_artifact_semantics_verified: Option<bool>,
    /// Exact number of immutable diagnostic-artifact commitments visited.
    pub historical_diagnostic_artifact_commitments_verified: Option<usize>,
    /// Exact number of available current-schema artifacts reopened strictly.
    /// An artifact set aside by an inadmissible-artifact disposition is not
    /// among them: its bytes and custody were verified and its replay is
    /// refused.
    pub historical_diagnostic_artifacts_reopened: Option<usize>,
    /// Exact number of available current-schema artifacts whose bytes and
    /// custody were verified but which a verified disposition sets aside.
    /// They support no admitted conclusion. Absent from a receipt written
    /// before dispositions existed.
    #[serde(default)]
    pub historical_diagnostic_artifacts_refused_inadmissible: Option<usize>,
    /// Every verified inadmissible-artifact disposition the archived store
    /// carries, in chain order, by identity only. `None` when history is
    /// un-openable.
    #[serde(default)]
    pub historical_inadmissible_artifact_dispositions: Option<Vec<ArchivedDisposition>>,
    /// Exact number of current-schema commitments with explicitly unavailable
    /// bytes. These were not reconstructed.
    pub historical_diagnostic_artifacts_committed_unavailable: Option<usize>,
    /// Exact number of available canonical artifacts retained under an
    /// unsupported schema and therefore not interpreted.
    pub historical_unsupported_diagnostic_artifacts_available: Option<usize>,
    /// Exact number of unsupported-schema commitments with unavailable bytes.
    pub historical_unsupported_diagnostic_artifacts_committed_unavailable: Option<usize>,
    /// Whether every retained saved-check definition and event reopened through
    /// its typed local contract. `None` when history is un-openable.
    pub historical_saved_check_semantics_verified: Option<bool>,
    /// Number of definitions visited across all cursor pages.
    pub historical_saved_check_definitions_verified: Option<usize>,
    /// Number of installation, claim and terminal events reopened.
    pub historical_saved_check_events_verified: Option<usize>,
    /// Whether every retained maintenance declaration reopened through its
    /// typed local contract. `None` when history is un-openable.
    pub historical_maintenance_semantics_verified: Option<bool>,
    /// Number of retained declarations checked, including expired declarations.
    pub historical_maintenance_declarations_verified: Option<usize>,
    /// Whether every retained notification intent and delivery-event sequence
    /// reopened without delivering or replaying it. `None` when history is un-openable.
    pub historical_notification_delivery_semantics_verified: Option<bool>,
    /// Number of delivery intents bound to their retained outbox content.
    pub historical_notification_delivery_intents_verified: Option<usize>,
    /// Number of delivery events checked; unfinished claims remain unknown.
    pub historical_notification_delivery_events_verified: Option<usize>,
    /// Whether the sealed database holds its complete original history.
    /// `Some(false)` after retention expired history: the surviving history
    /// was verified, the expired part is declared in `historical_retention`.
    pub historical_complete_history: Option<bool>,
    /// The verified retention boundary declaration. `None` when history is
    /// un-openable.
    pub historical_retention: Option<ArchiveRetention>,
    /// Always false: verification confirms history, it grants nothing.
    pub grants_authority: bool,
}

struct HistoricalSemanticCounts {
    admitted_reports: usize,
    status_events: usize,
    rejected_custody_records: usize,
    evaluations: usize,
    provider_intakes: usize,
    provider_intake_acknowledgments: usize,
    legacy_provider_intake_gaps: usize,
    diagnostic_artifacts: nq_core::DiagnosticArtifactHistoryVerification,
    saved_check_definitions: usize,
    saved_check_events: usize,
    maintenance_declarations: usize,
    notification_delivery_intents: usize,
    notification_delivery_events: usize,
}

/// Available current-schema artifacts that reopened for use: every one whose
/// bytes reopened strictly except those a verified disposition sets aside.
fn diagnostic_artifacts_reopened(
    verification: &nq_core::DiagnosticArtifactHistoryVerification,
) -> Result<usize> {
    verification
        .supported_available
        .checked_sub(verification.inadmissible_dispositions.len())
        .context("more inadmissible-artifact dispositions than available current artifacts")
}

fn archived_dispositions(
    verification: &nq_core::DiagnosticArtifactHistoryVerification,
) -> Result<Vec<ArchivedDisposition>> {
    verification
        .inadmissible_dispositions
        .iter()
        .map(|disclosure| {
            Ok(ArchivedDisposition {
                sequence: disclosure.sequence,
                disposition_id: disclosure
                    .disposition_id
                    .clone()
                    .context("a stored disposition has an identity")?,
                artifact_id: disclosure.artifact_id.clone(),
            })
        })
        .collect()
}

fn validate_historical_semantics(store: &Store) -> Result<HistoricalSemanticCounts> {
    let admitted_reports = nq_core::engine::validate_admitted_report_history(store)
        .context("reopen admitted-report semantics")?;
    let status_events = nq_core::engine::validate_status_history_v2(store)
        .context("reopen typed status semantics")?;
    let rejected_custody_records = nq_core::engine::validate_rejected_custody_history(store)
        .context("reopen typed rejected-custody semantics")?;
    let evaluations = nq_core::engine::validate_evaluation_refusal_history(store)
        .context("reopen typed evaluation/refusal semantics")?;
    nq_core::engine::status_snapshot_v3(store)
        .context("reopen public V3 status evaluation semantics")?;
    // Contiguous evaluation history starts above the expired-through floor;
    // islands kept below it were reopened one by one by the typed verifier.
    let boundary = store
        .retention_boundary()
        .context("read the retention boundary")?;
    let mut after = None;
    let mut through = None;
    if boundary.generation > 0 {
        after = Some(
            u64::try_from(boundary.evaluation_floor)
                .context("evaluation floor is negative")?,
        );
        through = Some(
            u64::try_from(store.latest_evaluation_sequence()?)
                .context("latest evaluation sequence is negative")?,
        );
    }
    let islands = usize::try_from(store.retained_evaluations_below_floor()?)
        .context("island count is negative")?;
    let mut public_evaluations = 0usize;
    // Every public page in order, built by the public page reopener; the walk
    // carries each lineage's finding state between pages instead of seeking
    // it again on every page, and is re-proven against that seek at the end.
    let mut walk = nq_core::EvaluationHistoryWalk::default();
    loop {
        let page = walk
            .next_page(store, nq_store::MAX_PUBLIC_QUERY_ROWS, after, through)
            .context("reopen public governed-evaluation history")?;
        through = Some(page.through_sequence);
        public_evaluations = public_evaluations
            .checked_add(page.records.len())
            .context("public evaluation history count overflowed")?;
        if page.complete {
            break;
        }
        after = Some(
            page.next_after_sequence
                .context("incomplete evaluation page lacks its continuation cursor")?,
        );
    }
    walk.verify_against_store(store)
        .context("re-prove carried public evaluation finding state")?;
    let public_evaluations = public_evaluations
        .checked_add(islands)
        .context("public evaluation history count overflowed")?;
    if public_evaluations != evaluations {
        bail!(
            "public evaluation history reopened {public_evaluations} rows (including {islands} \
             declared below the expired floor); typed verifier reopened {evaluations}"
        );
    }
    let provider_history = nq_core::engine::validate_provider_intake_history(store)
        .context("reopen provider-intake and legacy-gap semantics")?;
    let diagnostic_artifacts = nq_core::validate_diagnostic_artifact_history(store)
        .context("reopen diagnostic-artifact commitments and available semantics")?;
    let (saved_check_definitions, saved_check_events) =
        validate_saved_check_history(store).context("reopen typed saved-check semantics")?;
    let maintenance_declarations =
        validate_maintenance_history(store).context("reopen typed maintenance semantics")?;
    let (notification_delivery_intents, notification_delivery_events) =
        validate_notification_delivery_history(store)
            .context("reopen typed notification-delivery semantics")?;
    Ok(HistoricalSemanticCounts {
        admitted_reports,
        status_events,
        rejected_custody_records,
        evaluations,
        provider_intakes: provider_history.provider_intakes,
        provider_intake_acknowledgments: provider_history.acknowledgments,
        legacy_provider_intake_gaps: provider_history.legacy_gaps,
        diagnostic_artifacts,
        saved_check_definitions,
        saved_check_events,
        maintenance_declarations,
        notification_delivery_intents,
        notification_delivery_events,
    })
}

fn canonical_document(bytes: Vec<u8>, label: &str) -> Result<CanonicalDocument> {
    CanonicalDocument::from_canonical_bytes(bytes)
        .with_context(|| format!("{label} is not canonical"))
}

fn parse_history_time(value: &str, label: &str) -> Result<()> {
    chrono::DateTime::parse_from_rfc3339(value)
        .with_context(|| format!("{label} is not an RFC3339 timestamp"))?;
    Ok(())
}

#[allow(
    clippy::too_many_lines,
    reason = "Keep the cursor, installation and claim-terminal checks in one auditable streaming pass"
)]
fn validate_saved_check_history(store: &Store) -> Result<(usize, usize)> {
    let mut definitions = 0usize;
    let mut events = 0usize;
    let mut after = None;
    loop {
        let page = store
            .saved_check_definitions_bounded(nq_store::MAX_PUBLIC_QUERY_ROWS, after.as_deref())?;
        if page.is_empty() {
            return Ok((definitions, events));
        }
        let page_len = page.len();
        for definition in page {
            after = Some(definition.definition_id.clone());
            let document =
                canonical_document(definition.definition_json, "saved-check definition")?;
            let digest = Sha256Digest::parse(definition.definition_digest.clone())?;
            if digest.as_str() != document.digest() {
                bail!(
                    "saved-check definition {} digest differs from canonical bytes",
                    definition.definition_id
                );
            }
            let typed: crate::saved_check::SavedCheckDefinition =
                serde_json::from_slice(document.as_bytes())
                    .context("saved-check definition is not typed material")?;
            typed.validate()?;
            if typed.reference != definition.stable_reference {
                bail!(
                    "saved-check definition {} stable reference differs from typed material",
                    definition.definition_id
                );
            }
            parse_history_time(&definition.installed_at, "saved-check installation")?;
            definitions = definitions
                .checked_add(1)
                .context("saved-check definition count overflowed")?;
            let mut event_after = None;
            let mut expected_number = 1u32;
            let mut installed = false;
            loop {
                let rows = store.saved_check_events_bounded(
                    &definition.definition_id,
                    nq_store::MAX_PUBLIC_QUERY_ROWS,
                    event_after,
                )?;
                if rows.is_empty() {
                    break;
                }
                for row in &rows {
                    if row.event_number != expected_number {
                        bail!(
                            "saved-check definition {} event sequence is incomplete",
                            definition.definition_id
                        );
                    }
                    expected_number = expected_number
                        .checked_add(1)
                        .context("saved-check event sequence overflowed")?;
                    parse_history_time(&row.occurred_at, "saved-check event")?;
                    let detail =
                        canonical_document(row.detail_json.clone(), "saved-check event detail")?;
                    let value: serde_json::Value = serde_json::from_slice(detail.as_bytes())
                        .context("saved-check event detail is not JSON")?;
                    if row.event_number == 1 && row.outcome != "installed" {
                        bail!(
                            "saved-check definition {} lacks its installation event",
                            definition.definition_id
                        );
                    }
                    match row.outcome.as_str() {
                        "installed" if row.event_number == 1 && row.evaluation_id.is_none() => {
                            if value != serde_json::json!({"definition_digest": digest.as_str()}) {
                                bail!(
                                    "saved-check definition {} installation event differs from retained definition",
                                    definition.definition_id
                                );
                            }
                            installed = true;
                        }
                        "claimed" if installed => {
                            let id = row
                                .evaluation_id
                                .as_deref()
                                .filter(|id| !id.is_empty())
                                .context("saved-check claim lacks evaluation identity")?;
                            let binding = value
                                .get("binding")
                                .filter(|binding| {
                                    binding.as_object().is_some_and(|object| !object.is_empty())
                                })
                                .context("saved-check claim lacks explicit binding")?;
                            crate::cli::validate_retained_saved_check_event(
                                &definition.stable_reference,
                                &typed,
                                digest.as_str(),
                                &row.outcome,
                                &value,
                                chrono::Utc::now(),
                            )?;
                            let _ = (id, binding);
                        }
                        "refused" | "passed" | "failed" if installed => {
                            let id = row
                                .evaluation_id
                                .as_deref()
                                .filter(|id| !id.is_empty())
                                .context("saved-check terminal event lacks evaluation identity")?;
                            let binding = value
                                .get("binding")
                                .context("saved-check terminal event lacks binding")?;
                            let claim = store
                                .saved_check_claim_by_evaluation_id(id)?
                                .context("saved-check terminal event has no retained claim")?;
                            let claim_detail =
                                canonical_document(claim.detail_json, "saved-check claim detail")?;
                            let claim_value: serde_json::Value =
                                serde_json::from_slice(claim_detail.as_bytes())
                                    .context("saved-check claim detail is not JSON")?;
                            if claim.definition_id != definition.definition_id
                                || claim.event_number >= row.event_number
                                || claim_value.get("binding") != Some(binding)
                            {
                                bail!(
                                    "saved-check terminal event {id} differs from its exact claim"
                                );
                            }
                            crate::cli::validate_retained_saved_check_event(
                                &definition.stable_reference,
                                &typed,
                                digest.as_str(),
                                &row.outcome,
                                &value,
                                chrono::Utc::now(),
                            )?;
                        }
                        _ => bail!(
                            "saved-check definition {} has unsupported event sequence",
                            definition.definition_id
                        ),
                    }
                    events = events
                        .checked_add(1)
                        .context("saved-check event count overflowed")?;
                }
                event_after = rows.last().map(|row| row.event_number);
            }
            if !installed {
                bail!(
                    "saved-check definition {} lacks its installation event",
                    definition.definition_id
                );
            }
        }
        if page_len < nq_store::MAX_PUBLIC_QUERY_ROWS as usize {
            return Ok((definitions, events));
        }
    }
}

fn validate_maintenance_history(store: &Store) -> Result<usize> {
    let mut count = 0usize;
    let mut after: Option<(String, String)> = None;
    loop {
        let page = store.maintenance_declarations_bounded(
            nq_store::MAX_PUBLIC_QUERY_ROWS,
            after.as_ref().map(|(at, _)| at.as_str()),
            after.as_ref().map(|(_, id)| id.as_str()),
        )?;
        if page.is_empty() {
            return Ok(count);
        }
        let page_len = page.len();
        for row in page {
            let document = canonical_document(row.declaration_json, "maintenance declaration")?;
            let digest = Sha256Digest::parse(row.declaration_digest.clone())?;
            if digest.as_str() != document.digest() {
                bail!(
                    "maintenance declaration {} digest differs from canonical bytes",
                    row.maintenance_id
                );
            }
            let typed: crate::saved_check::MaintenanceDeclaration =
                serde_json::from_slice(document.as_bytes())
                    .context("maintenance declaration is not typed material")?;
            typed.validate()?;
            if typed.maintenance_id != row.maintenance_id {
                bail!("maintenance declaration identity differs from typed material");
            }
            parse_history_time(&row.declared_at, "maintenance declaration")?;
            after = Some((row.declared_at, row.maintenance_id));
            count = count
                .checked_add(1)
                .context("maintenance declaration count overflowed")?;
        }
        if page_len < nq_store::MAX_PUBLIC_QUERY_ROWS as usize {
            return Ok(count);
        }
    }
}

#[allow(
    clippy::too_many_lines,
    reason = "Keep intent, content and ordered delivery-state checks in one streaming pass"
)]
fn validate_notification_delivery_history(store: &Store) -> Result<(usize, usize)> {
    let mut intents = 0usize;
    let mut events = 0usize;
    let mut after = None;
    loop {
        let page = store.notification_delivery_intents_bounded(
            nq_store::MAX_PUBLIC_QUERY_ROWS,
            after.as_deref(),
        )?;
        if page.is_empty() {
            return Ok((intents, events));
        }
        let page_len = page.len();
        for intent in page {
            after = Some(intent.notification_id.clone());
            let document = canonical_document(intent.intent_json, "notification delivery intent")?;
            let typed = crate::notification::reopen_retained_intent(&document)?;
            if typed.stable_event_id != intent.stable_event_id
                || typed.attention_kind != intent.attention_kind
                || typed.attention_receipt_digest != intent.attention_receipt_digest
                || typed.attention_policy_id != intent.attention_policy_id
                || typed.attention_policy_digest != intent.attention_policy_digest
                || typed.transition_id != intent.transition_id
                || typed.route_reference != intent.route_reference
                || typed.destination_identity != intent.destination_identity
            {
                bail!(
                    "notification {} columns differ from retained typed intent",
                    intent.notification_id
                );
            }
            Sha256Digest::parse(intent.attention_policy_digest.clone())?;
            Sha256Digest::parse(intent.content_digest.clone())?;
            let payload = canonical_document(intent.payload_json, "notification outbox content")?;
            if payload.digest() != intent.content_digest {
                bail!("notification outbox content digest differs from retained delivery intent");
            }
            if let Some(digest) = &intent.attention_receipt_digest {
                Sha256Digest::parse(digest.clone())?;
            }
            parse_history_time(&intent.created_at, "notification delivery intent")?;
            let mut event_after = None;
            let mut expected_number = 1u32;
            let mut terminal: Option<String> = None;
            let mut event_count = 0usize;
            loop {
                let rows = store.notification_delivery_events_bounded(
                    &intent.notification_id,
                    nq_store::MAX_PUBLIC_QUERY_ROWS,
                    event_after,
                )?;
                if rows.is_empty() {
                    break;
                }
                for row in &rows {
                    if row.event_number != expected_number {
                        bail!(
                            "notification {} event sequence is incomplete",
                            intent.notification_id
                        );
                    }
                    expected_number = expected_number
                        .checked_add(1)
                        .context("notification event sequence overflowed")?;
                    parse_history_time(&row.occurred_at, "notification delivery event")?;
                    canonical_document(
                        row.detail_json.clone(),
                        "notification delivery event detail",
                    )?;
                    match (row.event_number, row.outcome.as_str(), terminal.as_deref()) {
                        (1, "claimed", None) => {}
                        (1, "refused", None) => terminal = Some("refused".to_owned()),
                        (2, "failed" | "unknown" | "accepted", None) => {
                            terminal = Some(row.outcome.clone());
                        }
                        _ => bail!(
                            "notification {} has unsupported delivery event sequence",
                            intent.notification_id
                        ),
                    }
                    event_count += 1;
                    events = events
                        .checked_add(1)
                        .context("notification event count overflowed")?;
                }
                event_after = rows.last().map(|row| row.event_number);
            }
            store.notification_settlement(&intent.notification_id)?;
            let status = store
                .notification_delivery_status(Some(&intent.notification_id))?
                .pop()
                .context("notification intent lacks a status projection")?;
            let expected_state = terminal.as_deref().unwrap_or(if event_count == 0 {
                "pending"
            } else {
                "unknown"
            });
            if status.event_count as usize != event_count || status.delivery_state != expected_state
            {
                bail!(
                    "notification {} status projection differs from immutable event history",
                    intent.notification_id
                );
            }
            intents = intents
                .checked_add(1)
                .context("notification intent count overflowed")?;
        }
        if page_len < nq_store::MAX_PUBLIC_QUERY_ROWS as usize {
            return Ok((intents, events));
        }
    }
}

fn sha256_file(path: &Path) -> Result<String> {
    let mut file = fs::File::open(path).with_context(|| format!("open {}", path.display()))?;
    let mut hasher = Sha256::new();
    std::io::copy(&mut file, &mut hasher)?;
    Ok(format!("sha256:{}", hex::encode(hasher.finalize())))
}

fn sha256_bytes(bytes: &[u8]) -> String {
    format!("sha256:{}", hex::encode(Sha256::digest(bytes)))
}

fn require_physical_directory(path: &Path, label: &str) -> Result<()> {
    let metadata = fs::symlink_metadata(path).with_context(|| format!("inspect {label}"))?;
    if !metadata.file_type().is_dir() {
        bail!("{label} is not a physical directory");
    }
    Ok(())
}

fn require_regular_file(path: &Path, label: &str) -> Result<fs::Metadata> {
    let metadata = fs::symlink_metadata(path).with_context(|| format!("inspect {label}"))?;
    if !metadata.file_type().is_file() {
        bail!("{label} is not a regular file");
    }
    Ok(metadata)
}

/// A `sha256sum --check`-compatible manifest over the content files (two spaces,
/// hex digest without the `sha256:` prefix, path relative to the archive root).
fn write_manifest(root: &Path) -> Result<()> {
    use std::fmt::Write;
    let mut lines = String::new();
    for relative in CONTENT_FILES {
        let digest = sha256_file(&root.join(relative))?;
        let hex = digest.strip_prefix("sha256:").context("qualified digest")?;
        writeln!(lines, "{hex}  {relative}").expect("write to string is infallible");
    }
    fs::write(root.join(MANIFEST_FILE), lines)?;
    Ok(())
}

/// Verify exact manifest coverage and return the checked database digest.
fn check_manifest(root: &Path, manifest: &str) -> Result<String> {
    let mut covered = 0;
    let mut database_digest = None;
    for (index, line) in manifest.lines().enumerate() {
        let (hex, relative) = line
            .split_once("  ")
            .with_context(|| format!("malformed manifest line: {line}"))?;
        let expected = CONTENT_FILES
            .get(index)
            .with_context(|| format!("manifest contains unexpected content entry {relative}"))?;
        if relative != *expected {
            bail!(
                "manifest content entry {index} is {relative}, required exact entry is {expected}"
            );
        }
        let path = root.join(relative);
        let metadata = fs::symlink_metadata(&path)
            .with_context(|| format!("manifest references a missing file: {relative}"))?;
        if !metadata.file_type().is_file() {
            bail!("manifest content is not a regular file: {relative}");
        }
        let actual = sha256_file(&path)?;
        if actual != format!("sha256:{hex}") {
            bail!("content file {relative} does not match its manifest digest");
        }
        covered += 1;
        if relative == "db/nq.db" {
            database_digest = Some(actual);
        }
    }
    if covered != CONTENT_FILES.len() {
        bail!(
            "manifest covers {} content files, required exact coverage is {}",
            covered,
            CONTENT_FILES.len()
        );
    }
    database_digest.context("manifest lacks the database digest")
}

/// Create a sealed cold archive of the configured live store.
///
/// # Errors
///
/// Returns an error if the destination exists, the configuration or store
/// cannot be read, or the archive cannot be staged and sealed.
pub fn create_archive(config_path: &Path, destination: &Path) -> Result<ArchiveReport> {
    if destination.exists() {
        bail!(
            "archive destination already exists: {}",
            destination.display()
        );
    }
    let config = NqConfig::load(config_path)?;
    let parent = destination
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .map_or_else(|| PathBuf::from("."), Path::to_path_buf);
    fs::create_dir_all(&parent)?;

    // Build in a sibling temp directory so the final rename is atomic on the
    // same filesystem; a failure before the rename leaves no sealed result.
    let staging = parent.join(format!(".nq-archive-{}.partial", uuid::Uuid::new_v4()));
    let result = build_staging(&config, config_path, &staging);
    if result.is_err() {
        let _ = fs::remove_dir_all(&staging);
    }
    let report = result?;
    // Persist every covered file before publishing the archive directory.
    for relative in CONTENT_FILES.iter().copied().chain([ARCHIVE_FILE, SEAL_FILE, MANIFEST_FILE]) {
        fs::File::open(staging.join(relative))?.sync_all()?;
    }
    for directory in ["db", "bin", "config", ""] {
        fs::File::open(staging.join(directory))?.sync_all()?;
    }
    fs::rename(&staging, destination).context("seal archive by atomic rename")?;
    fs::File::open(parent)?.sync_all()?;
    Ok(ArchiveReport {
        archive: destination.to_path_buf(),
        ..report
    })
}

fn build_staging(config: &NqConfig, config_path: &Path, staging: &Path) -> Result<ArchiveReport> {
    fs::create_dir(staging)?;
    fs::create_dir(staging.join("db"))?;
    fs::create_dir(staging.join("bin"))?;
    fs::create_dir(staging.join("config"))?;

    // The evidence database, WAL-consistent. A live store that validates is
    // backed up verified; one that open() refuses is still preserved, but its
    // historical meaning is not verifiable under this format.
    let db = staging.join("db/nq.db");
    let opened = match Store::open_validating_fully(&config.database_path) {
        // Contention (another writer holds the store) or a capacity refusal
        // is transient: refuse the archive instead of preserving the store as
        // if it were incompatible.
        Err(error) if error.is_refusal() => {
            return Err(error).context("open the live store for archiving");
        }
        opened => opened.ok(),
    };
    let mut retention = None;
    let mut proven_database = None;
    let source_openable = if let Some(store) = opened {
        // The source is admitted by its full open validation above. Its
        // history is proven once, on the frozen copy that is sealed: the
        // freeze fully validates the copy's final bytes before this semantic
        // pass reads them, and a copy that fails either refuses the archive.
        store.backup_for_archive(&db)?;
        #[cfg(test)]
        inject_staging_fault(StagingFault::CorruptStagedDatabase, &db);
        #[cfg(test)]
        inject_staging_fault(StagingFault::SemanticallyInvalidStagedDatabase, &db);
        let (declared, proven_sha256) = Store::freeze_archive_copy(&db, |copy| {
            validate_historical_semantics(copy)
                .context("validate copied database semantics before sealing")?;
            retention_declaration(copy)
        })
        .context("freeze copied archive database before sealing")?;
        retention = Some(declared);
        proven_database = Some(proven_sha256);
        true
    } else {
        Store::backup_incompatible(&config.database_path, &db)?;
        false
    };
    // Every connection to the staged copy has closed. Its capacity lock and
    // any empty WAL or SHM belong to this private staging copy, not to the
    // live store (whose lock is never touched here), and the sealed archive
    // holds the main file alone: a WAL with frames refuses instead.
    nq_store::capacity::retire_private_copy_sidecars(&db)
        .context("release the staged database copy's sidecars")?;
    #[cfg(test)]
    inject_staging_fault(StagingFault::StagedDatabaseWrittenAfterProof, &db);

    // The exact verifier binary and interpretation config.
    let binary = std::env::current_exe()?;
    let archived_binary = staging.join("bin/nq");
    fs::copy(&binary, &archived_binary)?;
    fs::set_permissions(&archived_binary, fs::Permissions::from_mode(0o755))?;
    fs::copy(config_path, staging.join("config/nq.toml")).context("copy interpretation config")?;
    fs::write(staging.join("VERIFY.md"), verify_instructions())?;

    write_manifest(staging)?;
    let manifest_sha256 = sha256_file(&staging.join(MANIFEST_FILE))?;

    let metadata = ArchiveMetadata {
        archive_format: ARCHIVE_FORMAT.to_owned(),
        created_at: chrono::Utc::now().to_rfc3339(),
        tool_version: env!("CARGO_PKG_VERSION").to_owned(),
        tool_binary_digest: sha256_file(&binary)?,
        schema_version: nq_store::SCHEMA_VERSION,
        schema_artifact_digest: nq_store::schema_artifact_digest(),
        source_openable,
        complete_history: retention.as_ref().map(|retention| retention.generation == 0),
        retention,
        manifest_sha256,
    };
    let metadata_bytes = serde_json::to_vec_pretty(&metadata)?;
    fs::write(staging.join(ARCHIVE_FILE), &metadata_bytes)?;

    // The seal binds ARCHIVE.json, which binds the manifest, which binds content.
    let seal = sha256_bytes(&metadata_bytes);
    fs::write(staging.join(SEAL_FILE), &seal)?;

    #[cfg(test)]
    inject_staging_fault(StagingFault::UnmanifestedStagedEntry, &db);
    // Re-check the fully staged inventory, manifest digests and seal before
    // the archive can be sealed. An openable copy's store and history were
    // proven by the freeze; the manifested database must be exactly the bytes
    // it proved, so a write after the proof refuses the seal. `archive-verify`
    // repeats the whole proof independently. An incompatible copy is still
    // checked to refuse the current store.
    if let Some(proven) = proven_database {
        let checked = check_archive_integrity(staging, Some(&seal))?;
        if checked.database_digest != proven {
            bail!(
                "staged database changed after it was proven: manifested {}, proven {proven}",
                checked.database_digest
            );
        }
    } else if !verify_archive(staging)?.integrity_verified {
        bail!("freshly staged archive failed its own integrity check");
    }
    Ok(ArchiveReport {
        archive: staging.to_path_buf(),
        archive_format: ARCHIVE_FORMAT.to_owned(),
        source_openable,
        seal,
    })
}

#[cfg(test)]
#[derive(Clone, Copy, PartialEq, Eq)]
enum StagingFault {
    CorruptStagedDatabase,
    SemanticallyInvalidStagedDatabase,
    StagedDatabaseWrittenAfterProof,
    UnmanifestedStagedEntry,
}

#[cfg(test)]
thread_local! {
    static STAGING_FAULT: std::cell::Cell<Option<StagingFault>> =
        const { std::cell::Cell::new(None) };
}

#[cfg(test)]
fn inject_staging_fault(fault: StagingFault, db: &Path) {
    if STAGING_FAULT.get() != Some(fault) {
        return;
    }
    match fault {
        StagingFault::CorruptStagedDatabase => {
            fs::write(db, vec![0_u8; 4096]).expect("corrupt staged database");
        }
        StagingFault::StagedDatabaseWrittenAfterProof => {
            // A structurally valid write in the copy's own rollback-journal
            // mode, so no sidecar is left behind to refuse it first.
            let connection = rusqlite::Connection::open(db).expect("open staged copy");
            let version: i64 = connection
                .query_row("PRAGMA user_version", [], |row| row.get(0))
                .expect("read the staged copy");
            connection
                .execute_batch(&format!("PRAGMA user_version = {};", version + 1))
                .expect("write the staged copy");
            drop(connection);
        }
        StagingFault::SemanticallyInvalidStagedDatabase => {
            // Structurally valid, so only the copy's semantic pass refuses it.
            let mut store = Store::open(db).expect("open staged copy");
            nq_core::engine::record_component_status(
                &mut store,
                "instance",
                "legacy-instance",
                "failed",
                "legacy_failure",
                &serde_json::json!({"legacy": "unversioned status detail"}),
            )
            .expect("append structurally valid legacy status");
            store.validate().expect("generic validation accepts it");
        }
        StagingFault::UnmanifestedStagedEntry => {
            let mut shm = db.as_os_str().to_owned();
            shm.push("-shm");
            fs::write(PathBuf::from(shm), b"").expect("insert staged sidecar");
        }
    }
}

/// Verify a cold archive using only its own contents. Never opens the live store
/// and never mints authority.
///
/// # Errors
///
/// Returns an error if the archive metadata, seal, manifest, per-file digests,
/// file set, or (when the source was openable) the preserved database fail to
/// verify, or if the archive format is unrecognized.
pub fn verify_archive(archive: &Path) -> Result<VerifyReport> {
    let (report, _) = verify_archive_with_store(archive, None)?;
    Ok(report)
}

/// Open an explicitly selected archive for historical custody reads.
pub(crate) fn open_verified_history(
    archive: &Path,
    expected_seal: &str,
) -> Result<VerifiedHistory> {
    let (_, store) = verify_archive_with_store(archive, Some(expected_seal))?;
    store.context("archive has no readable historical database")
}

/// Fence a quiesced source and seal its exact predecessor snapshot.
pub(crate) fn seal_predecessor(
    config_path: &Path, destination: &Path, successor_config: &Path,
) -> Result<serde_json::Value> {
    let config = NqConfig::load(config_path)?;
    let _owner = crate::ownership::acquire(&config.database_path, "rollover-archive")?;
    let successor_config = NqConfig::load(successor_config)?;
    let _successor_owner = crate::ownership::acquire(&successor_config.database_path, "reserve-rollover-successor")?;
    let successor = Store::open_read_only(&successor_config.database_path)?;
    let successor_genesis = successor.sole_genesis_id()?;
    let target = Store::replay_target_fingerprint(&successor_config.database_path)?;
    let mut store = Store::open(&config.database_path)?;
    if successor_genesis.is_empty() || successor_genesis == store.sole_genesis_id()? {
        bail!("rollover requires a different initialized successor genesis");
    }
    let now = chrono::Utc::now();
    if store.rollover_fence()?.is_none() {
        store.require_replay_predecessor(config.replay_predecessor.as_deref())?;
        let eligibility = crate::rollover::inspect_store(&store, now, now.to_rfc3339())?;
        if !eligibility.permits_activation() {
            bail!("source has unresolved work: {}", serde_json::to_string(&eligibility)?);
        }
        if destination.exists() {
            bail!("archive destination exists before source was fenced");
        }
    }
    let fence = store.fence_rollover(&successor_genesis, &target)?;
    drop(store);
    let seal = if destination.exists() {
        let (verified, history) = verify_archive_with_store(destination, None)?;
        let history = history.context("existing archive has no verified history")?;
        if history.query(|store| Ok(store.rollover_fence()?))?.as_ref() != Some(&fence) {
            bail!("existing archive belongs to another rollover handoff");
        }
        let parent = destination.parent().filter(|path| !path.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        fs::File::open(parent)?.sync_all()?;
        verified.archive_seal
    } else {
        create_archive(config_path, destination)
            .with_context(|| format!("predecessor remains fenced for handoff {}; retry this archive or reconcile cancellation", fence.handoff_id))?
            .seal
    };
    Ok(serde_json::json!({"handoff_id": fence.handoff_id, "successor_genesis_id": successor_genesis, "archive_seal": seal}))
}

#[cfg(all(debug_assertions, nq_qualification_hooks))]
fn pause_after_replay_index_publication() -> Result<()> {
    let Some(ready) = std::env::var_os("NQ_TEST_REPLAY_INDEX_PAUSE_READY") else {
        return Ok(());
    };
    fs::write(ready, b"published")?;
    let mut release = [0_u8; 1];
    let _ = std::io::stdin().lock().read(&mut release)?;
    Ok(())
}

/// Activate a configured, inactive successor from a verified archive.
pub(crate) fn activate_successor(
    config: &NqConfig,
    archive: &Path,
    prior_index: Option<&Path>,
    index_budget_bytes: u64,
) -> Result<nq_store::ReplayActivation> {
    let seal = config.replay_predecessor.as_deref()
        .context("successor configuration requires replay_predecessor")?;
    let _owner = crate::ownership::acquire(&config.database_path, "activate-successor")?;
    let mut successor = Store::open(&config.database_path)?;
    if successor.rollover_fence()?.is_some() {
        bail!("configured successor is fenced");
    }
    let successor_genesis = successor.sole_genesis_id()?;

    if let Some(binding) = successor.replay_activation()? {
        successor.require_replay_predecessor(Some(seal))?;
        successor.verify_replay_index()?;
        return Ok(binding);
    }

    let capacity = successor.capacity_report()?;
    let required = index_budget_bytes.checked_mul(2).and_then(|bytes| bytes.checked_add(capacity.reserve_bytes))
        .context("replay index staging budget exceeds addressable capacity")?;
    if capacity.available_bytes < required {
        bail!("replay index staging and journal would exceed the available filesystem reserve");
    }
    let final_path = nq_store::replay_index_path(&config.database_path);
    let parent = final_path.parent().context("replay index requires a parent directory")?;
    let staging = parent.join(format!(".nq-replay-{}.partial", uuid::Uuid::new_v4()));
    let result = (|| {
        let verified = open_verified_history(archive, seal)?;
        let digest = verified.query(|source| {
            let fence = source.rollover_fence()?.context("predecessor archive has no durable rollover fence")?;
            if fence.successor_genesis_id.as_deref() != Some(&successor_genesis)
                || fence.successor_fingerprint.as_deref()
                    != Some(&Store::replay_target_fingerprint(&config.database_path)?)
            {
                bail!("predecessor archive names a different successor genesis");
            }
            let now = chrono::Utc::now();
            let eligibility = crate::rollover::inspect_store(source, now, now.to_rfc3339())?;
            if !eligibility.permits_activation() {
                bail!("predecessor has unresolved work: {}", serde_json::to_string(&eligibility)?);
            }
            let predecessor = source.replay_activation()?;
            let mut builder = match (predecessor, prior_index) {
                (None, None) => nq_store::ReplayIndexBuilder::create(&staging)?,
                (Some(prior), Some(index)) => {
                    if fs::metadata(index)?.len() > index_budget_bytes {
                        bail!("prior replay index exceeds the staged index budget");
                    }
                    nq_store::ReplayIndexBuilder::continue_from(&staging, index, &prior)?
                }
                (None, Some(_)) => bail!("genesis predecessor has no earlier replay index"),
                (Some(_), None) => bail!("predecessor activation requires its exact previous replay index"),
            };
            builder.limit_bytes(index_budget_bytes)?;
            builder.append_verified_archive(seal, source)?;
            Ok(builder.finish()?)
        })?;
        // Publish without replacement. A retry after publication recomputes the
        // complete staged result and the Store compares that exact digest.
        match fs::hard_link(&staging, &final_path) {
            Ok(()) => {},
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error).context("publish successor replay index"),
        }
        fs::File::open(parent)?.sync_all()?;
        #[cfg(all(debug_assertions, nq_qualification_hooks))]
        pause_after_replay_index_publication()?;
        successor.activate_replay_index(&digest).context("commit successor replay boundary")
    })();
    match fs::remove_file(&staging) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error).context("remove private replay staging file"),
    }
    result
}

/// Rebuild a lost index from the activation's entire ordered archive set.
pub(crate) fn rebuild_replay_index(
    config: &NqConfig, archives: &[PathBuf], budget: u64,
) -> Result<nq_store::ReplayActivation> {
    let _owner = crate::ownership::acquire(&config.database_path, "rebuild-replay-index")?;
    let store = Store::open_read_only(&config.database_path)?;
    let activation = store.replay_activation()?.context("store has no replay activation")?;
    if activation.archive_seals.last().map(String::as_str) != config.replay_predecessor.as_deref()
        || archives.len() != activation.archive_seals.len()
    {
        bail!("supply all activated predecessor archives in their original order");
    }
    let capacity = Store::inspect_capacity(&config.database_path)?;
    if capacity.available_bytes.saturating_sub(capacity.reserve_bytes) / 2 < budget {
        bail!("replay index rebuild would exceed the available filesystem reserve");
    }
    let destination = nq_store::replay_index_path(&config.database_path);
    let parent = destination.parent().context("replay index requires a parent directory")?;
    let staging = parent.join(format!(".nq-replay-{}.partial", uuid::Uuid::new_v4()));
    let result = (|| {
        let mut builder = nq_store::ReplayIndexBuilder::create(&staging)?;
        builder.limit_bytes(budget)?;
        for (archive, seal) in archives.iter().zip(&activation.archive_seals) {
            let history = open_verified_history(archive, seal)?;
            history.query(|source| Ok(builder.append_verified_archive(seal, source)?))?;
        }
        if builder.finish()? != activation.index_digest {
            bail!("rebuilt index does not match the exact activated digest");
        }
        match fs::hard_link(&staging, &destination) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error).context("publish rebuilt index"),
        }
        fs::File::open(parent)?.sync_all()?;
        store.verify_replay_index()?;
        Ok(activation)
    })();
    match fs::remove_file(&staging) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error).context("remove private rebuild staging file"),
    }
    result
}

/// Commit the exact replay-key projection of one independently verified archive.
pub(crate) fn replay_commitment(archive: &Path, expected_seal: &str) -> Result<serde_json::Value> {
    let verified = open_verified_history(archive, expected_seal)?;
    verified.query(|store| {
        let commitment = store.provider_replay_commitment()?;
        Ok(serde_json::json!({
            "schema": nq_store::REPLAY_PROJECTION_SCHEMA,
            "archive_seal": expected_seal,
            "projection_digest": commitment.projection_digest,
            "intake_count": commitment.intake_count,
            "retired_count": commitment.retired_count,
            "key_count": commitment.key_count,
            "grants_authority": false,
        }))
    })
}

/// Reuse a full verification result pinned independently of the archive.
pub(crate) fn reopen_verified_history(
    archive: &Path,
    expected_seal: &str,
    receipt_path: &Path,
    expected_receipt_digest: &str,
) -> Result<VerifiedHistory> {
    let bytes = crate::bounded_input::read(receipt_path, VERIFY_RECEIPT_LIMIT)
        .context("read archive verification receipt")?;
    if sha256_bytes(&bytes) != expected_receipt_digest {
        bail!("verification receipt digest does not match the expected digest");
    }
    let receipt: VerifyReport =
        serde_json::from_slice(&bytes).context("parse archive verification receipt")?;
    if receipt.archive_seal != expected_seal
        || receipt.archive_format != ARCHIVE_FORMAT
        || !receipt.integrity_verified
        || receipt.historical_database_verified != Some(true)
        || receipt.historical_admitted_report_semantics_verified != Some(true)
        || receipt.historical_retention.is_none()
        || receipt.grants_authority
    {
        bail!(
            "verification receipt does not certify the requested archive's historical observations"
        );
    }
    let checked = check_archive_integrity(archive, Some(expected_seal))?;
    if receipt.database_digest != checked.database_digest
        || !checked.metadata.source_openable
        || receipt.historical_retention != checked.metadata.retention
        || receipt.historical_complete_history != checked.metadata.complete_history
    {
        bail!("verification receipt disagrees with the sealed database or its retention boundary");
    }
    let store = Store::open_immutable_for_verified_history(&checked.database.path)
        .context("reopen verified archived database for observation retrieval")?;
    Ok(VerifiedHistory {
        store,
        database: checked.database,
    })
}

pub(crate) struct VerifiedHistory {
    store: Store,
    database: CheckedDatabase,
}

impl VerifiedHistory {
    pub(crate) fn query<T>(&self, read: impl FnOnce(&Store) -> Result<T>) -> Result<T> {
        let value = read(&self.store)?;
        self.database.require_unchanged()?;
        Ok(value)
    }
}

// Detect ordinary concurrent modifications and pathname replacement. Stable
// read-only custody is still required while checking and querying an archive.
struct CheckedDatabase {
    path: PathBuf,
    stamp: fs::Metadata,
}

impl CheckedDatabase {
    fn require_unchanged(&self) -> Result<()> {
        let stamp = require_regular_file(&self.path, "archived db/nq.db")?;
        let before = &self.stamp;
        if (
            stamp.dev(),
            stamp.ino(),
            stamp.len(),
            stamp.mtime(),
            stamp.mtime_nsec(),
            stamp.ctime(),
            stamp.ctime_nsec(),
        ) != (
            before.dev(),
            before.ino(),
            before.len(),
            before.mtime(),
            before.mtime_nsec(),
            before.ctime(),
            before.ctime_nsec(),
        ) {
            bail!("archived db/nq.db changed during verification or retrieval");
        }
        Ok(())
    }
}

struct CheckedArchive {
    metadata: ArchiveMetadata,
    seal: String,
    database_digest: String,
    database: CheckedDatabase,
}

fn check_archive_integrity(archive: &Path, expected_seal: Option<&str>) -> Result<CheckedArchive> {
    require_physical_directory(archive, "archive root")?;
    for control in [ARCHIVE_FILE, SEAL_FILE, MANIFEST_FILE] {
        require_regular_file(&archive.join(control), control)?;
    }
    for directory in ["db", "bin", "config"] {
        require_physical_directory(&archive.join(directory), directory)?;
    }

    let metadata_path = archive.join(ARCHIVE_FILE);
    let metadata_bytes = fs::read(&metadata_path).context("read archive metadata")?;
    let metadata: ArchiveMetadata =
        serde_json::from_slice(&metadata_bytes).context("parse archive metadata")?;

    // An unrecognized archive format refuses clearly rather than guessing.
    if metadata.archive_format != ARCHIVE_FORMAT {
        bail!(
            "unsupported archive format {:?}; this verifier understands only {ARCHIVE_FORMAT}",
            metadata.archive_format
        );
    }

    // SEAL binds these exact metadata bytes.
    let seal = fs::read(archive.join(SEAL_FILE)).context("read seal")?;
    if seal != sha256_bytes(&metadata_bytes).as_bytes() {
        bail!("archive seal does not match ARCHIVE.json");
    }
    if expected_seal.is_some_and(|expected| seal != expected.as_bytes()) {
        bail!("requested archive seal does not match the selected archive");
    }

    // These fields are duplicated projections of the exact verifier identity.
    // A different verifier must fail closed and direct the operator to the
    // archive's preserved binary; it must not guess at historical meaning.
    if metadata.tool_version != env!("CARGO_PKG_VERSION") {
        bail!(
            "archive tool version {} does not match this verifier version {}; use the archive's own bin/nq",
            metadata.tool_version,
            env!("CARGO_PKG_VERSION")
        );
    }
    if metadata.schema_version != nq_store::SCHEMA_VERSION {
        bail!(
            "archive schema version {} is not supported by this verifier (expected {}; use the archive's own bin/nq)",
            metadata.schema_version,
            nq_store::SCHEMA_VERSION
        );
    }
    let supported_schema_digest = nq_store::schema_artifact_digest();
    if metadata.schema_artifact_digest != supported_schema_digest {
        bail!(
            "archive schema artifact digest is not supported by this verifier; use the archive's own bin/nq"
        );
    }
    let database_path = archive.join("db/nq.db");
    let database = CheckedDatabase {
        stamp: require_regular_file(&database_path, "archived db/nq.db")?,
        path: database_path,
    };
    // Hash and parse the same manifest bytes.
    const MAX_MANIFEST_BYTES: usize = 4096;
    let mut manifest = Vec::new();
    fs::File::open(archive.join(MANIFEST_FILE))
        .context("open manifest")?
        .take(MAX_MANIFEST_BYTES as u64 + 1)
        .read_to_end(&mut manifest)
        .context("read manifest")?;
    if manifest.len() > MAX_MANIFEST_BYTES {
        bail!("archive manifest exceeds its byte bound");
    }
    if metadata.manifest_sha256 != sha256_bytes(&manifest) {
        bail!("MANIFEST.sha256 does not match the sealed manifest digest");
    }
    let database_digest = check_manifest(
        archive,
        std::str::from_utf8(&manifest).context("manifest is not UTF-8")?,
    )?;

    // The archived verifier must be the exact tool identity sealed in archive
    // metadata *and* the exact verifier executing now. Comparing only two
    // archive-controlled values would let a hostile reseal substitute both.
    // A different verifier fails closed and points at the preserved binary.
    let archived_binary_digest = sha256_file(&archive.join("bin/nq"))?;
    if archived_binary_digest != metadata.tool_binary_digest {
        bail!("archived bin/nq does not match the sealed tool binary digest");
    }
    let executing_binary = std::env::current_exe().context("resolve executing verifier binary")?;
    let executing_binary_digest = sha256_file(&executing_binary)?;
    if archived_binary_digest != executing_binary_digest {
        bail!(
            "archived bin/nq does not match the executing verifier binary; use the archive's own bin/nq"
        );
    }
    let archived_binary_metadata = require_regular_file(&archive.join("bin/nq"), "bin/nq")?;
    let archived_binary_mode = archived_binary_metadata.permissions().mode();
    if archived_binary_mode & 0o100 == 0 {
        bail!("archived bin/nq is not owner-executable");
    }
    if archived_binary_mode & 0o022 != 0 {
        bail!("archived bin/nq is group- or world-writable");
    }

    // No unmanifested file may be present (insertion detection).
    let mut expected: Vec<String> = CONTENT_FILES
        .iter()
        .map(|path| (*path).to_owned())
        .collect();
    expected.extend([SEAL_FILE, ARCHIVE_FILE, MANIFEST_FILE].map(str::to_owned));
    expected.push("db".to_owned());
    expected.push("bin".to_owned());
    expected.push("config".to_owned());
    let mut present = enumerate_relative(archive, archive)?;
    present.sort();
    expected.sort();
    if let Some(missing) = expected.iter().find(|entry| !present.contains(entry)) {
        bail!("archive is missing required entry: {missing}");
    }
    if let Some(extra) = present.iter().find(|entry| !expected.contains(entry)) {
        bail!("archive contains an unmanifested entry: {extra}");
    }

    Ok(CheckedArchive {
        metadata,
        seal: String::from_utf8(seal).context("archive seal is not UTF-8")?,
        database_digest,
        database,
    })
}

#[allow(clippy::too_many_lines)]
fn verify_archive_with_store(
    archive: &Path,
    expected_seal: Option<&str>,
) -> Result<(VerifyReport, Option<VerifiedHistory>)> {
    let CheckedArchive {
        metadata,
        seal,
        database_digest,
        database,
    } = check_archive_integrity(archive, expected_seal)?;

    // Historical database verification independently attempts a strictly
    // read-only open of the self-contained archived DB (never the live store).
    // The sealed source_openable flag cannot be downgraded to bypass semantic
    // validators: a structurally valid current store paired with `false`
    // refuses as a metadata contradiction.
    let historical_counts = match (
        metadata.source_openable,
        Store::open_immutable(&database.path),
    ) {
        (true, Ok(store)) => {
            let counts = validate_historical_semantics(&store)?;
            let retention = verify_retention_declaration(
                &store,
                metadata.complete_history,
                metadata.retention.as_ref(),
            )?;
            Some((counts, retention, store))
        }
        (true, Err(error)) => {
            return Err(error).context(
                "open the preserved database read-only (use the archive's own bin/nq if this refuses)",
            );
        }
        (false, Ok(_)) => {
            bail!(
                "archive records source_openable=false but its preserved database opens as a valid current store"
            );
        }
        (false, Err(_)) => {
            if metadata.complete_history.is_some() || metadata.retention.is_some() {
                bail!(
                    "archive records source_openable=false but declares a retention boundary it \
                     could not have derived"
                );
            }
            None
        }
    };
    let (historical_counts, historical_retention, historical_store) = match historical_counts {
        Some((counts, retention, store)) => (Some(counts), Some(retention), Some(store)),
        None => (None, None, None),
    };

    let report = VerifyReport {
        archive: archive.to_path_buf(),
        archive_format: metadata.archive_format,
        archive_seal: seal,
        database_digest,
        integrity_verified: true,
        historical_database_verified: historical_counts.as_ref().map(|_| true),
        historical_admitted_report_semantics_verified: historical_counts.as_ref().map(|_| true),
        historical_admitted_reports_verified: historical_counts
            .as_ref()
            .map(|counts| counts.admitted_reports),
        historical_status_semantics_verified: historical_counts.as_ref().map(|_| true),
        historical_status_events_verified: historical_counts
            .as_ref()
            .map(|counts| counts.status_events),
        historical_rejected_custody_semantics_verified: historical_counts.as_ref().map(|_| true),
        historical_rejected_custody_records_verified: historical_counts
            .as_ref()
            .map(|counts| counts.rejected_custody_records),
        historical_evaluation_refusal_semantics_verified: historical_counts.as_ref().map(|_| true),
        historical_evaluation_records_verified: historical_counts
            .as_ref()
            .map(|counts| counts.evaluations),
        historical_provider_intake_semantics_verified: historical_counts.as_ref().map(|_| true),
        historical_provider_intake_records_verified: historical_counts
            .as_ref()
            .map(|counts| counts.provider_intakes),
        historical_provider_intake_acknowledgments_verified: historical_counts
            .as_ref()
            .map(|counts| counts.provider_intake_acknowledgments),
        historical_legacy_provider_intake_gaps_verified: historical_counts
            .as_ref()
            .map(|counts| counts.legacy_provider_intake_gaps),
        historical_diagnostic_artifact_semantics_verified: historical_counts.as_ref().map(|_| true),
        historical_diagnostic_artifact_commitments_verified: historical_counts
            .as_ref()
            .map(|counts| counts.diagnostic_artifacts.commitments),
        historical_diagnostic_artifacts_reopened: historical_counts
            .as_ref()
            .map(|counts| diagnostic_artifacts_reopened(&counts.diagnostic_artifacts))
            .transpose()?,
        historical_diagnostic_artifacts_refused_inadmissible: historical_counts
            .as_ref()
            .map(|counts| counts.diagnostic_artifacts.inadmissible_dispositions.len()),
        historical_inadmissible_artifact_dispositions: historical_counts
            .as_ref()
            .map(|counts| archived_dispositions(&counts.diagnostic_artifacts))
            .transpose()?,
        historical_diagnostic_artifacts_committed_unavailable: historical_counts
            .as_ref()
            .map(|counts| counts.diagnostic_artifacts.supported_committed_unavailable),
        historical_unsupported_diagnostic_artifacts_available: historical_counts
            .as_ref()
            .map(|counts| counts.diagnostic_artifacts.unsupported_available),
        historical_unsupported_diagnostic_artifacts_committed_unavailable: historical_counts
            .as_ref()
            .map(|counts| {
                counts
                    .diagnostic_artifacts
                    .unsupported_committed_unavailable
            }),
        historical_saved_check_semantics_verified: historical_counts.as_ref().map(|_| true),
        historical_saved_check_definitions_verified: historical_counts
            .as_ref()
            .map(|counts| counts.saved_check_definitions),
        historical_saved_check_events_verified: historical_counts
            .as_ref()
            .map(|counts| counts.saved_check_events),
        historical_maintenance_semantics_verified: historical_counts.as_ref().map(|_| true),
        historical_maintenance_declarations_verified: historical_counts
            .as_ref()
            .map(|counts| counts.maintenance_declarations),
        historical_notification_delivery_semantics_verified: historical_counts
            .as_ref()
            .map(|_| true),
        historical_notification_delivery_intents_verified: historical_counts
            .as_ref()
            .map(|counts| counts.notification_delivery_intents),
        historical_notification_delivery_events_verified: historical_counts
            .as_ref()
            .map(|counts| counts.notification_delivery_events),
        historical_complete_history: historical_retention
            .as_ref()
            .map(|retention| retention.generation == 0),
        historical_retention,
        grants_authority: false,
    };
    database.require_unchanged()?;
    Ok((
        report,
        historical_store.map(|store| VerifiedHistory { store, database }),
    ))
}

fn enumerate_relative(root: &Path, dir: &Path) -> Result<Vec<String>> {
    let mut out = Vec::new();
    for entry in fs::read_dir(dir)? {
        let path = entry?.path();
        let relative = path
            .strip_prefix(root)
            .expect("path is under root")
            .to_string_lossy()
            .into_owned();
        let metadata = fs::symlink_metadata(&path)?;
        if metadata.file_type().is_dir() {
            out.push(relative);
            out.extend(enumerate_relative(root, &path)?);
        } else {
            out.push(relative);
        }
    }
    Ok(out)
}

fn verify_instructions() -> String {
    format!(
        "# nq-ng cold archive ({ARCHIVE_FORMAT})\n\n\
         This directory preserves a historical nq-ng system for independent\n\
         verification. It grants no authority and admits no transition.\n\n\
         Verify integrity using the preserved binary:\n\n\
         ```\n./bin/nq admin archive-verify .\n```\n\n\
         The seal binds ARCHIVE.json, which binds MANIFEST.sha256, which binds\n\
         every content file. `sha256sum --check MANIFEST.sha256` (run from this\n\
         directory) independently checks the content files.\n"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn canonical(value: &impl serde::Serialize) -> nq_store::CanonicalDocument {
        nq_store::CanonicalDocument::from_serializable(value)
            .expect("fixture document canonicalizes")
    }

    fn read_metadata(archive: &Path) -> ArchiveMetadata {
        serde_json::from_slice(
            &fs::read(archive.join(ARCHIVE_FILE)).expect("read archive metadata"),
        )
        .expect("decode archive metadata")
    }

    fn write_metadata_and_seal(archive: &Path, metadata: &mut ArchiveMetadata) {
        metadata.manifest_sha256 =
            sha256_file(&archive.join(MANIFEST_FILE)).expect("digest rewritten manifest");
        let metadata_bytes = serde_json::to_vec_pretty(&metadata).expect("encode archive metadata");
        fs::write(archive.join(ARCHIVE_FILE), &metadata_bytes).expect("rewrite archive metadata");
        fs::write(archive.join(SEAL_FILE), sha256_bytes(&metadata_bytes))
            .expect("rewrite archive seal");
    }

    fn reseal_metadata(archive: &Path) {
        let mut metadata = read_metadata(archive);
        write_metadata_and_seal(archive, &mut metadata);
    }

    /// A fixture that rewrites the sealed database through `Store::open`
    /// leaves its last commit in the WAL (no checkpoint on close) beside the
    /// copy's own capacity lock. Fold the WAL into the main file and retire
    /// the closed copy's sidecars, as archive staging does, before resealing.
    fn settle_rewritten_database(database: &Path) {
        let connection = rusqlite::Connection::open(database).expect("open rewritten database");
        let (busy, log, checkpointed): (i64, i64, i64) = connection
            .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |row| {
                Ok((row.get(0)?, row.get(1)?, row.get(2)?))
            })
            .expect("checkpoint rewritten database");
        assert_eq!(
            (busy, log),
            (0, checkpointed),
            "fixture checkpoint completes"
        );
        let mode: String = connection
            .pragma_update_and_check(None, "journal_mode", "DELETE", |row| row.get(0))
            .expect("leave WAL mode");
        assert_eq!(mode, "delete");
        drop(connection);
        match nq_store::capacity::retire_private_copy_sidecars(database) {
            Ok(()) => {}
            Err(error) => panic!("retire rewritten database sidecars: {error}"),
        }
    }

    fn reseal_after_database_change(archive: &Path) {
        settle_rewritten_database(&archive.join("db/nq.db"));
        write_manifest(archive).expect("rewrite content manifest");
        reseal_metadata(archive);
    }

    #[allow(clippy::too_many_lines)]
    fn append_provider_intake_collection(
        database: &Path,
        mismatch_refusal_identity: bool,
    ) -> nq_store::ProviderIntakeRow {
        let mut store = Store::open(database).expect("open archived store");
        let profile = nq_profiles::resolve_profile("nq.conformance", 1)
            .expect("compiled archive fixture profile");
        let descriptor = canonical(profile.descriptor());
        let profile_digest = descriptor.digest().to_owned();
        store
            .append_profile_descriptor(&nq_store::ProfileDescriptorInput {
                profile_id: "nq.conformance".to_owned(),
                profile_version: "1".to_owned(),
                descriptor,
                recorded_at: "2026-07-20T12:00:00Z".to_owned(),
            })
            .expect("append profile descriptor");

        let instance_id = "archive-transport";
        let admission_id = "00000000-0000-4000-8000-000000000101";
        let semantic_id = nq_profiles::profile_semantic_id(profile.descriptor())
            .expect("compiled profile semantic identity");
        let digest = |label: &str| nq_protocol::sha256_bytes(label.as_bytes());
        let conformance = nq_core::admission::ConformanceReceipt {
            tool_version: "archive-fixture-v1".to_owned(),
            protocol_passed: true,
            protocol_corpus_digest: digest("archive-provider-corpus").into_string(),
            protocol_fixtures_checked: 1,
            dry_collection_passed: true,
            dry_report_digest: Some(digest("archive-dry-report").into_string()),
        };
        let conformance_document = canonical(&conformance);
        let admission_identity = nq_store::AdmissionIdentity {
            profile_semantic_id: nq_protocol::Sha256Digest::parse(semantic_id.as_str())
                .expect("semantic identity digest"),
            detector_identity_digest: nq_store::detector_suite_identity_digest(
                profile.detectors().iter().map(|detector| {
                    detector
                        .descriptor()
                        .digest()
                        .expect("compiled detector identity")
                }),
            )
            .expect("compiled detector suite identity"),
            evaluator_source_digest: digest("source"),
            evaluator_artifact_digest: digest("evaluator"),
            helper_artifact_digest: digest("helper"),
            config_digest: digest("config"),
            protocol_version: nq_protocol::HELPER_PROTOCOL_VERSION.to_owned(),
            target_triple: "fixture-target".to_owned(),
            artifact_identity_method: "fixture".to_owned(),
            platform_runtime_version: "fixture".to_owned(),
        };
        let execution = nq_core::identity::ExecutionIdentity {
            execution_account: Some(nq_helper_sandbox::ExecutionAccount {
                configured: "991".to_owned(),
                name: "archive-fixture".to_owned(),
                uid: 991,
                gid: 991,
                debug_same_identity: false,
            }),
            configured_path: std::path::PathBuf::from("/fixture/archive-provider"),
            resolved_path: std::path::PathBuf::from("/fixture/archive-provider"),
            sha256: admission_identity
                .helper_artifact_digest
                .as_str()
                .to_owned(),
            size: 1,
            device: 1,
            inode: 1,
            mode: 0o100_755,
            modified_ns: "0".to_owned(),
            fixed_argv: Vec::new(),
            working_directory: None,
            working_directory_identity: None,
            execution_chain: Vec::new(),
            startup_runtime: None,
        };
        let execution_identity = canonical(&execution);
        let source_lock = canonical(&nq_core::admission::AdmissionLock {
            schema: nq_core::admission::ADMISSION_SCHEMA.to_owned(),
            admission_id: admission_id.to_owned(),
            instance_id: instance_id.to_owned(),
            config_digest: admission_identity.config_digest.as_str().to_owned(),
            execution,
            profile: nq_core::admission::AdmittedProfile {
                id: "nq.conformance".to_owned(),
                version: 1,
                digest: profile_digest.clone(),
            },
            threshold_policy: None,
            protocol_version: nq_protocol::HELPER_PROTOCOL_VERSION.to_owned(),
            granted_capabilities: std::collections::BTreeSet::new(),
            conformance: conformance.clone(),
            admitted_at: chrono::DateTime::parse_from_rfc3339("2026-07-20T12:00:00Z")
                .expect("fixture admission time")
                .with_timezone(&chrono::Utc),
            operator: nq_core::admission::OperatorIdentity {
                uid: 991,
                gid: 991,
                login_hint: Some("archive-fixture".to_owned()),
            },
        });
        store
            .append_admission(&nq_store::AdmissionInput {
                admission_id: admission_id.to_owned(),
                instance_id: instance_id.to_owned(),
                identity: admission_identity.clone(),
                execution_chain: execution_identity.clone(),
                profile_id: "nq.conformance".to_owned(),
                profile_version: "1".to_owned(),
                profile_digest: profile_digest.clone(),
                capability_grant: canonical(&serde_json::json!([])),
                conformance: conformance_document.clone(),
                lock: source_lock.clone(),
                admitted_at: "2026-07-20T12:00:00Z".to_owned(),
                operator_identity: canonical(&serde_json::json!({
                    "uid": 991,
                    "gid": 991,
                    "login_hint": "archive-fixture",
                })),
            })
            .expect("append archive fixture admission");

        let binding_digest = nq_protocol::Sha256Digest::parse(source_lock.digest().to_owned())
            .expect("source lock digest");
        let binding_event_id = "00000000-0000-4000-8000-000000000102";
        let operation_id = "00000000-0000-4000-8000-000000000103";
        store
            .begin_binding_transition(
                &nq_store::BindingEventInput {
                    binding_event_id: binding_event_id.to_owned(),
                    instance_id: instance_id.to_owned(),
                    event_kind: "activate".to_owned(),
                    admission_id: Some(admission_id.to_owned()),
                    binding_digest: binding_digest.as_str().to_owned(),
                    occurred_at: "2026-07-20T12:00:00Z".to_owned(),
                    reason_code: Some("archive_fixture".to_owned()),
                    detail: canonical(&serde_json::json!({"fixture": true})),
                },
                &nq_store::BindingMaterializationInput {
                    materialization_event_id: "00000000-0000-4000-8000-000000000104".to_owned(),
                    operation_id: operation_id.to_owned(),
                    instance_id: instance_id.to_owned(),
                    binding_event_id: binding_event_id.to_owned(),
                    phase: "intent".to_owned(),
                    occurred_at: "2026-07-20T12:00:00Z".to_owned(),
                    detail: canonical(&serde_json::json!({"desired": "active"})),
                },
            )
            .expect("activate archive fixture provider admission");
        store
            .complete_binding_materialization(&nq_store::BindingMaterializationInput {
                materialization_event_id: "00000000-0000-4000-8000-000000000105".to_owned(),
                operation_id: operation_id.to_owned(),
                instance_id: instance_id.to_owned(),
                binding_event_id: binding_event_id.to_owned(),
                phase: "completed".to_owned(),
                occurred_at: "2026-07-20T12:00:00Z".to_owned(),
                detail: canonical(&serde_json::json!({"durable": true})),
            })
            .expect("complete archive fixture provider binding");

        let request_id = "request-archive-transport";
        let request = nq_protocol::HelperRequest::builder(
            nq_protocol::RequestId::new(request_id).expect("request identity"),
            nq_protocol::InstanceId::new(instance_id).expect("instance identity"),
            nq_protocol::ProfileBinding {
                id: nq_protocol::ProfileId::new("nq.conformance").expect("profile identity"),
                version: nq_protocol::ProfileVersion::new("1").expect("profile version"),
                digest: nq_protocol::Sha256Digest::parse(profile_digest.clone())
                    .expect("profile digest"),
            },
            nq_protocol::SubjectBinding {
                subject: nq_protocol::SubjectId::new("archive:provider-intake")
                    .expect("subject identity"),
                scope: nq_protocol::ScopeBinding {
                    kind: nq_protocol::ScopeKind::new("archive").expect("scope kind"),
                    value: serde_json::json!({"fixture": "provider-intake"}),
                },
                vantage: nq_protocol::VantageBinding {
                    kind: nq_protocol::VantageKind::new("local").expect("vantage kind"),
                    value: serde_json::json!({}),
                },
            },
            nq_protocol::MonotonicDeadline {
                clock: nq_protocol::MonotonicClock::LinuxBoottime,
                expires_at_ns: 10_000,
            },
        )
        .build()
        .expect("archive fixture helper request");
        let helper_refusal = nq_protocol::Refusal {
            responsible_instance_id: nq_protocol::InstanceId::new(instance_id)
                .expect("instance token"),
            boundary: nq_protocol::RefusalBoundary::Collection,
            code: nq_protocol::RefusalCode::CollectionFailed,
            message: "backend collection failed".to_owned(),
            retriable: true,
            details: serde_json::json!({"attempt": 1, "errno": "EAGAIN"}),
        };
        let response = nq_protocol::HelperResponse::refusal(&request, helper_refusal.clone());
        let raw_bytes = nq_protocol::encode_ndjson(&response).expect("encode provider response");
        let governed_refusal_id = "refusal-inside-document";
        let refusal = nq_core::engine::GovernedRefusal::helper(
            governed_refusal_id.to_owned(),
            helper_refusal,
        );
        let outcome = nq_core::engine::CollectionOutcome::rejected(
            instance_id.to_owned(),
            "run-archive-transport".to_owned(),
            refusal.clone(),
        );
        let resource_outcome = nq_core::engine::RunResourceOutcomeV1 {
            schema: nq_core::engine::RunResourceOutcomeSchema::V1,
            duration_ms: 1,
            exit_code: Some(0),
            hard_limits: nq_core::engine::RunHardLimits {
                address_space_bytes_per_process: 1,
                cpu_seconds_per_process: 1,
                processes_per_execution_uid: 1,
                open_files_per_process: 1,
                file_bytes_per_regular_file: 1,
                core_bytes: 0,
            },
            stdout_bytes_retained: raw_bytes.len(),
            stderr_bytes_retained: 0,
            stderr_hex: String::new(),
            outcome: nq_core::runner::AcquisitionOutcome::Response,
        };
        let admission = store
            .admission(admission_id)
            .expect("reopen fixture admission")
            .expect("fixture admission exists");
        let provider_admission = store
            .provider_admission_for_source(admission_id)
            .expect("reopen fixture provider admission")
            .expect("fixture provider admission exists");
        let provider_semantic_id = nq_store::local_provider_semantic_id(
            nq_protocol::HELPER_PROTOCOL_VERSION,
            &conformance_document,
        )
        .expect("derive provider semantic identity");
        let execution_identity_digest =
            nq_protocol::Sha256Digest::parse(execution_identity.digest().to_owned())
                .expect("execution identity digest");
        let provider_identity = nq_core::ProviderIdentityV1 {
            schema: nq_core::ProviderIdentitySchema::V1,
            kind: nq_core::ProviderKind::LocalHelper,
            provider_semantic_id: provider_semantic_id.clone(),
            provider_admission_id: nq_protocol::Sha256Digest::parse(
                provider_admission.provider_admission_id.clone(),
            )
            .expect("provider admission digest"),
            source_admission_id: admission_id.to_owned(),
            binding_digest: binding_digest.clone(),
            artifact_digest: admission_identity.helper_artifact_digest.clone(),
            execution_identity_digest: execution_identity_digest.clone(),
            configuration_digest: admission_identity.config_digest.clone(),
            protocol_identity: nq_protocol::HELPER_PROTOCOL_VERSION.to_owned(),
            conformance_corpus_digest: nq_protocol::Sha256Digest::parse(
                conformance.protocol_corpus_digest.clone(),
            )
            .expect("corpus digest"),
            conformance_tool_version: conformance.tool_version.clone(),
            conformance: conformance.clone(),
            profile_semantic_id: admission_identity.profile_semantic_id.clone(),
            evaluator_artifact_digest: admission_identity.evaluator_artifact_digest.clone(),
            admission_context_digest: nq_protocol::Sha256Digest::parse(
                admission.admission_context_digest.clone(),
            )
            .expect("admission context digest"),
        };
        let checkpoint_contract_digest = digest("checkpoint");
        let intake_id = "intake-archive-transport";
        let attempt_id = "attempt-archive-transport";
        let run_id = "run-archive-transport";
        let context = nq_core::ProviderIntakeContextV1 {
            schema: nq_core::ProviderIntakeContextSchema::V1,
            intake_id: intake_id.to_owned(),
            attempt_id: attempt_id.to_owned(),
            run_id: run_id.to_owned(),
            request: request.clone(),
            provider: provider_identity,
            origin_carrier: "stdio".to_owned(),
            deadline_at: chrono::DateTime::parse_from_rfc3339("2026-07-20T12:00:01Z")
                .expect("provider deadline")
                .with_timezone(&chrono::Utc),
            checkpoint_contract_digest: checkpoint_contract_digest.clone(),
        };
        let interpretation = nq_core::ProviderResponseInterpretationV1::Validated { response };
        let idempotency_key = nq_store::provider_idempotency_key(
            &provider_admission.provider_admission_id,
            attempt_id,
        )
        .expect("derive provider idempotency identity");
        let collection = nq_store::CollectionInput {
            intake: nq_store::ProviderIntakeInput {
                intake_id: intake_id.to_owned(),
                attempt_id: attempt_id.to_owned(),
                idempotency_key,
                request_id: request_id.to_owned(),
                provider_admission_id: provider_admission.provider_admission_id,
                source_admission_id: admission_id.to_owned(),
                provider_sequence: None,
                origin_carrier: "stdio".to_owned(),
                deadline_at: "2026-07-20T12:00:01Z".to_owned(),
                checkpoint_contract_digest: checkpoint_contract_digest.as_str().to_owned(),
                execution_identity_digest,
                admission_context_digest: nq_protocol::Sha256Digest::parse(
                    admission.admission_context_digest,
                )
                .expect("admission context digest"),
                provider_semantic_id,
                provider_artifact_digest: admission_identity.helper_artifact_digest,
                provider_protocol_identity: nq_protocol::HELPER_PROTOCOL_VERSION.to_owned(),
                provider_config_digest: admission_identity.config_digest,
                binding_digest: binding_digest.as_str().to_owned(),
                instance_id: instance_id.to_owned(),
                profile_id: "nq.conformance".to_owned(),
                profile_version: "1".to_owned(),
                profile_digest: profile_digest.clone(),
                profile_semantic_id: admission_identity.profile_semantic_id,
                evaluator_artifact_digest: admission_identity.evaluator_artifact_digest,
                context: canonical(&context),
                interpretation_kind: "provider_refusal".to_owned(),
                interpretation: canonical(&interpretation),
                native_outcome_kind: "response".to_owned(),
                native_outcome: canonical(&resource_outcome),
                raw_bytes: raw_bytes.clone(),
                started_at: "2026-07-20T12:00:00Z".to_owned(),
                finished_at: "2026-07-20T12:00:00Z".to_owned(),
                received_at: "2026-07-20T12:00:00Z".to_owned(),
            },
            run: nq_store::RunInput {
                run_id: run_id.to_owned(),
                request_id: request_id.to_owned(),
                instance_id: instance_id.to_owned(),
                admission_id: Some(admission_id.to_owned()),
                binding_digest: binding_digest.into_string(),
                checkpoint_contract_digest: checkpoint_contract_digest.into_string(),
                profile_id: "nq.conformance".to_owned(),
                profile_version: "1".to_owned(),
                profile_digest,
                carrier: "stdio".to_owned(),
                started_at: "2026-07-20T12:00:00Z".to_owned(),
                deadline_at: "2026-07-20T12:00:01Z".to_owned(),
                finished_at: "2026-07-20T12:00:00Z".to_owned(),
                acquisition_outcome: "response".to_owned(),
                execution_identity,
                resource_outcome: canonical(&resource_outcome),
            },
            submission: Some(nq_store::SubmissionInput {
                submission_id: "submission-archive-transport".to_owned(),
                raw_bytes,
                received_at: "2026-07-20T12:00:00Z".to_owned(),
                protocol_outcome: "valid_refusal".to_owned(),
                disposition: nq_store::SubmissionDisposition::Rejected {
                    refusal: nq_store::RefusalInput {
                        // SQL projections are self-consistent, but this ID
                        // deliberately disagrees with the canonical object.
                        refusal_id: if mismatch_refusal_identity {
                            "refusal-in-sql-row".to_owned()
                        } else {
                            governed_refusal_id.to_owned()
                        },
                        source_kind: "protocol".to_owned(),
                        responsible_instance_id: instance_id.to_owned(),
                        boundary: "collection".to_owned(),
                        code: "collection_failed".to_owned(),
                        profile_semantic_id: None,
                        detail: canonical(&refusal),
                        created_at: "2026-07-20T12:00:00Z".to_owned(),
                    },
                },
            }),
        };
        store
            .commit_non_success_collection(
                &collection,
                &nq_store::RunResultStatusInput {
                    run_id: "run-archive-transport".to_owned(),
                    status: nq_store::StatusEventInput {
                        status_event_id: uuid::Uuid::new_v4().to_string(),
                        component_kind: "instance".to_owned(),
                        component_id: instance_id.to_owned(),
                        state: "degraded".to_owned(),
                        code: "helper_refused".to_owned(),
                        detail: canonical(&outcome),
                        observed_at: "2026-07-20T12:00:00Z".to_owned(),
                    },
                },
            )
            .expect("store structurally valid but semantically mismatched custody");
        store
            .validate()
            .expect("generic store validation does not interpret refusal payload");
        store
            .provider_intake(intake_id)
            .expect("query provider intake")
            .expect("provider intake persists")
    }

    fn append_mismatched_typed_custody(database: &Path) {
        let _ = append_provider_intake_collection(database, true);
    }

    fn write_config(root: &Path, database: &Path) -> PathBuf {
        let config = root.join("nq.toml");
        fs::write(
            &config,
            format!(
                "schema = \"nq.config.v1\"\ndatabase_path = \"{}\"\nsocket_path = \"{}\"\n\
                 admissions_dir = \"{}\"\nhelper_runtime_dir = \"{}\"\n",
                database.display(),
                root.join("nqd.sock").display(),
                root.join("admissions").display(),
                root.join("helpers").display(),
            ),
        )
        .expect("write config");
        config
    }

    fn valid_archive(root: &Path) -> PathBuf {
        let database = root.join("nq.db");
        drop(Store::initialize(&database).expect("init store"));
        let config = write_config(root, &database);
        let archive = root.join("archive");
        create_archive(&config, &archive).expect("create archive");
        archive
    }

    fn diagnostic_artifact_archive(root: &Path) -> PathBuf {
        let database = root.join("nq.db");
        let mut store = Store::initialize(&database).expect("init store");
        let bytes = include_bytes!("../../../diagnostic-contract/fixtures/valid/positive.json");
        let document = nq_store::CanonicalDocument::from_canonical_bytes(bytes.to_vec())
            .expect("positive diagnostic fixture is canonical");
        let diagnostic = nq_core::DiagnosticExecutionV1::decode_canonical(document.as_bytes())
            .expect("positive diagnostic fixture reopens");
        store
            .import_diagnostic_artifact(&nq_store::DiagnosticArtifactImportInput {
                import_id: "archive-current-available".to_owned(),
                artifact_id: diagnostic.artifact_id.0,
                contract_schema: nq_core::diagnostic_execution::DIAGNOSTIC_EXECUTION_SCHEMA
                    .to_owned(),
                canonical_bytes: document,
                imported_at: "2026-07-28T12:00:00Z".to_owned(),
            })
            .expect("import current diagnostic artifact");

        let future_id = nq_protocol::sha256_bytes(b"archive-future-available");
        let future = canonical(&serde_json::json!({
            "schema": "nq.future_diagnostic_execution.v2",
            "artifact_id": future_id,
        }));
        store
            .import_diagnostic_artifact(&nq_store::DiagnosticArtifactImportInput {
                import_id: "archive-future-available".to_owned(),
                artifact_id: future_id,
                contract_schema: "nq.future_diagnostic_execution.v2".to_owned(),
                canonical_bytes: future,
                imported_at: "2026-07-28T12:00:01Z".to_owned(),
            })
            .expect("import unsupported available artifact");

        store
            .import_unavailable_diagnostic_artifact(
                &nq_store::UnavailableDiagnosticArtifactImportInput {
                    import_id: "archive-current-unavailable".to_owned(),
                    artifact_id: nq_protocol::sha256_bytes(b"archive-current-unavailable-id"),
                    contract_schema: nq_core::diagnostic_execution::DIAGNOSTIC_EXECUTION_SCHEMA
                        .to_owned(),
                    canonical_bytes_sha256: nq_protocol::sha256_bytes(
                        b"archive-current-unavailable-bytes",
                    ),
                    canonical_bytes_length: 32,
                    imported_at: "2026-07-28T12:00:02Z".to_owned(),
                },
            )
            .expect("commit unavailable current artifact");
        store
            .import_unavailable_diagnostic_artifact(
                &nq_store::UnavailableDiagnosticArtifactImportInput {
                    import_id: "archive-future-unavailable".to_owned(),
                    artifact_id: nq_protocol::sha256_bytes(b"archive-future-unavailable-id"),
                    contract_schema: "nq.future_diagnostic_execution.v2".to_owned(),
                    canonical_bytes_sha256: nq_protocol::sha256_bytes(
                        b"archive-future-unavailable-bytes",
                    ),
                    canonical_bytes_length: 31,
                    imported_at: "2026-07-28T12:00:03Z".to_owned(),
                },
            )
            .expect("commit unavailable unsupported artifact");
        drop(store);
        let config = write_config(root, &database);
        let archive = root.join("archive");
        create_archive(&config, &archive).expect("create diagnostic artifact archive");
        archive
    }

    fn provider_archive(root: &Path) -> (PathBuf, nq_store::ProviderIntakeRow, Vec<u8>) {
        let database = root.join("nq.db");
        drop(Store::initialize(&database).expect("init store"));
        let expected = append_provider_intake_collection(&database, false);
        let raw_bytes = Store::open(&database)
            .expect("reopen provider source")
            .provider_intake_raw_bytes(&expected.intake_id)
            .expect("query provider raw bytes")
            .expect("provider raw bytes exist");
        let config = write_config(root, &database);
        let archive = root.join("archive");
        create_archive(&config, &archive).expect("create provider archive");
        (archive, expected, raw_bytes)
    }

    /// Replace typed provider documents while making every store-level digest
    /// and the durable acknowledgment internally self-consistent. The exact raw
    /// provider bytes remain untouched, so typed reconstruction—not the store's
    /// self-consistency checks—must decide whether the documents correspond.
    #[allow(clippy::too_many_lines)]
    fn reseal_provider_documents(
        archive: &Path,
        expected: &nq_store::ProviderIntakeRow,
        context: &nq_store::CanonicalDocument,
        interpretation: &nq_store::CanonicalDocument,
    ) {
        let replay = canonical(&serde_json::json!({
            "schema": "nq.provider_intake_replay.v1",
            "idempotency_key": expected.idempotency_key,
            "attempt_id": expected.attempt_id,
            "request_id": expected.request_id,
            "provider_admission_id": expected.provider_admission_id,
            "source_admission_id": expected.source_admission_id,
            "provider_sequence": expected.provider_sequence,
            "origin_carrier": expected.origin_carrier,
            "deadline_at": expected.deadline_at,
            "checkpoint_contract_digest": expected.checkpoint_contract_digest,
            "execution_identity_digest": expected.execution_identity_digest,
            "admission_context_digest": expected.admission_context_digest,
            "provider_semantic_id": expected.provider_semantic_id,
            "provider_artifact_digest": expected.provider_artifact_digest,
            "provider_protocol_identity": expected.provider_protocol_identity,
            "provider_config_digest": expected.provider_config_digest,
            "binding_digest": expected.binding_digest,
            "instance_id": expected.instance_id,
            "profile_id": expected.profile_id,
            "profile_version": expected.profile_version,
            "profile_digest": expected.profile_digest,
            "profile_semantic_id": expected.profile_semantic_id,
            "evaluator_artifact_digest": expected.evaluator_artifact_digest,
            "context_digest": context.digest(),
            "interpretation_kind": expected.interpretation_kind,
            "interpretation_digest": interpretation.digest(),
            "native_outcome_kind": expected.native_outcome_kind,
            "native_outcome_digest": expected.native_outcome_digest,
            "raw_sha256": expected.raw_sha256,
            "started_at": expected.started_at,
            "finished_at": expected.finished_at,
        }));
        let intake = canonical(&serde_json::json!({
            "schema": nq_store::PROVIDER_INTAKE_SCHEMA,
            "intake_id": expected.intake_id,
            "replay_digest": replay.digest(),
            "received_at": expected.received_at,
        }));
        let acknowledgment = &expected.acknowledgment;
        let acknowledgment_detail = canonical(&serde_json::json!({
            "schema": nq_store::PROVIDER_INTAKE_ACK_SCHEMA,
            "acknowledgment_id": acknowledgment.acknowledgment_id,
            "intake_id": acknowledgment.intake_id,
            "attempt_id": acknowledgment.attempt_id,
            "run_id": acknowledgment.run_id,
            "provider_admission_id": acknowledgment.provider_admission_id,
            "intake_digest": intake.digest(),
            "raw_sha256": acknowledgment.raw_sha256,
            "status_event_id": acknowledgment.status_event_id,
            "canonical_result_digest": acknowledgment.canonical_result_digest,
            "committed_at": acknowledgment.committed_at,
            "establishes": "durable_custody_and_canonical_processing",
            "does_not_establish": [
                "report_admission",
                "detector_result",
                "health",
                "testimonial_sufficiency",
                "authority",
                "external_obligation_discharge",
            ],
        }));

        let database = archive.join("db/nq.db");
        let connection = rusqlite::Connection::open(&database).expect("open archive database");
        // Restore the archived schema's exact trigger text, whatever schema
        // version produced it, so only the row substitution differs.
        let append_only: Vec<String> = connection
            .prepare(
                "SELECT sql FROM sqlite_schema
                  WHERE type = 'trigger'
                    AND name IN ('immutable_provider_intake_attempts_update',
                                 'immutable_provider_intake_acknowledgments_update')
                  ORDER BY rowid",
            )
            .and_then(|mut statement| {
                statement
                    .query_map([], |row| row.get(0))?
                    .collect::<rusqlite::Result<Vec<String>>>()
            })
            .expect("read exact append-only triggers");
        assert_eq!(append_only.len(), 2);
        connection
            .execute_batch(
                "DROP TRIGGER immutable_provider_intake_attempts_update;
                 DROP TRIGGER immutable_provider_intake_acknowledgments_update;",
            )
            .expect("open append-only rows for hostile substitution");
        connection
            .execute(
                "UPDATE provider_intake_attempts
                    SET context_json = ?1, context_digest = ?2,
                        interpretation_json = ?3, interpretation_digest = ?4,
                        replay_digest = ?5, intake_digest = ?6
                  WHERE intake_id = ?7",
                rusqlite::params![
                    context.as_bytes(),
                    context.digest(),
                    interpretation.as_bytes(),
                    interpretation.digest(),
                    replay.digest(),
                    intake.digest(),
                    expected.intake_id,
                ],
            )
            .expect("replace context and all store-level intake digests");
        connection
            .execute(
                "UPDATE provider_intake_acknowledgments
                    SET detail_json = ?1, acknowledgment_digest = ?2
                  WHERE intake_id = ?3",
                rusqlite::params![
                    acknowledgment_detail.as_bytes(),
                    acknowledgment_detail.digest(),
                    expected.intake_id,
                ],
            )
            .expect("replace acknowledgment with self-consistent intake digest");
        for trigger in &append_only {
            connection
                .execute_batch(trigger)
                .expect("restore exact append-only schema");
        }
        drop(connection);
        reseal_after_database_change(archive);
    }

    fn substitute_provider_context_and_reseal(
        archive: &Path,
        expected: &nq_store::ProviderIntakeRow,
    ) {
        let mut context: nq_core::ProviderIntakeContextV1 =
            serde_json::from_slice(&expected.context_json).expect("decode provider context");
        context.request.binding.subject =
            nq_protocol::SubjectId::new("archive:substituted-provider-subject")
                .expect("substituted subject identity");
        let context = canonical(&context);
        let interpretation =
            nq_store::CanonicalDocument::from_canonical_bytes(expected.interpretation_json.clone())
                .expect("reopen exact provider interpretation");
        reseal_provider_documents(archive, expected, &context, &interpretation);
    }

    fn substitute_provider_interpretation_and_reseal(
        archive: &Path,
        expected: &nq_store::ProviderIntakeRow,
    ) {
        let context =
            nq_store::CanonicalDocument::from_canonical_bytes(expected.context_json.clone())
                .expect("reopen exact provider context");
        let mut interpretation: nq_core::ProviderResponseInterpretationV1 =
            serde_json::from_slice(&expected.interpretation_json)
                .expect("decode provider interpretation");
        let nq_core::ProviderResponseInterpretationV1::Validated { response } = &mut interpretation
        else {
            panic!("fixture interpretation is validated")
        };
        let nq_protocol::ResponseOutcome::Refusal { refusal } = &mut response.outcome else {
            panic!("fixture interpretation contains a provider refusal")
        };
        refusal.retriable = !refusal.retriable;
        let interpretation = canonical(&interpretation);
        reseal_provider_documents(archive, expected, &context, &interpretation);
    }

    #[allow(clippy::too_many_lines)]
    fn migrated_v3_archive(root: &Path) -> PathBuf {
        let database = root.join("nq-v3.db");
        let connection = rusqlite::Connection::open(&database).expect("create schema-v3 store");
        connection
            .execute_batch(include_str!("../../nq-store/src/schema_v3.sql"))
            .expect("install exact frozen schema v3");
        connection
            .execute(
                "INSERT INTO schema_metadata (
                    singleton, product, schema_version, schema_artifact_digest, initialized_at
                 ) VALUES (1, 'nq-ng', 3, ?1, ?2)",
                rusqlite::params![nq_store::SCHEMA_V3_ARTIFACT_DIGEST, "2026-07-20T12:00:00Z"],
            )
            .expect("record exact schema-v3 identity");
        let profile = nq_profiles::resolve_profile("nq.conformance", 1)
            .expect("compiled legacy archive fixture profile");
        let descriptor = canonical(profile.descriptor());
        let profile_digest = descriptor.digest().to_owned();
        let profile_semantic_id = nq_profiles::profile_semantic_id(profile.descriptor())
            .expect("compiled legacy profile semantics");
        let detector_identity =
            nq_store::detector_suite_identity_digest(profile.detectors().iter().map(|detector| {
                detector
                    .descriptor()
                    .digest()
                    .expect("compiled legacy detector identity")
            }))
            .expect("compiled legacy detector suite");
        connection
            .execute(
                "INSERT INTO profile_descriptor_snapshots (
                    profile_id, profile_version, profile_digest, descriptor_json, recorded_at
                 ) VALUES ('nq.conformance', '1', ?1, ?2, ?3)",
                rusqlite::params![
                    profile_digest,
                    descriptor.as_bytes(),
                    "2026-07-20T12:00:00Z"
                ],
            )
            .expect("append exact schema-v3 profile descriptor");
        let config_digest = nq_protocol::sha256_bytes(b"legacy-config");
        let helper_artifact_digest = nq_protocol::sha256_bytes(b"legacy-helper");
        let evaluator_source_digest = nq_protocol::sha256_bytes(b"legacy-evaluator-source");
        let evaluator_artifact_digest = nq_protocol::sha256_bytes(b"legacy-evaluator");
        let protocol_version = nq_protocol::HELPER_PROTOCOL_VERSION;
        let admission_context_digest = nq_protocol::semantic_digest(&serde_json::json!({
            "admission_context_schema": nq_store::ADMISSION_CONTEXT_SCHEMA,
            "config_digest": config_digest,
            "detector_identity_digest": detector_identity,
            "evaluator_artifact_digest": evaluator_artifact_digest,
            "evaluator_source_digest": evaluator_source_digest,
            "helper_artifact_digest": helper_artifact_digest,
            "profile_semantic_id": profile_semantic_id.as_str(),
            "protocol_version": protocol_version,
        }))
        .expect("derive exact schema-v3 admission context")
        .into_string();
        let source_admission_id = "00000000-0000-4000-8000-000000000201";
        connection
            .execute(
                "INSERT INTO admission_records (
                    admission_id, instance_id, config_digest, helper_artifact_digest,
                    profile_semantic_id, detector_identity_digest, evaluator_source_digest,
                    evaluator_artifact_digest, admission_context_digest, execution_chain_json,
                    profile_id, profile_version, profile_digest, protocol_version,
                    target_triple, artifact_identity_method, platform_runtime_version,
                    capability_grant_json, conformance_json, lock_json, admitted_at,
                    operator_identity_json
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9,
                           CAST(?10 AS BLOB), 'nq.conformance', '1', ?11, ?12,
                           'fixture-target', 'fixture', 'fixture', CAST(?13 AS BLOB),
                           CAST(?14 AS BLOB), CAST(?15 AS BLOB), ?16, CAST(?17 AS BLOB))",
                rusqlite::params![
                    source_admission_id,
                    "legacy-archive-provider",
                    config_digest.as_str(),
                    helper_artifact_digest.as_str(),
                    profile_semantic_id.as_str(),
                    detector_identity.as_str(),
                    evaluator_source_digest.as_str(),
                    evaluator_artifact_digest.as_str(),
                    admission_context_digest,
                    br#"{"artifacts":[]}"#,
                    profile_digest,
                    protocol_version,
                    br"[]",
                    br#"{"fixture":true}"#,
                    br#"{"fixture":true}"#,
                    "2026-07-20T12:00:00Z",
                    br#"{"uid":991}"#,
                ],
            )
            .expect("append exact schema-v3 source admission");
        let resource_outcome = nq_core::RunResourceOutcomeV1 {
            schema: nq_core::RunResourceOutcomeSchema::V1,
            duration_ms: 1,
            exit_code: None,
            hard_limits: nq_core::RunHardLimits {
                address_space_bytes_per_process: 1,
                cpu_seconds_per_process: 1,
                processes_per_execution_uid: 1,
                open_files_per_process: 1,
                file_bytes_per_regular_file: 1,
                core_bytes: 0,
            },
            stdout_bytes_retained: 0,
            stderr_bytes_retained: 0,
            stderr_hex: String::new(),
            outcome: nq_core::runner::AcquisitionOutcome::ExchangeTimeout {
                phase: nq_core::ExchangeTimeoutPhase::ReadResponse,
            },
        };
        let outcome = nq_core::CollectionOutcome::acquisition_failed(
            "legacy-archive-provider".to_owned(),
            "run-legacy-provider-gap".to_owned(),
            resource_outcome.outcome.clone(),
        )
        .expect("construct exact legacy run result");
        let resource_outcome = canonical(&resource_outcome);
        let outcome = canonical(&outcome);
        connection
            .execute(
                "INSERT INTO watcher_runs (
                    run_id, request_id, instance_id, admission_id, binding_digest,
                    checkpoint_contract_digest, profile_id, profile_version, profile_digest,
                    carrier, started_at, deadline_at, finished_at, acquisition_outcome,
                    execution_identity_json, resource_outcome_json
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'nq.conformance', '1', ?7, 'stdio',
                           ?8, ?9, ?10, 'timeout', CAST(?11 AS BLOB), ?12)",
                rusqlite::params![
                    "run-legacy-provider-gap",
                    "request-legacy-provider-gap",
                    "legacy-archive-provider",
                    source_admission_id,
                    nq_protocol::sha256_bytes(b"legacy-binding").into_string(),
                    nq_protocol::sha256_bytes(b"legacy-checkpoint").into_string(),
                    profile_digest,
                    "2026-07-20T12:00:00Z",
                    "2026-07-20T12:00:01Z",
                    "2026-07-20T12:00:01Z",
                    br#"{"fixture":true}"#,
                    resource_outcome.as_bytes(),
                ],
            )
            .expect("append schema-v3 watcher run");
        connection
            .execute(
                "INSERT INTO status_events (
                    status_event_id, component_kind, component_id, run_id,
                    state, code, detail_json, observed_at
                 ) VALUES (?1, 'instance', ?2, ?3, 'failed', 'collection_failed', ?4, ?5)",
                rusqlite::params![
                    "status-legacy-provider-gap",
                    "legacy-archive-provider",
                    "run-legacy-provider-gap",
                    outcome.as_bytes(),
                    "2026-07-20T12:00:01Z",
                ],
            )
            .expect("append schema-v3 canonical run result");
        connection
            .execute(
                "INSERT INTO status_current (
                    component_kind, component_id, latest_status_event_id
                 ) VALUES ('instance', ?1, ?2)",
                rusqlite::params!["legacy-archive-provider", "status-legacy-provider-gap"],
            )
            .expect("materialize schema-v3 status projection");
        drop(connection);

        let backup = root.join("nq-v3.pre-upgrade.db");
        let backup = Store::backup_v3_verified(&database, &backup)
            .expect("create exact verified schema-v3 backup");
        let receipt = nq_store::UpgradeReceiptInput {
            receipt_id: "upgrade-archive-v3-v4".to_owned(),
            from_schema_version: 3,
            to_schema_version: 4,
            migrations: canonical(&serde_json::json!(["schema_v3_to_v4_provider_intake"])),
            binary_digest: nq_protocol::sha256_bytes(b"archive-upgrade-binary").into_string(),
            backup_digest: backup.sha256,
            backup_location: backup.path.to_string_lossy().into_owned(),
            started_at: "2026-07-20T12:00:02Z".to_owned(),
            finished_at: "2026-07-20T12:00:03Z".to_owned(),
            result: "migrated".to_owned(),
            operator_identity: canonical(&serde_json::json!({"uid": 991})),
            verification: canonical(&serde_json::json!({
                "integrity": "ok",
                "source_schema_version": 3,
                "source_schema_artifact_digest": nq_store::SCHEMA_V3_ARTIFACT_DIGEST,
                "backup_reopened": true,
                "historical_provider_intake": "explicit_gap_only",
                "provider_intakes_synthesized": false,
                "acknowledgments_synthesized": false,
            })),
        };
        Store::upgrade_v3_to_v4(&database, &receipt).expect("upgrade schema-v3 store");
        let v4_backup = root.join("nq-v4.pre-upgrade.db");
        let v4_backup =
            Store::backup_v4_verified(&database, &v4_backup).expect("backup schema-v4 store");
        let v4_receipt = nq_store::UpgradeReceiptInput {
            receipt_id: "upgrade-archive-v4-v5".to_owned(),
            from_schema_version: 4,
            to_schema_version: 5,
            migrations: canonical(&serde_json::json!(["schema_v4_to_v5_diagnostic_artifacts"])),
            binary_digest: nq_protocol::sha256_bytes(b"archive-upgrade-binary").into_string(),
            backup_digest: v4_backup.sha256,
            backup_location: v4_backup.path.to_string_lossy().into_owned(),
            started_at: "2026-07-20T12:00:04Z".to_owned(),
            finished_at: "2026-07-20T12:00:05Z".to_owned(),
            result: "migrated".to_owned(),
            operator_identity: canonical(&serde_json::json!({"uid": 991})),
            verification: canonical(&serde_json::json!({
                "integrity": "ok",
                "source_schema_version": 4,
                "source_schema_artifact_digest": nq_store::SCHEMA_V4_ARTIFACT_DIGEST,
                "backup_reopened": true,
                "historical_diagnostic_artifacts": "no_durable_commitments",
                "diagnostic_artifacts_synthesized": false,
            })),
        };
        drop(Store::upgrade_v4_to_v5(&database, &v4_receipt).expect("upgrade schema-v4 store"));
        let backup_path = root.join("nq-v5.pre-upgrade.db");
        let backup = Store::backup_v5_verified(&database, &backup_path).expect("verify v5 backup");
        let receipt = nq_store::UpgradeReceiptInput {
            receipt_id: "upgrade-archive-v5-v12".into(),
            from_schema_version: 5,
            to_schema_version: 12,
            migrations: canonical(&serde_json::json!([
                "schema_v5_to_v12_local_checks_notifications"
            ])),
            binary_digest: nq_protocol::sha256_bytes(b"archive-upgrade-binary").into_string(),
            backup_digest: backup.sha256,
            backup_location: backup.path.to_string_lossy().into_owned(),
            started_at: "2026-07-20T12:00:06Z".into(),
            finished_at: "2026-07-20T12:00:07Z".into(),
            result: "migrated".into(),
            operator_identity: canonical(&serde_json::json!({"uid":991})),
            verification: canonical(
                &serde_json::json!({"integrity":"ok", "source_schema_version":5,
                "source_schema_artifact_digest":nq_store::SCHEMA_V5_ARTIFACT_DIGEST,
                "backup_reopened":true,"historical_saved_checks":"absent_not_synthesized",
                "historical_notification_delivery":"absent_not_synthesized"}),
            ),
        };
        drop(Store::upgrade_v5_to_v12(&database, &receipt).expect("upgrade schema-v5 store"));
        let v12_backup_path = root.join("nq-v12.pre-upgrade.db");
        let v12_backup =
            Store::backup_v12_verified(&database, &v12_backup_path).expect("verify v12 backup");
        let v12_receipt = nq_store::UpgradeReceiptInput {
            receipt_id: "upgrade-archive-v12-v13".into(),
            from_schema_version: 12,
            to_schema_version: 13,
            migrations: canonical(&serde_json::json!(["schema_v12_to_v13_local_successor"])),
            binary_digest: nq_protocol::sha256_bytes(b"archive-upgrade-binary").into_string(),
            backup_digest: v12_backup.sha256,
            backup_location: v12_backup.path.to_string_lossy().into_owned(),
            started_at: "2026-07-20T12:00:08Z".into(),
            finished_at: "2026-07-20T12:00:09Z".into(),
            result: "migrated".into(),
            operator_identity: canonical(&serde_json::json!({"uid":991})),
            verification: canonical(&serde_json::json!({
                "integrity":"ok",
                "source_schema_version":12,
                "source_schema_artifact_digest":nq_store::SCHEMA_V12_ARTIFACT_DIGEST,
                "backup_reopened":true,
                "historical_local_successor":"absent_not_synthesized"
            })),
        };
        drop(Store::upgrade_v12_to_v13(&database, &v12_receipt).expect("upgrade schema-v12 store"));
        let v13_backup_path = root.join("nq-v13.pre-upgrade.db");
        let v13_backup =
            Store::backup_v13_verified(&database, &v13_backup_path).expect("verify v13 backup");
        let v13_receipt = nq_store::UpgradeReceiptInput {
            receipt_id: "upgrade-archive-v13-v14".into(),
            from_schema_version: 13,
            to_schema_version: 14,
            migrations: canonical(&serde_json::json!(["schema_v13_to_v14_bounded_retention"])),
            binary_digest: nq_protocol::sha256_bytes(b"archive-upgrade-binary").into_string(),
            backup_digest: v13_backup.sha256,
            backup_location: v13_backup.path.to_string_lossy().into_owned(),
            started_at: "2026-07-20T12:00:10Z".into(),
            finished_at: "2026-07-20T12:00:11Z".into(),
            result: "migrated".into(),
            operator_identity: canonical(&serde_json::json!({"uid":991})),
            verification: canonical(&serde_json::json!({
                "integrity":"ok",
                "source_schema_version":13,
                "source_schema_artifact_digest":nq_store::SCHEMA_V13_ARTIFACT_DIGEST,
                "backup_reopened":true,
                "historical_expiry":"absent_not_synthesized"
            })),
        };
        drop(Store::upgrade_v13_to_v14(&database, &v13_receipt).expect("upgrade schema-v13 store"));
        let v14_backup_path = root.join("nq-v14.pre-upgrade.db");
        let v14_backup =
            Store::backup_v14_verified(&database, &v14_backup_path).expect("verify v14 backup");
        let v14_receipt = nq_store::UpgradeReceiptInput {
            receipt_id: "upgrade-archive-v14-v15".into(),
            from_schema_version: 14,
            to_schema_version: 15,
            migrations: canonical(&serde_json::json!(["schema_v14_to_v15_declared_holes"])),
            binary_digest: nq_protocol::sha256_bytes(b"archive-upgrade-binary").into_string(),
            backup_digest: v14_backup.sha256,
            backup_location: v14_backup.path.to_string_lossy().into_owned(),
            started_at: "2026-07-20T12:00:12Z".into(),
            finished_at: "2026-07-20T12:00:13Z".into(),
            result: "migrated".into(),
            operator_identity: canonical(&serde_json::json!({"uid":991})),
            verification: canonical(&serde_json::json!({
                "integrity":"ok",
                "source_schema_version":14,
                "source_schema_artifact_digest":nq_store::SCHEMA_V14_ARTIFACT_DIGEST,
                "backup_reopened":true
            })),
        };
        drop(Store::upgrade_v14_to_v15(&database, &v14_receipt).expect("upgrade schema-v14 store"));
        let v15_backup_path = root.join("nq-v15.pre-upgrade.db");
        let v15_backup =
            Store::backup_v15_verified(&database, &v15_backup_path).expect("verify v15 backup");
        let v15_receipt = nq_store::UpgradeReceiptInput {
            receipt_id: "upgrade-archive-v15-v16".into(),
            from_schema_version: 15,
            to_schema_version: 16,
            migrations: canonical(&serde_json::json!([
                "schema_v15_to_v16_delivery_projection"
            ])),
            binary_digest: nq_protocol::sha256_bytes(b"archive-upgrade-binary").into_string(),
            backup_digest: v15_backup.sha256,
            backup_location: v15_backup.path.to_string_lossy().into_owned(),
            started_at: "2026-07-20T12:00:12Z".into(),
            finished_at: "2026-07-20T12:00:13Z".into(),
            result: "migrated".into(),
            operator_identity: canonical(&serde_json::json!({"uid":991})),
            verification: canonical(&serde_json::json!({
                "integrity":"ok",
                "source_schema_version":15,
                "source_schema_artifact_digest":nq_store::SCHEMA_V15_ARTIFACT_DIGEST,
                "backup_reopened":true
            })),
        };
        drop(Store::upgrade_v15_to_v16(&database, &v15_receipt).expect("upgrade schema-v15 store"));
        let config = write_config(root, &database);
        let archive = root.join("archive");
        create_archive(&config, &archive).expect("create migrated-v3 archive");
        archive
    }

    fn complete_inventory(root: &Path) -> Vec<(String, String)> {
        let mut entries = enumerate_relative(root, root).expect("enumerate complete archive");
        entries.sort();
        entries
            .into_iter()
            .map(|relative| {
                let path = root.join(&relative);
                let metadata = fs::symlink_metadata(&path).expect("inventory entry metadata");
                let identity = if metadata.file_type().is_file() {
                    sha256_file(&path).expect("digest inventory file")
                } else if metadata.file_type().is_dir() {
                    "directory".to_owned()
                } else {
                    "unsupported-file-type".to_owned()
                };
                (relative, identity)
            })
            .collect()
    }

    #[allow(
        clippy::too_many_lines,
        reason = "The shared fixture visibly constructs each of the three retained history planes"
    )]
    fn append_local_history(database: &Path) {
        let mut store = Store::open(database).expect("open local-history fixture");
        let definition = canonical(&serde_json::json!({
            "schema":"nq.saved-check-definition/v1", "reference":"fixture.check",
            "source_identity":"fixture", "currentness_seconds":60, "name":"fixture",
            "sql_text":"SELECT 1", "mode":"empty", "threshold":null, "column":null,
            "description":null
        }));
        let definition_digest = definition.digest().to_owned();
        store
            .install_saved_check(&nq_store::SavedCheckDefinitionInput {
                definition_id: "fixture-check".into(),
                stable_reference: "fixture.check".into(),
                definition_digest: definition.digest().to_owned(),
                definition,
                installed_at: "2026-09-14T00:00:00Z".into(),
            })
            .expect("install saved check");
        let binding = serde_json::json!({
            "definition_digest": definition_digest,
            "target_reference": "/absent/fixture.sqlite",
            "source_identity": "fixture",
            "currentness_seconds": 60,
            "source_observed_at_assertion": "2026-09-14T00:00:00Z"
        });
        let claim = canonical(&serde_json::json!({"binding":binding}));
        store
            .claim_saved_check_evaluation(
                "fixture-check",
                "fixture-evaluation",
                "2026-09-14T00:00:01Z",
                &claim,
            )
            .expect("claim saved check");
        store.append_saved_check_event(&nq_store::SavedCheckEventInput {
            definition_id: "fixture-check".into(), event_number: 0, occurred_at: "2026-09-14T00:00:02Z".into(), outcome: "passed".into(),
            detail: canonical(&serde_json::json!({"binding":binding,"read_attempted_at":"2026-09-14T00:00:02Z","refusal_reason":null})), evaluation_id: Some("fixture-evaluation".into()),
        }).expect("complete saved check");
        let maintenance = canonical(
            &serde_json::json!({"schema":"nq.maintenance-declaration/v1","maintenance_id":"fixture-maintenance","declared_by":null,"start_at":"2026-09-14T00:00:00Z","end_at":"2026-09-14T01:00:00Z","component":"fixture","kind":"capacity","subject":null,"reason":null}),
        );
        store
            .declare_maintenance(&nq_store::MaintenanceDeclarationInput {
                maintenance_id: "fixture-maintenance".into(),
                declaration_digest: maintenance.digest().to_owned(),
                declaration: maintenance,
                declared_at: "2026-09-14T00:00:00Z".into(),
            })
            .expect("declare maintenance");
        let intent = canonical(
            &serde_json::json!({"schema":"nq.notification_delivery_intent.v1","attention_kind":"operator_assertion","stable_event_id":"fixture-event","attention_receipt_digest":null,"attention_policy_id":"fixture-policy","attention_policy_digest":nq_protocol::sha256_bytes(b"fixture-policy").as_str(),"transition_id":"fixture-transition","route_reference":"fixture-route","destination_identity":"fixture-destination","summary":"fixture","inspection_reference":"fixture-inspection","owner_receipt":null}),
        );
        let payload = canonical(&serde_json::json!({"body":"fixture"}));
        store
            .retain_notification_delivery(
                &nq_store::NotificationInput {
                    notification_id: "fixture-notification".into(),
                    idempotency_key: "fixture-key".into(),
                    finding_event_id: None,
                    destination_kind: "fixture".into(),
                    payload: payload.clone(),
                    available_at: "2026-09-14T00:00:00Z".into(),
                    max_attempts: 1,
                    created_at: "2026-09-14T00:00:00Z".into(),
                },
                &nq_store::NotificationDeliveryIntentInput {
                    notification_id: "fixture-notification".into(),
                    stable_event_id: "fixture-event".into(),
                    attention_kind: "operator_assertion".into(),
                    attention_receipt_digest: None,
                    attention_policy_id: "fixture-policy".into(),
                    attention_policy_digest: nq_protocol::sha256_bytes(b"fixture-policy")
                        .into_string(),
                    transition_id: "fixture-transition".into(),
                    route_reference: "fixture-route".into(),
                    destination_identity: "fixture-destination".into(),
                    content_digest: payload.digest().to_owned(),
                    intent,
                    created_at: "2026-09-14T00:00:00Z".into(),
                },
            )
            .expect("retain notification");
        store
            .append_notification_delivery_event(&nq_store::NotificationDeliveryEventInput {
                notification_id: "fixture-notification".into(),
                event_number: 1,
                occurred_at: "2026-09-14T00:00:01Z".into(),
                outcome: "claimed".into(),
                detail: canonical(&serde_json::json!({"transport":"fixture"})),
            })
            .expect("claim notification");
        // Negative fixtures must begin with valid typed history, not merely
        // fail later because their baseline was already malformed.
        assert_eq!(
            validate_saved_check_history(&store).expect("valid check baseline"),
            (1, 3)
        );
        assert_eq!(
            validate_maintenance_history(&store).expect("valid maintenance baseline"),
            1
        );
        assert_eq!(
            validate_notification_delivery_history(&store).expect("valid notification baseline"),
            (1, 1)
        );
    }

    #[test]
    fn checked_database_refuses_replacement_with_identical_bytes() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("db");
        let replacement = root.path().join("replacement");
        fs::write(&path, b"same bytes").unwrap();
        fs::write(&replacement, b"same bytes").unwrap();
        let database = CheckedDatabase {
            stamp: fs::metadata(&path).unwrap(),
            path,
        };
        database.require_unchanged().unwrap();
        fs::rename(replacement, &database.path).unwrap();
        assert!(database.require_unchanged().is_err());
    }

    #[test]
    fn a_sealed_archive_verifies_and_grants_no_authority() {
        let dir = tempfile::tempdir().expect("dir");
        let archive = valid_archive(dir.path());
        assert!(archive.join("SEAL").is_file());
        assert_eq!(
            fs::metadata(archive.join("bin/nq"))
                .expect("archived verifier metadata")
                .permissions()
                .mode()
                & 0o777,
            0o755,
            "archive creation normalizes the verifier to a safe executable mode"
        );
        let report = verify_archive(&archive).expect("verify");
        assert!(report.integrity_verified);
        assert_eq!(report.historical_database_verified, Some(true));
        assert_eq!(
            report.historical_admitted_report_semantics_verified,
            Some(true)
        );
        assert_eq!(report.historical_admitted_reports_verified, Some(0));
        assert_eq!(report.historical_status_semantics_verified, Some(true));
        assert_eq!(report.historical_status_events_verified, Some(0));
        assert_eq!(
            report.historical_rejected_custody_semantics_verified,
            Some(true)
        );
        assert_eq!(report.historical_rejected_custody_records_verified, Some(0));
        assert_eq!(
            report.historical_evaluation_refusal_semantics_verified,
            Some(true)
        );
        assert_eq!(report.historical_evaluation_records_verified, Some(0));
        assert_eq!(
            report.historical_provider_intake_semantics_verified,
            Some(true)
        );
        assert_eq!(report.historical_provider_intake_records_verified, Some(0));
        assert_eq!(
            report.historical_provider_intake_acknowledgments_verified,
            Some(0)
        );
        assert_eq!(
            report.historical_legacy_provider_intake_gaps_verified,
            Some(0)
        );
        assert!(!report.grants_authority);
    }

    #[test]
    fn archive_reopens_nonempty_local_histories() {
        let dir = tempfile::tempdir().expect("dir");
        let archive = valid_archive(dir.path());
        append_local_history(&archive.join("db/nq.db"));
        reseal_after_database_change(&archive);
        let report = verify_archive(&archive).expect("reopen local histories");
        assert_eq!(report.historical_saved_check_definitions_verified, Some(1));
        assert_eq!(report.historical_saved_check_events_verified, Some(3));
        assert_eq!(report.historical_maintenance_declarations_verified, Some(1));
        assert_eq!(
            report.historical_notification_delivery_intents_verified,
            Some(1)
        );
        assert_eq!(
            report.historical_notification_delivery_events_verified,
            Some(1)
        );
    }

    #[tokio::test]
    async fn settlement_archive_round_trips_through_verification_and_replay_commitment() {
        settlement_round_trip(false).await;
    }

    #[tokio::test]
    async fn terminal_unknown_settlement_survives_archive_and_replay_commitment() {
        settlement_round_trip(true).await;
    }

    async fn settlement_round_trip(terminal_unknown: bool) {
        use clap::Parser;

        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let database = root.join("nq.db");
        drop(Store::initialize(&database).unwrap());
        append_local_history(&database);
        if terminal_unknown {
            Store::open(&database)
                .unwrap()
                .append_notification_delivery_event(&nq_store::NotificationDeliveryEventInput {
                    notification_id: "fixture-notification".into(),
                    event_number: 2,
                    occurred_at: "2026-09-14T00:00:02Z".into(),
                    outcome: "unknown".into(),
                    detail: canonical(&serde_json::json!({"reason":"timeout"})),
                })
                .unwrap();
        }
        let config = write_config(root, &database);
        crate::cli::run(
            crate::cli::Nq::try_parse_from([
                "nq",
                "--config",
                config.to_str().unwrap(),
                "admin",
                "settle-notification",
                "--notification-id",
                "fixture-notification",
                "--disposition",
                "indeterminate-evidence-absent",
                "--evidence-reference",
                "fixture://logs-exhausted",
                "--actor",
                "archive-test",
                "--reason",
                "provider acceptance could not be established",
                "--occurred-at",
                "2026-09-14T12:00:00Z",
                "--receipt",
                root.join("settlement.json").to_str().unwrap(),
            ])
            .unwrap(),
        )
        .await
        .unwrap();
        let archive = root.join("settled-archive");
        create_archive(&config, &archive).unwrap();
        let verified = verify_archive(&archive).unwrap();
        assert_eq!(
            verified.historical_notification_delivery_events_verified,
            Some(2)
        );
        let commitment = replay_commitment(&archive, &verified.archive_seal).unwrap();
        assert_eq!(commitment["archive_seal"], verified.archive_seal);
        assert!(
            crate::rollover::inspect_rollover(&archive.join("db/nq.db"), "2026-09-14T12:01:00Z")
                .unwrap()
                .permits_activation()
        );
    }

    #[test]
    fn settlement_archive_rejects_a_marker_bound_to_other_history() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let database = root.join("nq.db");
        drop(Store::initialize(&database).unwrap());
        append_local_history(&database);
        let store = Store::open_read_only(&database).unwrap();
        let forged = canonical(&serde_json::json!({
            "schema":"nq.notification_settlement.v1",
            "disposition":"indeterminate_evidence_absent",
            "provenance":{
                "actor":"archive-test","reason":"fixture","evidence_reference":"fixture://search",
                "evidence_digest":null
            },
            "intent_digest":nq_protocol::sha256_bytes(b"wrong intent").as_str(),
            "prior_event_digest":nq_protocol::sha256_bytes(b"wrong claim").as_str(),
        }));
        let connection = rusqlite::Connection::open(&database).unwrap();
        connection
            .execute(
                "INSERT INTO notification_delivery_events VALUES
             ('fixture-notification',2,'2026-09-14T12:00:00Z','unknown',?1)",
                [forged.as_bytes()],
            )
            .unwrap();
        drop(connection);
        let error = validate_notification_delivery_history(&store).unwrap_err();
        assert!(
            format!("{error:#}").contains("settlement differs from its exact retained history")
        );
    }

    #[test]
    fn archive_reopens_a_pagerduty_record_outside_the_current_registry() {
        let dir = tempfile::tempdir().expect("dir");
        let archive = valid_archive(dir.path());
        let database = archive.join("db/nq.db");
        let intent = canonical(&crate::notification::historical_pagerduty_intent(
            "pd.ops", "event-1",
        ));
        let payload =
            canonical(&serde_json::json!({"dedup_key":"fixture","event_action":"trigger"}));
        let mut store = Store::open(&database).expect("store");
        store
            .retain_notification_delivery(
                &nq_store::NotificationInput {
                    notification_id: "pagerduty-notification".into(),
                    idempotency_key: "event-1:pagerduty:pd.ops".into(),
                    finding_event_id: None,
                    destination_kind: "pagerduty".into(),
                    payload: payload.clone(),
                    available_at: "2026-09-14T00:00:00Z".into(),
                    max_attempts: 1,
                    created_at: "2026-09-14T00:00:00Z".into(),
                },
                &nq_store::NotificationDeliveryIntentInput {
                    notification_id: "pagerduty-notification".into(),
                    stable_event_id: "event-1".into(),
                    attention_kind: "operator_assertion".into(),
                    attention_receipt_digest: None,
                    attention_policy_id: "policy-1".into(),
                    attention_policy_digest: format!("sha256:{}", "b".repeat(64)),
                    transition_id: "transition-1".into(),
                    route_reference: "pd.ops".into(),
                    destination_identity: "pagerduty:pd.ops".into(),
                    content_digest: payload.digest().to_owned(),
                    intent,
                    created_at: "2026-09-14T00:00:00Z".into(),
                },
            )
            .expect("retain historical pagerduty record");
        for (number, outcome) in [(1, "claimed"), (2, "accepted")] {
            store
                .append_notification_delivery_event(&nq_store::NotificationDeliveryEventInput {
                    notification_id: "pagerduty-notification".into(),
                    event_number: number,
                    occurred_at: format!("2026-09-14T00:00:0{number}Z"),
                    outcome: outcome.into(),
                    detail: canonical(&serde_json::json!({"transport":"pagerduty"})),
                })
                .expect("append event");
        }
        drop(store);
        reseal_after_database_change(&archive);
        let report = verify_archive(&archive).expect("historical v2 record reopens");
        assert_eq!(
            report.historical_notification_delivery_intents_verified,
            Some(1)
        );
        assert_eq!(
            report.historical_notification_delivery_events_verified,
            Some(2)
        );
    }

    #[test]
    fn archive_refuses_saved_check_terminal_binding_drift() {
        let dir = tempfile::tempdir().expect("dir");
        let archive = valid_archive(dir.path());
        let database = archive.join("db/nq.db");
        append_local_history(&database);
        let connection = rusqlite::Connection::open(&database).expect("open fixture database");
        let trigger: String = connection.query_row("SELECT sql FROM sqlite_schema WHERE type = 'trigger' AND name = 'immutable_saved_check_events_update'", [], |row| row.get(0)).expect("capture trigger");
        connection
            .execute_batch("DROP TRIGGER immutable_saved_check_events_update;")
            .expect("drop fixture trigger");
        connection.execute("UPDATE saved_check_events SET detail_json = ?1 WHERE definition_id = 'fixture-check' AND outcome = 'passed'", [canonical(&serde_json::json!({"binding":{"wrong":"binding"},"read_attempted_at":"2026-09-14T00:00:02Z","refusal_reason":null})).as_bytes()]).expect("substitute terminal detail");
        connection.execute_batch(&trigger).expect("restore trigger");
        drop(connection);
        reseal_after_database_change(&archive);
        assert!(verify_archive(&archive).is_err());
    }

    #[test]
    fn archive_refuses_saved_check_definition_digest_substitution() {
        let dir = tempfile::tempdir().expect("dir");
        let archive = valid_archive(dir.path());
        let database = archive.join("db/nq.db");
        append_local_history(&database);
        let connection = rusqlite::Connection::open(&database).expect("database");
        let trigger: String = connection.query_row("SELECT sql FROM sqlite_schema WHERE type='trigger' AND name='immutable_saved_check_definitions_update'", [], |row| row.get(0)).expect("trigger");
        connection
            .execute_batch("DROP TRIGGER immutable_saved_check_definitions_update;")
            .expect("drop");
        connection.execute("UPDATE saved_check_definitions SET definition_digest=?1 WHERE definition_id='fixture-check'", [format!("sha256:{}", "0".repeat(64))]).expect("substitute digest");
        connection.execute_batch(&trigger).expect("restore");
        drop(connection);
        reseal_after_database_change(&archive);
        assert!(verify_archive(&archive).is_err());
    }

    #[test]
    fn archive_refuses_malformed_maintenance_declaration() {
        let dir = tempfile::tempdir().expect("dir");
        let archive = valid_archive(dir.path());
        let database = archive.join("db/nq.db");
        append_local_history(&database);
        let connection = rusqlite::Connection::open(&database).expect("database");
        let trigger: String = connection.query_row("SELECT sql FROM sqlite_schema WHERE type='trigger' AND name='immutable_maintenance_declarations_update'", [], |row| row.get(0)).expect("trigger");
        connection
            .execute_batch("DROP TRIGGER immutable_maintenance_declarations_update;")
            .expect("drop");
        let malformed = canonical(&serde_json::json!({}));
        connection.execute("UPDATE maintenance_declarations SET declaration_json=?1, declaration_digest=?2 WHERE maintenance_id='fixture-maintenance'", rusqlite::params![malformed.as_bytes(), malformed.digest()]).expect("substitute declaration");
        connection.execute_batch(&trigger).expect("restore");
        drop(connection);
        reseal_after_database_change(&archive);
        assert!(verify_archive(&archive).is_err());
    }

    #[test]
    fn archive_refuses_notification_intent_column_mismatch() {
        let dir = tempfile::tempdir().expect("dir");
        let archive = valid_archive(dir.path());
        let database = archive.join("db/nq.db");
        append_local_history(&database);
        let connection = rusqlite::Connection::open(&database).expect("database");
        let trigger: String = connection.query_row("SELECT sql FROM sqlite_schema WHERE type='trigger' AND name='immutable_notification_delivery_intents_update'", [], |row| row.get(0)).expect("trigger");
        connection
            .execute_batch("DROP TRIGGER immutable_notification_delivery_intents_update;")
            .expect("drop");
        connection.execute("UPDATE notification_delivery_intents SET route_reference='different-route' WHERE notification_id='fixture-notification'", []).expect("substitute route");
        connection.execute_batch(&trigger).expect("restore");
        drop(connection);
        reseal_after_database_change(&archive);
        assert!(verify_archive(&archive).is_err());
    }

    #[test]
    fn archive_traverses_past_a_full_maintenance_page_before_refusing() {
        let dir = tempfile::tempdir().expect("dir");
        let archive = valid_archive(dir.path());
        let database = archive.join("db/nq.db");
        let mut store = Store::open(&database).expect("store");
        for number in 0..=nq_store::MAX_PUBLIC_QUERY_ROWS {
            let id = format!("page-maintenance-{number:04}");
            let declaration = canonical(
                &serde_json::json!({"schema":"nq.maintenance-declaration/v1","maintenance_id":id,"declared_by":null,"start_at":"2026-09-14T00:00:00Z","end_at":"2026-09-14T01:00:00Z","component":"fixture","kind":"capacity","subject":null,"reason":null}),
            );
            store
                .declare_maintenance(&nq_store::MaintenanceDeclarationInput {
                    maintenance_id: format!("page-maintenance-{number:04}"),
                    declaration_digest: declaration.digest().to_owned(),
                    declaration,
                    declared_at: format!(
                        "2026-09-14T00:{:02}:{:02}Z",
                        (number / 60) % 60,
                        number % 60
                    ),
                })
                .expect("declare page row");
        }
        assert_eq!(
            validate_maintenance_history(&store).expect("all pages initially valid"),
            nq_store::MAX_PUBLIC_QUERY_ROWS as usize + 1
        );
        drop(store);
        let connection = rusqlite::Connection::open(&database).expect("database");
        let trigger: String = connection.query_row("SELECT sql FROM sqlite_schema WHERE type='trigger' AND name='immutable_maintenance_declarations_update'", [], |row| row.get(0)).expect("trigger");
        connection
            .execute_batch("DROP TRIGGER immutable_maintenance_declarations_update;")
            .expect("drop");
        let malformed = canonical(&serde_json::json!({}));
        let last_id = format!("page-maintenance-{:04}", nq_store::MAX_PUBLIC_QUERY_ROWS);
        assert_eq!(connection.execute("UPDATE maintenance_declarations SET declaration_json=?1, declaration_digest=?2 WHERE maintenance_id=?3", rusqlite::params![malformed.as_bytes(), malformed.digest(), last_id]).expect("corrupt late row"), 1);
        connection.execute_batch(&trigger).expect("restore");
        drop(connection);
        reseal_after_database_change(&archive);
        assert!(verify_archive(&archive).is_err());
    }

    #[test]
    fn archive_refuses_notification_outbox_content_substitution() {
        let dir = tempfile::tempdir().expect("dir");
        let archive = valid_archive(dir.path());
        let database = archive.join("db/nq.db");
        append_local_history(&database);
        let connection = rusqlite::Connection::open(&database).expect("database");
        let trigger: String = connection.query_row("SELECT sql FROM sqlite_schema WHERE type='trigger' AND name='immutable_notification_outbox_update'", [], |row| row.get(0)).expect("trigger");
        connection
            .execute_batch("DROP TRIGGER immutable_notification_outbox_update;")
            .expect("fixture permits one content mutation");
        let changed = canonical(&serde_json::json!({"body":"different recorded content"}));
        assert_eq!(connection.execute("UPDATE notification_outbox SET payload_json=?1 WHERE notification_id='fixture-notification'", [changed.as_bytes()]).expect("change one fixture record"), 1);
        connection
            .execute_batch(&trigger)
            .expect("restore original schema");
        drop(connection);
        reseal_after_database_change(&archive);
        let error = verify_archive(&archive).expect_err("content hash must bind the outbox");
        assert!(format!("{error:#}").contains("outbox content digest differs"));
    }

    #[test]
    fn diagnostic_artifact_availability_and_schema_support_survive_archive() {
        let dir = tempfile::tempdir().expect("dir");
        let archive = diagnostic_artifact_archive(dir.path());
        let report = verify_archive(&archive).expect("verify diagnostic artifact archive");
        assert_eq!(
            report.historical_diagnostic_artifact_semantics_verified,
            Some(true)
        );
        assert_eq!(
            report.historical_diagnostic_artifact_commitments_verified,
            Some(4)
        );
        assert_eq!(report.historical_diagnostic_artifacts_reopened, Some(1));
        assert_eq!(
            report.historical_diagnostic_artifacts_refused_inadmissible,
            Some(0)
        );
        assert_eq!(
            report.historical_inadmissible_artifact_dispositions,
            Some(Vec::new()),
            "a verified archive always states its dispositions, here none"
        );
        assert_eq!(
            report.historical_diagnostic_artifacts_committed_unavailable,
            Some(1)
        );
        assert_eq!(
            report.historical_unsupported_diagnostic_artifacts_available,
            Some(1)
        );
        assert_eq!(
            report.historical_unsupported_diagnostic_artifacts_committed_unavailable,
            Some(1)
        );
        assert!(!report.grants_authority);
    }

    /// An archived store that carries a disposition: the verification report
    /// names it, does not count the artifact it sets aside as reopened, and
    /// a receipt keeps the disclosure through serialization. A receipt
    /// written before dispositions existed still parses, disclosing nothing.
    #[test]
    fn archive_report_discloses_dispositions_and_does_not_count_them_reopened() {
        let disclosure = nq_core::engine::InadmissibleArtifactDisclosure {
            disposition_id: Some("sha256:disposition".to_owned()),
            sequence: 1,
            artifact_id: "sha256:artifact".to_owned(),
            acquisition_id: Some("acquisition".to_owned()),
            run_id: "run".to_owned(),
            admission_id: "admission".to_owned(),
            classification: "classification".to_owned(),
            predicate: "predicate".to_owned(),
            admitted_build_digest: "sha256:admitted".to_owned(),
            recorded_build_digest: "sha256:recorded".to_owned(),
            admitted_platform_runtime_version: "194".to_owned(),
            recorded_platform_runtime_version: "208".to_owned(),
            excluded_from: vec!["replay_as_admitted".to_owned()],
            reason: "reason".to_owned(),
            authorization: "authorization".to_owned(),
            recorded_at: "2026-12-10T00:00:00.000Z".to_owned(),
        };
        let verification = nq_core::DiagnosticArtifactHistoryVerification {
            commitments: 3,
            supported_available: 3,
            inadmissible_dispositions: vec![disclosure.clone()],
            ..Default::default()
        };
        assert_eq!(
            diagnostic_artifacts_reopened(&verification).expect("reopened count"),
            2,
            "the artifact set aside is verified custody, not a reopened artifact"
        );
        let impossible = nq_core::DiagnosticArtifactHistoryVerification {
            inadmissible_dispositions: vec![disclosure.clone()],
            ..Default::default()
        };
        diagnostic_artifacts_reopened(&impossible)
            .expect_err("a disposition without its available artifact is refused");

        let dir = tempfile::tempdir().expect("dir");
        let archive = diagnostic_artifact_archive(dir.path());
        let mut report = verify_archive(&archive).expect("verify diagnostic artifact archive");
        report.historical_diagnostic_artifacts_reopened =
            Some(diagnostic_artifacts_reopened(&verification).expect("reopened count"));
        report.historical_diagnostic_artifacts_refused_inadmissible =
            Some(verification.inadmissible_dispositions.len());
        report.historical_inadmissible_artifact_dispositions =
            Some(archived_dispositions(&verification).expect("identities"));
        let mut receipt = serde_json::to_value(&report).expect("serialize report");
        assert_eq!(receipt["historical_diagnostic_artifacts_reopened"], 2);
        assert_eq!(receipt["historical_diagnostic_artifacts_refused_inadmissible"], 1);
        assert_eq!(
            receipt["historical_inadmissible_artifact_dispositions"],
            serde_json::json!([{
                "sequence": 1,
                "disposition_id": "sha256:disposition",
                "artifact_id": "sha256:artifact",
            }]),
            "identity only: no operator text enters the receipt"
        );
        let parsed: VerifyReport =
            serde_json::from_value(receipt.clone()).expect("a disclosing receipt parses");
        assert_eq!(
            parsed.historical_inadmissible_artifact_dispositions,
            report.historical_inadmissible_artifact_dispositions
        );

        let fields = receipt.as_object_mut().expect("report object");
        fields.remove("historical_diagnostic_artifacts_refused_inadmissible");
        fields.remove("historical_inadmissible_artifact_dispositions");
        let earlier: VerifyReport =
            serde_json::from_value(receipt).expect("an earlier receipt still parses");
        assert_eq!(earlier.historical_inadmissible_artifact_dispositions, None);
        assert_eq!(earlier.historical_diagnostic_artifacts_refused_inadmissible, None);
    }

    /// Review round 3, finding 2. A receipt carrying the supported number of
    /// dispositions fits its consumer's input bound in the worst case (the
    /// longest path, the widest numbers, maximum-length operator text in the
    /// store), is read back by that consumer's bounded reader and parser, and
    /// a receipt that would not fit is refused instead of emitted.
    #[test]
    fn verification_receipt_with_dispositions_fits_its_consumer_or_is_refused() {
        let dir = tempfile::tempdir().expect("dir");
        let archive = diagnostic_artifact_archive(dir.path());
        let mut report = verify_archive(&archive).expect("verify diagnostic artifact archive");
        // Worst case for everything else the report carries.
        report.archive = PathBuf::from(format!("/{}", "p".repeat(4095)));
        for count in [
            &mut report.historical_admitted_reports_verified,
            &mut report.historical_status_events_verified,
            &mut report.historical_rejected_custody_records_verified,
            &mut report.historical_evaluation_records_verified,
            &mut report.historical_provider_intake_records_verified,
            &mut report.historical_provider_intake_acknowledgments_verified,
            &mut report.historical_legacy_provider_intake_gaps_verified,
            &mut report.historical_diagnostic_artifact_commitments_verified,
            &mut report.historical_diagnostic_artifacts_reopened,
            &mut report.historical_diagnostic_artifacts_refused_inadmissible,
            &mut report.historical_diagnostic_artifacts_committed_unavailable,
            &mut report.historical_unsupported_diagnostic_artifacts_available,
            &mut report.historical_unsupported_diagnostic_artifacts_committed_unavailable,
            &mut report.historical_saved_check_definitions_verified,
            &mut report.historical_saved_check_events_verified,
            &mut report.historical_maintenance_declarations_verified,
            &mut report.historical_notification_delivery_intents_verified,
            &mut report.historical_notification_delivery_events_verified,
        ] {
            *count = Some(usize::MAX);
        }
        let verification = |records: usize| nq_core::DiagnosticArtifactHistoryVerification {
            inadmissible_dispositions: (0..records)
                .map(|index| nq_core::engine::InadmissibleArtifactDisclosure {
                    disposition_id: Some(format!("sha256:{}", "d".repeat(64))),
                    sequence: u64::MAX - index as u64,
                    artifact_id: format!("sha256:{}", "a".repeat(64)),
                    acquisition_id: Some("x".repeat(2048)),
                    run_id: "run".to_owned(),
                    admission_id: "admission".to_owned(),
                    classification: "classification".to_owned(),
                    predicate: "predicate".to_owned(),
                    admitted_build_digest: "sha256:admitted".to_owned(),
                    recorded_build_digest: "sha256:recorded".to_owned(),
                    admitted_platform_runtime_version: "194".to_owned(),
                    recorded_platform_runtime_version: "208".to_owned(),
                    excluded_from: vec!["replay_as_admitted".to_owned()],
                    reason: "r".repeat(2048),
                    authorization: "a".repeat(2048),
                    recorded_at: "2026-12-10T00:00:00.000Z".to_owned(),
                })
                .collect(),
            ..Default::default()
        };
        let printed = |report: &VerifyReport| {
            let mut bytes = serde_json::to_vec_pretty(report).expect("print receipt");
            bytes.push(b'\n');
            bytes
        };

        report.historical_inadmissible_artifact_dispositions = Some(
            archived_dispositions(&verification(VERIFY_RECEIPT_DISPOSITIONS_SUPPORTED))
                .expect("identities"),
        );
        report
            .ensure_receipt_consumable()
            .expect("the supported number of dispositions fits");
        let receipt = printed(&report);
        assert!(receipt.len() <= VERIFY_RECEIPT_LIMIT, "{} bytes", receipt.len());
        eprintln!(
            "worst-case receipt with {VERIFY_RECEIPT_DISPOSITIONS_SUPPORTED} dispositions: {} of \
             {VERIFY_RECEIPT_LIMIT} bytes",
            receipt.len()
        );
        // The consumer's own bounded reader and parser accept it.
        let path = dir.path().join("verified.json");
        fs::write(&path, &receipt).expect("write receipt");
        let bytes = crate::bounded_input::read(&path, VERIFY_RECEIPT_LIMIT)
            .expect("the consumer's bounded read accepts the receipt");
        let parsed: VerifyReport = serde_json::from_slice(&bytes).expect("the consumer parses it");
        assert_eq!(
            parsed
                .historical_inadmissible_artifact_dispositions
                .map(|dispositions| dispositions.len()),
            Some(VERIFY_RECEIPT_DISPOSITIONS_SUPPORTED)
        );

        // Beyond what fits: refused, never truncated.
        report.historical_inadmissible_artifact_dispositions =
            Some(archived_dispositions(&verification(1000)).expect("identities"));
        assert!(printed(&report).len() > VERIFY_RECEIPT_LIMIT);
        let refusal = report
            .ensure_receipt_consumable()
            .expect_err("an unconsumable receipt is refused")
            .to_string();
        assert!(refusal.contains("No receipt is emitted"), "{refusal}");
        fs::write(&path, printed(&report)).expect("write oversized receipt");
        crate::bounded_input::read(&path, VERIFY_RECEIPT_LIMIT)
            .expect_err("the consumer would have refused it");
    }

    #[test]
    fn provider_intake_and_acknowledgment_survive_backup_and_archive_reopen_exactly() {
        let dir = tempfile::tempdir().expect("dir");
        let (archive, expected, raw_bytes) = provider_archive(dir.path());

        let report = verify_archive(&archive).expect("verify provider archive");
        assert_eq!(
            report.historical_provider_intake_semantics_verified,
            Some(true)
        );
        assert_eq!(report.historical_provider_intake_records_verified, Some(1));
        assert_eq!(
            report.historical_provider_intake_acknowledgments_verified,
            Some(1)
        );
        assert_eq!(
            report.historical_legacy_provider_intake_gaps_verified,
            Some(0)
        );
        assert!(!report.grants_authority);

        let reopened = Store::open_immutable(archive.join("db/nq.db"))
            .expect("independently reopen archived provider store");
        assert_eq!(
            reopened
                .provider_intake(&expected.intake_id)
                .expect("reopen intake by identity"),
            Some(expected.clone())
        );
        assert_eq!(
            reopened
                .provider_intake_raw_bytes(&expected.intake_id)
                .expect("reopen exact raw bytes"),
            Some(raw_bytes)
        );
        let (acknowledgment, canonical_result) = reopened
            .provider_intake_acknowledgment(&expected.idempotency_key)
            .expect("reopen acknowledgment")
            .expect("acknowledgment exists");
        assert_eq!(acknowledgment, expected.acknowledgment);
        assert_eq!(
            acknowledgment.canonical_result_digest,
            canonical_result.digest()
        );
    }

    #[test]
    fn a_resealed_provider_acknowledgment_substitution_fails_closed() {
        let dir = tempfile::tempdir().expect("dir");
        let (archive, expected, _) = provider_archive(dir.path());
        let database = archive.join("db/nq.db");
        let connection = rusqlite::Connection::open(&database).expect("open archive database");
        connection
            .execute_batch(
                "DROP TRIGGER immutable_provider_intake_acknowledgments_update;
                 UPDATE provider_intake_acknowledgments
                    SET detail_json = CAST('{\"forged\":true}' AS BLOB)
                  WHERE intake_id = 'intake-archive-transport';
                 CREATE TRIGGER immutable_provider_intake_acknowledgments_update BEFORE UPDATE ON provider_intake_acknowledgments BEGIN SELECT RAISE(ABORT, 'append-only table'); END;",
            )
            .expect("substitute acknowledgment behind restored append-only schema");
        drop(connection);
        reseal_after_database_change(&archive);

        let error = verify_archive(&archive)
            .expect_err("substituted provider acknowledgment must fail closed");
        let diagnostic = format!("{error:#}");
        assert!(
            diagnostic.contains(&expected.intake_id) && diagnostic.contains("acknowledgment"),
            "unexpected refusal: {diagnostic}"
        );
    }

    #[test]
    fn a_resealed_typed_context_substitution_fails_against_exact_raw_bytes() {
        let dir = tempfile::tempdir().expect("dir");
        let (archive, expected, _) = provider_archive(dir.path());
        substitute_provider_context_and_reseal(&archive, &expected);

        let error = verify_archive(&archive)
            .expect_err("self-consistent store digests must not hide typed context substitution");
        let diagnostic = format!("{error:#}");
        assert!(
            diagnostic.contains("provider intake")
                && diagnostic.contains("raw custody")
                && !diagnostic.contains("substituted canonical bytes or derived digests"),
            "typed historical verification did not own the refusal: {diagnostic}"
        );
    }

    #[test]
    fn a_resealed_typed_interpretation_substitution_fails_against_exact_raw_bytes() {
        let dir = tempfile::tempdir().expect("dir");
        let (archive, expected, _) = provider_archive(dir.path());
        substitute_provider_interpretation_and_reseal(&archive, &expected);

        let error = verify_archive(&archive).expect_err(
            "self-consistent store digests must not hide typed interpretation substitution",
        );
        let diagnostic = format!("{error:#}");
        assert!(
            diagnostic.contains("provider intake")
                && diagnostic.contains("raw custody")
                && !diagnostic.contains("substituted canonical bytes or derived digests"),
            "typed historical verification did not own the refusal: {diagnostic}"
        );
    }

    #[test]
    fn migrated_v3_history_reopens_as_an_explicit_gap_not_a_synthetic_intake() {
        let dir = tempfile::tempdir().expect("dir");
        let archive = migrated_v3_archive(dir.path());

        let report = verify_archive(&archive).expect("verify migrated-v3 archive");
        assert_eq!(
            report.historical_provider_intake_semantics_verified,
            Some(true)
        );
        assert_eq!(report.historical_provider_intake_records_verified, Some(0));
        assert_eq!(
            report.historical_provider_intake_acknowledgments_verified,
            Some(0)
        );
        assert_eq!(
            report.historical_legacy_provider_intake_gaps_verified,
            Some(1)
        );

        let reopened = Store::open_immutable(archive.join("db/nq.db"))
            .expect("reopen migrated archive database");
        assert!(
            reopened
                .provider_intakes_bounded(nq_store::MAX_PUBLIC_QUERY_ROWS, None)
                .expect("query real intakes")
                .is_empty(),
            "migration must not invent provider-intake evidence"
        );
        let gaps = reopened
            .legacy_provider_intake_gaps_bounded(nq_store::MAX_PUBLIC_QUERY_ROWS, None)
            .expect("query explicit migration gaps");
        assert_eq!(gaps.len(), 1);
        assert_eq!(gaps[0].run_id, "run-legacy-provider-gap");
        assert_eq!(gaps[0].source_schema_version, 3);
        assert_eq!(
            gaps[0].source_schema_artifact_digest,
            nq_store::SCHEMA_V3_ARTIFACT_DIGEST
        );
        assert_eq!(gaps[0].limitation_code, "provider_intake_not_recorded");
    }

    #[test]
    fn a_resealed_legacy_gap_contradiction_fails_typed_archive_reopen() {
        let dir = tempfile::tempdir().expect("dir");
        let archive = migrated_v3_archive(dir.path());
        let database = archive.join("db/nq.db");
        let connection = rusqlite::Connection::open(&database).expect("open archived database");
        let contradictory = canonical(&serde_json::json!({
            "schema": "nq.legacy_provider_intake_gap.v1",
            "source_schema_version": 4,
            "source_schema_artifact_digest": nq_store::SCHEMA_V3_ARTIFACT_DIGEST,
            "limitation": "schema v3 did not preserve a versioned provider intake or exact outer raw capture for every acquisition",
            "provider_intake_synthesized": false,
            "acknowledgment_synthesized": false,
        }));
        connection
            .execute_batch("DROP TRIGGER immutable_legacy_v3_watcher_run_intake_gaps_update;")
            .expect("drop append-only trigger for hostile mutation");
        connection
            .execute(
                "UPDATE legacy_v3_watcher_run_intake_gaps SET detail_json = ?1",
                [contradictory.as_bytes()],
            )
            .expect("install contradictory legacy gap");
        connection
            .execute_batch(
                "CREATE TRIGGER immutable_legacy_v3_watcher_run_intake_gaps_update BEFORE UPDATE ON legacy_v3_watcher_run_intake_gaps BEGIN SELECT RAISE(ABORT, 'append-only table'); END;",
            )
            .expect("restore append-only trigger");
        drop(connection);
        reseal_after_database_change(&archive);

        let error = verify_archive(&archive)
            .expect_err("contradictory legacy-gap receipt must fail typed reopen");
        let diagnostic = format!("{error:#}");
        assert!(
            diagnostic.contains("legacy provider-intake gap")
                && diagnostic.contains("substitutes or invents"),
            "unexpected legacy-gap diagnostic: {diagnostic}"
        );
    }

    #[test]
    fn verification_is_repeatable_and_leaves_every_entry_and_byte_unchanged() {
        let dir = tempfile::tempdir().expect("dir");
        let archive = valid_archive(dir.path());
        let before = complete_inventory(&archive);

        assert!(
            verify_archive(&archive)
                .expect("first independent verification")
                .integrity_verified
        );
        let after_first = complete_inventory(&archive);
        assert_eq!(after_first, before);

        assert!(
            verify_archive(&archive)
                .expect("second independent verification")
                .integrity_verified
        );
        let after_second = complete_inventory(&archive);
        assert_eq!(after_second, before);
    }

    #[test]
    fn a_resealed_unversioned_instance_status_fails_typed_history_verification() {
        let dir = tempfile::tempdir().expect("dir");
        let archive = valid_archive(dir.path());
        let database = archive.join("db/nq.db");
        let mut store = Store::open(&database).expect("open archived store");
        nq_core::engine::record_component_status(
            &mut store,
            "instance",
            "legacy-instance",
            "failed",
            "legacy_failure",
            &serde_json::json!({"legacy": "unversioned status detail"}),
        )
        .expect("append structurally valid legacy status");
        // A newer exact v2 result advances the rebuildable current projection.
        // Archive verification must still inspect and reject the older event.
        let current = nq_core::engine::CollectionOutcome::acquisition_failed(
            "legacy-instance".to_owned(),
            "run-current".to_owned(),
            nq_core::runner::AcquisitionOutcome::ExchangeTimeout {
                phase: nq_core::runner::ExchangeTimeoutPhase::ReadResponse,
            },
        )
        .expect("construct current typed result");
        nq_core::engine::record_component_status(
            &mut store,
            "instance",
            "legacy-instance",
            "failed",
            "collection_failed",
            &serde_json::to_value(current).expect("typed result serializes"),
        )
        .expect("append current typed status");
        store
            .validate()
            .expect("generic store validation accepts canonical legacy detail");
        drop(store);
        reseal_after_database_change(&archive);

        let error = verify_archive(&archive)
            .expect_err("typed archive verification must refuse unversioned status");
        assert!(
            error.to_string().contains("reopen typed status semantics"),
            "unexpected refusal: {error:#}"
        );
    }

    #[test]
    fn a_resealed_mismatched_refusal_document_fails_typed_history_verification() {
        let dir = tempfile::tempdir().expect("dir");
        let archive = valid_archive(dir.path());
        append_mismatched_typed_custody(&archive.join("db/nq.db"));
        reseal_after_database_change(&archive);

        let error = verify_archive(&archive)
            .expect_err("typed archive verification must refuse mismatched custody");
        // Status reopening follows the typed refusal link into custody, so it
        // detects this substitution before the subsequent custody-only pass.
        assert!(
            error.to_string().contains("reopen typed status semantics"),
            "unexpected refusal: {error:#}"
        );
    }

    #[test]
    fn verification_needs_no_live_store() {
        let dir = tempfile::tempdir().expect("dir");
        let archive = valid_archive(dir.path());
        // Remove the live database entirely; the archive still verifies.
        fs::remove_file(dir.path().join("nq.db")).expect("remove live db");
        assert!(verify_archive(&archive).expect("verify").integrity_verified);
    }

    #[test]
    fn a_mutated_database_byte_is_detected() {
        let dir = tempfile::tempdir().expect("dir");
        let archive = valid_archive(dir.path());
        let db = archive.join("db/nq.db");
        let mut bytes = fs::read(&db).expect("read");
        bytes[0] ^= 0xff;
        fs::write(&db, bytes).expect("mutate");
        assert!(verify_archive(&archive).is_err());
    }

    #[test]
    fn a_substituted_binary_is_detected() {
        let dir = tempfile::tempdir().expect("dir");
        let archive = valid_archive(dir.path());
        fs::write(archive.join("bin/nq"), b"impostor").expect("substitute binary");
        assert!(verify_archive(&archive).is_err());
    }

    #[test]
    fn a_resealed_manifest_cannot_omit_required_content() {
        let dir = tempfile::tempdir().expect("dir");
        let archive = valid_archive(dir.path());
        fs::remove_file(archive.join("bin/nq")).expect("remove archived verifier");
        let manifest = fs::read_to_string(archive.join(MANIFEST_FILE)).expect("read manifest");
        let rewritten = manifest
            .lines()
            .filter(|line| !line.ends_with("  bin/nq"))
            .collect::<Vec<_>>()
            .join("\n")
            + "\n";
        fs::write(archive.join(MANIFEST_FILE), rewritten).expect("omit manifest line");
        reseal_metadata(&archive);

        let error = verify_archive(&archive)
            .expect_err("resealed archive cannot omit a required content file and line");
        assert!(
            error.to_string().contains("required exact entry"),
            "unexpected refusal: {error:#}"
        );
    }

    #[test]
    fn a_resealed_binary_substitution_disagrees_with_tool_identity() {
        let dir = tempfile::tempdir().expect("dir");
        let archive = valid_archive(dir.path());
        fs::write(archive.join("bin/nq"), b"impostor").expect("substitute verifier");
        write_manifest(&archive).expect("bind substituted bytes in content manifest");
        let mut metadata = read_metadata(&archive);
        metadata.tool_binary_digest =
            sha256_file(&archive.join("bin/nq")).expect("digest substituted verifier");
        write_metadata_and_seal(&archive, &mut metadata);

        let error = verify_archive(&archive)
            .expect_err("hostile reseal cannot substitute both archived verifier identities");
        assert!(
            error.to_string().contains("executing verifier binary"),
            "unexpected refusal: {error:#}"
        );
    }

    #[test]
    fn a_resealed_schema_version_substitution_is_rejected() {
        let dir = tempfile::tempdir().expect("dir");
        let archive = valid_archive(dir.path());
        let mut metadata = read_metadata(&archive);
        metadata.schema_version += 1;
        write_metadata_and_seal(&archive, &mut metadata);

        let error = verify_archive(&archive)
            .expect_err("sealed metadata cannot substitute the verifier-supported schema version");
        assert!(
            error.to_string().contains("schema version")
                && error.to_string().contains("not supported by this verifier"),
            "unexpected refusal: {error:#}"
        );
    }

    #[test]
    fn a_resealed_tool_version_substitution_is_rejected() {
        let dir = tempfile::tempdir().expect("dir");
        let archive = valid_archive(dir.path());
        let mut metadata = read_metadata(&archive);
        metadata.tool_version = "999.0.0-hostile".to_owned();
        write_metadata_and_seal(&archive, &mut metadata);

        let error = verify_archive(&archive)
            .expect_err("sealed metadata cannot substitute the executing tool version");
        assert!(
            error.to_string().contains("tool version")
                && error
                    .to_string()
                    .contains("does not match this verifier version"),
            "unexpected refusal: {error:#}"
        );
    }

    #[test]
    fn a_resealed_schema_artifact_substitution_is_rejected() {
        let dir = tempfile::tempdir().expect("dir");
        let archive = valid_archive(dir.path());
        let mut metadata = read_metadata(&archive);
        metadata.schema_artifact_digest = format!("sha256:{}", "0".repeat(64));
        write_metadata_and_seal(&archive, &mut metadata);

        let error = verify_archive(&archive)
            .expect_err("sealed metadata cannot substitute the supported schema artifact");
        assert!(
            error
                .to_string()
                .contains("schema artifact digest is not supported by this verifier"),
            "unexpected refusal: {error:#}"
        );
    }

    #[test]
    fn resealed_unknown_metadata_is_rejected() {
        let dir = tempfile::tempdir().expect("dir");
        let archive = valid_archive(dir.path());
        let metadata_path = archive.join(ARCHIVE_FILE);
        let mut metadata: serde_json::Value =
            serde_json::from_slice(&fs::read(&metadata_path).expect("read archive metadata"))
                .expect("decode archive metadata value");
        metadata
            .as_object_mut()
            .expect("metadata object")
            .insert("inferred_schema".to_owned(), serde_json::json!(true));
        let metadata_bytes = serde_json::to_vec_pretty(&metadata).expect("encode hostile metadata");
        fs::write(&metadata_path, &metadata_bytes).expect("rewrite hostile metadata");
        fs::write(archive.join(SEAL_FILE), sha256_bytes(&metadata_bytes))
            .expect("seal hostile metadata");

        let error = verify_archive(&archive).expect_err("unknown sealed metadata must fail closed");
        assert!(
            error.to_string().contains("parse archive metadata"),
            "unexpected refusal: {error:#}"
        );
    }

    #[test]
    fn a_resealed_source_openable_downgrade_cannot_skip_semantic_verification() {
        let dir = tempfile::tempdir().expect("dir");
        let archive = valid_archive(dir.path());
        let mut metadata = read_metadata(&archive);
        metadata.source_openable = false;
        write_metadata_and_seal(&archive, &mut metadata);

        let error = verify_archive(&archive)
            .expect_err("source-openable metadata cannot be downgraded around validators");
        assert!(
            error
                .to_string()
                .contains("records source_openable=false but its preserved database opens"),
            "unexpected refusal: {error:#}"
        );
    }

    #[test]
    fn an_unexpired_archive_declares_complete_history_at_generation_zero() {
        let dir = tempfile::tempdir().expect("dir");
        let archive = valid_archive(dir.path());
        let metadata = read_metadata(&archive);
        assert_eq!(metadata.complete_history, Some(true));
        assert_eq!(metadata.retention.as_ref().map(|r| r.generation), Some(0));
        let verified = verify_archive(&archive).expect("verifies");
        assert_eq!(verified.historical_complete_history, Some(true));
    }

    #[test]
    fn a_resealed_retention_declaration_substitution_is_rejected() {
        let dir = tempfile::tempdir().expect("dir");
        let archive = valid_archive(dir.path());
        let mut metadata = read_metadata(&archive);
        metadata
            .retention
            .as_mut()
            .expect("declared retention")
            .floors
            .evaluation = 7;
        write_metadata_and_seal(&archive, &mut metadata);
        let error = verify_archive(&archive).expect_err("substituted declaration refuses");
        assert!(
            format!("{error:#}").contains("retention declaration disagrees"),
            "{error:#}"
        );
    }

    #[test]
    fn a_resealed_incomplete_history_claim_without_expiry_is_rejected_and_an_omitted_one_too() {
        let dir = tempfile::tempdir().expect("dir");
        let archive = valid_archive(dir.path());
        let mut metadata = read_metadata(&archive);
        metadata.complete_history = Some(false);
        write_metadata_and_seal(&archive, &mut metadata);
        let error = verify_archive(&archive).expect_err("contradictory claim refuses");
        assert!(
            format!("{error:#}").contains("never expired any"),
            "{error:#}"
        );
        metadata.complete_history = None;
        metadata.retention = None;
        write_metadata_and_seal(&archive, &mut metadata);
        let error = verify_archive(&archive).expect_err("an undeclared boundary refuses");
        assert!(
            format!("{error:#}").contains("does not declare the retention boundary"),
            "{error:#}"
        );
    }

    #[test]
    fn a_mutated_manifest_is_detected() {
        let dir = tempfile::tempdir().expect("dir");
        let archive = valid_archive(dir.path());
        let mut manifest = fs::read_to_string(archive.join(MANIFEST_FILE)).expect("read");
        manifest.push_str("deadbeef  bin/nq\n");
        fs::write(archive.join(MANIFEST_FILE), manifest).expect("mutate manifest");
        assert!(verify_archive(&archive).is_err());
    }

    #[test]
    fn a_removed_file_is_detected() {
        let dir = tempfile::tempdir().expect("dir");
        let archive = valid_archive(dir.path());
        fs::remove_file(archive.join("VERIFY.md")).expect("remove");
        assert!(verify_archive(&archive).is_err());
    }

    #[test]
    fn an_unmanifested_file_is_detected() {
        let dir = tempfile::tempdir().expect("dir");
        let archive = valid_archive(dir.path());
        fs::write(archive.join("smuggled.txt"), b"x").expect("insert");
        assert!(verify_archive(&archive).is_err());
    }

    #[test]
    fn a_mutated_metadata_body_breaks_the_seal() {
        let dir = tempfile::tempdir().expect("dir");
        let archive = valid_archive(dir.path());
        let mut metadata = fs::read(archive.join(ARCHIVE_FILE)).expect("read");
        metadata.extend_from_slice(b"\n");
        fs::write(archive.join(ARCHIVE_FILE), metadata).expect("mutate metadata");
        assert!(verify_archive(&archive).is_err());
    }

    #[test]
    fn seal_representation_is_exact_and_rejects_appended_whitespace() {
        let dir = tempfile::tempdir().expect("dir");
        let archive = valid_archive(dir.path());
        let mut seal = fs::read(archive.join(SEAL_FILE)).expect("read canonical seal");
        seal.push(b'\n');
        fs::write(archive.join(SEAL_FILE), seal).expect("append seal whitespace");

        let error = verify_archive(&archive).expect_err("noncanonical seal must be rejected");
        assert!(
            error
                .to_string()
                .contains("archive seal does not match ARCHIVE.json"),
            "unexpected refusal: {error:#}"
        );
    }

    #[test]
    fn archived_verifier_mode_must_remain_executable_and_nonwritable() {
        let dir = tempfile::tempdir().expect("dir");
        let archive = valid_archive(dir.path());
        let binary = archive.join("bin/nq");
        let original_mode = fs::metadata(&binary)
            .expect("archived verifier metadata")
            .permissions()
            .mode()
            & 0o7777;

        fs::set_permissions(&binary, fs::Permissions::from_mode(0o644))
            .expect("remove verifier execute bit");
        let error = verify_archive(&archive)
            .expect_err("manifest bytes alone cannot prove an executable verifier");
        assert!(
            error.to_string().contains("not owner-executable"),
            "unexpected refusal: {error:#}"
        );

        fs::set_permissions(&binary, fs::Permissions::from_mode(0o775))
            .expect("make verifier group-writable");
        let error = verify_archive(&archive)
            .expect_err("manifest bytes alone cannot permit a writable verifier");
        assert!(
            error.to_string().contains("group- or world-writable"),
            "unexpected refusal: {error:#}"
        );

        fs::set_permissions(&binary, fs::Permissions::from_mode(original_mode))
            .expect("restore verifier mode");
        assert!(
            verify_archive(&archive)
                .expect("restored verifier mode verifies")
                .integrity_verified
        );
    }

    #[test]
    fn symlinked_root_control_or_parent_directory_is_rejected() {
        use std::os::unix::fs::symlink;

        let dir = tempfile::tempdir().expect("dir");
        let archive = valid_archive(dir.path());

        let root_link = dir.path().join("archive-link");
        symlink(&archive, &root_link).expect("symlink archive root");
        let error = verify_archive(&root_link).expect_err("archive root symlink must refuse");
        assert!(
            error.to_string().contains("not a physical directory"),
            "unexpected refusal: {error:#}"
        );

        let outside_seal = dir.path().join("outside-seal");
        fs::rename(archive.join(SEAL_FILE), &outside_seal).expect("move seal outside archive");
        symlink(&outside_seal, archive.join(SEAL_FILE)).expect("symlink archive seal");
        let error = verify_archive(&archive).expect_err("control-file symlink must refuse");
        assert!(
            error.to_string().contains("SEAL is not a regular file"),
            "unexpected refusal: {error:#}"
        );
        fs::remove_file(archive.join(SEAL_FILE)).expect("remove seal symlink");
        fs::rename(&outside_seal, archive.join(SEAL_FILE)).expect("restore physical seal");

        let outside_db = dir.path().join("outside-db");
        fs::rename(archive.join("db"), &outside_db).expect("move database directory outside");
        symlink(&outside_db, archive.join("db")).expect("symlink database parent");
        let error = verify_archive(&archive).expect_err("content-parent symlink must refuse");
        assert!(
            error.to_string().contains("db is not a physical directory"),
            "unexpected refusal: {error:#}"
        );
    }

    #[test]
    fn an_archive_missing_its_seal_does_not_verify() {
        let dir = tempfile::tempdir().expect("dir");
        let archive = valid_archive(dir.path());
        // An interrupted construction (no SEAL written yet) must never verify.
        fs::remove_file(archive.join(SEAL_FILE)).expect("remove seal");
        assert!(verify_archive(&archive).is_err());
    }

    #[test]
    fn an_incompatible_database_is_preserved_but_fails_closed_on_history() {
        let dir = tempfile::tempdir().expect("dir");
        // A valid SQLite file that is not an nq store: open() refuses it.
        let foreign = dir.path().join("foreign.db");
        {
            let connection = rusqlite::Connection::open(&foreign).expect("sqlite");
            connection
                .execute_batch("CREATE TABLE x(a);")
                .expect("table");
        }
        let config = write_config(dir.path(), &foreign);
        let archive = dir.path().join("foreign-archive");
        let report = create_archive(&config, &archive).expect("archive incompatible db");
        assert!(!report.source_openable);
        let verified = verify_archive(&archive).expect("integrity still verifies");
        assert!(verified.integrity_verified);
        // The historical-meaning claim fails closed.
        assert_eq!(verified.historical_database_verified, None);
        assert_eq!(verified.historical_admitted_report_semantics_verified, None);
        assert_eq!(verified.historical_admitted_reports_verified, None);
        assert_eq!(verified.historical_status_semantics_verified, None);
        assert_eq!(verified.historical_status_events_verified, None);
        assert_eq!(
            verified.historical_rejected_custody_semantics_verified,
            None
        );
        assert_eq!(verified.historical_rejected_custody_records_verified, None);
        assert_eq!(
            verified.historical_evaluation_refusal_semantics_verified,
            None
        );
        assert_eq!(verified.historical_evaluation_records_verified, None);
        assert_eq!(verified.historical_saved_check_semantics_verified, None);
        assert_eq!(verified.historical_saved_check_definitions_verified, None);
        assert_eq!(verified.historical_saved_check_events_verified, None);
        assert_eq!(verified.historical_maintenance_semantics_verified, None);
        assert_eq!(verified.historical_maintenance_declarations_verified, None);
        assert_eq!(
            verified.historical_notification_delivery_semantics_verified,
            None
        );
        assert_eq!(
            verified.historical_notification_delivery_intents_verified,
            None
        );
        assert_eq!(
            verified.historical_notification_delivery_events_verified,
            None
        );
    }

    #[test]
    fn an_unknown_archive_format_refuses_clearly() {
        let dir = tempfile::tempdir().expect("dir");
        let archive = dir.path().join("future");
        fs::create_dir(&archive).expect("dir");
        for directory in ["db", "bin", "config"] {
            fs::create_dir(archive.join(directory)).expect("physical content parent");
        }
        fs::write(archive.join(SEAL_FILE), b"").expect("physical seal placeholder");
        fs::write(archive.join(MANIFEST_FILE), b"").expect("physical manifest placeholder");
        let metadata = ArchiveMetadata {
            archive_format: "nq.cold_archive.v99".to_owned(),
            created_at: "2026-07-18T00:00:00Z".to_owned(),
            tool_version: "9.9.9".to_owned(),
            tool_binary_digest: format!("sha256:{}", "0".repeat(64)),
            schema_version: 1,
            schema_artifact_digest: format!("sha256:{}", "0".repeat(64)),
            source_openable: true,
            complete_history: None,
            retention: None,
            manifest_sha256: format!("sha256:{}", "0".repeat(64)),
        };
        fs::write(
            archive.join(ARCHIVE_FILE),
            serde_json::to_vec(&metadata).expect("metadata"),
        )
        .expect("write");
        let error = verify_archive(&archive).expect_err("unknown format refuses");
        assert!(error.to_string().contains("unsupported archive format"));
    }

    fn live_lock(database: &Path) -> PathBuf {
        let mut name = database.as_os_str().to_owned();
        name.push(".capacity.lock");
        PathBuf::from(name)
    }

    fn inode(path: &Path) -> u64 {
        use std::os::unix::fs::MetadataExt;
        fs::symlink_metadata(path).expect("inode").ino()
    }

    fn record_daemon_status(database: &Path, code: &str) {
        let mut store = Store::open(database).expect("open live store writable");
        nq_core::engine::record_component_status(
            &mut store,
            "daemon",
            "nqd",
            "unknown",
            code,
            &serde_json::json!({}),
        )
        .expect("record daemon status");
    }

    fn no_staging_remains(parent: &Path) {
        let partial = fs::read_dir(parent)
            .expect("archive parent")
            .map(|entry| {
                entry
                    .expect("entry")
                    .file_name()
                    .to_string_lossy()
                    .into_owned()
            })
            .filter(|name| name.starts_with(".nq-archive-"))
            .collect::<Vec<_>>();
        assert!(partial.is_empty(), "staging survived: {partial:?}");
    }

    /// The live store keeps the same lock inode, no process retains its
    /// guard, a held guard still serializes a writable open, and the store
    /// reopens and records after release.
    fn assert_live_lock_effective(database: &Path, lock_inode: u64) {
        let lock = live_lock(database);
        assert_eq!(inode(&lock), lock_inode, "the live lock was replaced");
        let file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&lock)
            .expect("open live lock");
        let held = nix::fcntl::Flock::lock(file, nix::fcntl::FlockArg::LockExclusiveNonblock)
            .map_err(|(_, error)| error)
            .expect("no process retains the live guard");
        let Err(refused) = Store::open(database) else {
            panic!("a held live guard serializes writers");
        };
        assert!(
            refused
                .to_string()
                .contains("concurrent writer owns operation guard"),
            "{refused}"
        );
        drop(held);
        record_daemon_status(database, "restarted");
        assert_eq!(inode(&lock), lock_inode);
    }

    #[test]
    fn a_v14_store_archives_its_wal_resident_history_and_keeps_its_live_lock() {
        let dir = tempfile::tempdir().expect("dir");
        let database = dir.path().join("nq.db");
        drop(Store::initialize(&database).expect("init store"));
        record_daemon_status(&database, "stopped");
        let mut wal = database.as_os_str().to_owned();
        wal.push("-wal");
        assert!(
            fs::metadata(PathBuf::from(wal)).expect("live WAL").len() > 0,
            "the last live commit is WAL-resident"
        );
        let lock_inode = inode(&live_lock(&database));
        let config = write_config(dir.path(), &database);
        let archive = dir.path().join("archive");

        let report = create_archive(&config, &archive).expect("archive a v14 store");

        assert!(report.source_openable);
        let mut expected = CONTENT_FILES
            .iter()
            .map(|entry| (*entry).to_owned())
            .chain(
                [
                    SEAL_FILE,
                    ARCHIVE_FILE,
                    MANIFEST_FILE,
                    "db",
                    "bin",
                    "config",
                ]
                .map(str::to_owned),
            )
            .collect::<Vec<_>>();
        expected.sort();
        let inventory = complete_inventory(&archive)
            .into_iter()
            .map(|(entry, _)| entry)
            .collect::<Vec<_>>();
        assert_eq!(inventory, expected, "staging leaves no sidecar");
        let sealed = complete_inventory(&archive);
        let verified = verify_archive(&archive).expect("verify");
        assert!(verified.integrity_verified);
        assert_eq!(verified.historical_database_verified, Some(true));
        assert_eq!(
            verified.historical_status_events_verified,
            Some(1),
            "the WAL-resident commit is in the sealed main file"
        );
        let manifest = fs::read_to_string(archive.join(MANIFEST_FILE)).expect("manifest");
        let database_digest = sha256_file(&archive.join("db/nq.db")).expect("digest");
        assert!(
            manifest.lines().any(|line| line.ends_with("db/nq.db")
                && line.contains(database_digest.trim_start_matches("sha256:"))),
            "{manifest}"
        );
        assert_eq!(
            complete_inventory(&archive),
            sealed,
            "immutable verification creates no sidecar"
        );
        assert_live_lock_effective(&database, lock_inode);
        no_staging_remains(dir.path());
    }

    fn failed_archive_preserves_the_live_store(fault: StagingFault, expected: &str) {
        let dir = tempfile::tempdir().expect("dir");
        let database = dir.path().join("nq.db");
        drop(Store::initialize(&database).expect("init store"));
        record_daemon_status(&database, "stopped");
        let lock_inode = inode(&live_lock(&database));
        let config = write_config(dir.path(), &database);
        let archive = dir.path().join("archive");

        STAGING_FAULT.set(Some(fault));
        let error = create_archive(&config, &archive).expect_err("injected staging fault");
        STAGING_FAULT.set(None);

        assert!(format!("{error:#}").contains(expected), "{error:#}");
        assert!(!archive.exists(), "a failed archive has no destination");
        no_staging_remains(dir.path());
        assert_live_lock_effective(&database, lock_inode);
        // The same store archives once the fault is gone.
        create_archive(&config, &archive).expect("archive after a failed attempt");
        assert!(verify_archive(&archive).expect("verify").integrity_verified);
    }

    #[test]
    fn a_corrupted_staged_database_leaves_no_archive_and_the_live_lock_effective() {
        failed_archive_preserves_the_live_store(
            StagingFault::CorruptStagedDatabase,
            "freeze copied archive database before sealing: SQLite error: file is not a database",
        );
    }

    #[test]
    fn a_semantically_invalid_staged_copy_leaves_no_archive_and_the_live_lock_effective() {
        failed_archive_preserves_the_live_store(
            StagingFault::SemanticallyInvalidStagedDatabase,
            "validate copied database semantics before sealing: reopen typed status semantics",
        );
    }

    #[test]
    fn a_staged_copy_written_after_its_proof_leaves_no_archive_and_the_live_lock_effective() {
        failed_archive_preserves_the_live_store(
            StagingFault::StagedDatabaseWrittenAfterProof,
            "staged database changed after it was proven",
        );
    }

    #[test]
    fn a_staging_inventory_mismatch_leaves_no_archive_and_the_live_lock_effective() {
        failed_archive_preserves_the_live_store(
            StagingFault::UnmanifestedStagedEntry,
            "unmanifested entry: db/nq.db-shm",
        );
    }

    #[test]
    fn a_held_live_lock_refuses_the_archive_without_a_partial_result() {
        let dir = tempfile::tempdir().expect("dir");
        let database = dir.path().join("nq.db");
        drop(Store::initialize(&database).expect("init store"));
        let lock = live_lock(&database);
        let lock_inode = inode(&lock);
        let config = write_config(dir.path(), &database);
        let archive = dir.path().join("archive");
        let held = nix::fcntl::Flock::lock(
            fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(&lock)
                .expect("open live lock"),
            nix::fcntl::FlockArg::LockExclusiveNonblock,
        )
        .map_err(|(_, error)| error)
        .expect("hold the live guard");

        let error = create_archive(&config, &archive).expect_err("a held guard refuses");

        assert!(
            format!("{error:#}").contains("concurrent writer owns operation guard"),
            "{error:#}"
        );
        // The contention refusal is surfaced directly, not by way of the
        // incompatible-store preservation path.
        assert!(
            format!("{error:#}").contains("open the live store for archiving"),
            "{error:#}"
        );
        assert!(!archive.exists());
        no_staging_remains(dir.path());
        drop(held);
        assert_live_lock_effective(&database, lock_inode);
    }

    #[test]
    fn an_existing_destination_is_refused() {
        let dir = tempfile::tempdir().expect("dir");
        let database = dir.path().join("nq.db");
        drop(Store::initialize(&database).expect("init"));
        let config = write_config(dir.path(), &database);
        let archive = dir.path().join("archive");
        fs::create_dir(&archive).expect("pre-existing");
        assert!(create_archive(&config, &archive).is_err());
    }
}
