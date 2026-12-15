//! Read-only eligibility scan for an operator-controlled archive rollover.
//!
//! The scan is deliberately snapshot-scoped. It opens one operator-selected
//! immutable database, reports exact identity lineage needed by a later
//! operator procedure, and refuses unresolved local work. The archive's own
//! embedded binary separately owns seal verification; this successor scanner
//! must not claim it reverified a differently versioned archive. The scan does
//! not establish process quiescence, initialize or activate another store, or
//! delete anything.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use anyhow::{Context, Result, bail};
use chrono::{DateTime, Utc};
use nq_core::engine::{LocalSuccessorTerminalState, classify_local_successor_terminal_state};
use nq_protocol::Sha256Digest;
use nq_store::{CanonicalDocument, Store};
use serde::Serialize;
use serde_json::Value;

use crate::saved_check::{MaintenanceDeclaration, SavedCheckDefinition};

const PAGE: u32 = nq_store::MAX_PUBLIC_QUERY_ROWS;

#[derive(Debug, Serialize)]
pub(crate) struct RolloverInspection {
    schema: &'static str,
    inspected_at: String,
    eligible: bool,
    grants_authority: bool,
    snapshot: SnapshotScope,
    definitions: Vec<DefinitionTransfer>,
    evaluations: Vec<EvaluationIdentity>,
    notifications: Vec<NotificationIdentity>,
    legacy_notifications: Vec<LegacyNotificationIdentity>,
    maintenance_history: Vec<MaintenanceIdentity>,
    current_maintenance: Vec<MaintenanceTransfer>,
    local_successor_acquisitions: Vec<LocalSuccessorAcquisitionIdentity>,
    refusals: Vec<RolloverRefusal>,
    limitations: [&'static str; 4],
}

impl RolloverInspection {
    pub(crate) fn permits_activation(&self) -> bool {
        self.eligible && self.refusals.is_empty()
    }

    /// Narrow eligibility predicate for a command that has already verified the
    /// containing archive with its own verifier.  It exposes no transfer data.
    pub(crate) fn permits_maintenance_carry(
        &self,
        maintenance_id: &str,
        declaration_digest: &str,
        declared_at: &str,
    ) -> bool {
        self.eligible
            && self.refusals.is_empty()
            && self.current_maintenance.iter().any(|current| {
                current.prior_maintenance_id == maintenance_id
                    && current.prior_declaration_digest == declaration_digest
                    && current.prior_declared_at == declared_at
            })
    }
}

#[derive(Debug, Serialize)]
struct SnapshotScope {
    source: &'static str,
    opened_immutable: bool,
    archive_verification_claimed: bool,
}

#[derive(Debug, Serialize)]
struct DefinitionTransfer {
    definition_id: String,
    reference: String,
    definition_digest: String,
    installed_at: String,
    definition: Value,
}

#[derive(Debug, Serialize)]
struct EvaluationIdentity {
    definition_id: String,
    evaluation_id: String,
    claim_event_number: u32,
    claim_occurred_at: String,
    terminal_event_number: Option<u32>,
    terminal_occurred_at: Option<String>,
    outcome: &'static str,
}

#[derive(Debug, Serialize)]
struct NotificationIdentity {
    notification_id: String,
    stable_event_id: String,
    attention_kind: String,
    attention_receipt_digest: Option<String>,
    attention_policy_id: String,
    attention_policy_digest: String,
    transition_id: String,
    route_reference: String,
    destination_identity: String,
    content_digest: String,
    created_at: String,
    event_count: usize,
    delivery_state: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    settlement: Option<nq_store::NotificationDisposition>,
    events: Vec<NotificationEventIdentity>,
}

#[derive(Debug, Serialize)]
struct NotificationEventIdentity {
    event_number: u32,
    occurred_at: String,
    outcome: String,
}

#[derive(Debug, Serialize)]
struct LegacyNotificationIdentity {
    notification_id: String,
    max_attempts: u32,
    attempt_count: u32,
    state: &'static str,
}

#[derive(Debug, Serialize)]
struct MaintenanceIdentity {
    maintenance_id: String,
    declaration_digest: String,
    declared_at: String,
    start_at: String,
    end_at: String,
}

#[derive(Debug, Serialize)]
struct MaintenanceTransfer {
    prior_maintenance_id: String,
    prior_declaration_digest: String,
    prior_declared_at: String,
    declaration: Value,
}

#[derive(Debug, Serialize)]
struct LocalSuccessorAcquisitionIdentity {
    acquisition_id: String,
    watcher_instance_id: String,
    watcher_semantic_digest: String,
    selection_digest: String,
    run_id: String,
    intake_id: String,
    phases: Vec<String>,
    /// `completed`, `completed_unrecorded` (artifact committed, completion
    /// event never written: a writable open records it),
    /// `abandoned_before_intake` (fence only, and no retained row names its
    /// run or intake: the provider's capture was never retained and an
    /// existing acquisition never re-invokes the provider, so nothing depends
    /// on it and nothing can complete it), or `failed_recorded` (the run
    /// committed a non-success outcome with its one agreeing terminal status
    /// and no diagnostic artifact: a finished collection whose failure stays
    /// as retained). Sound only for the sealed, checkpointed snapshot the
    /// inspector requires. Any other fence, contradictory evidence included,
    /// is `pending_or_unknown` and also a refusal.
    state: &'static str,
}

#[derive(Debug, Serialize)]
struct RolloverRefusal {
    kind: &'static str,
    identity: String,
    state: String,
}

#[derive(Debug)]
struct ClaimState {
    definition_id: String,
    claim_event_number: u32,
    claim_occurred_at: String,
    terminal_event_number: Option<u32>,
    terminal_occurred_at: Option<String>,
    outcome: &'static str,
    binding: Value,
}

/// Inspect one operator-selected immutable archive database snapshot.
///
/// The operator procedure must separately verify the containing archive with
/// its exact embedded binary and bind that verification to this pathname and a
/// stable before/after inventory.
pub(crate) fn inspect_rollover(
    database_path: &Path,
    inspected_at: &str,
) -> Result<RolloverInspection> {
    let inspected = DateTime::parse_from_rfc3339(inspected_at)
        .context("inspected_at must be an explicit RFC3339 timestamp")?
        .with_timezone(&Utc);
    require_no_unapplied_wal(database_path)?;
    let store = Store::open_immutable(database_path)
        .context("open operator-selected rollover snapshot immutable")?;
    let mut report = inspect_store(&store, inspected, inspected_at.to_owned())?;
    report.snapshot = SnapshotScope {
        source: "operator_selected_immutable_database",
        opened_immutable: true,
        archive_verification_claimed: false,
    };
    Ok(report)
}

/// An immutable open ignores the write-ahead log, so a database copied with
/// frames still in its `-wal` file would read as an older, partial state in
/// which a committed acquisition can look abandoned. A sealed archive is
/// checkpointed and has no such file; anything else is refused here.
fn require_no_unapplied_wal(database_path: &Path) -> Result<()> {
    // The immutable open canonicalizes too; a symlinked database must not
    // hide the write-ahead log that sits beside its target.
    let database_path = fs::canonicalize(database_path)
        .context("canonicalize operator-selected rollover snapshot")?;
    let mut wal = database_path.as_os_str().to_owned();
    wal.push("-wal");
    match fs::metadata(&wal) {
        Ok(metadata) if metadata.len() > 0 => bail!(
            "rollover snapshot has an unapplied write-ahead log ({} bytes at {}); an immutable \
             read would see a partial state, so checkpoint the source before sealing it",
            metadata.len(),
            Path::new(&wal).display()
        ),
        Ok(_) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error).context("inspect rollover snapshot write-ahead log"),
    }
}

pub(crate) fn inspect_store(
    store: &Store,
    inspected: DateTime<Utc>,
    inspected_at: String,
) -> Result<RolloverInspection> {
    let (definitions, evaluations, mut refusals) = scan_saved_checks(store)?;
    let (notifications, notification_refusals) = scan_notifications(store)?;
    refusals.extend(notification_refusals);
    let (legacy_notifications, legacy_refusals) = scan_legacy_notifications(store)?;
    refusals.extend(legacy_refusals);
    let (maintenance_history, current_maintenance) = scan_maintenance(store, inspected)?;
    let (local_successor_acquisitions, acquisition_refusals) =
        scan_local_successor_acquisitions(store)?;
    refusals.extend(acquisition_refusals);

    Ok(RolloverInspection {
        schema: "nq.rollover-inspection/v1",
        inspected_at,
        eligible: refusals.is_empty(),
        grants_authority: false,
        snapshot: SnapshotScope {
            source: "local_test_fixture",
            opened_immutable: false,
            archive_verification_claimed: false,
        },
        definitions,
        evaluations,
        notifications,
        legacy_notifications,
        maintenance_history,
        current_maintenance,
        local_successor_acquisitions,
        refusals,
        limitations: [
            "Inspection does not prove that source writers or schedules are stopped",
            "Inspection grants no activation, notification, evaluation, or deletion authority",
            "Historical reads remain explicit archive reads; no cross-store lookup is provided",
            "Archive integrity does not make its containing filesystem immutable",
        ],
    })
}

fn scan_saved_checks(
    store: &Store,
) -> Result<(
    Vec<DefinitionTransfer>,
    Vec<EvaluationIdentity>,
    Vec<RolloverRefusal>,
)> {
    store.validate_saved_check_settlements()?;
    let mut definitions = Vec::new();
    let mut claims: BTreeMap<String, ClaimState> = BTreeMap::new();
    let mut after = None;
    loop {
        let page = store.saved_check_definitions_bounded(PAGE, after.as_deref())?;
        if page.is_empty() {
            break;
        }
        let page_len = page.len();
        for record in page {
            after = Some(record.definition_id.clone());
            let document = canonical(&record.definition_json, "saved-check definition")?;
            require_digest(
                &record.definition_digest,
                &document,
                "saved-check definition",
            )?;
            let definition: SavedCheckDefinition = serde_json::from_slice(document.as_bytes())
                .context("saved-check definition is not typed material")?;
            definition.validate()?;
            if definition.reference != record.stable_reference {
                bail!("saved-check stable reference differs from typed definition");
            }
            parse_time(&record.installed_at, "saved-check installed_at")?;
            scan_saved_check_events(store, &record.definition_id, &mut claims)?;
            definitions.push(DefinitionTransfer {
                definition_id: record.definition_id,
                reference: record.stable_reference,
                definition_digest: record.definition_digest,
                installed_at: record.installed_at,
                definition: serde_json::from_slice(document.as_bytes())?,
            });
        }
        if page_len < PAGE as usize {
            break;
        }
    }
    let mut evaluations = Vec::with_capacity(claims.len());
    let mut refusals = Vec::new();
    for (evaluation_id, state) in claims {
        if state.terminal_event_number.is_none() {
            refusals.push(RolloverRefusal {
                kind: "saved_check",
                identity: evaluation_id.clone(),
                state: "claimed".into(),
            });
        }
        evaluations.push(EvaluationIdentity {
            definition_id: state.definition_id,
            evaluation_id,
            claim_event_number: state.claim_event_number,
            claim_occurred_at: state.claim_occurred_at,
            terminal_event_number: state.terminal_event_number,
            terminal_occurred_at: state.terminal_occurred_at,
            outcome: state.outcome,
        });
    }
    Ok((definitions, evaluations, refusals))
}

fn scan_saved_check_events(
    store: &Store,
    definition_id: &str,
    claims: &mut BTreeMap<String, ClaimState>,
) -> Result<()> {
    let mut after = None;
    let mut expected = 1;
    loop {
        let page = store.saved_check_events_bounded(definition_id, PAGE, after)?;
        if page.is_empty() {
            break;
        }
        let page_len = page.len();
        for event in page {
            if event.event_number != expected {
                bail!("saved-check event sequence is incomplete");
            }
            expected = expected
                .checked_add(1)
                .context("saved-check sequence overflow")?;
            parse_time(&event.occurred_at, "saved-check event time")?;
            let detail = canonical(&event.detail_json, "saved-check event detail")?;
            let detail: Value = serde_json::from_slice(detail.as_bytes())?;
            match event.outcome.as_str() {
                "installed" if event.event_number == 1 && event.evaluation_id.is_none() => {}
                "claimed" => {
                    let evaluation_id = event
                        .evaluation_id
                        .filter(|id| !id.is_empty())
                        .context("saved-check claim lacks evaluation ID")?;
                    let binding = detail
                        .get("binding")
                        .filter(|value| value.as_object().is_some_and(|map| !map.is_empty()))
                        .context("saved-check claim lacks a nonempty binding")?
                        .clone();
                    if claims
                        .insert(
                            evaluation_id,
                            ClaimState {
                                definition_id: definition_id.to_owned(),
                                claim_event_number: event.event_number,
                                claim_occurred_at: event.occurred_at,
                                terminal_event_number: None,
                                terminal_occurred_at: None,
                                outcome: "claimed",
                                binding,
                            },
                        )
                        .is_some()
                    {
                        bail!("saved-check evaluation has multiple claims");
                    }
                }
                outcome @ ("passed" | "failed" | "refused") => {
                    let evaluation_id = event
                        .evaluation_id
                        .filter(|id| !id.is_empty())
                        .context("saved-check terminal event lacks evaluation ID")?;
                    let claim = claims
                        .get_mut(&evaluation_id)
                        .context("saved-check terminal event lacks an exact claim")?;
                    if claim.definition_id != definition_id || claim.terminal_event_number.is_some()
                    {
                        bail!("saved-check terminal event contradicts its claim");
                    }
                    if detail.get("binding") != Some(&claim.binding) {
                        bail!("saved-check terminal binding differs from its exact claim");
                    }
                    claim.terminal_event_number = Some(event.event_number);
                    claim.terminal_occurred_at = Some(event.occurred_at);
                    claim.outcome = match outcome {
                        "passed" => "passed",
                        "failed" => "failed",
                        "refused" => "refused",
                        _ => unreachable!(),
                    };
                }
                _ => bail!("saved-check event has unknown state"),
            }
            after = Some(event.event_number);
        }
        if page_len < PAGE as usize {
            break;
        }
    }
    if expected == 1 {
        bail!("saved-check definition has no installation event");
    }
    Ok(())
}

fn scan_notifications(store: &Store) -> Result<(Vec<NotificationIdentity>, Vec<RolloverRefusal>)> {
    let mut notifications = Vec::new();
    let mut refusals = Vec::new();
    let mut after = None;
    loop {
        let page = store.notification_delivery_intents_bounded(PAGE, after.as_deref())?;
        if page.is_empty() {
            break;
        }
        let page_len = page.len();
        for intent in page {
            after = Some(intent.notification_id.clone());
            parse_time(&intent.created_at, "notification created_at")?;
            let intent_document = canonical(&intent.intent_json, "notification intent")?;
            let typed = crate::notification::reopen_retained_intent(&intent_document)?;
            if typed.stable_event_id != intent.stable_event_id
                || typed.attention_kind != intent.attention_kind
                || typed.attention_receipt_digest != intent.attention_receipt_digest
                || typed.attention_policy_id != intent.attention_policy_id
                || typed.attention_policy_digest != intent.attention_policy_digest
                || typed.transition_id != intent.transition_id
                || typed.route_reference != intent.route_reference
                || typed.destination_identity != intent.destination_identity
            {
                bail!("notification columns differ from retained typed intent");
            }
            let payload = canonical(&intent.payload_json, "notification payload")?;
            require_digest(&intent.content_digest, &payload, "notification content")?;
            Sha256Digest::parse(intent.attention_policy_digest.clone())
                .context("notification attention policy digest is invalid")?;
            if let Some(digest) = &intent.attention_receipt_digest {
                Sha256Digest::parse(digest.clone())
                    .context("notification attention receipt digest is invalid")?;
            }
            let events = all_notification_events(store, &intent.notification_id)?;
            let state = notification_state(&events)?;
            let settlement = store.notification_settlement(&intent.notification_id)?;
            if settlement.is_none() && matches!(state, "pending" | "unknown") {
                refusals.push(RolloverRefusal {
                    kind: "notification",
                    identity: intent.notification_id.clone(),
                    state: state.into(),
                });
            }
            notifications.push(NotificationIdentity {
                notification_id: intent.notification_id,
                stable_event_id: intent.stable_event_id,
                attention_kind: intent.attention_kind,
                attention_receipt_digest: intent.attention_receipt_digest,
                attention_policy_id: intent.attention_policy_id,
                attention_policy_digest: intent.attention_policy_digest,
                transition_id: intent.transition_id,
                route_reference: intent.route_reference,
                destination_identity: intent.destination_identity,
                content_digest: intent.content_digest,
                created_at: intent.created_at,
                event_count: events.len(),
                delivery_state: state,
                settlement,
                events: events
                    .into_iter()
                    .map(|event| NotificationEventIdentity {
                        event_number: event.event_number,
                        occurred_at: event.occurred_at,
                        outcome: event.outcome,
                    })
                    .collect(),
            });
        }
        if page_len < PAGE as usize {
            break;
        }
    }
    Ok((notifications, refusals))
}

fn scan_legacy_notifications(
    store: &Store,
) -> Result<(Vec<LegacyNotificationIdentity>, Vec<RolloverRefusal>)> {
    let mut identities = Vec::new();
    let mut refusals = Vec::new();
    let mut after = None;
    loop {
        let page = store.legacy_notification_attempt_statuses_bounded(PAGE, after.as_deref())?;
        if page.is_empty() {
            break;
        }
        let page_len = page.len();
        for row in page {
            after = Some(row.notification_id.clone());
            let state = legacy_notification_state(
                row.max_attempts,
                row.attempt_count,
                row.last_outcome.as_deref(),
            )?;
            if state == "pending" {
                refusals.push(RolloverRefusal {
                    kind: "legacy_notification",
                    identity: row.notification_id.clone(),
                    state: state.into(),
                });
            }
            identities.push(LegacyNotificationIdentity {
                notification_id: row.notification_id,
                max_attempts: row.max_attempts,
                attempt_count: row.attempt_count,
                state,
            });
        }
        if page_len < PAGE as usize {
            break;
        }
    }
    Ok((identities, refusals))
}

fn legacy_notification_state(
    max_attempts: u32,
    attempt_count: u32,
    last_outcome: Option<&str>,
) -> Result<&'static str> {
    if max_attempts == 0 || attempt_count > max_attempts {
        bail!("legacy notification attempt bounds are inconsistent");
    }
    match (attempt_count, last_outcome) {
        (0, None) => Ok("pending"),
        (0, Some(_)) | (_, None) => bail!("legacy notification attempt state is incomplete"),
        (_, Some("delivered")) => Ok("delivered"),
        (attempts, Some("failed")) if attempts == max_attempts => Ok("failed"),
        (_, Some("failed" | "retryable")) => Ok("pending"),
        (_, Some(_)) => bail!("legacy notification attempt outcome is unknown"),
    }
}

fn all_notification_events(
    store: &Store,
    notification_id: &str,
) -> Result<Vec<nq_store::NotificationDeliveryHistoryEventRecord>> {
    let mut all = Vec::new();
    let mut after = None;
    loop {
        let page = store.notification_delivery_events_bounded(notification_id, PAGE, after)?;
        if page.is_empty() {
            break;
        }
        let page_len = page.len();
        for event in &page {
            parse_time(&event.occurred_at, "notification event time")?;
            canonical(&event.detail_json, "notification event detail")?;
            after = Some(event.event_number);
        }
        all.extend(page);
        if page_len < PAGE as usize {
            break;
        }
    }
    Ok(all)
}

fn notification_state(
    events: &[nq_store::NotificationDeliveryHistoryEventRecord],
) -> Result<&'static str> {
    match events {
        [] => Ok("pending"),
        [claim] if claim.event_number == 1 && claim.outcome == "claimed" => Ok("unknown"),
        [terminal] if terminal.event_number == 1 && terminal.outcome == "refused" => Ok("refused"),
        [claim, terminal]
            if claim.event_number == 1
                && claim.outcome == "claimed"
                && terminal.event_number == 2
                && matches!(terminal.outcome.as_str(), "accepted" | "failed" | "unknown") =>
        {
            Ok(match terminal.outcome.as_str() {
                "accepted" => "accepted",
                "failed" => "failed",
                "unknown" => "unknown",
                _ => unreachable!(),
            })
        }
        _ => bail!("notification has an unknown or contradictory event sequence"),
    }
}

fn scan_maintenance(
    store: &Store,
    inspected: DateTime<Utc>,
) -> Result<(Vec<MaintenanceIdentity>, Vec<MaintenanceTransfer>)> {
    let mut history = Vec::new();
    let mut current = Vec::new();
    let mut after: Option<(String, String)> = None;
    loop {
        let page = store.maintenance_declarations_bounded(
            PAGE,
            after.as_ref().map(|(time, _)| time.as_str()),
            after.as_ref().map(|(_, id)| id.as_str()),
        )?;
        if page.is_empty() {
            break;
        }
        let page_len = page.len();
        for record in page {
            let document = canonical(&record.declaration_json, "maintenance declaration")?;
            require_digest(
                &record.declaration_digest,
                &document,
                "maintenance declaration",
            )?;
            let declaration: MaintenanceDeclaration =
                serde_json::from_slice(document.as_bytes())
                    .context("maintenance declaration is not typed material")?;
            declaration.validate()?;
            if declaration.maintenance_id != record.maintenance_id {
                bail!("maintenance ID differs from typed declaration");
            }
            let declared_at = parse_time(&record.declared_at, "maintenance declared_at")?;
            let start = parse_time(&declaration.start_at, "maintenance start_at")?;
            let end = parse_time(&declaration.end_at, "maintenance end_at")?;
            history.push(MaintenanceIdentity {
                maintenance_id: record.maintenance_id.clone(),
                declaration_digest: record.declaration_digest.clone(),
                declared_at: record.declared_at.clone(),
                start_at: declaration.start_at.clone(),
                end_at: declaration.end_at.clone(),
            });
            if declared_at <= inspected && start <= inspected && inspected < end {
                current.push(MaintenanceTransfer {
                    prior_maintenance_id: record.maintenance_id.clone(),
                    prior_declaration_digest: record.declaration_digest.clone(),
                    prior_declared_at: record.declared_at.clone(),
                    declaration: serde_json::from_slice(document.as_bytes())?,
                });
            }
            after = Some((record.declared_at, record.maintenance_id));
        }
        if page_len < PAGE as usize {
            break;
        }
    }
    Ok((history, current))
}

fn scan_local_successor_acquisitions(
    store: &Store,
) -> Result<(Vec<LocalSuccessorAcquisitionIdentity>, Vec<RolloverRefusal>)> {
    let mut identities = Vec::new();
    let mut refusals = Vec::new();
    let mut after = None;
    loop {
        let page = store.local_successor_acquisitions_bounded(PAGE, after.as_deref())?;
        if page.is_empty() {
            break;
        }
        let page_len = page.len();
        for row in page {
            after = Some(row.acquisition_id.clone());
            validate_local_successor_intent(&row)?;
            let phases = store.local_successor_acquisition_phases(&row.acquisition_id)?;
            let state = match classify_local_successor_terminal_state(store, &row.acquisition_id)
                .with_context(|| {
                    format!(
                        "classify local successor acquisition {}",
                        row.acquisition_id
                    )
                })? {
                LocalSuccessorTerminalState::Completed => "completed",
                LocalSuccessorTerminalState::CompletedUnrecorded(_) => "completed_unrecorded",
                LocalSuccessorTerminalState::AbandonedBeforeIntake => "abandoned_before_intake",
                LocalSuccessorTerminalState::FailedRecorded(_) => "failed_recorded",
                LocalSuccessorTerminalState::Unknown => {
                    refusals.push(RolloverRefusal {
                        kind: "local_successor_acquisition",
                        identity: row.acquisition_id.clone(),
                        state: "pending_or_unknown".into(),
                    });
                    "pending_or_unknown"
                }
            };
            identities.push(LocalSuccessorAcquisitionIdentity {
                acquisition_id: row.acquisition_id,
                watcher_instance_id: row.watcher_instance_id,
                watcher_semantic_digest: row.watcher_semantic_digest,
                selection_digest: row.selection_digest,
                run_id: row.run_id,
                intake_id: row.intake_id,
                phases,
                state,
            });
        }
        if page_len < PAGE as usize {
            break;
        }
    }
    Ok((identities, refusals))
}

fn validate_local_successor_intent(
    row: &nq_store::LocalSuccessorAcquisitionIntentRow,
) -> Result<()> {
    Sha256Digest::parse(row.watcher_semantic_digest.clone())
        .context("local-successor watcher semantic digest is invalid")?;
    Sha256Digest::parse(row.selection_digest.clone())
        .context("local-successor selection digest is invalid")?;
    let expected = serde_json::json!({
        "schema":"nq.local_successor_acquisition_intent.v1",
        "acquisition_id":row.acquisition_id,
        "watcher_instance_id":row.watcher_instance_id,
        "watcher_semantic_digest":row.watcher_semantic_digest,
        "selection_digest":row.selection_digest,
        "run_id":row.run_id,
        "intake_id":row.intake_id,
    });
    let actual: Value = serde_json::from_slice(row.intent.as_bytes())
        .context("local-successor intent is not JSON")?;
    if actual != expected {
        bail!("local-successor columns differ from canonical intent");
    }
    Ok(())
}

fn canonical(bytes: &[u8], label: &str) -> Result<CanonicalDocument> {
    CanonicalDocument::from_canonical_bytes(bytes.to_vec())
        .with_context(|| format!("{label} is not exact canonical JSON"))
}

fn require_digest(expected: &str, document: &CanonicalDocument, label: &str) -> Result<()> {
    let expected = Sha256Digest::parse(expected.to_owned())
        .with_context(|| format!("{label} digest is invalid"))?;
    if expected.as_str() != document.digest() {
        bail!("{label} digest differs from canonical bytes");
    }
    Ok(())
}

fn parse_time(value: &str, label: &str) -> Result<DateTime<Utc>> {
    Ok(DateTime::parse_from_rfc3339(value)
        .with_context(|| format!("{label} is not RFC3339"))?
        .with_timezone(&Utc))
}

#[cfg(test)]
mod tests {
    use super::*;
    use nq_store::{
        MaintenanceDeclarationInput, NotificationDeliveryEventInput,
        NotificationDeliveryIntentInput, NotificationInput, SavedCheckDefinitionInput,
        SavedCheckEventInput,
    };
    use serde_json::json;
    use tempfile::TempDir;

    const AT: &str = "2026-09-14T12:00:00Z";

    fn document(value: Value) -> CanonicalDocument {
        CanonicalDocument::from_serializable(&value).expect("canonical fixture")
    }

    fn store() -> (TempDir, Store) {
        let root = TempDir::new().expect("tempdir");
        let store = Store::initialize(root.path().join("nq.db")).expect("initialize store");
        (root, store)
    }

    fn install_definition(store: &mut Store) {
        let definition = document(json!({
            "schema":"nq.saved-check-definition/v1",
            "reference":"fixture.saved-check",
            "source_identity":"fixture-source",
            "currentness_seconds":120,
            "name":"fixture",
            "sql_text":"SELECT value FROM fixture",
            "mode":"non_empty",
            "threshold":null,
            "column":null,
            "description":null
        }));
        store
            .install_saved_check(&SavedCheckDefinitionInput {
                definition_id: "definition-fixture".into(),
                stable_reference: "fixture.saved-check".into(),
                definition_digest: definition.digest().into(),
                definition,
                installed_at: "2026-09-14T11:00:00Z".into(),
            })
            .expect("install definition");
    }

    fn claim(store: &mut Store, evaluation_id: &str) {
        store
            .claim_saved_check_evaluation(
                "definition-fixture",
                evaluation_id,
                "2026-09-14T11:30:00Z",
                &document(json!({"binding":{"fixture":true}})),
            )
            .expect("claim evaluation");
    }

    #[test]
    fn unfinished_saved_check_claim_refuses_rollover() {
        let (_root, mut store) = store();
        install_definition(&mut store);
        claim(&mut store, "evaluation-pending");
        let report = inspect_store(&store, parse_time(AT, "at").unwrap(), AT.into()).unwrap();
        assert!(!report.eligible);
        assert_eq!(report.refusals.len(), 1);
        assert_eq!(report.refusals[0].kind, "saved_check");
        assert_eq!(report.refusals[0].state, "claimed");
    }

    #[test]
    fn terminal_saved_check_is_transferable_history_not_pending_work() {
        let (_root, mut store) = store();
        install_definition(&mut store);
        claim(&mut store, "evaluation-terminal");
        store
            .append_saved_check_event(&SavedCheckEventInput {
                definition_id: "definition-fixture".into(),
                event_number: 0,
                occurred_at: "2026-09-14T11:30:01Z".into(),
                outcome: "failed".into(),
                detail: document(json!({"binding":{"fixture":true},"read_attempted_at":"2026-09-14T11:30:01Z","refusal_reason":null})),
                evaluation_id: Some("evaluation-terminal".into()),
            })
            .expect("terminal event");
        let report = inspect_store(&store, parse_time(AT, "at").unwrap(), AT.into()).unwrap();
        assert!(report.eligible);
        assert_eq!(report.evaluations[0].outcome, "failed");
        assert!(report.evaluations[0].terminal_event_number.is_some());
    }

    fn notification(store: &mut Store, id: &str) {
        let policy_digest = document(json!({"policy":true})).digest().to_owned();
        let intent = document(json!({
            "schema":"nq.notification_delivery_intent.v1",
            "attention_kind":"operator_assertion",
            "stable_event_id":format!("event-{id}"),
            "attention_receipt_digest":null,
            "attention_policy_id":"policy-fixture",
            "attention_policy_digest":policy_digest,
            "transition_id":"transition-fixture",
            "route_reference":"route-fixture",
            "destination_identity":format!("destination-{id}"),
            "summary":"fixture notification",
            "inspection_reference":"fixture://notification",
            "owner_receipt":null
        }));
        let payload = document(json!({"fixture":"payload"}));
        store
            .retain_notification_delivery(
                &NotificationInput {
                    notification_id: id.into(),
                    idempotency_key: format!("key-{id}"),
                    finding_event_id: None,
                    destination_kind: "local".into(),
                    payload: payload.clone(),
                    available_at: "2026-09-14T11:00:00Z".into(),
                    max_attempts: 1,
                    created_at: "2026-09-14T11:00:00Z".into(),
                },
                &NotificationDeliveryIntentInput {
                    notification_id: id.into(),
                    stable_event_id: format!("event-{id}"),
                    attention_kind: "operator_assertion".into(),
                    attention_receipt_digest: None,
                    attention_policy_id: "policy-fixture".into(),
                    attention_policy_digest: policy_digest,
                    transition_id: "transition-fixture".into(),
                    route_reference: "route-fixture".into(),
                    destination_identity: format!("destination-{id}"),
                    content_digest: payload.digest().into(),
                    intent,
                    created_at: "2026-09-14T11:00:00Z".into(),
                },
            )
            .expect("retain notification");
    }

    #[test]
    fn terminal_pagerduty_record_outside_the_current_registry_is_transferable() {
        let (_root, mut store) = store();
        let intent = document(crate::notification::historical_pagerduty_intent(
            "pd.ops", "event-1",
        ));
        let payload = document(json!({"dedup_key":"fixture","event_action":"trigger"}));
        store
            .retain_notification_delivery(
                &NotificationInput {
                    notification_id: "pagerduty-failed".into(),
                    idempotency_key: "event-1:pagerduty:pd.ops".into(),
                    finding_event_id: None,
                    destination_kind: "pagerduty".into(),
                    payload: payload.clone(),
                    available_at: "2026-09-14T11:00:00Z".into(),
                    max_attempts: 1,
                    created_at: "2026-09-14T11:00:00Z".into(),
                },
                &NotificationDeliveryIntentInput {
                    notification_id: "pagerduty-failed".into(),
                    stable_event_id: "event-1".into(),
                    attention_kind: "operator_assertion".into(),
                    attention_receipt_digest: None,
                    attention_policy_id: "policy-1".into(),
                    attention_policy_digest: format!("sha256:{}", "b".repeat(64)),
                    transition_id: "transition-1".into(),
                    route_reference: "pd.ops".into(),
                    destination_identity: "pagerduty:pd.ops".into(),
                    content_digest: payload.digest().into(),
                    intent,
                    created_at: "2026-09-14T11:00:00Z".into(),
                },
            )
            .expect("retain historical pagerduty record");
        for (number, outcome) in [(1, "claimed"), (2, "failed")] {
            store
                .append_notification_delivery_event(&NotificationDeliveryEventInput {
                    notification_id: "pagerduty-failed".into(),
                    event_number: number,
                    occurred_at: format!("2026-09-14T11:01:0{number}Z"),
                    outcome: outcome.into(),
                    detail: document(json!({"reason":"server_error"})),
                })
                .expect("append event");
        }
        let report = inspect_store(&store, parse_time(AT, "at").unwrap(), AT.into()).unwrap();
        assert!(report.eligible);
        assert_eq!(report.notifications.len(), 1);
        assert_eq!(report.notifications[0].delivery_state, "failed");
    }

    #[test]
    fn pending_and_claimed_notification_states_refuse() {
        let (_root, mut store) = store();
        notification(&mut store, "notification-pending");
        notification(&mut store, "notification-claimed");
        store
            .append_notification_delivery_event(&NotificationDeliveryEventInput {
                notification_id: "notification-claimed".into(),
                event_number: 1,
                occurred_at: "2026-09-14T11:01:00Z".into(),
                outcome: "claimed".into(),
                detail: document(json!({"fixture":"claim"})),
            })
            .expect("append claim");
        let report = inspect_store(&store, parse_time(AT, "at").unwrap(), AT.into()).unwrap();
        assert!(!report.eligible);
        assert!(report.refusals.iter().any(|r| r.state == "pending"));
        assert!(report.refusals.iter().any(|r| r.state == "unknown"));
    }

    async fn settle_fixture(
        root: &Path,
        command: &[&str],
        receipt: &str,
        reason: &str,
        dry_run: bool,
    ) -> Result<Value> {
        use clap::Parser;

        let config = root.join("settlement.toml");
        fs::write(
            &config,
            format!(
                "schema = \"nq.config.v1\"\ndatabase_path = \"{}\"\nsocket_path = \"{}\"\n\
                 admissions_dir = \"{}\"\nhelper_runtime_dir = \"{}\"\n",
                root.join("nq.db").display(),
                root.join("nqd.sock").display(),
                root.join("admissions").display(),
                root.join("helpers").display(),
            ),
        )?;
        let receipt = root.join(receipt);
        let mut args = vec!["nq", "--config", config.to_str().unwrap(), "admin"];
        args.extend_from_slice(command);
        args.extend([
            "--receipt",
            receipt.to_str().unwrap(),
            "--reason",
            reason,
            "--actor",
            "test-operator",
            "--occurred-at",
            AT,
            "--evidence-reference",
            "fixture://reconciliation",
        ]);
        if dry_run {
            args.push("--dry-run");
        }
        crate::cli::run(crate::cli::Nq::try_parse_from(args)?).await?;
        Ok(serde_json::from_slice(&fs::read(receipt)?)?)
    }

    #[tokio::test]
    async fn settlement_pending_notification_clears_rollover_without_a_failure() {
        let (root, mut store) = store();
        notification(&mut store, "pending");
        assert!(
            !inspect_store(&store, parse_time(AT, "at").unwrap(), AT.into())
                .unwrap()
                .permits_activation()
        );
        drop(store);

        let args = [
            "settle-notification",
            "--notification-id",
            "pending",
            "--disposition",
            "never-dispatched",
        ];
        let preview = settle_fixture(root.path(), &args, "dry.json", "stale", true)
            .await
            .unwrap();
        assert_eq!(preview["would_append"][0]["outcome"], "refused");
        assert!(preview["rows_appended"].as_array().unwrap().is_empty());
        let report = settle_fixture(root.path(), &args, "apply.json", "stale", false)
            .await
            .unwrap();
        assert_eq!(report["rows_appended"], preview["would_append"]);
        assert_eq!(report["before_digest"], preview["before_digest"]);
        assert_eq!(report["after_digest"], preview["after_digest"]);

        let store = Store::open(root.path().join("nq.db")).unwrap();
        store.checkpoint_wal().unwrap();
        assert!(
            inspect_rollover(&root.path().join("nq.db"), AT)
                .unwrap()
                .permits_activation()
        );
        let status =
            serde_json::to_value(nq_core::engine::status_snapshot_v3(&store).unwrap()).unwrap();
        let outbox = status["components"]
            .as_array()
            .unwrap()
            .iter()
            .find(|component| component["id"] == "outbox")
            .unwrap();
        assert_eq!(outbox["code"], "delivery_custody_current");
        let status = store
            .notification_delivery_status(Some("pending"))
            .unwrap()
            .pop()
            .unwrap();
        assert_eq!(status.delivery_state, "refused");
    }

    #[test]
    fn unclaimed_intent_degrades_v3_after_bounded_age() {
        let (_root, mut store) = store();
        notification(&mut store, "pending");
        let status =
            serde_json::to_value(nq_core::engine::status_snapshot_v3(&store).unwrap()).unwrap();
        let outbox = status["components"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["id"] == "outbox")
            .unwrap();
        assert_eq!(outbox["state"], "degraded");
        assert_eq!(outbox["code"], "delivery_failure_unresolved");
        assert_eq!(outbox["detail"]["value"]["unresolved_failure_count"], 1);
        assert_eq!(outbox["detail"]["value"]["claim_timeout_seconds"], 120);
        let created = parse_time("2026-09-14T11:00:00Z", "created").unwrap();
        for (elapsed, expected) in [(119, 0), (120, 0), (121, 1)] {
            let now = created + chrono::Duration::seconds(elapsed);
            let cutoff = now - chrono::Duration::seconds(120);
            let summary = store
                .notification_delivery_summary_at(now, cutoff, cutoff)
                .unwrap();
            let route = &summary.routes["route-fixture"];
            assert_eq!(route.unclaimed_overdue, expected);
            assert_eq!(route.pending, 1);
            assert_eq!(summary.total(), 1);
        }
    }

    #[tokio::test]
    async fn settlement_of_a_definite_failure_requires_consistent_evidence() {
        let (root, mut store) = store();
        notification(&mut store, "failure");
        for (event_number, outcome) in [(1, "claimed"), (2, "failed")] {
            store
                .append_notification_delivery_event(&NotificationDeliveryEventInput {
                    notification_id: "failure".into(),
                    event_number,
                    occurred_at: "2026-09-14T11:01:00Z".into(),
                    outcome: outcome.into(),
                    detail: document(json!({"transport":"fixture"})),
                })
                .unwrap();
        }
        drop(store);
        let mut args = [
            "settle-notification",
            "--notification-id",
            "failure",
            "--disposition",
            "verified-delivered",
        ];
        assert!(
            settle_fixture(root.path(), &args, "invalid.json", "reviewed", false)
                .await
                .is_err()
        );
        args[4] = "verified-failed";
        let applied = settle_fixture(root.path(), &args, "failed.json", "reviewed", false)
            .await
            .unwrap();
        let replay = settle_fixture(root.path(), &args, "replay.json", "reviewed", false)
            .await
            .unwrap();
        assert_eq!(replay["already_settled"], applied["rows_appended"]);
        let store = Store::open(root.path().join("nq.db")).unwrap();
        store.validate().unwrap();
        let report = inspect_store(&store, parse_time(AT, "at").unwrap(), AT.into()).unwrap();
        assert_eq!(report.notifications[0].delivery_state, "failed");
        assert_eq!(
            report.notifications[0].settlement,
            Some(nq_store::NotificationDisposition::VerifiedFailed)
        );
        let summary = store
            .notification_delivery_summary(parse_time(AT, "at").unwrap())
            .unwrap();
        let route = &summary.routes["route-fixture"];
        assert_eq!((route.failed, route.accepted), (1, 0));
        assert!(route.unresolved.is_empty());
    }

    fn activate_and_reopen(root: &Path) -> crate::archive::VerifiedHistory {
        let source = root.join("settlement.toml");
        let archive = root.join("archive");
        let target = root.join("successor.toml");
        let mut successor = nq_core::config::NqConfig::load(&source).unwrap();
        successor.database_path = root.join("successor.db");
        fs::write(&target, toml::to_string(&successor).unwrap()).unwrap();
        let mut staged = Store::initialize_replay_successor(
            &successor.database_path,
            successor.retention.horizon_seconds,
            None,
            None,
            None,
        )
        .unwrap();
        nq_core::engine::append_genesis(&mut staged, None).unwrap();
        drop(staged);
        let handoff = crate::archive::seal_predecessor(&source, &archive, &target).unwrap();
        let seal = handoff["archive_seal"].as_str().unwrap();
        successor.replay_predecessor = Some(seal.to_owned());
        let activation =
            crate::archive::activate_successor(&successor, &archive, None, 67_108_864).unwrap();
        assert_eq!(activation.archive_seals, [seal]);
        crate::archive::open_verified_history(&archive, seal).unwrap()
    }

    #[tokio::test]
    async fn settlement_claimed_notifications_are_distinct_from_observed_outcomes() {
        let (root, mut store) = store();
        nq_core::engine::append_genesis(&mut store, None).unwrap();
        let cases = [
            ("delivered", "verified-delivered", "verified_delivered"),
            ("failed", "verified-failed", "verified_failed"),
            ("ambiguous", "ambiguous-dispatch", "ambiguous_dispatch"),
            (
                "missing",
                "indeterminate-evidence-absent",
                "indeterminate_evidence_absent",
            ),
            ("obsolete", "superseded", "superseded"),
        ];
        for id in cases.iter().map(|case| case.0).chain(["ordinary-unknown"]) {
            notification(&mut store, id);
            store
                .append_notification_delivery_event(&NotificationDeliveryEventInput {
                    notification_id: id.into(),
                    event_number: 1,
                    occurred_at: "2026-09-14T11:01:00Z".into(),
                    outcome: "claimed".into(),
                    detail: document(json!({"transport":"fixture"})),
                })
                .unwrap();
        }
        store
            .append_notification_delivery_event(&NotificationDeliveryEventInput {
                notification_id: "ordinary-unknown".into(),
                event_number: 2,
                occurred_at: "2026-09-14T11:02:00Z".into(),
                outcome: "unknown".into(),
                detail: document(json!({"reason":"timeout"})),
            })
            .unwrap();
        assert_eq!(
            inspect_store(&store, parse_time(AT, "at").unwrap(), AT.into())
                .unwrap()
                .refusals
                .len(),
            6
        );
        drop(store);

        for (id, variant, _) in cases {
            let args = [
                "settle-notification",
                "--notification-id",
                id,
                "--disposition",
                variant,
            ];
            settle_fixture(
                root.path(),
                &args,
                &format!("{id}.json"),
                "reconciled",
                false,
            )
            .await
            .unwrap();
        }
        let args = [
            "settle-notification",
            "--notification-id",
            "ordinary-unknown",
            "--disposition",
            "superseded",
        ];
        let preview = settle_fixture(root.path(), &args, "preview.json", "reconciled", true)
            .await
            .unwrap();
        assert_eq!(preview["would_append"][0]["outcome"], "unknown");
        assert_eq!(preview["would_append"][0]["table"], "status_events");
        let store = Store::open(root.path().join("nq.db")).unwrap();
        let report = inspect_store(&store, parse_time(AT, "at").unwrap(), AT.into()).unwrap();
        assert_eq!(report.refusals.len(), 1);
        assert_eq!(report.refusals[0].identity, "ordinary-unknown");
        let summary = serde_json::to_value(
            store
                .notification_delivery_summary(parse_time(AT, "at").unwrap())
                .unwrap(),
        )
        .unwrap();
        let route = &summary["routes"]["route-fixture"];
        assert_eq!(route["accepted"], 0);
        assert_eq!(route["unresolved"].as_array().unwrap().len(), 1);
        let config =
            nq_core::config::NqConfig::load(root.path().join("settlement.toml").as_path()).unwrap();
        for (id, _, disposition) in cases {
            assert_eq!(
                crate::notification::inspect(&config, Some(id)).unwrap()[0]["settlement"],
                disposition
            );
            assert_eq!(route["settlements"][disposition], 1);
            let status = store
                .notification_delivery_status(Some(id))
                .unwrap()
                .pop()
                .unwrap();
            assert_eq!(status.delivery_state, "unknown");
        }
        let original = store
            .notification_delivery_events_bounded("ordinary-unknown", 3, None)
            .unwrap();
        assert_eq!(original.len(), 2);
        assert_eq!(original[1].outcome, "unknown");
        assert_eq!(original[1].detail_json, br#"{"reason":"timeout"}"#);
        drop(store);

        let applied = settle_fixture(root.path(), &args, "unknown.json", "reconciled", false)
            .await
            .unwrap();
        assert_eq!(applied["rows_appended"], preview["would_append"]);
        let row = &applied["rows_appended"][0];
        assert_eq!(row["occurred_at"], AT);
        assert_eq!(row["detail"]["provenance"]["actor"], "test-operator");
        assert_eq!(row["detail"]["provenance"]["reason"], "reconciled");
        assert_eq!(
            row["detail"]["provenance"]["evidence_reference"],
            "fixture://reconciliation"
        );
        let replay = settle_fixture(root.path(), &args, "replay.json", "reconciled", false)
            .await
            .unwrap();
        assert_eq!(replay["already_settled"], applied["rows_appended"]);
        assert_eq!(replay["before_digest"], applied["after_digest"]);
        assert!(
            settle_fixture(root.path(), &args, "conflict.json", "changed", false)
                .await
                .is_err()
        );
        let store = Store::open(root.path().join("nq.db")).unwrap();
        store.validate().unwrap();
        let status = crate::notification::inspect(&config, Some("ordinary-unknown")).unwrap();
        assert_eq!(status[0]["delivery_state"], "unknown");
        assert_eq!(status[0]["event_count"], 2);
        assert_eq!(status[0]["settlement"], "superseded");
        let assert_original = |store: &Store| {
            let retained = store
                .notification_delivery_events_bounded("ordinary-unknown", 3, None)
                .unwrap();
            assert_eq!(retained.len(), original.len());
            for (before, after) in original.iter().zip(retained) {
                assert_eq!(before.event_number, after.event_number);
                assert_eq!(before.occurred_at, after.occurred_at);
                assert_eq!(before.outcome, after.outcome);
                assert_eq!(before.detail_json, after.detail_json);
            }
        };
        assert_original(&store);
        let status =
            serde_json::to_value(nq_core::engine::status_snapshot_v3(&store).unwrap()).unwrap();
        assert!(!status.to_string().contains("fixture://reconciliation"));
        let outbox = status["components"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["id"] == "outbox")
            .unwrap();
        assert_eq!(outbox["code"], "delivery_custody_current");
        let route = &outbox["detail"]["value"]["routes"]["route-fixture"];
        assert_eq!(route["counts"]["accepted"], 0);
        assert_eq!(route["counts"]["unknown"], 6);
        assert_eq!(route["settlements"]["superseded"], 2);
        store.checkpoint_wal().unwrap();
        drop(store);
        let report = inspect_rollover(&root.path().join("nq.db"), AT).unwrap();
        assert!(report.permits_activation());
        let disposed = report
            .notifications
            .iter()
            .find(|n| n.notification_id == "ordinary-unknown")
            .unwrap();
        assert_eq!(disposed.delivery_state, "unknown");
        assert_eq!(
            disposed.settlement,
            Some(nq_store::NotificationDisposition::Superseded)
        );

        // Activate the successor, then read the exact sealed predecessor.
        activate_and_reopen(root.path())
            .query(|history| {
                assert_original(history);
                assert_eq!(
                    history.notification_settlement("ordinary-unknown")?,
                    disposed.settlement
                );
                let marker = history
                    .status_history_bounded(PAGE, None)?
                    .into_iter()
                    .find(|event| event.status_event_id == row["status_event_id"])
                    .unwrap();
                assert_eq!(marker.observed_at, AT);
                assert_eq!(marker.state, "unknown");
                assert_eq!(
                    serde_json::from_str::<Value>(&marker.detail_json)?,
                    row["detail"]
                );
                Ok(())
            })
            .unwrap();

        // The marker cannot release custody for a substituted outcome.
        let conn = rusqlite::Connection::open(root.path().join("nq.db")).unwrap();
        let trigger: String = conn.query_row(
            "SELECT sql FROM sqlite_schema WHERE name='immutable_notification_delivery_events_update'",
            [], |row| row.get(0)
        ).unwrap();
        conn.execute_batch("DROP TRIGGER immutable_notification_delivery_events_update")
            .unwrap();
        assert_eq!(conn.execute(
            "UPDATE notification_delivery_events SET detail_json=?1 WHERE notification_id='ordinary-unknown' AND event_number=2",
            [document(json!({"reason":"different"})).as_bytes()],
        ).unwrap(), 1);
        conn.execute_batch(&trigger).unwrap();
        drop(conn);
        let error = inspect_rollover(&root.path().join("nq.db"), AT).unwrap_err();
        assert!(
            format!("{error:#}").contains("disposition differs"),
            "{error:#}"
        );
    }

    #[tokio::test]
    async fn settlement_saved_check_is_exact_idempotent_and_atomic() {
        let (root, mut store) = store();
        install_definition(&mut store);
        claim(&mut store, "check-a");
        claim(&mut store, "check-b");
        assert!(
            !inspect_store(&store, parse_time(AT, "at").unwrap(), AT.into())
                .unwrap()
                .permits_activation()
        );
        drop(store);
        let args = [
            "settle-saved-check-claim",
            "--evaluation-id",
            "check-a",
            "--evaluation-id",
            "missing",
        ];
        assert!(
            settle_fixture(root.path(), &args, "missing.json", "retired", false)
                .await
                .is_err()
        );
        let store = Store::open_read_only(root.path().join("nq.db")).unwrap();
        assert_eq!(
            store
                .saved_check_evaluation_by_id("check-a")
                .unwrap()
                .unwrap()
                .outcome,
            "claimed"
        );
        drop(store);

        let args = [
            "settle-saved-check-claim",
            "--evaluation-id",
            "check-a",
            "--evaluation-id",
            "check-b",
        ];
        let report = settle_fixture(root.path(), &args, "apply.json", "retired", false)
            .await
            .unwrap();
        assert_eq!(report["rows_appended"].as_array().unwrap().len(), 2);
        assert_eq!(
            report["rows_appended"][0]["detail"]["binding"],
            json!({"fixture":true})
        );
        let replay = settle_fixture(root.path(), &args, "replay.json", "retired", false)
            .await
            .unwrap();
        assert_eq!(replay["rows_appended"], json!([]));
        assert_eq!(replay["already_settled"], report["rows_appended"]);
        assert_eq!(replay["before_digest"], report["after_digest"]);
        assert_eq!(replay["after_digest"], report["after_digest"]);
        assert!(
            settle_fixture(root.path(), &args, "conflict.json", "changed", false)
                .await
                .is_err()
        );
        let store = Store::open(root.path().join("nq.db")).unwrap();
        store.checkpoint_wal().unwrap();
        let inspection = inspect_rollover(&root.path().join("nq.db"), AT).unwrap();
        assert!(inspection.permits_activation());
        assert!(
            inspection
                .evaluations
                .iter()
                .all(|row| row.outcome == "refused")
        );
        drop(store);
        let mut store = Store::open(root.path().join("nq.db")).unwrap();
        store
            .fence_rollover(
                "fixture-successor",
                nq_protocol::sha256_bytes(b"fixture").as_str(),
            )
            .unwrap();
        drop(store);
        let refusal = settle_fixture(root.path(), &args, "after-fence.json", "retired", false)
            .await
            .unwrap_err();
        assert!(
            refusal.to_string().contains("fenced for rollover"),
            "{refusal:#}"
        );
    }

    #[tokio::test]
    async fn saved_check_settlement_refuses_a_different_claim_digest() {
        let (root, mut store) = store();
        install_definition(&mut store);
        claim(&mut store, "check-a");
        drop(store);
        settle_fixture(
            root.path(),
            &["settle-saved-check-claim", "--evaluation-id", "check-a"],
            "settlement.json",
            "retired",
            false,
        )
        .await
        .unwrap();

        let database = root.path().join("nq.db");
        let store = Store::open(&database).unwrap();
        let inspected = parse_time(AT, "at").unwrap();
        assert!(
            inspect_store(&store, inspected, AT.into())
                .unwrap()
                .permits_activation()
        );

        let mut connection = rusqlite::Connection::open(&database).unwrap();
        let transaction = connection.transaction().unwrap();
        let trigger: String = transaction
            .query_row(
                "SELECT sql FROM sqlite_schema WHERE name='immutable_saved_check_events_update'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        let retained = store
            .saved_check_evaluation_by_id("check-a")
            .unwrap()
            .unwrap();
        let mut detail: Value = serde_json::from_slice(&retained.detail_json).unwrap();
        detail["claim_digest"] = json!(nq_protocol::sha256_bytes(b"different claim").as_str());
        transaction
            .execute_batch("DROP TRIGGER immutable_saved_check_events_update")
            .unwrap();
        let changed = transaction
            .execute(
                "UPDATE saved_check_events SET detail_json=?1 WHERE evaluation_id='check-a' AND outcome='refused'",
                [document(detail).as_bytes()],
            )
            .unwrap();
        assert_eq!(changed, 1);
        transaction.execute_batch(&trigger).unwrap();
        transaction.commit().unwrap();

        let validated = store.validate();
        let rollover = inspect_store(&store, inspected, AT.into());
        assert!(
            validated
                .as_ref()
                .is_err_and(|error| error.to_string().contains("claim digest"))
                && rollover
                    .as_ref()
                    .is_err_and(|error| format!("{error:#}").contains("claim digest")),
            "wrong claim digest was not refused by both readers: validation={validated:?}, rollover={rollover:?}"
        );
    }

    #[tokio::test]
    async fn settlement_refuses_while_database_owner_is_live() {
        let (root, mut store) = store();
        notification(&mut store, "pending");
        drop(store);
        let owner = crate::ownership::acquire(&root.path().join("nq.db"), "fixture").unwrap();
        let args = [
            "settle-notification",
            "--notification-id",
            "pending",
            "--disposition",
            "never-dispatched",
        ];
        let error = settle_fixture(root.path(), &args, "busy.json", "retired", false)
            .await
            .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("cannot acquire exclusive database ownership"),
            "{error:#}"
        );
        let receipt: Value =
            serde_json::from_slice(&fs::read(root.path().join("busy.json")).unwrap()).unwrap();
        assert_eq!(receipt["result"], "refused");
        assert_eq!(receipt["rows_appended"], json!([]));
        assert!(receipt["before_digest"].is_null() && receipt["after_digest"].is_null());
        drop(owner);
        let writer = crate::ownership::custody_writer(&root.path().join("nq.db")).unwrap();
        let error = settle_fixture(root.path(), &args, "dispatch.json", "retired", false)
            .await
            .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("cannot acquire exclusive custody lock"),
            "{error:#}"
        );
        drop(writer);
        let store = Store::open_read_only(root.path().join("nq.db")).unwrap();
        assert!(
            store
                .notification_delivery_events_bounded("pending", 2, None)
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn unknown_notification_sequence_is_not_treated_as_settled() {
        let events = vec![nq_store::NotificationDeliveryHistoryEventRecord {
            event_number: 1,
            occurred_at: "2026-09-14T11:01:00Z".into(),
            outcome: "accepted".into(),
            detail_json: document(json!({"fixture":"invalid-first-event"}))
                .as_bytes()
                .to_vec(),
        }];
        assert!(notification_state(&events).is_err());
    }

    fn fence(store: &mut Store, acquisition_id: &str, run_id: &str, intake_id: &str) {
        let digest = |label: &str| nq_protocol::sha256_bytes(label.as_bytes()).into_string();
        store
            .commit_local_successor_dispatch(&nq_store::LocalSuccessorAcquisitionIntentInput {
                acquisition_id: acquisition_id.into(),
                watcher_instance_id: "host-local".into(),
                watcher_semantic_digest: digest("watcher"),
                selection_digest: digest("selection"),
                run_id: run_id.into(),
                intake_id: intake_id.into(),
                intent: document(json!({
                    "schema":"nq.local_successor_acquisition_intent.v1",
                    "acquisition_id":acquisition_id,
                    "watcher_instance_id":"host-local",
                    "watcher_semantic_digest":digest("watcher"),
                    "selection_digest":digest("selection"),
                    "run_id":run_id,
                    "intake_id":intake_id,
                })),
            })
            .expect("fence");
    }

    #[test]
    fn fence_abandoned_before_any_intake_is_settled_history_not_pending_work() {
        let (_root, mut store) = store();
        // The runner's acquisition committed its fence, then the intake write
        // was refused (or the process died): no run, intake, refusal, status
        // or artifact row names the dispatched identifiers.
        fence(
            &mut store,
            "abandoned-a",
            "run-abandoned-a",
            "intake-abandoned-a",
        );
        let report = inspect_store(&store, parse_time(AT, "at").unwrap(), AT.into()).unwrap();
        assert!(report.eligible, "{:?}", report.refusals);
        assert!(report.refusals.is_empty());
        assert_eq!(report.local_successor_acquisitions.len(), 1);
        let identity = &report.local_successor_acquisitions[0];
        assert_eq!(identity.state, "abandoned_before_intake");
        assert_eq!(identity.phases, ["provider_invocation_started"]);
    }

    #[test]
    fn fence_whose_run_left_residue_still_refuses_rollover() {
        let (root, mut store) = store();
        fence(&mut store, "residue-a", "run-residue-a", "intake-residue-a");
        // A row naming the dispatched run proves the collection got past the
        // fence; its outcome is unknown to this snapshot, not absent. (The
        // engine tests cover the same boundary with a real collection run.)
        let raw = rusqlite::Connection::open(root.path().join("nq.db")).expect("raw writer");
        raw.execute_batch("PRAGMA foreign_keys = OFF")
            .expect("fixture pragma");
        raw.execute(
            "INSERT INTO status_events (status_event_id, component_kind, component_id, run_id, \
             state, code, detail_json, observed_at) \
             VALUES ('fixture-status', 'instance', 'host-local', ?1, 'unknown', 'fixture', ?2, ?3)",
            rusqlite::params!["run-residue-a", br#"{"fixture":true}"#.as_slice(), AT],
        )
        .expect("residue row");
        let report = inspect_store(&store, parse_time(AT, "at").unwrap(), AT.into()).unwrap();
        assert!(!report.eligible);
        assert_eq!(report.refusals.len(), 1);
        assert_eq!(report.refusals[0].kind, "local_successor_acquisition");
        assert_eq!(report.refusals[0].state, "pending_or_unknown");
        assert_eq!(
            report.local_successor_acquisitions[0].state,
            "pending_or_unknown"
        );
    }

    #[test]
    fn fence_whose_intake_left_residue_still_refuses_rollover() {
        let (root, mut store) = store();
        fence(&mut store, "residue-b", "run-residue-b", "intake-residue-b");
        // The intake side alone (a provider intake linked to some run) is
        // residue too: the dispatched intake identifier was retained.
        let raw = rusqlite::Connection::open(root.path().join("nq.db")).expect("raw writer");
        raw.execute_batch("PRAGMA foreign_keys = OFF")
            .expect("fixture pragma");
        raw.execute(
            "INSERT INTO local_watcher_provider_intakes (intake_id, run_id) VALUES (?1, ?2)",
            rusqlite::params!["intake-residue-b", "some-other-run"],
        )
        .expect("residue row");
        let report = inspect_store(&store, parse_time(AT, "at").unwrap(), AT.into()).unwrap();
        assert!(!report.eligible);
        assert_eq!(report.refusals.len(), 1);
        assert_eq!(report.refusals[0].state, "pending_or_unknown");
    }

    #[test]
    fn snapshot_with_an_unapplied_wal_is_refused_before_classification() {
        let (root, mut store) = store();
        fence(
            &mut store,
            "abandoned-b",
            "run-abandoned-b",
            "intake-abandoned-b",
        );
        // The store is still open: its last writes sit in the -wal file. An
        // immutable read would not see them and could settle a live fence.
        let path = root.path().join("nq.db");
        let wal = fs::metadata(root.path().join("nq.db-wal")).expect("wal present");
        assert!(
            wal.len() > 0,
            "fixture must leave frames in the write-ahead log"
        );
        let error = inspect_rollover(&path, AT).expect_err("unapplied WAL refuses");
        assert!(
            error.to_string().contains("unapplied write-ahead log"),
            "{error:#}"
        );
        drop(store);
    }

    /// The rows a collection commits in its one transaction when the
    /// provider fails: the run, its intake link and its terminal instance
    /// status (`status_events.run_id` is unique, so there is exactly one).
    /// No artifact: this is the ordinary (non-diagnostic) path.
    /// `status_component` is the instance the status is filed under; a real
    /// commit files it under the run's own instance.
    fn failed_run(
        root: &Path,
        run_id: &str,
        intake_id: &str,
        acquisition_outcome: &str,
        state: &str,
        code: &str,
        status_component: &str,
    ) {
        let digest = |label: &str| nq_protocol::sha256_bytes(label.as_bytes()).into_string();
        let raw = rusqlite::Connection::open(root.join("nq.db")).expect("raw writer");
        raw.execute_batch("PRAGMA foreign_keys = OFF")
            .expect("fixture pragma");
        raw.execute(
            "INSERT INTO watcher_runs (run_id, request_id, instance_id, admission_id, \
             binding_digest, checkpoint_contract_digest, profile_id, profile_version, \
             profile_digest, carrier, started_at, deadline_at, finished_at, \
             acquisition_outcome, execution_identity_json, resource_outcome_json) \
             VALUES (?1, ?2, 'host-local', NULL, ?3, ?4, 'nq.host', '1', ?5, 'stdio', ?6, ?6, \
             ?6, ?7, ?8, ?8)",
            rusqlite::params![
                run_id,
                format!("request-{run_id}"),
                digest("binding"),
                digest("checkpoint"),
                digest("profile"),
                AT,
                acquisition_outcome,
                br#"{}"#.as_slice()
            ],
        )
        .expect("run row");
        raw.execute(
            "INSERT INTO local_watcher_provider_intakes (intake_id, run_id) VALUES (?1, ?2)",
            rusqlite::params![intake_id, run_id],
        )
        .expect("intake link");
        raw.execute(
            "INSERT INTO status_events (status_event_id, component_kind, component_id, run_id, \
             state, code, detail_json, observed_at) \
             VALUES (?1, 'instance', ?7, ?2, ?3, ?4, ?5, ?6)",
            rusqlite::params![
                format!("status-{run_id}"),
                run_id,
                state,
                code,
                br#"{"fixture":true}"#.as_slice(),
                AT,
                status_component
            ],
        )
        .expect("status row");
    }

    #[test]
    fn fence_whose_run_recorded_a_failure_is_finished_history() {
        let (root, mut store) = store();
        fence(&mut store, "failed-a", "run-failed-a", "intake-failed-a");
        // The provider timed out; the run committed with its one terminal
        // status and no diagnostic artifact (NQ #29). The failure stays as
        // retained, and nothing can complete the fence.
        failed_run(
            root.path(),
            "run-failed-a",
            "intake-failed-a",
            "timeout",
            "failed",
            "collection_failed",
            "host-local",
        );
        let report = inspect_store(&store, parse_time(AT, "at").unwrap(), AT.into()).unwrap();
        assert!(report.eligible, "{:?}", report.refusals);
        assert!(report.refusals.is_empty());
        assert_eq!(report.local_successor_acquisitions.len(), 1);
        assert_eq!(
            report.local_successor_acquisitions[0].state,
            "failed_recorded"
        );
    }

    /// A rejected response is the other recorded-failure shape: the run
    /// says `response`, the status says the helper refused (or the report
    /// was rejected), and a refusal row is retained.
    #[test]
    fn fence_whose_response_was_refused_is_finished_history() {
        for (index, (state, code)) in [
            ("degraded", "helper_refused"),
            ("failed", "report_rejected"),
        ]
        .into_iter()
        .enumerate()
        {
            let (root, mut store) = store();
            let run_id = format!("run-refused-{index}");
            let intake_id = format!("intake-refused-{index}");
            fence(&mut store, "refused", &run_id, &intake_id);
            failed_run(
                root.path(),
                &run_id,
                &intake_id,
                "response",
                state,
                code,
                "host-local",
            );
            let raw = rusqlite::Connection::open(root.path().join("nq.db")).expect("raw writer");
            raw.execute_batch("PRAGMA foreign_keys = OFF")
                .expect("fixture pragma");
            raw.execute(
                "INSERT INTO refusals (refusal_id, source_kind, responsible_instance_id, boundary, \
                 code, run_id, submission_id, detail_json, created_at) \
                 VALUES (?1, 'protocol', 'host-local', 'response', 'invalid_response', ?2, ?3, ?4, ?5)",
                rusqlite::params![
                    format!("refusal-{run_id}"),
                    run_id,
                    format!("submission-{run_id}"),
                    br#"{"fixture":true}"#.as_slice(),
                    AT
                ],
            )
            .expect("refusal row");
            let report = inspect_store(&store, parse_time(AT, "at").unwrap(), AT.into()).unwrap();
            assert!(report.eligible, "{state}/{code}: {:?}", report.refusals);
            assert_eq!(
                report.local_successor_acquisitions[0].state,
                "failed_recorded"
            );
        }
    }

    /// The one status for the run must be the fence's watcher's own
    /// instance status; a status filed under another instance is
    /// contradictory evidence.
    #[test]
    fn fence_whose_run_status_names_another_instance_still_refuses_rollover() {
        let (root, mut store) = store();
        fence(&mut store, "other-instance", "run-other", "intake-other");
        failed_run(
            root.path(),
            "run-other",
            "intake-other",
            "timeout",
            "failed",
            "collection_failed",
            "another-watcher",
        );
        let report = inspect_store(&store, parse_time(AT, "at").unwrap(), AT.into()).unwrap();
        assert!(!report.eligible);
        assert_eq!(report.refusals[0].state, "pending_or_unknown");
    }

    #[test]
    fn fence_whose_run_evidence_contradicts_itself_still_refuses_rollover() {
        // A timeout whose status claims a complete report, and a response
        // whose rejection left no refusal: contradictory evidence is not a
        // settled failure.
        for (index, (outcome, state, code)) in [
            ("timeout", "healthy", "report_complete"),
            ("response", "failed", "report_rejected"),
            ("timeout", "failed", "report_failed"),
        ]
        .into_iter()
        .enumerate()
        {
            let (root, mut store) = store();
            let run_id = format!("run-contradiction-{index}");
            let intake_id = format!("intake-contradiction-{index}");
            fence(&mut store, "contradiction", &run_id, &intake_id);
            failed_run(
                root.path(),
                &run_id,
                &intake_id,
                outcome,
                state,
                code,
                "host-local",
            );
            let report = inspect_store(&store, parse_time(AT, "at").unwrap(), AT.into()).unwrap();
            assert!(!report.eligible, "{outcome}/{state}/{code}");
            assert_eq!(report.refusals.len(), 1);
            assert_eq!(report.refusals[0].state, "pending_or_unknown");
            assert_eq!(
                report.local_successor_acquisitions[0].state,
                "pending_or_unknown"
            );
        }
    }

    #[test]
    fn legacy_notification_terminal_and_pending_states_are_closed() {
        assert_eq!(
            legacy_notification_state(3, 1, Some("delivered")).unwrap(),
            "delivered"
        );
        assert_eq!(
            legacy_notification_state(3, 3, Some("failed")).unwrap(),
            "failed"
        );
        for (attempts, outcome) in [(0, None), (1, Some("failed")), (2, Some("retryable"))] {
            assert_eq!(
                legacy_notification_state(3, attempts, outcome).unwrap(),
                "pending"
            );
        }
        assert!(legacy_notification_state(3, 1, Some("future-state")).is_err());
        assert!(legacy_notification_state(3, 4, Some("failed")).is_err());
    }

    #[test]
    fn only_current_maintenance_is_transferable() {
        let (_root, mut store) = store();
        for (id, start, end) in [
            ("expired", "2026-09-14T10:00:00Z", "2026-09-14T11:00:00Z"),
            ("current", "2026-09-14T11:00:00Z", "2026-09-14T13:00:00Z"),
            ("future", "2026-09-14T13:00:00Z", "2026-09-14T14:00:00Z"),
        ] {
            let declaration = document(json!({
                "schema":"nq.maintenance-declaration/v1",
                "maintenance_id":id,
                "declared_by":"fixture",
                "start_at":start,
                "end_at":end,
                "component":"fixture-component",
                "kind":"fixture-kind",
                "subject":"fixture-subject",
                "reason":"fixture"
            }));
            store
                .declare_maintenance(&MaintenanceDeclarationInput {
                    maintenance_id: id.into(),
                    declaration_digest: declaration.digest().into(),
                    declaration,
                    declared_at: "2026-09-14T09:00:00Z".into(),
                })
                .expect("declare maintenance");
        }
        let report = inspect_store(&store, parse_time(AT, "at").unwrap(), AT.into()).unwrap();
        assert_eq!(report.maintenance_history.len(), 3);
        assert_eq!(report.current_maintenance.len(), 1);
        assert_eq!(
            report.current_maintenance[0].prior_maintenance_id,
            "current"
        );
    }

    #[test]
    fn malformed_inspection_time_refuses_before_archive_access() {
        let error = inspect_rollover(Path::new("/does/not/matter"), "not-a-time").unwrap_err();
        assert!(error.to_string().contains("inspected_at"));
    }
}
