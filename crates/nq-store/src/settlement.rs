//! Offline administrative dispositions in append-only delivery, status and saved-check history.

use std::collections::BTreeSet;

use chrono::DateTime;
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::{CanonicalDocument, Scope, Store, StoreError, sha256_digest};

const NOTIFICATION_SCHEMA: &str = "nq.notification_settlement.v1";
const SAVED_CHECK_SCHEMA: &str = "nq.saved_check_claim_settlement.v1";

pub(crate) const NOTIFICATION_MARKER: &str =
    "json_extract(CAST(d.detail_json AS TEXT), '$.schema') = 'nq.notification_settlement.v1'";

/// Operator finding about a retained notification whose delivery was never resolved.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NotificationDisposition {
    /// The intent was never claimed or dispatched.
    NeverDispatched,
    /// The referenced evidence establishes delivery.
    VerifiedDelivered,
    /// The referenced evidence establishes failure.
    VerifiedFailed,
    /// Evidence establishes dispatch with an uncertain result.
    AmbiguousDispatch,
    /// The evidence search did not establish the outcome.
    IndeterminateEvidenceAbsent,
    /// The retained intent is obsolete.
    Superseded,
}

impl std::str::FromStr for NotificationDisposition {
    type Err = serde_json::Error;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        serde_json::from_value(Value::String(value.replace('-', "_")))
    }
}

/// Exact record identities covered by one atomic administrative operation.
#[derive(Clone, Debug, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SettlementTargets {
    /// Settle one or more notification delivery intents.
    Notifications {
        /// Stable notification IDs.
        notification_ids: Vec<String>,
        /// Operator disposition for these IDs.
        disposition: NotificationDisposition,
    },
    /// Close one or more abandoned saved-check claims.
    SavedCheckClaims {
        /// Stable saved-check evaluation IDs.
        evaluation_ids: Vec<String>,
    },
}

/// Accountable operator and the reference to their reconciliation evidence.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SettlementProvenance {
    /// Identity of the operator asserting this disposition.
    pub actor: String,
    /// Operator rationale for closing custody.
    pub reason: String,
    /// Reference to evidence or a record of the exhausted evidence search.
    pub evidence_reference: String,
    /// Optional algorithm-qualified SHA-256 digest of the referenced evidence.
    pub evidence_digest: Option<String>,
}

/// Immutable inputs for planning, applying or replaying a settlement batch.
#[derive(Clone, Debug, Serialize)]
pub struct SettlementRequest {
    /// Exact IDs and disposition.
    pub targets: SettlementTargets,
    /// Explicit RFC3339 time retained byte-for-byte upon replay.
    pub occurred_at: String,
    /// Operator identity and evidence.
    pub provenance: SettlementProvenance,
    /// Preview the exact write, rolling back the transaction.
    pub dry_run: bool,
}

/// Evidence of the exact requested batch and its planned or committed ledger changes.
#[derive(Debug, Serialize)]
pub struct SettlementReceipt<'a> {
    schema: &'static str,
    inputs: &'a SettlementRequest,
    before_digest: String,
    after_digest: String,
    would_append: Vec<EventRow>,
    rows_appended: Vec<EventRow>,
    already_settled: Vec<EventRow>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
struct EventRow {
    #[serde(flatten)]
    key: EventKey,
    #[serde(skip_serializing_if = "is_status_number")]
    event_number: u32,
    occurred_at: String,
    outcome: String,
    detail: Value,
}

// Status events use their own immutable ID rather than a delivery ordinal.
fn is_status_number(number: &u32) -> bool {
    *number == 0
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(tag = "table", rename_all = "snake_case")]
enum EventKey {
    StatusEvents {
        status_event_id: String,
        code: String,
    },
    NotificationDeliveryEvents {
        notification_id: String,
    },
    SavedCheckEvents {
        definition_id: String,
        evaluation_id: String,
    },
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct NotificationDetail {
    schema: String,
    disposition: NotificationDisposition,
    provenance: SettlementProvenance,
    intent_digest: String,
    prior_event_digest: Option<String>,
}

#[derive(Serialize)]
struct TargetState<'a> {
    id: &'a str,
    source_digest: String,
    prior_event_digest: Option<String>,
    terminal: Option<String>,
}

fn require(condition: bool, message: impl Into<String>) -> Result<(), StoreError> {
    if condition {
        Ok(())
    } else {
        Err(StoreError::Invariant(message.into()))
    }
}

impl SettlementProvenance {
    fn validate(&self) -> Result<(), StoreError> {
        for (field, value, max) in [
            ("actor", self.actor.as_str(), 256),
            ("reason", self.reason.as_str(), 1024),
            ("evidence reference", self.evidence_reference.as_str(), 2048),
        ] {
            require(
                !value.trim().is_empty()
                    && value.len() <= max
                    && !value.chars().any(char::is_control),
                format!("settlement {field} must contain 1 to {max} bytes of nonblank text"),
            )?;
        }
        if let Some(digest) = &self.evidence_digest {
            crate::validate_digest("settlement evidence digest", digest)?;
        }
        Ok(())
    }
}

impl EventRow {
    fn digest(&self) -> Result<String, StoreError> {
        Ok(CanonicalDocument::from_serializable(self)?
            .digest()
            .to_owned())
    }

    fn insert(&self, connection: &rusqlite::Transaction<'_>) -> Result<(), StoreError> {
        let detail = CanonicalDocument::from_serializable(&self.detail)?;
        match &self.key {
            EventKey::StatusEvents {
                status_event_id,
                code,
            } => {
                return crate::insert_status_row(
                    connection,
                    &crate::StatusEventInput {
                        status_event_id: status_event_id.clone(),
                        component_kind: "notification".into(),
                        component_id: "outbox".into(),
                        state: self.outcome.clone(),
                        code: code.clone(),
                        detail,
                        observed_at: self.occurred_at.clone(),
                    },
                    None,
                );
            }
            EventKey::NotificationDeliveryEvents { notification_id } => connection.execute(
                "INSERT INTO notification_delivery_events VALUES (?1, ?2, ?3, ?4, ?5)",
                params![
                    notification_id,
                    self.event_number,
                    self.occurred_at,
                    self.outcome,
                    detail.as_bytes()
                ],
            )?,
            EventKey::SavedCheckEvents {
                definition_id,
                evaluation_id,
            } => connection.execute(
                "INSERT INTO saved_check_events VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    definition_id,
                    self.event_number,
                    self.occurred_at,
                    self.outcome,
                    detail.as_bytes(),
                    evaluation_id
                ],
            )?,
        };
        Ok(())
    }
}

fn read_event(row: &rusqlite::Row<'_>, key: EventKey) -> rusqlite::Result<EventRow> {
    let bytes: Vec<u8> = row.get(3)?;
    let detail = serde_json::from_slice(&bytes).map_err(|error| {
        rusqlite::Error::FromSqlConversionFailure(3, rusqlite::types::Type::Blob, Box::new(error))
    })?;
    if !CanonicalDocument::from_serializable(&detail).is_ok_and(|doc| doc.as_bytes() == bytes) {
        return Err(rusqlite::Error::FromSqlConversionFailure(
            3,
            rusqlite::types::Type::Blob,
            "event detail is not canonical JSON".into(),
        ));
    }
    Ok(EventRow {
        key,
        event_number: row.get(0)?,
        occurred_at: row.get(1)?,
        outcome: row.get(2)?,
        detail,
    })
}

fn require_time(at: &str, since: &str) -> Result<(), StoreError> {
    let parse = |value| {
        DateTime::parse_from_rfc3339(value).map_err(|error| {
            StoreError::Invariant(format!("invalid settlement or source time: {error}"))
        })
    };
    require(
        parse(at)? >= parse(since)?,
        "settlement precedes the retained intent or claim",
    )
}

fn notification_source(connection: &Connection, id: &str) -> Result<(String, String), StoreError> {
    let row: Option<(String, String)> = connection.query_row(
        "SELECT i.created_at, json_array(i.notification_id, i.intent_schema, i.stable_event_id,
                i.attention_kind, i.attention_receipt_digest, i.attention_policy_id,
                i.attention_policy_digest, i.transition_id, i.route_reference,
                i.destination_identity, i.content_digest, CAST(i.intent_json AS TEXT), i.created_at)
         FROM notification_delivery_intents i JOIN notification_outbox o USING (notification_id)
         WHERE i.notification_id=?1
           AND NOT EXISTS (SELECT 1 FROM notification_attempts a WHERE a.notification_id=i.notification_id)",
        [id],
        |row| Ok((row.get(0)?, row.get(1)?)),
    ).optional()?;
    let (created, exact_row) = row.ok_or_else(|| {
        StoreError::Invariant(format!(
            "notification {id} has no retained delivery intent without legacy attempts"
        ))
    })?;
    Ok((created, sha256_digest(exact_row.as_bytes())))
}

fn notification_events(connection: &Connection, id: &str) -> Result<Vec<EventRow>, StoreError> {
    let mut query = connection.prepare(
        "SELECT event_number, occurred_at, outcome, detail_json FROM notification_delivery_events
         WHERE notification_id=?1 ORDER BY event_number LIMIT 3",
    )?;
    Ok(query
        .query_map([id], |row| {
            read_event(
                row,
                EventKey::NotificationDeliveryEvents {
                    notification_id: id.into(),
                },
            )
        })?
        .collect::<Result<Vec<_>, _>>()?)
}

fn notification_outcome(
    disposition: NotificationDisposition,
    prior: &[EventRow],
) -> Result<&'static str, StoreError> {
    match prior {
        [] if matches!(disposition, NotificationDisposition::NeverDispatched | NotificationDisposition::Superseded) => Ok("refused"),
        [claim] if claim.event_number == 1 && claim.outcome == "claimed"
            && disposition != NotificationDisposition::NeverDispatched => Ok("unknown"),
        _ => Err(StoreError::Invariant(
            "notification disposition requires a pending intent or a claim with no outcome, as applicable".into(),
        )),
    }
}

fn marker(value: &Value, schema: &str) -> bool {
    value.get("schema").and_then(Value::as_str) == Some(schema)
}

pub(crate) fn refuse_reserved_detail(
    detail: &CanonicalDocument,
    notification: bool,
) -> Result<(), StoreError> {
    let value: Value = serde_json::from_slice(detail.as_bytes())
        .map_err(|error| StoreError::CanonicalJson(error.to_string()))?;
    require(
        !marker(
            &value,
            if notification {
                NOTIFICATION_SCHEMA
            } else {
                SAVED_CHECK_SCHEMA
            },
        ),
        "settlement detail requires an administrative settlement",
    )
}

// Delivery events are terminal and immutable since schema 15. Use the existing
// append-only, non-run notification status history for an administrative fact.
// The second row keeps provenance out of status_current (including v1 reads).
pub(crate) const DISPOSITION_PREFIX: &str = "nq.notification_disposition.v1:";
pub(crate) const SUMMARY_PREFIX: &str = "nq.notification_disposition_summary.v1:";

fn disposition_row(
    id: &str,
    source: &str,
    prior: &[EventRow],
    at: &str,
    disposition: NotificationDisposition,
    provenance: &SettlementProvenance,
) -> Result<EventRow, StoreError> {
    let (claim, terminal) = match prior {
        [refusal] if refusal.event_number == 1 && refusal.outcome == "refused" => (None, refusal),
        [claim, terminal]
            if claim.event_number == 1
                && claim.outcome == "claimed"
                && terminal.event_number == 2
                && matches!(terminal.outcome.as_str(), "unknown" | "failed") =>
        {
            (Some(claim), terminal)
        }
        _ => {
            return Err(StoreError::Invariant(
                "invalid terminal disposition history".into(),
            ));
        }
    };
    require(
        prior
            .iter()
            .all(|row| !marker(&row.detail, NOTIFICATION_SCHEMA))
            && match disposition {
                NotificationDisposition::NeverDispatched => claim.is_none(),
                NotificationDisposition::VerifiedFailed | NotificationDisposition::Superseded => {
                    true
                }
                _ => terminal.outcome == "unknown",
            },
        "disposition conflicts with the retained delivery outcome",
    )?;
    if let Some(claim) = claim {
        require_time(at, &claim.occurred_at)?;
    }
    require_time(at, &terminal.occurred_at)?;
    provenance.validate()?;
    Ok(EventRow {
        key: EventKey::StatusEvents {
            status_event_id: format!("{DISPOSITION_PREFIX}{id}"),
            code: format!("notification_{}_disposition", terminal.outcome),
        },
        event_number: 0,
        occurred_at: at.into(),
        outcome: "unknown".into(),
        detail: json!({
            "schema": "nq.notification_disposition.v1",
            "notification_id": id,
            "disposition": disposition,
            "intent_digest": source,
            "claim_digest": claim.map(EventRow::digest).transpose()?,
            "prior_event_digest": terminal.digest()?,
            "provenance": provenance,
        }),
    })
}

fn public_summary(row: &EventRow) -> Result<Option<EventRow>, StoreError> {
    let EventKey::StatusEvents {
        status_event_id, ..
    } = &row.key
    else {
        return Ok(None);
    };
    let id = status_event_id
        .strip_prefix(DISPOSITION_PREFIX)
        .ok_or_else(|| StoreError::Invariant("invalid disposition identity".into()))?;
    Ok(Some(EventRow {
        key: EventKey::StatusEvents {
            status_event_id: format!("{SUMMARY_PREFIX}{id}"),
            code: "notification_disposed".into(),
        },
        event_number: 0,
        occurred_at: row.occurred_at.clone(),
        outcome: "unknown".into(),
        detail: json!({"disposition_digest": row.digest()?}),
    }))
}

fn read_status(connection: &Connection, key: &str) -> Result<Option<EventRow>, StoreError> {
    Ok(connection.query_row(
        "SELECT 0, observed_at, state, detail_json, code FROM status_events
         WHERE status_event_id=?1 AND component_kind='notification' AND component_id='outbox' AND run_id IS NULL",
        [key],
        |row| read_event(row, EventKey::StatusEvents { status_event_id: key.into(), code: row.get(4)? }),
    ).optional()?)
}

fn terminal_disposition(
    connection: &Connection,
    id: &str,
) -> Result<Option<(EventRow, NotificationDisposition)>, StoreError> {
    let Some(row) = read_status(connection, &format!("{DISPOSITION_PREFIX}{id}"))? else {
        return Ok(None);
    };
    let (created, digest) = notification_source(connection, id)?;
    require_time(&row.occurred_at, &created)?;
    let disposition = serde_json::from_value(row.detail["disposition"].clone())
        .map_err(|e| StoreError::Integrity(format!("notification disposition: {e}")))?;
    let expected = disposition_row(
        id,
        &digest,
        &notification_events(connection, id)?,
        &row.occurred_at,
        disposition,
        &serde_json::from_value(row.detail["provenance"].clone())
            .map_err(|e| StoreError::Integrity(format!("notification provenance: {e}")))?,
    )?;
    require(
        row == expected
            && read_status(connection, &format!("{SUMMARY_PREFIX}{id}"))? == public_summary(&row)?,
        format!("notification {id} disposition differs from retained history"),
    )?;
    Ok(Some((row, disposition)))
}

fn validate_notification(
    connection: &Connection,
    id: &str,
) -> Result<Option<NotificationDetail>, StoreError> {
    let sql = format!(
        "SELECT EXISTS(SELECT 1 FROM notification_delivery_events d WHERE d.notification_id=?1 AND {NOTIFICATION_MARKER})"
    );
    if !connection.query_row(&sql, [id], |row| row.get::<_, bool>(0))? {
        return Ok(None);
    }
    let mut events = notification_events(connection, id)?;
    let Some(event) = events.pop() else {
        return Ok(None);
    };
    require(
        marker(&event.detail, NOTIFICATION_SCHEMA)
            && events
                .iter()
                .all(|row| !marker(&row.detail, NOTIFICATION_SCHEMA)),
        format!("notification {id} has a settlement outside its terminal event"),
    )?;
    let (created, digest) = notification_source(connection, id)?;
    let detail: NotificationDetail = serde_json::from_value(event.detail)
        .map_err(|error| StoreError::Integrity(format!("notification {id} settlement: {error}")))?;
    detail.provenance.validate()?;
    require_time(
        &event.occurred_at,
        events.last().map_or(&created, |claim| &claim.occurred_at),
    )?;
    require(
        detail.intent_digest == digest
            && detail.prior_event_digest == events.last().map(EventRow::digest).transpose()?
            && event.event_number as usize == events.len() + 1
            && event.outcome == notification_outcome(detail.disposition, &events)?,
        format!("notification {id} settlement differs from its exact retained history"),
    )?;
    Ok(Some(detail))
}

pub(crate) fn for_notification_settlements(
    connection: &Connection,
    scope: Scope<'_>,
    mut visit: impl FnMut(String, NotificationDisposition),
) -> Result<(), StoreError> {
    let new_rows = scope.new_rows("notification_delivery_events", "d");
    let sql = format!(
        "SELECT DISTINCT d.notification_id, i.route_reference
                       FROM notification_delivery_events d
                       JOIN notification_delivery_intents i USING (notification_id)
                       WHERE ({new_rows}) AND {NOTIFICATION_MARKER}"
    );
    let mut query = connection.prepare(&sql)?;
    for row in query.query_map([], |row| Ok((row.get::<_, String>(0)?, row.get(1)?)))? {
        let (id, route) = row?;
        let detail = validate_notification(connection, &id)?.ok_or_else(|| {
            StoreError::Integrity(format!("notification {id} has no terminal settlement"))
        })?;
        visit(route, detail.disposition);
    }
    // Either half of the pair entering the validation frontier requires both.
    let rows = scope.new_rows("status_events", "s");
    let mut statuses = connection.prepare(&format!(
        "SELECT DISTINCT CASE WHEN s.status_event_id GLOB '{DISPOSITION_PREFIX}*'
            THEN substr(s.status_event_id,length('{DISPOSITION_PREFIX}')+1)
            ELSE substr(s.status_event_id,length('{SUMMARY_PREFIX}')+1) END
         FROM status_events s WHERE ({rows}) AND
            (s.status_event_id GLOB '{DISPOSITION_PREFIX}*' OR s.status_event_id GLOB '{SUMMARY_PREFIX}*')"
    ))?;
    for id in statuses.query_map([], |row| row.get::<_, String>(0))? {
        let id = id?;
        let (_, disposition) = terminal_disposition(connection, &id)?.ok_or_else(|| {
            StoreError::Integrity(format!(
                "notification {id} has incomplete disposition history"
            ))
        })?;
        let route = connection.query_row(
            "SELECT route_reference FROM notification_delivery_intents WHERE notification_id=?1",
            [&id],
            |row| row.get(0),
        )?;
        visit(route, disposition);
    }
    Ok(())
}

fn finish_target<'a>(
    id: &'a str,
    source_digest: String,
    prior_event_digest: Option<String>,
    proposed: EventRow,
    existing: Option<&EventRow>,
) -> Result<(TargetState<'a>, EventRow, bool), StoreError> {
    require(
        existing.is_none_or(|row| row == &proposed),
        format!("{id} already has a conflicting terminal event"),
    )?;
    let before = TargetState {
        id,
        source_digest,
        prior_event_digest,
        terminal: existing.map(EventRow::digest).transpose()?,
    };
    Ok((before, proposed, existing.is_some()))
}

fn settle_notification<'a>(
    connection: &Connection,
    id: &'a str,
    disposition: NotificationDisposition,
    request: &SettlementRequest,
) -> Result<(TargetState<'a>, EventRow, bool), StoreError> {
    let (created, source_digest) = notification_source(connection, id)?;
    let mut prior = notification_events(connection, id)?;
    if prior.last().is_some_and(|event| {
        matches!(event.outcome.as_str(), "unknown" | "failed" | "refused")
            && !marker(&event.detail, NOTIFICATION_SCHEMA)
    }) {
        require_time(&request.occurred_at, &created)?;
        let proposed = disposition_row(
            id,
            &source_digest,
            &prior,
            &request.occurred_at,
            disposition,
            &request.provenance,
        )?;
        let existing = terminal_disposition(connection, id)?;
        return finish_target(
            id,
            source_digest,
            prior.last().map(EventRow::digest).transpose()?,
            proposed,
            existing.as_ref().map(|(row, _)| row),
        );
    }
    let existing = match prior.last() {
        Some(event) if event.outcome != "claimed" => prior.pop(),
        _ => None,
    };
    let outcome = notification_outcome(disposition, &prior)?;
    require_time(
        &request.occurred_at,
        prior.last().map_or(&created, |claim| &claim.occurred_at),
    )?;
    let prior_event_digest = prior.last().map(EventRow::digest).transpose()?;
    let proposed = EventRow {
        key: EventKey::NotificationDeliveryEvents {
            notification_id: id.into(),
        },
        event_number: if prior.is_empty() { 1 } else { 2 },
        occurred_at: request.occurred_at.clone(),
        outcome: outcome.into(),
        detail: json!({
            "schema": NOTIFICATION_SCHEMA,
            "disposition": disposition,
            "provenance": request.provenance,
            "intent_digest": source_digest,
            "prior_event_digest": prior_event_digest,
        }),
    };
    finish_target(
        id,
        source_digest,
        prior_event_digest,
        proposed,
        existing.as_ref(),
    )
}

fn saved_check_claim(connection: &Connection, id: &str) -> Result<(String, EventRow), StoreError> {
    let claim: Option<(String, EventRow)> = connection.query_row(
        "SELECT event_number, occurred_at, outcome, detail_json, definition_id FROM saved_check_events
         WHERE evaluation_id=?1 AND outcome='claimed'",
        [id],
        |row| {
            let definition_id: String = row.get(4)?;
            let key = EventKey::SavedCheckEvents { definition_id: definition_id.clone(), evaluation_id: id.into() };
            Ok((definition_id, read_event(row, key)?))
        },
    ).optional()?;
    claim.ok_or_else(|| {
        StoreError::Invariant(format!("saved-check evaluation {id} has no retained claim"))
    })
}

fn saved_check_settlement_detail(
    id: &str,
    claim: &EventRow,
    claim_digest: &str,
    provenance: &SettlementProvenance,
) -> Result<Value, StoreError> {
    let binding = claim
        .detail
        .get("binding")
        .filter(|value| value.as_object().is_some_and(|object| !object.is_empty()))
        .ok_or_else(|| {
            StoreError::Invariant(format!("saved-check evaluation {id} has no exact binding"))
        })?;
    Ok(json!({
        "schema": SAVED_CHECK_SCHEMA,
        "binding": binding,
        "refusal_reason": "claim_abandoned_operator_settled",
        "read_attempted_at": null,
        "provenance": provenance,
        "claim_digest": claim_digest,
    }))
}

pub(crate) fn validate_saved_check_settlements(
    connection: &Connection,
    scope: Scope<'_>,
) -> Result<(), StoreError> {
    let new_rows = scope.new_rows("saved_check_events", "e");
    let mut query = connection.prepare(&format!(
        "SELECT event_number, occurred_at, outcome, detail_json, definition_id, evaluation_id
         FROM saved_check_events e
         WHERE ({new_rows}) AND json_extract(CAST(detail_json AS TEXT), '$.schema') = ?1"
    ))?;
    let events = query.query_map([SAVED_CHECK_SCHEMA], |row| {
        read_event(
            row,
            EventKey::SavedCheckEvents {
                definition_id: row.get(4)?,
                evaluation_id: row.get(5)?,
            },
        )
    })?;
    for event in events {
        let event = event?;
        let EventKey::SavedCheckEvents { evaluation_id, .. } = &event.key else {
            unreachable!("saved-check settlement query selects saved-check events");
        };
        let (_, claim) = saved_check_claim(connection, evaluation_id)?;
        let provenance: SettlementProvenance = serde_json::from_value(
            event
                .detail
                .get("provenance")
                .cloned()
                .unwrap_or(Value::Null),
        )
        .map_err(|error| {
            StoreError::Integrity(format!("saved-check settlement {evaluation_id}: {error}"))
        })?;
        provenance.validate()?;
        require_time(&event.occurred_at, &claim.occurred_at)?;
        let expected =
            saved_check_settlement_detail(evaluation_id, &claim, &claim.digest()?, &provenance)?;
        if event.key != claim.key
            || event.event_number <= claim.event_number
            || event.outcome != "refused"
            || event.detail != expected
        {
            return Err(StoreError::Integrity(format!(
                "saved-check settlement {evaluation_id} has a claim digest or event that differs from the exact retained claim"
            )));
        }
    }
    Ok(())
}

fn settle_saved_check<'a>(
    connection: &Connection,
    id: &'a str,
    request: &SettlementRequest,
) -> Result<(TargetState<'a>, EventRow, bool), StoreError> {
    let (definition_id, claim) = saved_check_claim(connection, id)?;
    require_time(&request.occurred_at, &claim.occurred_at)?;
    let existing = connection
        .query_row(
            "SELECT event_number, occurred_at, outcome, detail_json FROM saved_check_events
         WHERE evaluation_id=?1 AND outcome IN ('refused','passed','failed')",
            [id],
            |row| read_event(row, claim.key.clone()),
        )
        .optional()?;
    let event_number = if let Some(event) = &existing {
        event.event_number
    } else {
        connection.query_row(
            "SELECT MAX(event_number)+1 FROM saved_check_events WHERE definition_id=?1",
            [&definition_id],
            |row| row.get(0),
        )?
    };
    let claim_digest = claim.digest()?;
    let detail = saved_check_settlement_detail(id, &claim, &claim_digest, &request.provenance)?;
    let proposed = EventRow {
        key: claim.key,
        event_number,
        occurred_at: request.occurred_at.clone(),
        outcome: "refused".into(),
        detail,
    };
    finish_target(id, claim_digest, None, proposed, existing.as_ref())
}

impl Store {
    /// Verify the exact retained claims and provenance of saved-check settlements.
    ///
    /// # Errors
    ///
    /// Refuses settlement events that differ from their retained claims.
    pub fn validate_saved_check_settlements(&self) -> Result<(), StoreError> {
        validate_saved_check_settlements(&self.connection, Scope::FULL)
    }

    /// Reopen a notification's administrative disposition and verify the exact
    /// intent and event it binds. The delivery observation stays unchanged.
    ///
    /// # Errors
    ///
    /// Refuses invalid disposition, canonical detail or history binding.
    pub fn notification_settlement(
        &self,
        id: &str,
    ) -> Result<Option<NotificationDisposition>, StoreError> {
        if let Some(detail) = validate_notification(&self.connection, id)? {
            return Ok(Some(detail.disposition));
        }
        Ok(terminal_disposition(&self.connection, id)?.map(|(_, disposition)| disposition))
    }

    /// Append an atomic batch of ledger dispositions. The caller holds the
    /// database owner lock; this method checks the fence, takes the capacity
    /// guard and stages the receipt before committing. Dry-run rolls back.
    ///
    /// # Errors
    ///
    /// Refuses incompatible, conflicting or contended history, a fence or
    /// capacity limit, or failure to stage the receipt.
    pub fn settle_custody<'a, E: From<StoreError>>(
        &mut self,
        request: &'a SettlementRequest,
        stage_receipt: impl FnOnce(&SettlementReceipt<'a>) -> Result<(), E>,
    ) -> Result<SettlementReceipt<'a>, E> {
        request.provenance.validate()?;
        let ids = match &request.targets {
            SettlementTargets::Notifications {
                notification_ids, ..
            } => notification_ids,
            SettlementTargets::SavedCheckClaims { evaluation_ids } => evaluation_ids,
        };
        let ordered: BTreeSet<_> = ids.iter().collect();
        require(
            !ordered.is_empty() && ordered.len() == ids.len(),
            "settlement requires distinct explicit IDs",
        )?;
        self.connection
            .busy_timeout(std::time::Duration::ZERO)
            .map_err(StoreError::from)?;
        self.connection
            .pragma_update(None, "synchronous", "FULL")
            .map_err(StoreError::from)?;
        let tx = self.immediate_transaction()?;
        let mut before = Vec::new();
        let mut after = Vec::new();
        let mut appended = Vec::new();
        let mut already_settled = Vec::new();
        for id in ordered {
            crate::validate_bounded_identity("settlement ID", id)?;
            let (state, row, exists) = match &request.targets {
                SettlementTargets::Notifications { disposition, .. } => {
                    settle_notification(&tx, id, *disposition, request)?
                }
                SettlementTargets::SavedCheckClaims { .. } => settle_saved_check(&tx, id, request)?,
            };
            after.push(TargetState {
                id,
                source_digest: state.source_digest.clone(),
                prior_event_digest: state.prior_event_digest.clone(),
                terminal: Some(row.digest()?),
            });
            before.push(state);
            let summary = public_summary(&row)?;
            for event in std::iter::once(row).chain(summary) {
                if exists {
                    already_settled.push(event);
                } else {
                    event.insert(&tx)?;
                    match &event.key {
                        EventKey::NotificationDeliveryEvents { notification_id } => {
                            crate::delivery::appended(&tx, notification_id, event.event_number)?;
                        }
                        EventKey::StatusEvents {
                            status_event_id, ..
                        } if status_event_id.starts_with(DISPOSITION_PREFIX) => {
                            let disposition =
                                event.detail["disposition"].as_str().ok_or_else(|| {
                                    StoreError::Invariant("missing notification disposition".into())
                                })?;
                            crate::delivery::disposed(&tx, id, disposition)?;
                        }
                        _ => {}
                    }
                    appended.push(event);
                }
            }
        }
        let mut receipt = SettlementReceipt {
            schema: "nq.custody_settlement_receipt.v1",
            inputs: request,
            before_digest: CanonicalDocument::from_serializable(&before)?
                .digest()
                .to_owned(),
            after_digest: CanonicalDocument::from_serializable(&after)?
                .digest()
                .to_owned(),
            would_append: Vec::new(),
            rows_appended: Vec::new(),
            already_settled,
        };
        if request.dry_run {
            receipt.would_append = appended;
            tx.rollback().map_err(StoreError::from)?;
            stage_receipt(&receipt)?;
        } else {
            receipt.rows_appended = appended;
            stage_receipt(&receipt)?;
            tx.commit().map_err(StoreError::from)?;
        }
        Ok(receipt)
    }
}
