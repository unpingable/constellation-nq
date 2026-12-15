//! Transactional delivery projection. The intent, terminal observation and
//! any disposition remain the authoritative history.

use crate::{
    NotificationDeliveryFailure, NotificationDeliveryIntentInput, NotificationDeliverySummary,
    NotificationInput, StoreError, sha256_digest,
};
use rusqlite::{Connection, OptionalExtension, Transaction, params};

// Both enqueue paths write the outbox and its projection together. Only a
// finding-linked notification without a delivery intent belongs in legacy.
pub(super) fn insert_outbox(
    transaction: &Transaction<'_>,
    notification: &NotificationInput,
    intent: Option<&NotificationDeliveryIntentInput>,
) -> Result<(), StoreError> {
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
    let bound = notification.finding_event_id.is_some();
    let changed = transaction.execute(
        "UPDATE notification_history_counts SET outbox=outbox+1, bound=bound+?1,
            intents=intents+?2 WHERE singleton=1",
        params![bound, intent.is_some()],
    )?;
    if changed != 1 {
        return Err(StoreError::Integrity(
            "missing notification history counts".into(),
        ));
    }
    if let Some(intent) = intent {
        if intent.notification_id != notification.notification_id {
            return Err(StoreError::Invariant(
                "delivery intent does not match outbox ID".into(),
            ));
        }
        transaction.execute(
            "INSERT INTO notification_delivery_intents (
                notification_id, intent_schema, stable_event_id, attention_kind, attention_receipt_digest,
                attention_policy_id, attention_policy_digest, transition_id, route_reference,
                destination_identity, content_digest, intent_json, created_at
             ) VALUES (?1, 'nq.notification_delivery_intent.v1', ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
            params![
                intent.notification_id, intent.stable_event_id, intent.attention_kind,
                intent.attention_receipt_digest, intent.attention_policy_id, intent.attention_policy_digest,
                intent.transition_id, intent.route_reference, intent.destination_identity, intent.content_digest,
                intent.intent.as_bytes(), intent.created_at,
            ],
        )?;
        pending(
            transaction,
            &intent.notification_id,
            &intent.route_reference,
        )?;
    } else if bound {
        transaction.execute(
            "INSERT INTO notification_bound_legacy VALUES (?1)",
            [&notification.notification_id],
        )?;
    }
    Ok(())
}

fn increment(
    c: &Connection,
    route: &str,
    state: &str,
    accepted: Option<&str>,
) -> Result<(), StoreError> {
    c.prepare_cached(
        "INSERT INTO notification_delivery_counts VALUES (?1,?2,1,?3)
         ON CONFLICT(route_reference,state) DO UPDATE SET
            records=records+1, newest_accepted_at=excluded.newest_accepted_at",
    )?
    .execute(params![route, state, accepted])?;
    Ok(())
}

fn pending(c: &Connection, id: &str, route: &str) -> Result<(), StoreError> {
    increment(c, route, "pending", None)?;
    c.prepare_cached(
        "INSERT INTO notification_delivery_open
        (notification_id,route_reference,event_number,event_sequence) VALUES (?1,?2,0,0)",
    )?
    .execute([id, route])?;
    Ok(())
}

// The sequence is the event append order, not intent creation or wall time.
// The only attempt-specific field omitted from the key is stable_event_id.
const EVENTS: &str = "
    SELECT e.notification_id, i.route_reference, e.event_number, e.rowid, e.outcome,
           e.occurred_at, CAST(json_extract(CAST(e.detail_json AS TEXT), '$.reason') AS TEXT),
           CASE WHEN e.outcome IN ('accepted','failed','refused') THEN
             json_remove(CAST(i.intent_json AS TEXT), '$.stable_event_id', '$.intent.stable_event_id') END,
           CASE WHEN json_extract(CAST(e.detail_json AS TEXT), '$.schema')='nq.notification_settlement.v1'
             THEN json_extract(CAST(e.detail_json AS TEXT), '$.disposition')
             WHEN e.outcome IN ('refused','failed','unknown') THEN
               (SELECT json_extract(CAST(s.detail_json AS TEXT),'$.disposition') FROM status_events s
                WHERE s.status_event_id='nq.notification_disposition.v1:' || e.notification_id) END
    FROM notification_delivery_events e CROSS JOIN notification_delivery_intents i
    ON i.notification_id=e.notification_id";

pub(super) fn appended(c: &Transaction<'_>, id: &str, number: u32) -> Result<(), StoreError> {
    let mut stmt = c.prepare_cached(&format!(
        "{EVENTS} WHERE e.notification_id=?1 AND e.event_number=?2"
    ))?;
    let mut rows = stmt.query(params![id, number])?;
    let row = rows.next()?.ok_or(rusqlite::Error::QueryReturnedNoRows)?;
    let previous = if number == 1 { "pending" } else { "claimed" };
    let removed = c.execute(
        "DELETE FROM notification_delivery_open WHERE notification_id=?1 AND event_number=?2",
        params![id, number - 1],
    )?;
    let decremented = c.execute(
        "UPDATE notification_delivery_counts SET records=records-1 WHERE route_reference=?1 AND state=?2",
        params![row.get::<_,String>(1)?,previous],
    )?;
    // Includes terminal events appended by administrative settlement.
    // Dispositions of existing terminal events only append status history.
    let counted = c.execute(
        "UPDATE notification_history_counts SET events=events+1 WHERE singleton=1",
        [],
    )?;
    if removed != 1 || decremented != 1 || counted != 1 {
        return Err(StoreError::Integrity(
            "missing prior notification state".into(),
        ));
    }
    project(c, row)
}

fn project(c: &Connection, row: &rusqlite::Row<'_>) -> Result<(), StoreError> {
    let id: String = row.get(0)?;
    let route: String = row.get(1)?;
    let number: u32 = row.get(2)?;
    let seq: i64 = row.get(3)?;
    let state: String = row.get(4)?;
    let at: String = row.get(5)?;
    increment(
        c,
        &route,
        &state,
        (state == "accepted").then_some(at.as_str()),
    )?;
    if let Some(disposition) = row.get::<_, Option<String>>(8)? {
        return increment(c, &route, &disposition, None);
    }
    if state == "refused"
        && matches!(
            row.get::<_, Option<String>>(6)?.as_deref(),
            Some(
                "network_dispatch_not_explicitly_enabled"
                    | "saved_check_attention_event_not_current"
                    | "saved_check_attention_event_time_invalid"
            )
        )
    {
        return Ok(());
    }
    // Claimed and unknown observations never participate in retry matching.
    let key = row
        .get::<_, Option<String>>(7)?
        .map(|body| sha256_digest(body.as_bytes()));
    if let Some(key) = &key {
        if state == "accepted" {
            c.prepare_cached(
                "DELETE FROM notification_delivery_open WHERE route_reference=?1 AND retry_key=?2",
            )?
            .execute([&route, key])?;
            return Ok(());
        }
        c.prepare_cached(
            "UPDATE notification_delivery_open SET visible=0 WHERE notification_id=(
             SELECT notification_id FROM notification_delivery_open WHERE route_reference=?1 AND retry_key=?2
             ORDER BY event_sequence DESC LIMIT 1)",
        )?
        .execute([&route, key])?;
    }
    c.prepare_cached(
        "INSERT INTO notification_delivery_open
        (notification_id,route_reference,event_number,event_sequence,retry_key)
        VALUES (?1,?2,?3,?4,?5)",
    )?
    .execute(params![id, route, number, seq, key])?;
    Ok(())
}

pub(super) fn disposed(c: &Transaction<'_>, id: &str, disposition: &str) -> Result<(), StoreError> {
    let route: String = c
        .prepare_cached(
            "SELECT route_reference FROM notification_delivery_intents
        WHERE notification_id=?1",
        )?
        .query_row([id], |r| r.get(0))?;
    increment(c, &route, disposition, None)?;
    // A retry may already have cleared this record. A disposition never
    // reaches through an acceptance to resurrect older failures.
    let removed: Option<Option<String>> = c
        .prepare_cached(
            "DELETE FROM notification_delivery_open WHERE notification_id=?1 RETURNING retry_key",
        )?
        .query_row([id], |row| row.get(0))
        .optional()?;
    if let Some(Some(key)) = removed {
        c.prepare_cached("UPDATE notification_delivery_open SET visible=1 WHERE notification_id=(
            SELECT notification_id FROM notification_delivery_open WHERE route_reference=?1 AND retry_key=?2
            ORDER BY event_sequence DESC LIMIT 1)")?.execute([route,key])?;
    }
    Ok(())
}

/// Migration and explicit repair use the same custody snapshot for every
/// projection. Replay reconstructs state without incrementing history twice.
pub(super) fn rebuild(c: &Transaction<'_>) -> Result<(), StoreError> {
    c.execute_batch(
        "DELETE FROM notification_delivery_counts;
         DELETE FROM notification_delivery_open;
         DELETE FROM notification_bound_legacy;
         INSERT INTO notification_bound_legacy
         SELECT o.notification_id FROM notification_outbox o WHERE o.finding_event_id IS NOT NULL
         AND NOT EXISTS (SELECT 1 FROM notification_delivery_intents i WHERE i.notification_id=o.notification_id);
         REPLACE INTO notification_history_counts SELECT 1,
            (SELECT count(*) FROM notification_outbox),
            (SELECT count(*) FROM notification_outbox WHERE finding_event_id IS NOT NULL),
            (SELECT count(*) FROM notification_delivery_intents),
            (SELECT count(*) FROM notification_delivery_events);",
    )?;
    replay(c, c)
}

fn replay(c: &Connection, target: &Connection) -> Result<(), StoreError> {
    let mut intents = c.prepare("SELECT notification_id,route_reference FROM notification_delivery_intents i
        WHERE NOT EXISTS (SELECT 1 FROM notification_delivery_events e WHERE e.notification_id=i.notification_id)")?;
    let mut rows = intents.query([])?;
    while let Some(row) = rows.next()? {
        pending(target, &row.get::<_, String>(0)?, &row.get::<_, String>(1)?)?;
    }
    let mut events = c.prepare(&format!("{EVENTS} WHERE e.outcome<>'claimed' OR NOT EXISTS
        (SELECT 1 FROM notification_delivery_events t WHERE t.notification_id=e.notification_id AND t.event_number=2)
        ORDER BY e.rowid"))?;
    let mut rows = events.query([])?;
    while let Some(row) = rows.next()? {
        project(target, row)?;
    }
    Ok(())
}

// Only explicit full validation replays the projection. Keep the source in
// one snapshot. The scratch database holds live attempts and totals only.
pub(super) fn verify(c: &Connection) -> Result<(), StoreError> {
    let _snapshot = c
        .is_autocommit()
        .then(|| c.unchecked_transaction())
        .transpose()?;
    let valid: bool = c.query_row(
        "SELECT outbox=(SELECT count(*) FROM notification_outbox)
            AND bound=(SELECT count(*) FROM notification_outbox WHERE finding_event_id IS NOT NULL)
            AND intents=(SELECT count(*) FROM notification_delivery_intents)
            AND events=(SELECT count(*) FROM notification_delivery_events)
            AND bound=(SELECT count(*) FROM notification_bound_legacy)
                +(SELECT count(*) FROM notification_outbox o JOIN notification_delivery_intents i
                    USING(notification_id) WHERE o.finding_event_id IS NOT NULL)
            AND NOT EXISTS (SELECT 1 FROM notification_bound_legacy l
                JOIN notification_outbox o USING(notification_id)
                LEFT JOIN notification_delivery_intents i USING(notification_id)
                WHERE o.finding_event_id IS NULL OR i.notification_id IS NOT NULL)
         FROM notification_history_counts WHERE singleton=1",
        [],
        |r| r.get(0),
    )?;
    if !valid {
        return Err(StoreError::Integrity(
            "notification history counts differ from custody".into(),
        ));
    }
    let empty: bool = c.query_row(
        "SELECT intents=0 AND NOT EXISTS(SELECT 1 FROM notification_delivery_open)
         AND NOT EXISTS(SELECT 1 FROM notification_delivery_counts)
         FROM notification_history_counts",
        [],
        |r| r.get(0),
    )?;
    if empty {
        return Ok(());
    }
    let scratch = Connection::open_in_memory()?;
    // Foreign keys point to intents in the source snapshot. The scratch
    // database never receives or publishes those immutable bytes.
    scratch.pragma_update(None, "foreign_keys", false)?;
    scratch.execute_batch(crate::SCHEMA)?;
    let tx = scratch.unchecked_transaction()?;
    replay(c, &tx)?;
    for sql in [
        "SELECT * FROM notification_delivery_counts WHERE records>0 ORDER BY route_reference,state",
        "SELECT * FROM notification_delivery_open ORDER BY notification_id",
    ] {
        let mut stored = c.prepare(sql)?;
        let mut expected = tx.prepare(sql)?;
        let columns = stored.column_count();
        let mut left = stored.query([])?;
        let mut right = expected.query([])?;
        loop {
            match (left.next()?, right.next()?) {
                (None, None) => break,
                (Some(a), Some(b)) => {
                    for i in 0..columns {
                        if a.get_ref(i)? != b.get_ref(i)? {
                            return Err(StoreError::Integrity(
                                "notification delivery projection differs from custody".into(),
                            ));
                        }
                    }
                }
                _ => {
                    return Err(StoreError::Integrity(
                        "notification delivery projection row count differs from custody".into(),
                    ));
                }
            }
        }
    }
    Ok(())
}

pub(super) const OPEN: &str = "
    WITH live AS (
        SELECT o.notification_id, o.event_number, i.created_at,
               CASE WHEN json_extract(CAST(i.intent_json AS TEXT), '$.schema')='nq.local-inbox-delivery-intent/v1'
                 THEN json_extract(CAST(i.intent_json AS TEXT), '$.intent') ELSE CAST(i.intent_json AS TEXT) END AS body
        FROM notification_delivery_open o INDEXED BY notification_open_by_route
        CROSS JOIN notification_delivery_intents i ON i.notification_id=o.notification_id
        WHERE o.route_reference=?1 AND o.visible=1)
    SELECT l.notification_id, COALESCE(e.outcome,'pending'), COALESCE(e.occurred_at,l.created_at),
           COALESCE(e.detail_json, CAST('{}' AS BLOB)),
           CASE WHEN json_extract(l.body,'$.schema')='nq.notification_delivery_intent.v2'
             THEN json_extract(l.body,'$.condition.site') || ':' || json_extract(l.body,'$.condition.component') || ':'
               || json_extract(l.body,'$.condition.rule') || COALESCE(':' || json_extract(l.body,'$.condition.target_class'),'') END
    FROM live l LEFT JOIN notification_delivery_events e
        ON e.notification_id=l.notification_id AND e.event_number=l.event_number";

pub(super) fn summary(
    c: &Connection,
    now: chrono::DateTime<chrono::Utc>,
    unclaimed_before: chrono::DateTime<chrono::Utc>,
    stale_before: chrono::DateTime<chrono::Utc>,
) -> Result<NotificationDeliverySummary, StoreError> {
    let mut summary = NotificationDeliverySummary::default();
    let mut totals = c.prepare(
        "SELECT route_reference,state,records,newest_accepted_at FROM notification_delivery_counts",
    )?;
    let mut rows = totals.query([])?;
    while let Some(row) = rows.next()? {
        let counts = summary.routes.entry(row.get(0)?).or_default();
        let count = row.get(2)?;
        let state: String = row.get(1)?;
        match state.as_str() {
            "pending" => counts.pending = count,
            "claimed" => counts.claimed_without_outcome = count,
            "refused" => counts.refused = count,
            "failed" => counts.failed = count,
            "unknown" => counts.unknown = count,
            "accepted" => {
                counts.accepted = count;
                counts.newest_accepted_at = row.get(3)?;
            }
            other => {
                let disposition = other.parse().map_err(|_| {
                    StoreError::Integrity(format!("unknown delivery count {other}"))
                })?;
                counts.settlements.insert(disposition, count);
            }
        }
    }
    let mut open = c.prepare(OPEN)?;
    for (route, counts) in &mut summary.routes {
        let mut rows = open.query([route])?;
        while let Some(row) = rows.next()? {
            let mut event = NotificationDeliveryFailure {
                notification_id: row.get(0)?,
                outcome: row.get(1)?,
                occurred_at: row.get(2)?,
                detail_json: row.get(3)?,
                condition: row.get(4)?,
            };
            if matches!(event.outcome.as_str(), "pending" | "claimed") {
                let pending = event.outcome == "pending";
                let cutoff = if pending {
                    unclaimed_before
                } else {
                    stale_before
                };
                if chrono::DateTime::parse_from_rfc3339(&event.occurred_at)
                    .is_ok_and(|at| at >= cutoff && at <= now)
                {
                    continue;
                }
                if pending {
                    counts.unclaimed_overdue += 1;
                    event.detail_json = br#"{"reason":"intent_unclaimed"}"#.to_vec();
                } else {
                    counts.claimed_without_outcome =
                        counts.claimed_without_outcome.saturating_sub(1);
                    counts.unknown += 1;
                    event.outcome = "unknown".into();
                    event.detail_json = br#"{"reason":"claim_stale"}"#.to_vec();
                }
            }
            counts.unresolved.push(event);
        }
        counts
            .unresolved
            .sort_by(|left, right| left.occurred_at.cmp(&right.occurred_at));
    }
    Ok(summary)
}
