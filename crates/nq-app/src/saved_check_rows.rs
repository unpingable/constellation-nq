//! Bounded custody of selected `SQLite` rows, separate from source provenance.

use anyhow::{Context, Result, bail};
use nq_store::{CanonicalDocument, Store};
use rusqlite::types::ValueRef;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::saved_check::SavedCheckDefinition;

/// Maximum retained selected rows; overflow refuses the complete capture.
pub const MAX_CAPTURE_ROWS: usize = 64;
/// Maximum selected columns, preserving names and ordinal positions.
pub const MAX_CAPTURE_COLUMNS: usize = 64;
/// Maximum canonical selected-row payload bytes, including names and types.
pub const MAX_CAPTURE_BYTES: usize = 64 * 1024;
/// Existing `saved_check_events.detail_json` schema limit, including all metadata.
pub const MAX_TERMINAL_DETAIL_BYTES: usize = 32 * 1024;

const DETAIL_OVERFLOW: &str = "row_evidence_terminal_detail_limit";

/// Reserve a persistable refusal before committing an opted-in read's claim.
pub(crate) fn ensure_refusal_fits(binding: &Value) -> Result<()> {
    let refusal = json!({"binding":binding,"read_attempted_at":"0".repeat(64),"refusal_reason":DETAIL_OVERFLOW});
    if CanonicalDocument::from_serializable(&refusal)?
        .as_bytes()
        .len()
        > MAX_TERMINAL_DETAIL_BYTES
    {
        bail!("saved-check binding cannot fit a bounded terminal refusal");
    }
    Ok(())
}

/// Measure the exact complete detail before append, settling capture overflow
/// as a bounded refusal rather than leaving a predictably unpersistable claim.
pub(crate) fn terminal_detail(
    mut outcome: &'static str,
    mut detail: Value,
) -> Result<(&'static str, Value, CanonicalDocument)> {
    let mut document = CanonicalDocument::from_serializable(&detail)?;
    if document.as_bytes().len() > MAX_TERMINAL_DETAIL_BYTES {
        detail
            .as_object_mut()
            .context("terminal detail must be an object")?
            .remove("row_evidence");
        detail["refusal_reason"] = json!(DETAIL_OVERFLOW);
        outcome = "refused";
        document = CanonicalDocument::from_serializable(&detail)?;
        if document.as_bytes().len() > MAX_TERMINAL_DETAIL_BYTES {
            bail!("saved-check binding exceeds the terminal detail limit");
        }
    }
    Ok((outcome, detail, document))
}

/// Exact `SQLite` scalar. Integer decimal and REAL bits avoid JSON number loss.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "type",
    content = "value",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum Cell {
    /// `SQLite` NULL.
    Null,
    /// Canonical signed 64-bit decimal text.
    Integer(String),
    /// Lowercase 16-digit IEEE 754 binary64 bits, preserving signed zero.
    Real(String),
    /// Exact UTF-8 text. Non-UTF-8 `SQLite` text refuses capture.
    Text(String),
    /// Exact BLOB bytes as lowercase hexadecimal.
    Blob(String),
}

impl Cell {
    pub(crate) fn from_sqlite(value: ValueRef<'_>) -> Result<Self> {
        Ok(match value {
            ValueRef::Null => Self::Null,
            ValueRef::Integer(value) => Self::Integer(value.to_string()),
            ValueRef::Real(value) => Self::Real(format!("{:016x}", value.to_bits())),
            ValueRef::Text(value) => Self::Text(std::str::from_utf8(value)?.to_owned()),
            ValueRef::Blob(value) => Self::Blob(hex::encode(value)),
        })
    }

    fn validate(&self) -> Result<()> {
        match self {
            Self::Integer(value) if value.parse::<i64>()?.to_string() != *value => {
                bail!("noncanonical integer cell");
            }
            Self::Real(value) if value.len() != 16 || !lower_hex(value) => {
                bail!("invalid binary64 cell");
            }
            Self::Blob(value) if value.len() % 2 != 0 || !lower_hex(value) => {
                bail!("invalid blob cell");
            }
            _ => {}
        }
        Ok(())
    }
}

fn lower_hex(value: &str) -> bool {
    value
        .bytes()
        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// Complete ordered selected-row payload, rather than a truncated preview.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SelectedRows {
    /// `nq.saved-check-selected-rows/v1`.
    pub schema: String,
    /// Exact selected names in `SQLite` ordinal order; duplicate names retain position.
    pub columns: Vec<String>,
    /// Complete selected rows in query order with one typed cell per column.
    pub rows: Vec<Vec<Cell>>,
}

impl SelectedRows {
    pub(crate) fn new(columns: Vec<String>) -> Self {
        Self {
            schema: "nq.saved-check-selected-rows/v1".into(),
            columns,
            rows: Vec::new(),
        }
    }

    pub(crate) fn document(&self) -> Result<CanonicalDocument> {
        if self.schema != "nq.saved-check-selected-rows/v1"
            || self.columns.is_empty()
            || self.columns.len() > MAX_CAPTURE_COLUMNS
            || self.rows.len() > MAX_CAPTURE_ROWS
        {
            bail!("selected-row shape exceeds fixed bounds");
        }
        for row in &self.rows {
            if row.len() != self.columns.len() {
                bail!("selected-row width differs from its columns");
            }
            for cell in row {
                cell.validate()?;
            }
        }
        let document = CanonicalDocument::from_serializable(self)?;
        if document.as_bytes().len() > MAX_CAPTURE_BYTES {
            bail!("selected-row canonical payload exceeds byte limit");
        }
        Ok(document)
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    schema: String,
    evaluation_id: String,
    binding: Value,
    read_attempted_at: String,
    outcome: String,
    payload_sha256: String,
    payload: SelectedRows,
}

/// Build immutable detail custody bound to the same evaluation and exact claim.
pub(crate) fn retain(
    payload: SelectedRows,
    evaluation_id: &str,
    binding: &Value,
    read_attempted_at: &str,
    outcome: &str,
) -> Result<Value> {
    let document = payload.document()?;
    Ok(serde_json::to_value(Envelope {
        schema: "nq.saved-check-row-evidence/v1".into(),
        evaluation_id: evaluation_id.into(),
        binding: binding.clone(),
        read_attempted_at: read_attempted_at.into(),
        outcome: outcome.into(),
        payload_sha256: document.digest().into(),
        payload,
    })?)
}

// Validate payload/envelope consistency. Ordinary readers additionally require
// the independent original claim through inspect_with_claim below.
fn inspect(
    definition: &SavedCheckDefinition,
    detail: &Value,
    outcome: &str,
    evaluation_id: &str,
) -> Option<Value> {
    let material = detail.get("row_evidence");
    if definition.row_evidence.is_none() && material.is_none() {
        return None;
    }
    let Some(material) = material else {
        return Some(json!({"state":"absent", "reason":match outcome {
            "claimed" => "evaluation_unsettled",
            "refused" => "capture_not_established",
            _ => "requested_evidence_missing",
        }}));
    };
    let checked = (|| -> Result<Envelope> {
        if definition.row_evidence.is_none() || !matches!(outcome, "passed" | "failed") {
            bail!("row custody is not supported by this definition/outcome");
        }
        let envelope: Envelope = serde_json::from_value(material.clone())?;
        if envelope.schema != "nq.saved-check-row-evidence/v1"
            || envelope.evaluation_id != evaluation_id
            || detail.get("binding") != Some(&envelope.binding)
            || detail.get("read_attempted_at").and_then(Value::as_str)
                != Some(envelope.read_attempted_at.as_str())
            || envelope.outcome != outcome
        {
            bail!("row custody differs from its retained occurrence binding");
        }
        let definition_document = CanonicalDocument::from_serializable(definition)?;
        if envelope.binding["definition_digest"].as_str() != Some(definition_document.digest())
            || envelope.binding["source_identity"].as_str()
                != Some(definition.source_identity.as_str())
            || envelope.binding["currentness_seconds"].as_u64()
                != Some(u64::from(definition.currentness_seconds))
            || !envelope.binding["target_reference"]
                .as_str()
                .is_some_and(|path| std::path::Path::new(path).is_absolute())
        {
            bail!("row custody does not match its retained definition/source");
        }
        chrono::DateTime::parse_from_rfc3339(&envelope.read_attempted_at)?;
        chrono::DateTime::parse_from_rfc3339(
            envelope.binding["source_observed_at_assertion"]
                .as_str()
                .context("missing source assertion")?,
        )?;
        let document = envelope.payload.document()?;
        if serde_json::to_value(&envelope.payload)? != material["payload"]
            || envelope.payload_sha256 != document.digest()
        {
            bail!("selected-row digest differs from retained payload");
        }
        Ok(envelope)
    })();
    Some(match checked {
        Ok(envelope) => json!({"state":"valid", "payload_sha256":envelope.payload_sha256,
            "rows":envelope.payload.rows.len(), "columns":envelope.payload.columns.len()}),
        Err(_) => json!({"state":"corrupt", "reason":"retained_row_evidence_invalid"}),
    })
}

/// Match an independent original claim using its existing indexed store read.
pub(crate) fn claim_matches(
    store: &Store,
    definition_id: &str,
    evaluation_id: &str,
    detail: &Value,
) -> Result<bool> {
    let Some(claim) = store.saved_check_claim_by_evaluation_id(evaluation_id)? else {
        return Ok(false);
    };
    let Ok(document) = CanonicalDocument::from_canonical_bytes(claim.detail_json) else {
        return Ok(false);
    };
    let claim_detail: Value = serde_json::from_slice(document.as_bytes())?;
    Ok(claim.definition_id == definition_id
        && claim_detail.get("binding").is_some_and(|binding| {
            binding
                .as_object()
                .is_some_and(|binding| !binding.is_empty())
        })
        && claim_detail.get("binding") == detail.get("binding"))
}

pub(crate) fn inspect_with_claim(
    store: &Store,
    definition_id: &str,
    definition: &SavedCheckDefinition,
    detail: &Value,
    outcome: &str,
    evaluation_id: &str,
) -> Result<Option<Value>> {
    let inspection = inspect(definition, detail, outcome, evaluation_id);
    if inspection.is_some() && !claim_matches(store, definition_id, evaluation_id, detail)? {
        return Ok(Some(
            json!({"state":"corrupt", "reason":"retained_original_claim_invalid"}),
        ));
    }
    Ok(inspection)
}

pub(crate) fn validate_with_claim(
    store: &Store,
    definition_id: &str,
    definition: &SavedCheckDefinition,
    detail: &Value,
    outcome: &str,
    evaluation_id: &str,
) -> Result<Option<Value>> {
    let inspection = inspect_with_claim(
        store,
        definition_id,
        definition,
        detail,
        outcome,
        evaluation_id,
    )?;
    validate_inspection(inspection.as_ref(), outcome)?;
    Ok(inspection)
}

fn validate_inspection(inspection: Option<&Value>, outcome: &str) -> Result<()> {
    if let Some(inspection) = inspection {
        match inspection["state"].as_str() {
            Some("valid") => {}
            Some("absent") if matches!(outcome, "claimed" | "refused") => {}
            _ => bail!("retained selected-row evidence is absent or corrupt"),
        }
    }
    Ok(())
}

/// A requested successful capture is mandatory; refusal/unsettled stays explicit.
pub(crate) fn validate_retained(
    definition: &SavedCheckDefinition,
    detail: &Value,
    outcome: &str,
    evaluation_id: &str,
) -> Result<()> {
    validate_inspection(
        inspect(definition, detail, outcome, evaluation_id).as_ref(),
        outcome,
    )?;
    detail
        .as_object()
        .context("saved-check detail must be an object")?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::saved_check::{SavedCheckOutcome, evaluate_read_only_with_rows_at};
    use chrono::Utc;
    use rusqlite::Connection;

    fn definition(sql: &str, capture: bool) -> SavedCheckDefinition {
        let mut value = json!({"schema":"nq.saved-check-definition/v1", "reference":"observer.tuple",
            "source_identity":"monitor:ordinary-observer", "currentness_seconds":60,
            "name":"Observer tuple", "sql_text":sql, "mode":"empty",
            "threshold":null, "column":null, "description":null});
        if capture {
            value["row_evidence"] = json!("selected_rows_v1");
        }
        serde_json::from_value(value).unwrap()
    }

    fn read(sql: &str, capture: bool) -> (SavedCheckOutcome, Option<SelectedRows>) {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("source.sqlite");
        drop(Connection::open(&path).unwrap());
        let now = Utc::now();
        evaluate_read_only_with_rows_at(&definition(sql, capture), &path, now, now).unwrap()
    }

    #[test]
    fn exact_complete_detail_persistence_boundary_is_inclusive_then_refuses() {
        let definition = definition("SELECT value AS x FROM source_value", true);
        let definition_document = CanonicalDocument::from_serializable(&definition).unwrap();
        let binding = json!({"definition_digest":definition_document.digest(),
            "target_reference":"/removed/source.sqlite","source_identity":"monitor:ordinary-observer",
            "currentness_seconds":60,"source_observed_at_assertion":"2026-09-14T12:00:00Z"});
        ensure_refusal_fits(&binding).unwrap();
        // Independently counted canonical detail overhead is 965 ASCII bytes.
        for (value_bytes, expected, length) in [
            (31802, "passed", 32767),
            (31803, "passed", 32768),
            (31804, "refused", 0),
        ] {
            let mut payload = SelectedRows::new(vec!["x".into()]);
            payload.rows.push(vec![Cell::Text("x".repeat(value_bytes))]);
            let evidence = retain(
                payload,
                "eval-size",
                &binding,
                "2026-09-14T12:00:05Z",
                "passed",
            )
            .unwrap();
            let detail = json!({"binding":binding,"read_attempted_at":"2026-09-14T12:00:05Z","refusal_reason":null,"row_evidence":evidence});
            let (outcome, detail, document) = terminal_detail("passed", detail).unwrap();
            assert_eq!(outcome, expected);
            if expected == "passed" {
                assert_eq!(document.as_bytes().len(), length);
            } else {
                assert!(detail.get("row_evidence").is_none());
            }
            let mut store = Store::initialize_in_memory().unwrap();
            store
                .install_saved_check(&nq_store::SavedCheckDefinitionInput {
                    definition_id: "definition-size".into(),
                    stable_reference: definition.reference.clone(),
                    definition_digest: definition_document.digest().into(),
                    definition: definition_document.clone(),
                    installed_at: "2026-09-14T12:00:00Z".into(),
                })
                .unwrap();
            store
                .claim_saved_check_evaluation(
                    "definition-size",
                    "eval-size",
                    "2026-09-14T12:00:01Z",
                    &CanonicalDocument::from_serializable(&json!({"binding":binding})).unwrap(),
                )
                .unwrap();
            store
                .append_saved_check_event(&nq_store::SavedCheckEventInput {
                    definition_id: "definition-size".into(),
                    event_number: 0,
                    occurred_at: "2026-09-14T12:00:05Z".into(),
                    outcome: outcome.into(),
                    detail: document,
                    evaluation_id: Some("eval-size".into()),
                })
                .unwrap();
            assert_eq!(
                store
                    .saved_check_event_by_evaluation_id("eval-size")
                    .unwrap()
                    .unwrap()
                    .outcome,
                expected
            );
        }
        let oversized_binding = json!({"target_reference":"x".repeat(32768)});
        assert!(ensure_refusal_fits(&oversized_binding).is_err());
    }

    #[test]
    fn typed_rows_preserve_scalar_values_and_column_positions() {
        let (outcome, rows) = read(
            "SELECT NULL AS n,9223372036854775807 AS hi,-9223372036854775808 AS lo,-0.0 AS z,'a'||char(0)||'é' AS t,x'00ff' AS b",
            true,
        );
        assert_eq!(outcome, SavedCheckOutcome::Passed);
        let rows = rows.unwrap();
        assert_eq!(
            serde_json::to_value(&rows).unwrap(),
            json!({
                "schema":"nq.saved-check-selected-rows/v1", "columns":["n","hi","lo","z","t","b"],
                "rows":[[{"type":"null"},{"type":"integer","value":"9223372036854775807"},
                    {"type":"integer","value":"-9223372036854775808"},{"type":"real","value":"8000000000000000"},
                    {"type":"text","value":"a\u{0}é"},{"type":"blob","value":"00ff"}]]
            })
        );
        let bytes = rows.document().unwrap();
        let restored: SelectedRows = serde_json::from_slice(bytes.as_bytes()).unwrap();
        assert_eq!(restored, rows);
        assert!(read("SELECT 1", false).1.is_none());
        let duplicate = read("SELECT 1 AS x,2 AS x", true).1.unwrap();
        assert_eq!(duplicate.columns, vec!["x", "x"]);
        assert_eq!(
            duplicate.rows[0],
            vec![Cell::Integer("1".into()), Cell::Integer("2".into())]
        );
    }

    #[test]
    fn row_column_and_serialized_byte_overflow_refuse_without_partial_rows() {
        let query = |count| {
            format!(
                "WITH RECURSIVE s(v) AS (VALUES(1) UNION ALL SELECT v+1 FROM s WHERE v<{count}) SELECT v FROM s"
            )
        };
        assert_eq!(read(&query(64), true).1.unwrap().rows.len(), 64);
        assert_eq!(
            read(&query(65), true),
            (SavedCheckOutcome::Refused("row_evidence_row_limit"), None)
        );
        let columns = |count| {
            format!(
                "SELECT {}",
                (0..count)
                    .map(|i| format!("{i} AS c{i}"))
                    .collect::<Vec<_>>()
                    .join(",")
            )
        };
        assert_eq!(read(&columns(64), true).1.unwrap().columns.len(), 64);
        assert_eq!(
            read(&columns(65), true),
            (
                SavedCheckOutcome::Refused("row_evidence_column_limit"),
                None
            )
        );
        let exact = read("SELECT printf('%0*d',65438,0) AS x", true).1.unwrap();
        assert_eq!(exact.document().unwrap().as_bytes().len(), 65536);
        assert_eq!(
            read("SELECT printf('%0*d',65439,0) AS x", true),
            (SavedCheckOutcome::Refused("row_evidence_byte_limit"), None)
        );
        assert_eq!(
            read("SELECT CAST(x'80' AS TEXT)", true),
            (
                SavedCheckOutcome::Refused("row_evidence_unsupported_value"),
                None
            )
        );
        assert_eq!(
            read("SELECT CAST(x'80' AS TEXT)", false).0,
            SavedCheckOutcome::Passed
        );
    }

    #[test]
    fn shared_monitor_vector_retains_unknown_unreachable_and_original_time() {
        let vector: Value = serde_json::from_str(include_str!(
            "../../../fixtures/host-duty-row-custody-v1.json"
        ))
        .unwrap();
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("source.sqlite");
        let connection = Connection::open(&path).unwrap();
        connection.execute_batch("CREATE TABLE host_duty_observations(schema TEXT,host_id TEXT,instance_id TEXT,boot_id TEXT,source_observed_at REAL,source_state TEXT,source_sha256 TEXT,source_detail TEXT,telemetry_json TEXT,exported_at REAL)").unwrap();
        for case in vector["cases"].as_array().unwrap() {
            connection
                .execute("DELETE FROM host_duty_observations", [])
                .unwrap();
            let values = case["values"]
                .as_array()
                .unwrap()
                .iter()
                .map(|value| match value {
                    Value::Null => rusqlite::types::Value::Null,
                    Value::String(value) => rusqlite::types::Value::Text(value.clone()),
                    Value::Number(value) => rusqlite::types::Value::Real(value.as_f64().unwrap()),
                    _ => panic!("unsupported literal vector value"),
                })
                .collect::<Vec<_>>();
            connection
                .execute(
                    "INSERT INTO host_duty_observations VALUES (?,?,?,?,?,?,?,?,?,?)",
                    rusqlite::params_from_iter(values),
                )
                .unwrap();
            let published = chrono::DateTime::<Utc>::from_timestamp(1005, 500_000_000).unwrap();
            let now = chrono::DateTime::<Utc>::from_timestamp(1010, 0).unwrap();
            let mut definition = definition(vector["select_sql"].as_str().unwrap(), true);
            definition.source_identity =
                "monitor:host-duty/fatbot/constellation.host_duty_observation.v1".into();
            let result =
                evaluate_read_only_with_rows_at(&definition, &path, published, now).unwrap();
            assert_eq!(result.0, SavedCheckOutcome::Passed);
            let selected = result.1.unwrap();
            let payload = serde_json::to_value(&selected).unwrap();
            assert_eq!(payload["columns"], vector["columns"]);
            assert_eq!(payload["rows"][0], case["selected_row"]);
            let binding = json!({"definition_digest":CanonicalDocument::from_serializable(&definition).unwrap().digest(),
                "source_identity":definition.source_identity,"currentness_seconds":60,
                "target_reference":"/removed/snapshot.sqlite","source_observed_at_assertion":published.to_rfc3339()});
            let evidence = retain(
                selected,
                case["name"].as_str().unwrap(),
                &binding,
                &now.to_rfc3339(),
                "passed",
            )
            .unwrap();
            assert_eq!(
                evidence["binding"]["source_observed_at_assertion"],
                "1970-01-01T00:16:45.500+00:00"
            );
            assert_eq!(evidence["read_attempted_at"], "1970-01-01T00:16:50+00:00");
            if case["name"] == "missing" {
                assert_eq!(evidence["payload"]["rows"][0][4], json!({"type":"null"}));
            }
        }
    }

    #[test]
    fn inspection_detects_missing_corrupt_and_substituted_occurrence_material() {
        let definition = definition("SELECT 1", true);
        let binding = json!({"definition_digest":CanonicalDocument::from_serializable(&definition).unwrap().digest(),
            "target_reference":"/removed/source.sqlite", "source_identity":"monitor:ordinary-observer",
            "currentness_seconds":60, "source_observed_at_assertion":"2026-09-14T12:00:00Z"});
        let mut detail = json!({"binding":binding,"read_attempted_at":"2026-09-14T12:00:05Z"});
        assert_eq!(
            inspect(&definition, &detail, "passed", "eval-a").unwrap()["state"],
            "absent"
        );
        assert!(validate_retained(&definition, &detail, "passed", "eval-a").is_err());
        assert!(validate_retained(&definition, &detail, "claimed", "eval-a").is_ok());
        assert!(validate_retained(&definition, &detail, "refused", "eval-a").is_ok());
        detail["row_evidence"] = retain(
            read("SELECT 1", true).1.unwrap(),
            "eval-a",
            &binding,
            "2026-09-14T12:00:05Z",
            "passed",
        )
        .unwrap();
        assert_eq!(
            inspect(&definition, &detail, "passed", "eval-a").unwrap()["state"],
            "valid"
        );
        assert_eq!(
            inspect(&definition, &detail, "passed", "eval-b").unwrap()["state"],
            "corrupt"
        );
        let mut changed_definition = definition.clone();
        changed_definition.source_identity = "different:observer".into();
        assert_eq!(
            inspect(&changed_definition, &detail, "passed", "eval-a").unwrap()["state"],
            "corrupt"
        );
        for (field, replacement) in [
            ("payload_sha256", json!("sha256:wrong")),
            ("read_attempted_at", json!("2026-09-14T12:00:06Z")),
            ("outcome", json!("failed")),
            ("binding", json!({"source_identity":"changed"})),
        ] {
            let mut changed = detail.clone();
            changed["row_evidence"][field] = replacement;
            assert_eq!(
                inspect(&definition, &changed, "passed", "eval-a").unwrap()["state"],
                "corrupt"
            );
        }
        let mut changed = detail;
        changed["row_evidence"]["payload"]["rows"][0][0]["value"] = json!("2");
        assert_eq!(
            inspect(&definition, &changed, "passed", "eval-a").unwrap()["state"],
            "corrupt"
        );
    }
}
