//! Actual CLI/store custody, replay, refusal and interrupted-read controls.
use std::os::unix::fs::DirBuilderExt;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

use chrono::Utc;
use rusqlite::Connection;
use serde_json::{Value, json};

struct Fixture {
    _root: tempfile::TempDir,
    config: PathBuf,
    database: PathBuf,
    source: PathBuf,
    definition: PathBuf,
}

impl Fixture {
    fn new(sql: &str) -> Self {
        let root = tempfile::tempdir().unwrap();
        let config = root.path().join("nq.toml");
        let database = root.path().join("nq.db");
        let source = root.path().join("source.sqlite");
        let definition = root.path().join("check.json");
        let admissions = root.path().join("admissions");
        let runtime = root.path().join("runtime");
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&admissions)
            .unwrap();
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&runtime)
            .unwrap();
        std::fs::write(&config, format!("schema = \"nq.config.v1\"\ndatabase_path = {:?}\nsocket_path = {:?}\nadmissions_dir = {:?}\nhelper_runtime_dir = {:?}\nwatchers = []\nnotification_routes = []\n", database, root.path().join("nq.sock"), admissions, runtime)).unwrap();
        drop(Connection::open(&source).unwrap());
        let fixture = Self {
            _root: root,
            config,
            database,
            source,
            definition,
        };
        fixture.checked(&["init"]);
        let definition = json!({"schema":"nq.saved-check-definition/v1", "reference":"tuple",
            "source_identity":"monitor:ordinary-observer", "currentness_seconds":300,
            "name":"Observer tuple", "sql_text":sql, "mode":"empty", "threshold":null,
            "column":null, "description":null, "row_evidence":"selected_rows_v1"});
        std::fs::write(
            &fixture.definition,
            serde_json::to_vec(&definition).unwrap(),
        )
        .unwrap();
        fixture.checked(&[
            "saved-check",
            "install",
            "--definition",
            fixture.definition.to_str().unwrap(),
        ]);
        fixture
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_nq"));
        command
            .arg("--config")
            .arg(&self.config)
            .arg("--json")
            .args(args);
        command
    }

    fn output(&self, args: &[&str]) -> Output {
        self.command(args).output().unwrap()
    }

    fn checked(&self, args: &[&str]) -> Value {
        let output = self.output(args);
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        serde_json::from_slice(&output.stdout).unwrap()
    }

    fn evaluate(&self, evaluation_id: &str, assertion: &str) -> Value {
        self.checked(&[
            "saved-check",
            "evaluate",
            "tuple",
            "--evaluation-id",
            evaluation_id,
            "--target",
            self.source.to_str().unwrap(),
            "--source-observed-at",
            assertion,
        ])
    }

    fn condition(&self, evaluation_id: &str) -> Value {
        self.checked(&[
            "saved-check",
            "condition",
            "--evaluation-id",
            evaluation_id,
            "--component",
            "observer",
            "--kind",
            "snapshot-custody",
            "--subject",
            "fixture",
            "--at",
            &Utc::now().to_rfc3339(),
        ])
    }

    fn substitute_terminal(&self, evaluation_id: &str, detail: &Value) {
        let connection = Connection::open(&self.database).unwrap();
        let trigger: String = connection
            .query_row(
                "SELECT sql FROM sqlite_schema WHERE name='immutable_saved_check_events_update'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        connection
            .execute_batch("DROP TRIGGER immutable_saved_check_events_update")
            .unwrap();
        connection.execute("UPDATE saved_check_events SET detail_json=? WHERE evaluation_id=? AND outcome='passed'", rusqlite::params![serde_json::to_vec(detail).unwrap(), evaluation_id]).unwrap();
        connection.execute_batch(&trigger).unwrap();
    }
}

#[test]
fn review_complete_terminal_detail_limit_settles_refusal_and_replay() {
    let fixture = Fixture::new("SELECT value FROM source_value");
    let source = Connection::open(&fixture.source).unwrap();
    source
        .execute_batch("CREATE TABLE source_value(value TEXT)")
        .unwrap();
    source
        .execute("INSERT INTO source_value VALUES (?)", ["x".repeat(31000)])
        .unwrap();
    let assertion = Utc::now().to_rfc3339();
    let near = fixture.evaluate("size-near-01", &assertion);
    assert_eq!(near["outcome"], "passed");
    let bytes = nq_protocol::canonical_json_bytes(&near["detail"]).unwrap();
    assert!(bytes.len() > 32000 && bytes.len() <= 32768);
    assert_eq!(near["row_evidence_inspection"]["state"], "valid");
    source
        .execute("UPDATE source_value SET value=?", ["x".repeat(40000)])
        .unwrap();
    let overflow = fixture.evaluate("size-over-01", &assertion);
    assert_eq!(overflow["outcome"], "refused");
    assert_eq!(
        overflow["detail"]["refusal_reason"],
        "row_evidence_terminal_detail_limit"
    );
    assert!(overflow["detail"].get("row_evidence").is_none());
    assert_eq!(overflow["row_evidence_inspection"]["state"], "absent");
    assert!(
        nq_protocol::canonical_json_bytes(&overflow["detail"])
            .unwrap()
            .len()
            <= 32768
    );
    drop(source);
    std::fs::remove_file(&fixture.source).unwrap();
    for (evaluation, expected) in [("size-near-01", near), ("size-over-01", overflow)] {
        let replay = fixture.evaluate(evaluation, &assertion);
        assert_eq!(replay["detail"], expected["detail"]);
        assert_eq!(replay["outcome"], expected["outcome"]);
        assert_eq!(replay["retained"], true);
    }
}

#[test]
fn review_original_claim_rejects_coherent_terminal_binding_substitution() {
    let fixture = Fixture::new("SELECT 'unknown' AS presence");
    let assertion = Utc::now().to_rfc3339();
    let first = fixture.evaluate("claim-bound", &assertion);
    let mut changed = first["detail"].clone();
    changed["binding"]["target_reference"] = json!("/different/source.sqlite");
    changed["binding"]["source_observed_at_assertion"] = json!("2000-01-01T00:00:00Z");
    changed["row_evidence"]["binding"] = changed["binding"].clone();
    fixture.substitute_terminal("claim-bound", &changed);
    let inspected = fixture.checked(&["saved-check", "result", "--evaluation-id", "claim-bound"]);
    assert_eq!(inspected["row_evidence_inspection"]["state"], "corrupt");
    assert_eq!(
        fixture.condition("claim-bound")["projection_state"],
        "refused"
    );
    let replay = fixture.output(&[
        "saved-check",
        "evaluate",
        "tuple",
        "--evaluation-id",
        "claim-bound",
        "--target",
        "/different/source.sqlite",
        "--source-observed-at",
        "2000-01-01T00:00:00Z",
    ]);
    assert!(!replay.status.success());
    let connection = Connection::open(&fixture.database).unwrap();
    let claim: Vec<u8> = connection.query_row("SELECT detail_json FROM saved_check_events WHERE evaluation_id='claim-bound' AND outcome='claimed'", [], |row| row.get(0)).unwrap();
    let claim: Value = serde_json::from_slice(&claim).unwrap();
    assert_eq!(claim["binding"], first["detail"]["binding"]);
}

#[test]
fn review_missing_original_claim_cannot_be_valid_custody() {
    let fixture = Fixture::new("SELECT 'unknown' AS presence");
    let assertion = Utc::now().to_rfc3339();
    fixture.evaluate("missing-claim", &assertion);
    let connection = Connection::open(&fixture.database).unwrap();
    let trigger: String = connection
        .query_row(
            "SELECT sql FROM sqlite_schema WHERE name='immutable_saved_check_events_delete'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    connection
        .execute_batch("DROP TRIGGER immutable_saved_check_events_delete")
        .unwrap();
    connection.execute("DELETE FROM saved_check_events WHERE evaluation_id='missing-claim' AND outcome='claimed'", []).unwrap();
    connection.execute_batch(&trigger).unwrap();
    let inspected = fixture.checked(&["saved-check", "result", "--evaluation-id", "missing-claim"]);
    assert_eq!(inspected["row_evidence_inspection"]["state"], "corrupt");
    assert_eq!(
        fixture.condition("missing-claim")["projection_state"],
        "refused"
    );
    let replay = fixture.output(&[
        "saved-check",
        "evaluate",
        "tuple",
        "--evaluation-id",
        "missing-claim",
        "--target",
        fixture.source.to_str().unwrap(),
        "--source-observed-at",
        &assertion,
    ]);
    assert!(!replay.status.success());
}

#[test]
fn cli_retains_exact_rows_and_replays_without_reopening_or_rebinding() {
    let fixture =
        Fixture::new("SELECT 'unknown' AS presence, 1000.25 AS original_at, x'00ff' AS raw");
    let assertion = Utc::now().to_rfc3339();
    let first = fixture.evaluate("tuple-1", &assertion);
    assert_eq!(first["outcome"], "passed");
    assert_eq!(first["row_evidence_inspection"]["state"], "valid");
    assert_eq!(
        first["detail"]["row_evidence"]["payload"]["rows"][0],
        json!([
        {"type":"text","value":"unknown"}, {"type":"real","value":"408f420000000000"},
        {"type":"blob","value":"00ff"}])
    );
    assert_eq!(
        first["detail"]["binding"]["source_observed_at_assertion"],
        assertion
    );
    assert_ne!(
        first["detail"]["read_attempted_at"],
        "1970-01-01T00:16:40.250Z"
    );
    assert_eq!(first["detail"]["row_evidence"]["evaluation_id"], "tuple-1");
    let inspected = fixture.checked(&["saved-check", "result", "--evaluation-id", "tuple-1"]);
    assert_eq!(inspected["detail"], first["detail"]);
    std::fs::remove_file(&fixture.source).unwrap();
    let replay = fixture.evaluate("tuple-1", &assertion);
    assert_eq!(replay["retained"], true);
    assert_eq!(replay["detail"], first["detail"]);
    assert_eq!(replay["row_evidence_inspection"]["state"], "valid");
    let changed = fixture.output(&[
        "saved-check",
        "evaluate",
        "tuple",
        "--evaluation-id",
        "tuple-1",
        "--target",
        fixture.source.to_str().unwrap(),
        "--source-observed-at",
        "2000-01-01T00:00:00Z",
    ]);
    assert!(!changed.status.success());
    let mut changed_definition: Value =
        serde_json::from_slice(&std::fs::read(&fixture.definition).unwrap()).unwrap();
    changed_definition["reference"] = json!("different-definition");
    changed_definition["sql_text"] = json!("SELECT 'reachable' AS presence");
    std::fs::write(
        &fixture.definition,
        serde_json::to_vec(&changed_definition).unwrap(),
    )
    .unwrap();
    fixture.checked(&[
        "saved-check",
        "install",
        "--definition",
        fixture.definition.to_str().unwrap(),
    ]);
    let changed = fixture.output(&[
        "saved-check",
        "evaluate",
        "different-definition",
        "--evaluation-id",
        "tuple-1",
        "--target",
        fixture.source.to_str().unwrap(),
        "--source-observed-at",
        &assertion,
    ]);
    assert!(!changed.status.success());
    let original = fixture.checked(&["saved-check", "result", "--evaluation-id", "tuple-1"]);
    assert_eq!(original["detail"], first["detail"]);
    let refused = fixture.evaluate("missing-source", &assertion);
    assert_eq!(refused["outcome"], "refused");
    assert_eq!(refused["row_evidence_inspection"]["state"], "absent");
    assert!(refused["detail"].get("row_evidence").is_none());
    let missing = fixture.checked(&["saved-check", "result", "--evaluation-id", "not-created"]);
    assert_eq!(missing["outcome"], "missing");
}

#[test]
fn killed_read_keeps_claim_unsettled_and_cannot_fabricate_row_custody() {
    let fixture = Fixture::new("SELECT name FROM sqlite_schema");
    let source = Connection::open(&fixture.source).unwrap();
    source
        .execute_batch("CREATE TABLE target(v); BEGIN EXCLUSIVE")
        .unwrap();
    let assertion = Utc::now().to_rfc3339();
    let mut child = fixture
        .command(&[
            "saved-check",
            "evaluate",
            "tuple",
            "--evaluation-id",
            "interrupted",
            "--target",
            fixture.source.to_str().unwrap(),
            "--source-observed-at",
            &assertion,
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(1);
    let observed_claim = loop {
        let outcome = Connection::open_with_flags(&fixture.database, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap()
            .query_row("SELECT outcome FROM saved_check_events WHERE evaluation_id='interrupted' ORDER BY event_number DESC LIMIT 1", [], |row| row.get::<_,String>(0)).ok();
        if outcome.as_deref() == Some("claimed") {
            break true;
        }
        if Instant::now() >= deadline || child.try_wait().unwrap().is_some() {
            break false;
        }
        std::thread::sleep(Duration::from_millis(5));
    };
    // Always reconcile the child before asserting, including a failed fixture.
    let _ = child.kill();
    let _ = child.wait().unwrap();
    source.execute_batch("ROLLBACK").unwrap();
    assert!(
        observed_claim,
        "read must have a retained claim before interruption"
    );
    let result = fixture.checked(&["saved-check", "result", "--evaluation-id", "interrupted"]);
    assert_eq!(result["outcome"], "claimed");
    assert_eq!(result["indeterminate"], true);
    assert_eq!(
        result["row_evidence_inspection"],
        json!({"state":"absent","reason":"evaluation_unsettled"})
    );
    assert!(result["detail"].get("row_evidence").is_none());
    let replay = fixture.evaluate("interrupted", &assertion);
    assert_eq!(replay["outcome"], "claimed");
    assert_eq!(replay["detail"], result["detail"]);
}

#[test]
fn cli_distinguishes_corrupt_from_absent_requested_evidence() {
    let fixture = Fixture::new("SELECT 'unreachable' AS presence");
    let first = fixture.evaluate("substitution", &Utc::now().to_rfc3339());
    let mut detail = first["detail"].clone();
    let store = Connection::open(&fixture.database).unwrap();
    // A campaign-owned substitution fixture bypasses the append-only update
    // trigger to exercise inspection; ordinary product writes cannot do this.
    let trigger: String = store
        .query_row(
            "SELECT sql FROM sqlite_schema WHERE name='immutable_saved_check_events_update'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    let substitute_detail = |detail: &Value| {
        store
            .execute_batch("DROP TRIGGER immutable_saved_check_events_update")
            .unwrap();
        store.execute("UPDATE saved_check_events SET detail_json=? WHERE evaluation_id='substitution' AND outcome='passed'", [serde_json::to_vec(detail).unwrap()]).unwrap();
        store.execute_batch(&trigger).unwrap();
    };
    detail["row_evidence"]["payload_sha256"] = json!(format!("sha256:{}", "0".repeat(64)));
    substitute_detail(&detail);
    let corrupt = fixture.checked(&["saved-check", "result", "--evaluation-id", "substitution"]);
    assert_eq!(corrupt["row_evidence_inspection"]["state"], "corrupt");
    let condition = fixture.checked(&[
        "saved-check",
        "condition",
        "--evaluation-id",
        "substitution",
        "--component",
        "observer",
        "--kind",
        "reachability",
        "--subject",
        "fatbot",
        "--at",
        &Utc::now().to_rfc3339(),
    ]);
    assert_eq!(condition["projection_state"], "refused");
    detail.as_object_mut().unwrap().remove("row_evidence");
    substitute_detail(&detail);
    let absent = fixture.checked(&["saved-check", "result", "--evaluation-id", "substitution"]);
    assert_eq!(absent["row_evidence_inspection"]["state"], "absent");
    assert_eq!(
        absent["row_evidence_inspection"]["reason"],
        "requested_evidence_missing"
    );
    substitute_detail(&first["detail"]);
    let trigger: String = store
        .query_row(
            "SELECT sql FROM sqlite_schema WHERE name='immutable_saved_check_definitions_update'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    store
        .execute_batch("DROP TRIGGER immutable_saved_check_definitions_update")
        .unwrap();
    store
        .execute(
            "UPDATE saved_check_definitions SET definition_digest=?",
            [format!("sha256:{}", "0".repeat(64))],
        )
        .unwrap();
    store.execute_batch(&trigger).unwrap();
    let changed_definition =
        fixture.checked(&["saved-check", "result", "--evaluation-id", "substitution"]);
    assert_eq!(
        changed_definition["row_evidence_inspection"]["state"],
        "corrupt"
    );
}
