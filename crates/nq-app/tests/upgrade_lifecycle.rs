//! Two real executables on one retained store. The published package bytes
//! can replace the Cargo-built successor through NQ_UPGRADE_SUCCESSOR.

use std::collections::BTreeMap;
use std::env;
use std::fs::{self, Permissions};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use nq_store::{CanonicalDocument, NotificationInput, Store};
use rusqlite::types::Value as SqlValue;
use serde_json::{Value, json};

const WATCHERS: [&str; 3] = ["upgrade-a", "upgrade-b", "upgrade-c"];
const COLLECTION: &[&str] = &[
    "watcher_runs",
    "provider_intake_attempts",
    "provider_intake_acknowledgments",
    "raw_submissions",
    "admitted_reports",
    "evaluation_runs",
    "finding_events",
    "finding_evidence",
    "status_events WHERE run_id IS NOT NULL",
];
const CUSTODY: &[&str] = &[
    "notification_outbox",
    "notification_delivery_intents",
    "notification_delivery_events",
    "saved_check_definitions",
    "saved_check_events",
    "maintenance_declarations",
    "local_successor_acquisition_intents",
    "local_successor_acquisition_events",
    "diagnostic_artifact_commitments",
    "diagnostic_artifact_payloads",
];
type Rows = BTreeMap<&'static str, Vec<Vec<SqlValue>>>;

struct Fixture {
    root: tempfile::TempDir,
    config: PathBuf,
    database: PathBuf,
    _helper_fixture: Option<tempfile::TempDir>,
}

impl Fixture {
    fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        let script_dir = env::var_os("NQ_UPGRADE_HELPER_DIR");
        let helper_fixture = script_dir
            .as_ref()
            .map(|parent| tempfile::tempdir_in(parent).unwrap());
        let script = helper_fixture
            .as_ref()
            .unwrap_or(&root)
            .path()
            .join("host_load.py");
        if let Some(directory) = helper_fixture.as_ref() {
            fs::set_permissions(directory.path(), Permissions::from_mode(0o755)).unwrap();
        }
        fs::write(&script, include_str!("fixtures/host_load.py")).unwrap();
        fs::set_permissions(&script, Permissions::from_mode(0o644)).unwrap();
        let config = root.path().join("nq.toml");
        let load = root.path().join("load");
        // Keep the store private even when separate helper UIDs are in use.
        // They can traverse this directory and reach the named inputs only.
        let state = root.path().join("state");
        fs::create_dir(&state).unwrap();
        fs::set_permissions(&state, Permissions::from_mode(0o700)).unwrap();
        let database = state.join("nq.db");
        let production_account = env::var("NQ_UPGRADE_HELPER_ACCOUNT").ok();
        assert_eq!(production_account.is_some(), helper_fixture.is_some());
        let account = production_account
            .clone()
            .unwrap_or_else(|| nix::unistd::geteuid().as_raw().to_string());
        fs::set_permissions(root.path(), Permissions::from_mode(0o711)).unwrap();
        fs::write(&load, "8.0\n").unwrap();
        fs::set_permissions(&load, Permissions::from_mode(0o644)).unwrap();
        let mut content = format!(
            "schema = \"nq.config.v1\"\ndatabase_path = {database:?}\nsocket_path = {socket:?}\nadmissions_dir = {admissions:?}\nhelper_runtime_dir = {runtime:?}\n",
            socket = state.join("nqd.sock"),
            admissions = state.join("admissions"),
            runtime = state.join("helpers"),
        );
        content.push_str("\n[retention]\nbyte_ceiling = 16777216\nreserve_bytes = 1048576\nauxiliary_bytes = 1048576\n");
        for watcher in WATCHERS {
            let cursor_log = root.path().join(watcher);
            fs::write(&cursor_log, "").unwrap();
            fs::set_permissions(&cursor_log, Permissions::from_mode(0o644)).unwrap();
            if let Some(account) = &production_account {
                let uid = nix::unistd::User::from_name(account).unwrap().unwrap().uid;
                nix::unistd::chown(&cursor_log, Some(uid), None).unwrap();
            }
            content.push_str(&format!(
                r#"
[[watchers]]
instance_id = "{watcher}"
subject = "host:{watcher}"
scope = {{ kind = "host", value = {{ id = "{watcher}" }} }}
vantage = {{ kind = "local", value = {{}} }}
capability_ceiling = ["read_procfs", "read_system_info"]
checkpoint_policy = "advance_after_admission"

[watchers.command]
executable = "/usr/bin/python3"
args = [{script:?}]
env = {{ NQ_TEST_LOAD_FILE = {load:?}, NQ_TEST_CURSOR_LOG = {cursor_log:?} }}
execution_account = "{account}"
allow_same_identity_in_debug = {debug}
working_directory = "/usr"

[watchers.schedule]
interval_seconds = 3600
deadline_ms = 30000
retry_backoff_seconds = 1
max_retry_backoff_seconds = 10
jitter_seconds = 0

[watchers.profile]
id = "nq.host"
version = 1
"#,
                debug = production_account.is_none(),
            ));
        }
        fs::write(&config, content).unwrap();
        // The qualified helper path is stable for both binaries and branches.
        Self {
            root,
            config,
            database,
            _helper_fixture: helper_fixture,
        }
    }

    fn run(&self, nq: &Path, args: &[&str]) -> Output {
        Command::new(nq)
            .arg("--config")
            .arg(&self.config)
            .arg("--json")
            .args(args)
            .env("RUST_LOG", "info")
            .env("NO_COLOR", "1")
            .output()
            .unwrap()
    }

    fn success(&self, nq: &Path, args: &[&str]) -> Value {
        let output = self.run(nq, args);
        assert!(
            output.status.success(),
            "{nq:?} {args:?}: {}",
            transcript(&output)
        );
        serde_json::from_slice(&output.stdout).unwrap()
    }

    fn rows(&self, tables: &[&'static str]) -> Rows {
        let connection = self.read();
        tables
            .iter()
            .map(|&table| {
                let mut query = connection
                    .prepare(&format!("SELECT * FROM {table} ORDER BY rowid"))
                    .unwrap();
                let columns = query.column_count();
                let rows = query
                    .query_map([], |row| {
                        (0..columns).map(|column| row.get(column)).collect()
                    })
                    .unwrap();
                (table, rows.collect::<Result<Vec<_>, _>>().unwrap())
            })
            .collect()
    }

    fn read(&self) -> rusqlite::Connection {
        rusqlite::Connection::open_with_flags(
            &self.database,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )
        .unwrap()
    }

    fn cursor_log(&self, watcher: &str) -> String {
        fs::read_to_string(self.root.path().join(watcher)).unwrap()
    }

    fn history_lock(&self, watcher: &str, admission: &Value) -> PathBuf {
        self.database
            .parent()
            .unwrap()
            .join("admissions/history")
            .join(watcher)
            .join(admission["admission_id"].as_str().unwrap())
            .join(format!("{watcher}.json"))
    }

    fn assert_collected(&self, watcher: &str, admission: &Value, digest: &str, cursor: u32) {
        let read = self.read();
        let (admission_id, evaluator, bound_evaluator, binding_digest, checkpoint): (
            String,
            String,
            String,
            String,
            Vec<u8>,
        ) = read
            .query_row(
                "SELECT r.admission_id, e.evaluator_artifact_digest, a.evaluator_artifact_digest,
                    r.binding_digest, p.next_checkpoint_json
             FROM watcher_runs r
             JOIN admission_records a USING (admission_id)
             JOIN evaluation_runs e ON e.trigger_run_id=r.run_id
             JOIN provider_intake_acknowledgments k USING (run_id)
             JOIN raw_submissions s USING (run_id)
             JOIN admitted_reports p USING (submission_id)
             WHERE r.instance_id=?1 ORDER BY e.evaluation_sequence DESC LIMIT 1",
                [watcher],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                    ))
                },
            )
            .unwrap_or_else(|error| {
                panic!("expected a committed admitted run for {watcher}: {error}")
            });
        assert_eq!(admission_id, admission["admission_id"]);
        assert_eq!(binding_digest, admission["binding_digest"]);
        assert_eq!(evaluator, digest);
        assert_eq!(bound_evaluator, digest);
        assert_eq!(
            serde_json::from_slice::<Value>(&checkpoint).unwrap(),
            cursor + 1
        );
        assert_eq!(
            self.cursor_log(watcher).lines().last().unwrap(),
            cursor.to_string()
        );
    }
}

fn transcript(output: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

fn snapshot_preserved(fixture: &Fixture, before: &Rows) {
    let tables: Vec<_> = before.keys().copied().collect();
    for (table, after) in fixture.rows(&tables) {
        assert!(
            after.starts_with(&before[table]),
            "retained rows changed in {table}"
        );
    }
}

fn digest(path: &Path) -> String {
    nq_protocol::sha256_bytes(&fs::read(path).unwrap()).into_string()
}

fn drift(log: &str, watcher: &str, admitted: &str, running: &str) -> bool {
    log.contains("EvaluatorArtifactDrift")
        && log.contains(admitted)
        && log.contains(running)
        && log.contains(&format!("watcher rotate {watcher}"))
}

fn readiness(log: &str, watcher: &str, ready: bool) -> bool {
    log.lines().any(|line| {
        line.contains("collection binding readiness")
            && line.contains(&format!("instance={watcher} ready={ready}"))
            && (ready || line.contains("code=\"EvaluatorArtifactDrift\""))
    })
}

fn rotate(fixture: &Fixture, nq: &Path, watcher: &str) -> Value {
    let before =
        fixture.rows(&[COLLECTION, CUSTODY, &["finding_current", "status_current"]].concat());
    let receipt = fixture.success(nq, &["watcher", "rotate", watcher]);
    assert_eq!(receipt["outcome"], "activated");
    assert_eq!(receipt["instance_id"], watcher);
    assert_eq!(receipt["previous_lock_archived"], true);
    assert_eq!(
        before,
        fixture.rows(&[COLLECTION, CUSTODY, &["finding_current", "status_current"]].concat())
    );
    println!("rotate {receipt}");
    receipt
}

fn rollback(fixture: &Fixture, nq: &Path, watcher: &str, admission: &Value) {
    let before = fixture.rows(
        &[
            COLLECTION,
            CUSTODY,
            &["admission_records", "finding_current", "status_current"],
        ]
        .concat(),
    );
    let lock = fixture.history_lock(watcher, admission);
    let receipt = fixture.success(
        nq,
        &["watcher", "rollback", watcher, lock.to_str().unwrap()],
    );
    assert_eq!(receipt["outcome"], "rolled_back");
    assert_eq!(receipt["instance_id"], watcher);
    assert_eq!(receipt["admission_id"], admission["admission_id"]);
    assert_eq!(receipt["binding_digest"], admission["binding_digest"]);
    assert_eq!(
        before,
        fixture.rows(
            &[
                COLLECTION,
                CUSTODY,
                &["admission_records", "finding_current", "status_current"]
            ]
            .concat()
        )
    );
    println!("rollback {receipt}");
}

#[test]
#[ignore = "requires the pinned predecessor executable in NQ_UPGRADE_PREDECESSOR"]
fn retained_store_upgrade_and_rollback() {
    let old = PathBuf::from(env::var_os("NQ_UPGRADE_PREDECESSOR").expect("predecessor executable"));
    let new = PathBuf::from(
        env::var_os("NQ_UPGRADE_SUCCESSOR").unwrap_or_else(|| env!("CARGO_BIN_EXE_nq").into()),
    );
    let old_digest = digest(&old);
    let new_digest = digest(&new);
    assert_ne!(old_digest, new_digest);
    println!("predecessor {old:?} {old_digest}; successor {new:?} {new_digest}");
    let fixture = Fixture::new();
    fixture.success(&old, &["init"]);
    let admissions = WATCHERS.map(|watcher| {
        let receipt = fixture.success(&old, &["watcher", "admit", watcher]);
        assert_eq!(receipt["outcome"], "activated");
        let diagnostic = fixture.success(&old, &["diagnostics", "execute", watcher]);
        println!(
            "predecessor diagnostic {watcher}: {}",
            diagnostic["outcome"]
        );
        fixture.assert_collected(watcher, &receipt, &old_digest, 0);
        receipt
    });
    seed_custody(&fixture, &old);
    let predecessor = fixture.rows(&[COLLECTION, CUSTODY, &["admission_records"]].concat());
    let custody = fixture.rows(CUSTODY);
    fixture.success(&new, &["admin", "validate", "--full"]);

    // Collect directly, then through the daemon startup and scheduler normal
    // entry points. Collect both observations before asserting so a baseline
    // run exposes either missing protection.
    let cursor_before = WATCHERS.map(|watcher| fixture.cursor_log(watcher));
    let refused = fixture.run(&new, &["collect", WATCHERS[0]]);
    let daemon = fixture.run(&new, &["daemon", "--once"]);
    let refusal_log = transcript(&refused);
    let startup_log = transcript(&daemon);
    let cursor_after = WATCHERS.map(|watcher| fixture.cursor_log(watcher));
    assert_eq!(
        fixture.rows(&[COLLECTION, CUSTODY, &["admission_records"]].concat()),
        predecessor
    );
    assert!(
        !refused.status.success()
            && drift(&refusal_log, WATCHERS[0], &old_digest, &new_digest)
            && !daemon.status.success()
            && WATCHERS
                .iter()
                .all(|watcher| readiness(&startup_log, watcher, false))
            && cursor_before == cursor_after,
        "expected actionable refusal, unready bindings and zero dispatches\nCLI: {refusal_log}\ndaemon: {startup_log}\nhelper logs before: {cursor_before:?}, after: {cursor_after:?}"
    );
    println!("preflight passed: both digests, no helper dispatch, no collection writes");

    // First interruption: activate two watchers, commit using the new
    // executable, then take the predecessor continuation back to all-old.
    let partial = [
        rotate(&fixture, &new, WATCHERS[0]),
        rotate(&fixture, &new, WATCHERS[1]),
    ];
    let cursor_before = fixture.cursor_log(WATCHERS[2]);
    let mixed = fixture.run(&new, &["daemon", "--once"]);
    let log = transcript(&mixed);
    assert!(!mixed.status.success(), "{log}");
    assert!(readiness(&log, WATCHERS[0], true), "{log}");
    assert!(readiness(&log, WATCHERS[1], true), "{log}");
    assert!(readiness(&log, WATCHERS[2], false), "{log}");
    assert!(drift(&log, WATCHERS[2], &old_digest, &new_digest), "{log}");
    assert_eq!(fixture.cursor_log(WATCHERS[2]), cursor_before);
    for index in 0..2 {
        fixture.assert_collected(WATCHERS[index], &partial[index], &new_digest, 0);
    }
    let before_reverse_refusal = fixture.rows(COLLECTION);
    let refused = fixture.run(&old, &["collect", WATCHERS[0]]);
    assert!(
        !refused.status.success() && transcript(&refused).contains("uses evaluator artifact"),
        "{}",
        transcript(&refused)
    );
    assert_eq!(fixture.rows(COLLECTION), before_reverse_refusal);
    fixture.success(&old, &["collect", WATCHERS[2]]);
    fixture.assert_collected(WATCHERS[2], &admissions[2], &old_digest, 1);
    for index in 0..2 {
        rollback(&fixture, &old, WATCHERS[index], &admissions[index]);
        fixture.success(&old, &["collect", WATCHERS[index]]);
        fixture.assert_collected(WATCHERS[index], &admissions[index], &old_digest, 1);
    }
    fixture.success(&old, &["admin", "validate", "--full"]);
    snapshot_preserved(&fixture, &predecessor);
    assert_eq!(fixture.rows(CUSTODY), custody);
    println!("partial cut reversed with both successor commits retained");

    // Second interruption: leave one rotation uncommitted, then finish all
    // rotations and admit successor work on every watcher.
    let first = rotate(&fixture, &new, WATCHERS[0]);
    let interrupted = fixture.run(&new, &["collect", WATCHERS[2]]);
    assert!(
        !interrupted.status.success()
            && drift(
                &transcript(&interrupted),
                WATCHERS[2],
                &old_digest,
                &new_digest
            )
    );
    let newer = [
        first,
        rotate(&fixture, &new, WATCHERS[1]),
        rotate(&fixture, &new, WATCHERS[2]),
    ];
    let all = fixture.run(&new, &["daemon", "--once"]);
    let log = transcript(&all);
    assert!(all.status.success(), "{log}");
    for (index, watcher) in WATCHERS.iter().enumerate() {
        assert!(readiness(&log, watcher, true), "{log}");
        fixture.assert_collected(watcher, &newer[index], &new_digest, 0);
    }
    fixture.success(&new, &["collect", WATCHERS[0]]);
    fixture.assert_collected(WATCHERS[0], &newer[0], &new_digest, 1);
    fixture.success(&new, &["admin", "validate", "--full"]);
    snapshot_preserved(&fixture, &predecessor);
    let successor = fixture.rows(&[COLLECTION, CUSTODY, &["admission_records"]].concat());
    println!("all rotated watchers collected with new admissions and independent cursors");

    // Re-activate the old locks with the old executable, without restoring
    // a backup. The old cursor on each watcher resumes at two.
    for (index, watcher) in WATCHERS.iter().enumerate() {
        rollback(&fixture, &old, watcher, &admissions[index]);
        fixture.success(&old, &["collect", watcher]);
        fixture.assert_collected(watcher, &admissions[index], &old_digest, 2);
    }
    fixture.success(&old, &["admin", "validate", "--full"]);
    fixture.success(&new, &["admin", "validate", "--full"]);
    snapshot_preserved(&fixture, &successor);
    assert_eq!(fixture.rows(CUSTODY), custody);
    println!("predecessor resumed on the same store and validated both generations");
}

fn seed_custody(fixture: &Fixture, old: &Path) {
    let now = chrono::Utc::now();
    let at = now.to_rfc3339();
    let definition_path = fixture.root.path().join("saved-check.json");
    let definition = json!({
        "schema": "nq.saved-check-definition/v1",
        "reference": "upgrade-check",
        "name": "Upgrade fixture",
        "source_identity": "upgrade-source",
        "currentness_seconds": 120,
        "sql_text": "SELECT 1",
        "mode": "non_empty"
    });
    fs::write(&definition_path, definition.to_string()).unwrap();
    fixture.success(
        old,
        &[
            "saved-check",
            "install",
            "--definition",
            definition_path.to_str().unwrap(),
        ],
    );

    // Use the same store APIs as the producers to leave custody at their
    // interruption windows. No delivery or source query is performed.
    let mut store = Store::open(&fixture.database).unwrap();
    let document = |value: Value| CanonicalDocument::from_serializable(&value).unwrap();
    let check = store
        .saved_check_definition("upgrade-check")
        .unwrap()
        .unwrap();
    assert!(
        store
            .claim_saved_check_evaluation(
                &check.definition_id,
                "interrupted-check",
                &at,
                &document(json!({"binding": {
                    "definition_digest": check.definition_digest,
                    "target_reference": fixture.root.path().join("source.db"),
                    "source_identity": "upgrade-source",
                    "currentness_seconds": 120,
                    "source_observed_at_assertion": at
                }}))
            )
            .unwrap()
    );

    let finding_event_id: String = fixture
        .read()
        .query_row(
            "SELECT event_id FROM finding_events WHERE event_kind='opened' LIMIT 1",
            [],
            |row| row.get(0),
        )
        .unwrap();
    store
        .enqueue_notification(&NotificationInput {
            notification_id: "pending-outbox".into(),
            idempotency_key: "pending-outbox".into(),
            finding_event_id: Some(finding_event_id),
            destination_kind: "fixture".into(),
            payload: document(json!({"fixture":"outbox"})),
            available_at: at.clone(),
            max_attempts: 2,
            created_at: at.clone(),
        })
        .unwrap();

    let digest = nq_protocol::sha256_bytes(b"upgrade-fixture").into_string();
    for id in ["pending-delivery", "unknown-delivery"] {
        let intent = document(json!({
            "schema": "nq.notification_delivery_intent.v1",
            "attention_kind": "operator_assertion",
            "attention_receipt_digest": null,
            "stable_event_id": id,
            "attention_policy_id": "upgrade-fixture",
            "attention_policy_digest": digest,
            "transition_id": id,
            "route_reference": "fixture-route",
            "destination_identity": "local-inbox:fixture-route",
            "summary": "Fixture notification",
            "inspection_reference": "fixture://upgrade",
            "owner_receipt": null
        }));
        let payload = document(json!({"fixture":id}));
        store
            .retain_notification_delivery(
                &NotificationInput {
                    notification_id: id.into(),
                    idempotency_key: id.into(),
                    finding_event_id: None,
                    destination_kind: "local".into(),
                    payload: payload.clone(),
                    available_at: at.clone(),
                    max_attempts: 1,
                    created_at: at.clone(),
                },
                &nq_store::NotificationDeliveryIntentInput {
                    notification_id: id.into(),
                    stable_event_id: id.into(),
                    attention_kind: "operator_assertion".into(),
                    attention_receipt_digest: None,
                    attention_policy_id: "upgrade-fixture".into(),
                    attention_policy_digest: digest.clone(),
                    transition_id: id.into(),
                    route_reference: "fixture-route".into(),
                    destination_identity: "local-inbox:fixture-route".into(),
                    content_digest: payload.digest().into(),
                    intent,
                    created_at: at.clone(),
                },
            )
            .unwrap();
    }
    store
        .append_notification_delivery_event(&nq_store::NotificationDeliveryEventInput {
            notification_id: "unknown-delivery".into(),
            event_number: 1,
            occurred_at: at.clone(),
            outcome: "claimed".into(),
            detail: document(json!({})),
        })
        .unwrap();

    let maintenance = document(json!({
        "schema": "nq.maintenance-declaration/v1",
        "maintenance_id": "active-maintenance",
        "declared_by": "upgrade-fixture",
        "start_at": at,
        "end_at": (now + chrono::Duration::hours(1)).to_rfc3339(),
        "component": "fixture", "kind": "fixture", "subject": "fixture", "reason": "fixture"
    }));
    store
        .declare_maintenance(&nq_store::MaintenanceDeclarationInput {
            maintenance_id: "active-maintenance".into(),
            declaration_digest: maintenance.digest().into(),
            declaration: maintenance,
            declared_at: at,
        })
        .unwrap();

    let acquisition = "interrupted-local-successor";
    let run = "undispatched-run";
    let intake = "undispatched-intake";
    store
        .commit_local_successor_dispatch(&nq_store::LocalSuccessorAcquisitionIntentInput {
            acquisition_id: acquisition.into(),
            watcher_instance_id: WATCHERS[0].into(),
            watcher_semantic_digest: digest.clone(),
            selection_digest: digest.clone(),
            run_id: run.into(),
            intake_id: intake.into(),
            intent: document(json!({
                "schema": "nq.local_successor_acquisition_intent.v1",
                "acquisition_id": acquisition,
                "watcher_instance_id": WATCHERS[0],
                "watcher_semantic_digest": digest,
                "selection_digest": digest,
                "run_id": run,
                "intake_id": intake,
            })),
        })
        .unwrap();
}
