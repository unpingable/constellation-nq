//! Black-box contract tests through the shipped `nq` binary.

use std::fs;
use std::path::Path;
use std::process::{Command, Output};

use serde_json::Value;

fn run(nq: &str, config: &Path, arguments: &[&str]) -> Output {
    Command::new(nq)
        .arg("--config")
        .arg(config)
        .args(arguments)
        .output()
        .expect("shipped nq binary must execute")
}

#[allow(clippy::needless_pass_by_value)]
fn success(output: Output) -> Value {
    assert!(
        output.status.success(),
        "command failed\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).expect("command output must be JSON")
}

#[test]
fn observation_check_reports_scope_without_opening_the_store() {
    let nq = env!("CARGO_BIN_EXE_nq");
    let directory = tempfile::tempdir().expect("temporary test directory");
    let root = directory.path();
    let config = root.join("nq.toml");
    let database = root.join("nq.db");
    fs::write(
        &config,
        format!(
            "schema = \"nq.config.v1\"\ndatabase_path = \"{}\"\nsocket_path = \"{}\"\nadmissions_dir = \"{}\"\nhelper_runtime_dir = \"{}\"\nwatchers = []\n",
            database.display(),
            root.join("nq.sock").display(),
            root.join("admissions").display(),
            root.join("helpers").display(),
        ),
    )
    .expect("write observation configuration");

    let normal = run(nq, &config, &["--json", "config", "check"]);
    let flags = &["--json", "config", "check", "--observation-only"];
    let observation = success(run(nq, &config, flags));
    assert!(!normal.status.success());
    assert!(String::from_utf8_lossy(&normal.stderr).contains("missing escalation policy"));
    assert_eq!(observation["scope"], "observation");
    assert_eq!(observation["observation_valid"], true);
    assert_eq!(observation["notification_policy_checked"], false);
    assert!(observation.get("valid").is_none());
    assert!(
        observation["config_digest"]
            .as_str()
            .unwrap()
            .starts_with("sha256:")
    );
    assert!(!database.exists());

    fs::write(&config, "schema = \"nq.config.v1\"\n").expect("write incomplete configuration");
    assert!(!run(nq, &config, flags).status.success());
}

#[test]
#[allow(clippy::too_many_lines)]
fn init_admit_collect_and_public_exports_use_only_shipped_surfaces() {
    let nq = std::env::var("NQ_E2E_BINARY").unwrap_or_else(|_| env!("CARGO_BIN_EXE_nq").to_owned());
    let nq = nq.as_str();
    let directory = tempfile::tempdir().expect("temporary test directory");
    let root = directory.path();
    let database = root.join("nq.db");
    let admissions = root.join("admissions");
    let helpers = root.join("helpers");
    let socket = root.join("nqd.sock");
    let config_path = root.join("nq.toml");
    let helper = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../helpers/python-conformance/nq_conformance_helper.py")
        .canonicalize()
        .expect("Python conformance helper");

    let config = format!(
        r#"schema = "nq.config.v1"
database_path = "{}"
socket_path = "{}"
admissions_dir = "{}"
helper_runtime_dir = "{}"

[[watchers]]
instance_id = "conformance.primary"
subject = "conformance:fixture-e2e"
scope = {{ kind = "fixture", value = {{ id = "fixture-e2e", nonce = "e2e-nonce" }} }}
vantage = {{ kind = "local", value = {{}} }}
capability_ceiling = []

[watchers.command]
executable = "{}"
execution_account = "{}"
allow_same_identity_in_debug = true
working_directory = "{}"

[watchers.profile]
id = "nq.conformance"
version = 1

[watchers.schedule]
interval_seconds = 60
jitter_seconds = 0
deadline_ms = 5000
retry_backoff_seconds = 1
max_retry_backoff_seconds = 10

[watchers.resources]
max_response_bytes = 1048576
max_stderr_bytes = 65536
max_observations = 4
max_address_space_bytes = 536870912
max_cpu_seconds = 60
max_processes = 32
max_open_files = 128
max_file_bytes = 67108864
"#,
        database.display(),
        socket.display(),
        admissions.display(),
        helpers.display(),
        helper.display(),
        nix::unistd::geteuid().as_raw(),
        root.display(),
    );
    fs::write(&config_path, config).expect("write test config");

    let corpus = success(run(nq, &config_path, &["protocol", "check"]));
    assert_eq!(corpus["schema"], "nq.protocol.conformance_receipt.v1");
    assert_eq!(corpus["fixtures_checked"], 12);

    let initialized = success(run(nq, &config_path, &["init"]));
    assert_eq!(initialized["initialized"], true);

    let tested_output = run(
        nq,
        &config_path,
        &["watcher", "test", "conformance.primary"],
    );
    if !tested_output.status.success()
        && String::from_utf8_lossy(&tested_output.stderr).contains("spawn_failed")
        && fs::read_to_string("/proc/self/attr/current")
            .is_ok_and(|profile| profile.contains("unpriv_bwrap"))
    {
        eprintln!("skipping helper execution: sandbox AppArmor denies executable memfds");
        return;
    }
    let tested = success(tested_output);
    assert_eq!(tested["outcome"], "tested");
    assert_eq!(tested["report_status"], "complete");

    let admitted = success(run(
        nq,
        &config_path,
        &["watcher", "admit", "conformance.primary"],
    ));
    assert_eq!(admitted["outcome"], "activated");
    assert!(admissions.join("conformance.primary.json").is_file());

    let collected_output = run(
        nq,
        &config_path,
        &["--json", "collect", "conformance.primary"],
    );
    assert!(
        collected_output.status.success(),
        "structured collection failed\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&collected_output.stdout),
        String::from_utf8_lossy(&collected_output.stderr)
    );
    let reopened = nq_core::decode_collection_outcome_ndjson(
        &collected_output.stdout,
        collected_output.stdout.len(),
    )
    .expect("shipped structured collection output must strictly reopen");
    let collected = serde_json::to_value(reopened).expect("reopened collection serializes");
    assert_eq!(collected["schema"], "nq.collection_outcome.v2");
    assert_eq!(collected["result"]["outcome"], "admitted");
    assert_eq!(collected["result"]["report_status"], "complete");
    assert_eq!(collected["result"]["evaluations"], serde_json::json!([]));

    // Query-only export joins the exact five-field evidence reference to
    // verified admission custody, with no second helper invocation.
    let store = nq_store::Store::open_read_only(&database).expect("read-only custody");
    let source = store
        .admitted_collection_for_run(collected["run_id"].as_str().expect("run id"))
        .expect("source query")
        .expect("admitted report");
    let report: nq_protocol::EvidenceReport =
        serde_json::from_slice(&source.canonical_json).expect("native report");
    let observation = report.observations.first().expect("source observation");
    let exact = serde_json::json!({"report_id":source.report_id,"report_sequence":source.report_sequence,"report_digest":source.semantic_digest,"observation_ordinal":observation.ordinal,"observed_at":observation.observed_at});
    let index = store
        .admitted_evidence_reference(
            &source.report_id,
            &source.semantic_digest,
            Some(observation.ordinal),
        )
        .unwrap()
        .unwrap();
    let indexed_at = observation
        .observed_at
        .to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
    assert_eq!(
        index.observation_observed_at.as_deref(),
        Some(indexed_at.as_str())
    );
    let intakes = store.provider_intakes_bounded(2, None).unwrap();
    let intake = &intakes[0];
    let connection = rusqlite::Connection::open_with_flags(
        &database,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .unwrap();
    let submission_id: String = connection
        .query_row(
            "SELECT submission_id FROM admitted_reports WHERE report_id=?1",
            [&source.report_id],
            |row| row.get(0),
        )
        .unwrap();
    let expected_projection = serde_json::json!({
        "intake_sequence": 1,
        "intake_id": intake.intake_id,
        "idempotency_key": intake.idempotency_key,
        "attempt_id": intake.attempt_id,
        "request_id": intake.request_id,
        "run_id": source.run_id,
        "submission_id": submission_id,
        "report_id": source.report_id,
        "report_semantic_digest": source.semantic_digest,
        "replay_digest": intake.replay_digest,
        "intake_digest": intake.intake_digest,
        "retired_identity_digest": null,
    });
    drop(connection);
    let mut projection_bytes = b"nq.archive-replay-commitment/v1\n".to_vec();
    projection_bytes.extend(nq_protocol::canonical_json_bytes(&expected_projection).unwrap());
    projection_bytes.push(b'\n');
    let expected_commitment = nq_protocol::sha256_bytes(&projection_bytes);
    drop(store);
    let reference = root.join("evidence-reference.json");
    fs::write(&reference, serde_json::to_vec(&exact).unwrap()).unwrap();
    let reference_path = reference.to_str().unwrap();
    let exported = success(run(
        nq,
        &config_path,
        &["observations", "export", "--reference", reference_path],
    ));
    assert_eq!(exported["schema"], "nq.admitted-observation-export/v1");
    assert_eq!(exported["evidence"], exact);
    assert_eq!(
        exported["observation"],
        serde_json::to_value(observation).unwrap()
    );
    assert_eq!(exported["standing"], "historical_custody_only");
    assert_eq!(exported["reference_time_basis"], "native_observation_time");
    let archive = root.join("observation-archive");
    let archive_path = archive.to_str().unwrap();
    let sealed = success(run(
        nq,
        &config_path,
        &["--json", "admin", "archive", "--destination", archive_path],
    ));
    let seal = sealed["seal"].as_str().expect("archive seal");
    let archived_nq = archive.join("bin/nq");
    let commitment = success(run(
        archived_nq.to_str().unwrap(),
        &root.join("missing-live-config.toml"),
        &[
            "--json",
            "admin",
            "archive-replay-commitment",
            archive_path,
            "--archive-seal",
            seal,
        ],
    ));
    assert_eq!(commitment["schema"], "nq.archive-replay-commitment/v1");
    assert_eq!(commitment["archive_seal"], seal);
    assert_eq!(commitment["intake_count"], 1);
    assert_eq!(commitment["retired_count"], 0);
    assert_eq!(commitment["key_count"], 7);
    assert_eq!(
        commitment["projection_digest"],
        expected_commitment.as_str()
    );

    let historical = success(run(
        archived_nq.to_str().unwrap(),
        &root.join("missing-live-config.toml"),
        &[
            "observations",
            "export",
            "--reference",
            reference_path,
            "--archive",
            archive_path,
            "--archive-seal",
            seal,
        ],
    ));
    assert_eq!(historical, exported);
    let receipt = run(
        archived_nq.to_str().unwrap(),
        &root.join("missing-live-config.toml"),
        &["--json", "admin", "archive-verify", archive_path],
    );
    assert!(
        receipt.status.success(),
        "{}",
        String::from_utf8_lossy(&receipt.stderr)
    );
    let receipt_path = root.join("archive-verification.json");
    fs::write(&receipt_path, &receipt.stdout).unwrap();
    let receipt_digest = nq_protocol::sha256_bytes(&receipt.stdout).to_string();
    let mut receipt_args = [
        "observations",
        "export",
        "--reference",
        reference_path,
        "--archive",
        archive_path,
        "--archive-seal",
        seal,
        "--verification-receipt",
        receipt_path.to_str().unwrap(),
        "--verification-receipt-digest",
        &receipt_digest,
    ];
    let reopened = success(run(
        archived_nq.to_str().unwrap(),
        &root.join("missing-live-config.toml"),
        &receipt_args,
    ));
    assert_eq!(reopened, exported);

    let incorrect_digest = nq_protocol::sha256_bytes(b"untrusted receipt").to_string();
    receipt_args[11] = &incorrect_digest;
    let receipt_refusal = run(nq, &config_path, &receipt_args);
    assert!(!receipt_refusal.status.success());
    assert!(receipt_refusal.stdout.is_empty());
    assert!(String::from_utf8_lossy(&receipt_refusal.stderr).contains("receipt digest"));
    for (field, replacement, expected_error) in [
        (
            "archive_seal",
            serde_json::json!(incorrect_digest),
            "does not certify",
        ),
        (
            "database_digest",
            serde_json::json!(incorrect_digest),
            "disagrees with the sealed database",
        ),
        (
            "historical_database_verified",
            serde_json::json!(false),
            "does not certify",
        ),
    ] {
        let mut changed: Value = serde_json::from_slice(&receipt.stdout).unwrap();
        changed[field] = replacement;
        let changed = serde_json::to_vec(&changed).unwrap();
        fs::write(&receipt_path, &changed).unwrap();
        let pinned = nq_protocol::sha256_bytes(&changed).to_string();
        let mut changed_args = receipt_args;
        changed_args[11] = &pinned;
        let refused = run(nq, &config_path, &changed_args);
        assert!(!refused.status.success());
        assert!(refused.stdout.is_empty());
        assert!(String::from_utf8_lossy(&refused.stderr).contains(expected_error));
    }
    fs::write(&receipt_path, &receipt.stdout).unwrap();
    receipt_args[11] = &receipt_digest;

    let wrong_seal = run(
        nq,
        &config_path,
        &[
            "observations",
            "export",
            "--reference",
            reference_path,
            "--archive",
            archive_path,
            "--archive-seal",
            "sha256:0000000000000000000000000000000000000000000000000000000000000000",
        ],
    );
    assert!(!wrong_seal.status.success());
    assert!(String::from_utf8_lossy(&wrong_seal.stderr).contains("requested archive seal"));
    assert!(wrong_seal.stdout.is_empty());
    fs::OpenOptions::new()
        .append(true)
        .open(archive.join("db/nq.db"))
        .and_then(|mut file| std::io::Write::write_all(&mut file, b"changed archive"))
        .unwrap();
    let damaged = run(
        nq,
        &config_path,
        &[
            "observations",
            "export",
            "--reference",
            reference_path,
            "--archive",
            archive_path,
            "--archive-seal",
            seal,
        ],
    );
    assert!(!damaged.status.success());
    assert!(String::from_utf8_lossy(&damaged.stderr).contains("db/nq.db"));
    assert!(damaged.stdout.is_empty());
    let damaged_reuse = run(nq, &config_path, &receipt_args);
    assert!(!damaged_reuse.status.success());
    assert!(damaged_reuse.stdout.is_empty());
    assert!(String::from_utf8_lossy(&damaged_reuse.stderr).contains("db/nq.db"));

    let projected_at = chrono::DateTime::parse_from_rfc3339(&indexed_at)
        .unwrap()
        .with_timezone(&chrono::Utc);
    let mut indexed_reference = exact.clone();
    indexed_reference["observed_at"] = serde_json::json!(projected_at);
    fs::write(&reference, serde_json::to_vec(&indexed_reference).unwrap()).unwrap();
    let projected = success(run(
        nq,
        &config_path,
        &["observations", "export", "--reference", reference_path],
    ));
    assert_eq!(projected["evidence"], indexed_reference);
    assert_eq!(projected["observation"], exported["observation"]);
    assert_eq!(
        projected["reference_time_basis"],
        if projected_at == observation.observed_at {
            "native_observation_time"
        } else {
            "evaluation_millisecond_projection"
        }
    );
    let mut changed_fraction = projected_at + chrono::Duration::nanoseconds(2);
    if changed_fraction == observation.observed_at {
        changed_fraction += chrono::Duration::nanoseconds(1);
    }
    assert_eq!(
        changed_fraction.to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
        indexed_at
    );
    for (field, changed) in [
        ("observed_at", serde_json::json!(changed_fraction)),
        ("report_id", serde_json::json!("absent")),
        ("report_sequence", serde_json::json!(999)),
        (
            "report_digest",
            serde_json::json!(format!("sha256:{}", "0".repeat(64))),
        ),
        ("observation_ordinal", serde_json::json!(999)),
        ("observed_at", serde_json::json!("2000-01-01T00:00:00Z")),
    ] {
        let mut substituted = exact.clone();
        substituted[field] = changed;
        fs::write(&reference, serde_json::to_vec(&substituted).unwrap()).unwrap();
        assert!(
            !run(
                nq,
                &config_path,
                &["observations", "export", "--reference", reference_path]
            )
            .status
            .success(),
            "{field} substitution must refuse"
        );
    }
    let mut extra = exact.clone();
    extra["current"] = serde_json::json!(true);
    fs::write(&reference, serde_json::to_vec(&extra).unwrap()).unwrap();
    assert!(
        !run(
            nq,
            &config_path,
            &["observations", "export", "--reference", reference_path]
        )
        .status
        .success()
    );
    fs::write(&reference, serde_json::to_vec(&exact).unwrap()).unwrap();

    let findings = success(run(nq, &config_path, &["findings", "export"]));
    assert_eq!(findings, serde_json::json!([]));

    let status = success(run(nq, &config_path, &["status", "export"]));
    assert_eq!(status["schema"], "nq.status_snapshot.v3");
    let instance = status["components"]
        .as_array()
        .and_then(|components| {
            components
                .iter()
                .find(|component| component["kind"] == "instance")
        })
        .expect("instance status component");
    assert_eq!(instance["state"], "healthy");

    let queried = run(
        nq,
        &config_path,
        &[
            "query",
            "SELECT * FROM public_status_snapshot_v1",
            "--limit",
            "10",
        ],
    );
    assert!(!queried.status.success());
    assert!(
        String::from_utf8_lossy(&queried.stderr)
            .contains("nq.status_snapshot.v1 cannot emit governed collection results; use v3")
    );

    let revoked = success(run(
        nq,
        &config_path,
        &["watcher", "revoke", "conformance.primary"],
    ));
    assert_eq!(revoked["outcome"], "revoked");
    assert!(!admissions.join("conformance.primary.json").exists());
    assert_eq!(
        success(run(
            nq,
            &config_path,
            &["observations", "export", "--reference", reference_path]
        )),
        exported
    );
    let retained = revoked["retained_lock"]
        .as_str()
        .expect("retained lock path")
        .to_owned();
    assert!(Path::new(&retained).is_file());

    let refused = run(nq, &config_path, &["collect", "conformance.primary"]);
    assert!(!refused.status.success());
    let refused_json: Value =
        serde_json::from_slice(&refused.stdout).expect("refused collection JSON");
    assert_eq!(refused_json["schema"], "nq.collection_outcome.v1");
    assert_eq!(refused_json["result"]["outcome"], "admission_refused");

    let rolled_back = success(run(
        nq,
        &config_path,
        &["watcher", "rollback", "conformance.primary", &retained],
    ));
    assert_eq!(rolled_back["outcome"], "rolled_back");
    assert!(admissions.join("conformance.primary.json").is_file());
    let recollected = success(run(nq, &config_path, &["collect", "conformance.primary"]));
    assert_eq!(recollected["schema"], "nq.collection_outcome.v2");
    assert_eq!(recollected["result"]["outcome"], "admitted");

    nq_store::Store::open(&database)
        .expect("open database through library for integrity assertion")
        .validate()
        .expect("black-box-created database remains valid");
    let template = nq_core::config::NqConfig::load(&config_path).unwrap();
    let mut predecessor_config = config_path.clone();
    let mut previous_index: Option<String> = None;
    let mut seals = Vec::new();
    for generation in 1..=2 {
        let directory = root.join(format!("generation-{generation}"));
        fs::create_dir(&directory).unwrap();
        let mut config = template.clone();
        config.database_path = directory.join("nq.db");
        config.socket_path = directory.join("nqd.sock");
        config.admissions_dir = directory.join("admissions");
        config.helper_runtime_dir = directory.join("helpers");
        let successor_config = directory.join("nq.toml");
        fs::write(&successor_config, toml::to_string(&config).unwrap()).unwrap();
        let initialized = success(run(nq, &successor_config, &["init", "--successor"]));
        assert!(initialized["genesis_id"].as_str().is_some());
        let archived = directory.join("predecessor");
        let archive = archived.to_str().unwrap();
        let predecessor = success(run(
            nq,
            &predecessor_config,
            &[
                "--json",
                "admin",
                "rollover-archive",
                "--destination",
                archive,
                "--successor-config",
                successor_config.to_str().unwrap(),
            ],
        ));
        let seal = predecessor["archive_seal"].as_str().unwrap();
        seals.push(seal.to_owned());
        config.replay_predecessor = Some(seal.to_owned());
        fs::write(&successor_config, toml::to_string(&config).unwrap()).unwrap();

        let stopped = run(nq, &predecessor_config, &["collect", "conformance.primary"]);
        assert!(!stopped.status.success());
        assert!(String::from_utf8_lossy(&stopped.stderr).contains("fenced"));
        let premature = run(nq, &successor_config, &["collect", "conformance.primary"]);
        assert!(!premature.status.success());
        assert!(String::from_utf8_lossy(&premature.stderr).contains("replay boundary"));

        if generation == 1 {
            let cloned_database = directory.join("clone.db");
            let staged = nq_store::Store::open_read_only(&config.database_path).unwrap();
            staged.backup_verified(&cloned_database).unwrap();
            drop(staged);
            let mut clone = config.clone();
            clone.database_path = cloned_database;
            let clone_config = directory.join("clone.toml");
            fs::write(&clone_config, toml::to_string(&clone).unwrap()).unwrap();
            let attempted_cancel = run(
                nq,
                &predecessor_config,
                &[
                    "admin",
                    "cancel-rollover",
                    "--handoff-id",
                    predecessor["handoff_id"].as_str().unwrap(),
                    "--successor-config",
                    clone_config.to_str().unwrap(),
                ],
            );
            assert!(!attempted_cancel.status.success());
            assert!(String::from_utf8_lossy(&attempted_cancel.stderr).contains("does not match"));
        }
        let mut arguments = vec![
            "--json",
            "admin",
            "activate-successor",
            archive,
            "--index-budget-bytes",
            "67108864",
        ];
        if let Some(index) = &previous_index {
            let incomplete = run(nq, &successor_config, &arguments);
            assert!(!incomplete.status.success());
            assert!(String::from_utf8_lossy(&incomplete.stderr).contains("previous replay index"));
            arguments.extend(["--previous-index", index]);
        }
        let activation = success(run(nq, &successor_config, &arguments));
        assert_eq!(activation["archive_seals"], serde_json::json!(seals));
        assert_eq!(activation, success(run(nq, &successor_config, &arguments)));

        let admitted = success(run(
            nq,
            &successor_config,
            &["watcher", "admit", "conformance.primary"],
        ));
        assert_eq!(admitted["outcome"], "activated");
        let collection = success(run(
            nq,
            &successor_config,
            &["--json", "collect", "conformance.primary"],
        ));
        assert_eq!(collection["result"]["outcome"], "admitted");
        let current_index = nq_store::replay_index_path(&config.database_path);
        previous_index = Some(current_index.to_str().unwrap().to_owned());
        predecessor_config = successor_config;
    }

    let located = success(run(
        nq,
        &predecessor_config,
        &["observations", "locate", "--report-id", &source.report_id],
    ));
    assert_eq!(located["archive_seal"], seals[0]);
    let first_archive = root.join("generation-1/predecessor");
    let recovered = success(run(
        first_archive.join("bin/nq").to_str().unwrap(),
        &predecessor_config,
        &[
            "observations",
            "export",
            "--reference",
            reference_path,
            "--archive",
            first_archive.to_str().unwrap(),
            "--archive-seal",
            &seals[0],
        ],
    ));
    assert_eq!(recovered, exported);

    let mut config = nq_core::config::NqConfig::load(&predecessor_config).unwrap();
    let backup_path = root.join("activated-copy.db");
    let restored_path = root.join("activated-restored.db");
    let copy = nq_store::Store::open_read_only(&config.database_path).unwrap();
    let backup = copy.backup_verified(&backup_path).unwrap();
    drop(copy);
    let restore_args = [
        "restore",
        backup_path.to_str().unwrap(),
        restored_path.to_str().unwrap(),
    ];
    assert!(!run(nq, &predecessor_config, &restore_args).status.success());
    let wrong = nq_protocol::sha256_bytes(b"another backup").to_string();
    let refused = run(
        nq,
        &predecessor_config,
        &[
            restore_args[0],
            restore_args[1],
            restore_args[2],
            "--replay-index",
            previous_index.as_deref().unwrap(),
            "--expected-current-backup-digest",
            &wrong,
        ],
    );
    assert!(!refused.status.success());
    assert!(String::from_utf8_lossy(&refused.stderr).contains("pinned current backup"));
    let restored = success(run(
        nq,
        &predecessor_config,
        &[
            restore_args[0],
            restore_args[1],
            restore_args[2],
            "--replay-index",
            previous_index.as_deref().unwrap(),
            "--expected-current-backup-digest",
            &backup.sha256,
        ],
    ));
    assert_eq!(
        restored["replay_activation"]["archive_seals"],
        serde_json::json!(seals)
    );
    config.database_path = restored_path;
    let restored_config = root.join("restored.toml");
    fs::write(&restored_config, toml::to_string(&config).unwrap()).unwrap();
    assert_eq!(
        success(run(
            nq,
            &restored_config,
            &["observations", "locate", "--report-id", &source.report_id]
        )),
        located
    );
}
