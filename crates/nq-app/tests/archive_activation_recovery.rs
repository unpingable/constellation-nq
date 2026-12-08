#![cfg(all(debug_assertions, nq_qualification_hooks))]

//! Successor activation survives process termination between replay-index
//! publication and its SQLite binding. This is not power-loss evidence.
//!
//! Run with:
//! `RUSTFLAGS="--cfg nq_qualification_hooks" cargo test -p nq-app --test archive_activation_recovery`

mod support;

use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Output, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use nq_core::engine::{
    CollectionOutcome, GovernedRefusal, RunHardLimits, RunResourceOutcomeSchema,
    RunResourceOutcomeV1,
};
use nq_core::runner::AcquisitionOutcome;
use nq_protocol::{InstanceId, Refusal, RefusalBoundary, RefusalCode};
use nq_store::{
    CanonicalDocument, CollectionReceipt, DurableIntakeAcknowledgment, ProviderIntakeCommit,
    RefusalInput, ReplayActivation, RunInput, RunResultStatusInput, StatusEventInput, Store,
    StoreError, SubmissionDisposition, SubmissionInput,
};
use serde_json::json;

const TEST_TIME: &str = "2026-07-20T12:00:00Z";
const PROFILE_ID: &str = "nq.conformance";
const INDEX_BUDGET: &str = "67108864";
const PAUSE_READY_ENV: &str = "NQ_TEST_REPLAY_INDEX_PAUSE_READY";

fn nq() -> &'static Path {
    Path::new(env!("CARGO_BIN_EXE_nq"))
}

fn document(value: &impl serde::Serialize) -> CanonicalDocument {
    CanonicalDocument::from_serializable(value).expect("fixture document canonicalizes")
}

fn run(config: &Path, arguments: &[&str]) -> Output {
    Command::new(nq())
        .arg("--config")
        .arg(config)
        .arg("--json")
        .args(arguments)
        .env_remove(PAUSE_READY_ENV)
        .output()
        .expect("nq executes")
}

#[allow(clippy::needless_pass_by_value)]
fn success(output: Output) -> serde_json::Value {
    assert!(
        output.status.success(),
        "command failed\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).expect("JSON output")
}

fn write_config(root: &Path, database: &Path, name: &str, helper_root: &Path) -> PathBuf {
    let config = root.join(name);
    fs::write(
        &config,
        format!(
            "schema = \"nq.config.v1\"\ndatabase_path = \"{}\"\nsocket_path = \"{}\"\n\
             admissions_dir = \"{}\"\nhelper_runtime_dir = \"{}\"\n\
             [retention]\nbyte_ceiling = 16777216\nreserve_bytes = 1048576\n\
             auxiliary_bytes = 1048576\n",
            database.display(),
            root.join(format!("{name}.sock")).display(),
            root.join(format!("{name}.admissions")).display(),
            helper_root.join(format!("{name}.helpers")).display(),
        ),
    )
    .expect("write config");
    config
}

struct ExpectedReplay {
    receipt: CollectionReceipt,
    acknowledgment: DurableIntakeAcknowledgment,
    canonical_result: CanonicalDocument,
}

struct Handoff {
    _helper_root: tempfile::TempDir,
    predecessor_config: PathBuf,
    successor_config: PathBuf,
    successor_database: PathBuf,
    archive: PathBuf,
    handoff_id: String,
    seal: String,
    collection: nq_store::CollectionInput,
    result: RunResultStatusInput,
    expected: ExpectedReplay,
}

fn prepare_handoff(root: &Path) -> Handoff {
    fs::create_dir(root).expect("create handoff root");
    fs::set_permissions(root, fs::Permissions::from_mode(0o700)).expect("protect handoff root");
    let helper_root = tempfile::tempdir_in("/tmp").expect("temporary helper directory");
    let predecessor_database = root.join("predecessor.db");
    let predecessor_config = write_config(
        root,
        &predecessor_database,
        "predecessor.toml",
        helper_root.path(),
    );
    success(run(&predecessor_config, &["init"]));
    let mut predecessor = Store::open(&predecessor_database).expect("open initialized predecessor");
    let descriptor = document(
        nq_profiles::resolve_profile(PROFILE_ID, 1)
            .expect("compiled fixture profile")
            .descriptor(),
    );
    let profile_digest = descriptor.digest().to_owned();
    let instance_id = "archive-activation";
    let run_id = "run-archive-activation";
    let admission_id = support::append_typed_admission(
        &mut predecessor,
        "archive-activation",
        instance_id,
        PROFILE_ID,
        1,
        &profile_digest,
        TEST_TIME,
    );
    let refusal = GovernedRefusal::helper(
        "refusal-archive-activation".to_owned(),
        Refusal {
            responsible_instance_id: InstanceId::new(instance_id).expect("instance identity"),
            boundary: RefusalBoundary::Collection,
            code: RefusalCode::CollectionFailed,
            message: "backend collection failed".to_owned(),
            retriable: false,
            details: json!({"fixture": "archive-activation"}),
        },
    );
    let outcome =
        CollectionOutcome::rejected(instance_id.to_owned(), run_id.to_owned(), refusal.clone());
    let run_input = RunInput {
        run_id: run_id.to_owned(),
        request_id: "request-archive-activation".to_owned(),
        instance_id: instance_id.to_owned(),
        admission_id: Some(admission_id),
        binding_digest: nq_protocol::sha256_bytes(b"archive activation binding").into_string(),
        checkpoint_contract_digest: nq_protocol::sha256_bytes(b"archive activation checkpoint")
            .into_string(),
        profile_id: PROFILE_ID.to_owned(),
        profile_version: "1".to_owned(),
        profile_digest,
        carrier: "stdio".to_owned(),
        started_at: TEST_TIME.to_owned(),
        deadline_at: TEST_TIME.to_owned(),
        finished_at: TEST_TIME.to_owned(),
        acquisition_outcome: "response".to_owned(),
        execution_identity: document(&json!({"fixture": "archive-activation"})),
        resource_outcome: document(&RunResourceOutcomeV1 {
            schema: RunResourceOutcomeSchema::V1,
            duration_ms: 1,
            exit_code: Some(0),
            hard_limits: RunHardLimits {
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
            outcome: AcquisitionOutcome::Response,
        }),
    };
    let submission = SubmissionInput {
        submission_id: "submission-archive-activation".to_owned(),
        raw_bytes: b"rejected-archive-activation".to_vec(),
        received_at: TEST_TIME.to_owned(),
        protocol_outcome: "valid_refusal".to_owned(),
        disposition: SubmissionDisposition::Rejected {
            refusal: RefusalInput {
                refusal_id: refusal.refusal_id.clone(),
                source_kind: "protocol".to_owned(),
                responsible_instance_id: instance_id.to_owned(),
                boundary: "collection".to_owned(),
                code: "collection_failed".to_owned(),
                profile_semantic_id: None,
                detail: document(&refusal),
                created_at: TEST_TIME.to_owned(),
            },
        },
    };
    let collection = support::provider_collection(
        &mut predecessor,
        run_input,
        Some(submission),
        support::ProviderFixtureResponse::HelperRefusal,
        TEST_TIME,
    );
    let result = RunResultStatusInput {
        run_id: run_id.to_owned(),
        status: StatusEventInput {
            status_event_id: "status-archive-activation".to_owned(),
            component_kind: "instance".to_owned(),
            component_id: instance_id.to_owned(),
            state: "degraded".to_owned(),
            code: "helper_refused".to_owned(),
            detail: document(&outcome),
            observed_at: TEST_TIME.to_owned(),
        },
    };
    let committed = predecessor
        .commit_non_success_collection(&collection, &result)
        .expect("commit synthetic provider replay");
    let ProviderIntakeCommit::Committed {
        receipt,
        acknowledgment,
        ..
    } = committed
    else {
        panic!("first provider intake unexpectedly replayed")
    };
    let expected = ExpectedReplay {
        receipt,
        acknowledgment,
        canonical_result: result.status.detail.clone(),
    };
    predecessor
        .validate()
        .expect("predecessor history validates");
    drop(predecessor);

    let successor_database = root.join("successor.db");
    let successor_config = write_config(
        root,
        &successor_database,
        "successor.toml",
        helper_root.path(),
    );
    success(run(&successor_config, &["init", "--successor"]));
    let archive = root.join("archive");
    let sealed = success(run(
        &predecessor_config,
        &[
            "admin",
            "rollover-archive",
            "--destination",
            archive.to_str().expect("UTF-8 archive"),
            "--successor-config",
            successor_config.to_str().expect("UTF-8 successor config"),
        ],
    ));
    let seal = sealed["archive_seal"]
        .as_str()
        .expect("archive seal")
        .to_owned();
    let handoff_id = sealed["handoff_id"]
        .as_str()
        .expect("handoff identity")
        .to_owned();
    let mut config =
        nq_core::config::NqConfig::load(&successor_config).expect("load successor config");
    config.replay_predecessor = Some(seal.clone());
    fs::write(
        &successor_config,
        toml::to_string(&config).expect("encode successor config"),
    )
    .expect("pin predecessor seal");

    Handoff {
        _helper_root: helper_root,
        predecessor_config,
        successor_config,
        successor_database,
        archive,
        handoff_id,
        seal,
        collection,
        result,
        expected,
    }
}

fn activation_output(handoff: &Handoff) -> Output {
    run(
        &handoff.successor_config,
        &[
            "admin",
            "activate-successor",
            handoff.archive.to_str().expect("UTF-8 archive"),
            "--index-budget-bytes",
            INDEX_BUDGET,
        ],
    )
}

fn activate(handoff: &Handoff) -> ReplayActivation {
    serde_json::from_value(success(activation_output(handoff))).expect("typed replay activation")
}

#[derive(Debug, PartialEq, Eq)]
struct IndexSnapshot {
    path: PathBuf,
    inode: u64,
    digest: String,
    bytes: Vec<u8>,
}

fn index_identity(database: &Path) -> IndexSnapshot {
    let path = nq_store::replay_index_path(database);
    let bytes = fs::read(&path).expect("read adjacent replay index");
    let inode = fs::metadata(&path).expect("replay index metadata").ino();
    let digest = nq_protocol::sha256_bytes(&bytes).into_string();
    IndexSnapshot {
        path,
        inode,
        digest,
        bytes,
    }
}

fn private_staging(database: &Path) -> Option<PathBuf> {
    let parent = database.parent().expect("database parent");
    fs::read_dir(parent)
        .expect("read successor directory")
        .map(|entry| entry.expect("directory entry").path())
        .find(|path| {
            path.file_name().is_some_and(|name| {
                let name = name.to_string_lossy();
                name.starts_with(".nq-replay-") && name.ends_with(".partial")
            })
        })
}

fn assert_integrity_refusal(result: Result<(), StoreError>, expected: &str) {
    match result {
        Err(StoreError::Integrity(actual)) => assert_eq!(actual, expected),
        Err(other) => panic!("expected integrity refusal {expected:?}, got {other:?}"),
        Ok(()) => panic!("expected integrity refusal {expected:?}, got success"),
    }
}

fn assert_inactive(handoff: &Handoff) {
    let predecessor = Store::open(
        &nq_core::config::NqConfig::load(&handoff.predecessor_config)
            .expect("load predecessor config")
            .database_path,
    )
    .expect("ordinary writable predecessor cold open");
    let fence = predecessor
        .rollover_fence()
        .expect("read predecessor fence")
        .expect("fence persists");
    assert_eq!(fence.handoff_id, handoff.handoff_id);
    assert_integrity_refusal(
        predecessor.require_replay_predecessor(None),
        "predecessor is fenced for rollover",
    );
    assert_integrity_refusal(
        predecessor
            .preflight_provider_intake(&handoff.collection.intake)
            .map(|_| ()),
        "predecessor is fenced for rollover",
    );

    let successor =
        Store::open(&handoff.successor_database).expect("ordinary writable successor cold open");
    assert_eq!(
        successor.replay_activation().expect("read activation"),
        None
    );
    assert_integrity_refusal(
        successor.require_replay_predecessor(Some(&handoff.seal)),
        "staged successor has no active replay boundary",
    );
    assert_integrity_refusal(
        successor
            .preflight_provider_intake(&handoff.collection.intake)
            .map(|_| ()),
        "staged successor has no active replay boundary",
    );
}

fn assert_active(
    handoff: &Handoff,
    activation: &ReplayActivation,
    expected_index: Option<&IndexSnapshot>,
) {
    assert_eq!(activation.archive_seals, [handoff.seal.clone()]);
    let current = index_identity(&handoff.successor_database);
    assert_eq!(current.digest, activation.index_digest);
    if let Some(expected) = expected_index {
        assert_eq!(
            &current, expected,
            "recovery changed the published index snapshot"
        );
    }

    let mut successor =
        Store::open(&handoff.successor_database).expect("cold activated successor reopen");
    assert_eq!(
        successor.replay_activation().expect("read activation"),
        Some(activation.clone())
    );
    successor
        .verify_replay_index()
        .expect("activated index identity verifies");
    successor
        .require_replay_predecessor(Some(&handoff.seal))
        .expect("configured boundary agrees");
    let binding_count: i64 = rusqlite::Connection::open(&handoff.successor_database)
        .expect("open binding database")
        .query_row("SELECT COUNT(*) FROM replay_activation", [], |row| {
            row.get(0)
        })
        .expect("count replay bindings");
    assert_eq!(binding_count, 1, "activation must be a singleton");

    let replayed = successor
        .commit_non_success_collection(&handoff.collection, &handoff.result)
        .expect("exact committed historical replay");
    let ProviderIntakeCommit::Replayed {
        receipt,
        acknowledgment,
        canonical_result,
    } = replayed
    else {
        panic!("historical intake committed again instead of replaying")
    };
    assert_eq!(receipt, handoff.expected.receipt);
    assert_eq!(acknowledgment, handoff.expected.acknowledgment);
    assert_eq!(canonical_result, handoff.expected.canonical_result);
}

struct PausedChild {
    child: Option<Child>,
    _stdin: Option<ChildStdin>,
}

impl PausedChild {
    fn child(&mut self) -> &mut Child {
        self.child.as_mut().expect("activation child is owned")
    }

    fn terminate(mut self) -> Output {
        self.child()
            .kill()
            .expect("SIGKILL only the direct activation child");
        let child = self.child.take().expect("activation child is owned");
        child.wait_with_output().expect("reap activation child")
    }
}

impl Drop for PausedChild {
    fn drop(&mut self) {
        if let Some(child) = self.child.as_mut() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn spawn_paused_activation(handoff: &Handoff, ready: &Path) -> PausedChild {
    let child = Command::new(nq())
        .arg("--config")
        .arg(&handoff.successor_config)
        .arg("--json")
        .args([
            "admin",
            "activate-successor",
            handoff.archive.to_str().expect("UTF-8 archive"),
            "--index-budget-bytes",
            INDEX_BUDGET,
        ])
        .env(PAUSE_READY_ENV, ready)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn activation child");
    let mut paused = PausedChild {
        child: Some(child),
        _stdin: None,
    };
    paused._stdin = paused.child().stdin.take();
    assert!(
        paused._stdin.is_some(),
        "paused activation stdin writer is owned"
    );
    paused
}

#[test]
#[allow(clippy::too_many_lines)]
fn interrupted_successor_activation_has_one_exact_recoverable_binding() {
    let directory = tempfile::tempdir().expect("temporary test directory");
    fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700))
        .expect("protect temporary test directory");

    let clean = prepare_handoff(&directory.path().join("clean"));
    let clean_activation = activate(&clean);
    assert_active(&clean, &clean_activation, None);
    assert!(private_staging(&clean.successor_database).is_none());

    let interrupted = prepare_handoff(&directory.path().join("interrupted"));
    let ready = directory.path().join("activation-published");
    let mut child = spawn_paused_activation(&interrupted, &ready);
    let started = Instant::now();
    while !ready.exists() {
        assert!(
            child
                .child()
                .try_wait()
                .expect("inspect activation child")
                .is_none(),
            "activation exited before the post-publication test pause"
        );
        assert!(
            started.elapsed() < Duration::from_secs(120),
            "activation pause was not reached"
        );
        thread::sleep(Duration::from_millis(10));
    }
    assert!(
        child
            .child()
            .try_wait()
            .expect("inspect paused child")
            .is_none()
    );
    let published = index_identity(&interrupted.successor_database);
    let staging = private_staging(&interrupted.successor_database)
        .expect("private staging survives at the cut");
    assert_eq!(
        fs::metadata(&staging).expect("staging metadata").ino(),
        published.inode
    );
    let output = child.terminate();
    assert_eq!(
        output.status.signal(),
        Some(9),
        "child died from SIGKILL: {output:?}"
    );
    assert!(
        staging.exists(),
        "interrupted private staging is preserved for reconciliation"
    );
    assert_eq!(
        &index_identity(&interrupted.successor_database),
        &published,
        "SIGKILL changed the published index snapshot"
    );

    assert_inactive(&interrupted);
    assert_eq!(
        &index_identity(&interrupted.successor_database),
        &published,
        "ordinary writable cold open changed the published index snapshot"
    );

    let retry_activation = activate(&interrupted);
    assert_active(&interrupted, &retry_activation, Some(&published));
    let post_commit_activation = activate(&interrupted);
    assert_eq!(post_commit_activation, retry_activation);
    assert_active(&interrupted, &post_commit_activation, Some(&published));
    assert!(
        staging.exists(),
        "exact retries preserve the interrupted staging link"
    );
    assert_eq!(
        fs::metadata(&staging)
            .expect("retained staging metadata")
            .ino(),
        published.inode
    );

    let mismatch = prepare_handoff(&directory.path().join("mismatch"));
    let mismatched_index = nq_store::replay_index_path(&mismatch.successor_database);
    let clean_index = nq_store::replay_index_path(&clean.successor_database);
    fs::copy(clean_index, &mismatched_index).expect("install valid foreign replay index");
    let foreign = index_identity(&mismatch.successor_database);
    assert_eq!(
        foreign.digest, clean_activation.index_digest,
        "foreign index remains a valid clean-handoff index"
    );
    let refused = activation_output(&mismatch);
    assert!(
        !refused.status.success(),
        "mismatching adjacent index activated"
    );
    assert!(
        String::from_utf8_lossy(&refused.stderr)
            .contains("historical replay index digest mismatch"),
        "unexpected refusal\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&refused.stdout),
        String::from_utf8_lossy(&refused.stderr)
    );
    assert_eq!(mismatched_index, foreign.path);
    assert_eq!(
        &index_identity(&mismatch.successor_database),
        &foreign,
        "refusal preserved the foreign index unmodified"
    );
    assert!(
        private_staging(&mismatch.successor_database).is_none(),
        "failed retry removed its private staging"
    );
    assert_inactive(&mismatch);
}
