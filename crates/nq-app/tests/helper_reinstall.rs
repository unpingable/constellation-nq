//! Helper admission lifecycle across package-style reinstalls
//! (constellation-nq#24): a byte-identical reinstall (same bytes, new inode)
//! stays admitted under the same admission and binding; a changed helper is
//! refused until the explicit `watcher rotate` re-admission, after which it
//! collects under a new admission. `doctor` reports the evaluator binding
//! that package upgrade tooling uses to select instances for re-admission.

use std::fs::{self, Permissions};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use serde_json::Value;

const WATCHER: &str = "reinstall-host";

struct Fixture {
    _root: tempfile::TempDir,
    config: PathBuf,
    database: PathBuf,
    helper: PathBuf,
    site_file: PathBuf,
    cursor_log: PathBuf,
}

fn helper_bytes(extra: &str) -> Vec<u8> {
    format!(
        "#!/usr/bin/python3\n{}{extra}",
        include_str!("fixtures/host_load.py")
    )
    .into_bytes()
}

/// Replace a file the way dpkg unpacks one: write a sibling, then rename it
/// over the original so the configured path names a new inode.
fn reinstall(path: &Path, bytes: &[u8]) {
    let staged = path.with_extension("dpkg-new");
    fs::write(&staged, bytes).unwrap();
    fs::set_permissions(&staged, Permissions::from_mode(0o755)).unwrap();
    fs::rename(&staged, path).unwrap();
}

impl Fixture {
    fn new() -> Self {
        Self::build(false)
    }

    /// The helper additionally names a site-owned fixed-argument file, which
    /// the admission binds as part of the execution chain.
    fn with_site_file() -> Self {
        Self::build(true)
    }

    fn build(site_argument: bool) -> Self {
        let root = tempfile::tempdir().unwrap();
        fs::set_permissions(root.path(), Permissions::from_mode(0o711)).unwrap();
        let helpers = root.path().join("helpers");
        fs::create_dir(&helpers).unwrap();
        fs::set_permissions(&helpers, Permissions::from_mode(0o755)).unwrap();
        let helper = helpers.join("nq-host-load-helper");
        reinstall(&helper, &helper_bytes(""));
        let state = root.path().join("state");
        fs::create_dir(&state).unwrap();
        fs::set_permissions(&state, Permissions::from_mode(0o700)).unwrap();
        let database = state.join("nq.db");
        let load = root.path().join("load");
        fs::write(&load, "8.0\n").unwrap();
        let site_file = root.path().join("site.conf");
        fs::write(&site_file, "threshold = 1\n").unwrap();
        fs::set_permissions(&site_file, Permissions::from_mode(0o644)).unwrap();
        let args = if site_argument {
            format!("[{site_file:?}]")
        } else {
            "[]".to_owned()
        };
        let cursor_log = root.path().join("cursor");
        fs::write(&cursor_log, "").unwrap();
        let config = root.path().join("nq.toml");
        let account = nix::unistd::geteuid().as_raw();
        fs::write(
            &config,
            format!(
                r#"schema = "nq.config.v1"
database_path = {database:?}
socket_path = {socket:?}
admissions_dir = {admissions:?}
helper_runtime_dir = {runtime:?}

[retention]
byte_ceiling = 16777216
reserve_bytes = 1048576
auxiliary_bytes = 1048576

[[watchers]]
instance_id = "{WATCHER}"
subject = "host:{WATCHER}"
scope = {{ kind = "host", value = {{ id = "{WATCHER}" }} }}
vantage = {{ kind = "local", value = {{}} }}
capability_ceiling = ["read_procfs", "read_system_info"]
checkpoint_policy = "advance_after_admission"

[watchers.command]
executable = {helper:?}
args = {args}
env = {{ NQ_TEST_LOAD_FILE = {load:?}, NQ_TEST_CURSOR_LOG = {cursor_log:?} }}
execution_account = "{account}"
allow_same_identity_in_debug = true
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
                socket = state.join("nqd.sock"),
                admissions = state.join("admissions"),
                runtime = state.join("helpers"),
            ),
        )
        .unwrap();
        Self {
            _root: root,
            config,
            database,
            helper,
            site_file,
            cursor_log,
        }
    }

    fn run(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_nq"))
            .arg("--config")
            .arg(&self.config)
            .arg("--json")
            .args(args)
            .env("NO_COLOR", "1")
            .output()
            .unwrap()
    }

    fn run_as(&self, program: &Path, args: &[&str]) -> Output {
        Command::new(program)
            .arg("--config")
            .arg(&self.config)
            .arg("--json")
            .args(args)
            .env("NO_COLOR", "1")
            .output()
            .unwrap()
    }

    fn success(&self, args: &[&str]) -> Value {
        let output = self.run(args);
        assert!(output.status.success(), "{args:?}: {}", transcript(&output));
        serde_json::from_slice(&output.stdout).unwrap()
    }

    fn runs(&self) -> Vec<(String, String)> {
        let connection = rusqlite::Connection::open_with_flags(
            &self.database,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )
        .unwrap();
        let mut query = connection
            .prepare(
                "SELECT r.admission_id, r.binding_digest FROM watcher_runs r
                 JOIN admitted_reports p ON p.submission_id IN
                   (SELECT submission_id FROM raw_submissions s WHERE s.run_id = r.run_id)
                 WHERE r.instance_id = ?1 ORDER BY r.rowid",
            )
            .unwrap();
        query
            .query_map([WATCHER], |row| Ok((row.get(0)?, row.get(1)?)))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap()
    }

    fn doctor_instance(&self) -> (bool, Value) {
        self.doctor_instance_with(&["doctor"])
    }

    fn doctor_instance_with(&self, arguments: &[&str]) -> (bool, Value) {
        let output = self.run(arguments);
        let report: Value = serde_json::from_slice(&output.stdout)
            .unwrap_or_else(|_| panic!("doctor JSON: {}", transcript(&output)));
        let instance = report["instances"]
            .as_array()
            .unwrap()
            .iter()
            .find(|value| value["instance_id"] == WATCHER)
            .cloned()
            .unwrap();
        (output.status.success(), instance)
    }
}

fn transcript(output: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

#[test]
fn byte_identical_reinstall_stays_admitted_and_changed_helper_needs_rotate() {
    let fixture = Fixture::new();
    fixture.success(&["init"]);
    let admitted = fixture.success(&["watcher", "admit", WATCHER]);
    assert_eq!(admitted["outcome"], "activated");
    let admission_id = admitted["admission_id"].as_str().unwrap().to_owned();
    let binding_digest = admitted["binding_digest"].as_str().unwrap().to_owned();
    fixture.success(&["collect", WATCHER]);
    let (healthy, instance) = fixture.doctor_instance();
    assert!(healthy, "{instance}");
    assert_eq!(instance["evaluator_binding"]["state"], "current");

    // 1. Byte-identical reinstall: new inode, new mtime, same bytes and mode.
    let before = fs::metadata(&fixture.helper).unwrap();
    let _hold_old_inode = fs::File::open(&fixture.helper).unwrap();
    std::thread::sleep(std::time::Duration::from_millis(20));
    reinstall(&fixture.helper, &helper_bytes(""));
    let after = fs::metadata(&fixture.helper).unwrap();
    assert_ne!(before.ino(), after.ino());

    let inspection = fixture.success(&["watcher", "inspect", WATCHER]);
    assert_eq!(inspection["admission_id"], admission_id.as_str());
    assert_eq!(inspection["binding_digest"], binding_digest.as_str());
    let (healthy, instance) = fixture.doctor_instance();
    assert!(healthy, "byte-identical reinstall must stay healthy: {instance}");
    assert_eq!(instance["binding_digest"], binding_digest.as_str());
    fixture.success(&["collect", WATCHER]);
    let runs = fixture.runs();
    assert_eq!(runs.len(), 2);
    assert!(
        runs.iter()
            .all(|(admission, binding)| admission == &admission_id && binding == &binding_digest),
        "collections after a byte-identical reinstall keep the admission: {runs:?}"
    );

    // 2. Changed helper bytes: every surface refuses and nothing is dispatched.
    reinstall(&fixture.helper, &helper_bytes("# changed build\n"));
    let cursor_before = fs::read_to_string(&fixture.cursor_log).unwrap();
    let inspect = fixture.run(&["watcher", "inspect", WATCHER]);
    assert!(!inspect.status.success());
    assert!(
        transcript(&inspect).contains("binary drift"),
        "{}",
        transcript(&inspect)
    );
    let (healthy, instance) = fixture.doctor_instance();
    assert!(!healthy);
    assert_eq!(instance["state"], "failed");
    assert!(
        instance["diagnostic"]
            .as_str()
            .unwrap()
            .contains("binary drift"),
        "{instance}"
    );
    let refused = fixture.run(&["collect", WATCHER]);
    assert!(!refused.status.success(), "{}", transcript(&refused));
    assert_eq!(fixture.runs().len(), 2);
    assert_eq!(
        fs::read_to_string(&fixture.cursor_log).unwrap(),
        cursor_before,
        "a drifted helper must not be dispatched"
    );

    // 3. Explicit re-admission is the supported step; it requalifies the new
    // bytes and archives the previous lock.
    let rotated = fixture.success(&["watcher", "rotate", WATCHER]);
    assert_eq!(rotated["outcome"], "activated");
    assert_eq!(rotated["previous_lock_archived"], true);
    assert_ne!(rotated["admission_id"], admission_id.as_str());
    fixture.success(&["collect", WATCHER]);
    let runs = fixture.runs();
    assert_eq!(runs.len(), 3);
    assert_eq!(runs[2].0, rotated["admission_id"].as_str().unwrap());
    let (healthy, instance) = fixture.doctor_instance();
    assert!(healthy, "{instance}");
}

/// The whole binding difference is reported, not only the first drift: a
/// helper change (what a package upgrade explains) together with a changed
/// site-owned fixed-argument file. `watcher inspect` names only the first
/// difference; doctor's `binding_differences` names both, which is what
/// package re-admission must see to refuse a rotation that would bind the
/// site change.
#[test]
fn doctor_reports_every_changed_component_of_a_drifted_binding() {
    let fixture = Fixture::with_site_file();
    fixture.success(&["init"]);
    fixture.success(&["watcher", "admit", WATCHER]);
    let (healthy, instance) = fixture.doctor_instance();
    assert!(healthy, "{instance}");
    assert_eq!(instance["binding_differences"]["execution"], serde_json::json!([]));

    reinstall(&fixture.helper, &helper_bytes("# package upgrade\n"));
    fs::write(&fixture.site_file, "threshold = 2\n").unwrap();
    let (healthy, instance) = fixture.doctor_instance();
    assert!(!healthy);
    let report = &instance["binding_differences"];
    assert_eq!(report["schema"], "nq.admission_drift.v1", "{instance}");
    assert_eq!(report["config_differs"], false);
    let changed: Vec<(String, String, String)> = report["execution"]
        .as_array()
        .unwrap()
        .iter()
        .map(|d| {
            (
                d["component"].as_str().unwrap().to_owned(),
                d["field"].as_str().unwrap().to_owned(),
                d["path"].as_str().unwrap().to_owned(),
            )
        })
        .collect();
    let helper = fs::canonicalize(&fixture.helper).unwrap().display().to_string();
    let site = fs::canonicalize(&fixture.site_file).unwrap().display().to_string();
    assert!(
        changed.iter().any(|(c, f, p)| c == "root" && f == "sha256" && p == &helper),
        "{changed:?}"
    );
    assert!(
        changed
            .iter()
            .any(|(c, f, p)| c.starts_with("execution_chain[") && f == "sha256" && p == &site),
        "the site file change must be reported beside the helper change: {changed:?}"
    );
}

/// `watcher rotate --expect-execution` binds exactly the classified identity:
/// a file that changes between doctor's report and the rotation is refused
/// before anything is committed, and the lock stays byte-identical.
#[test]
fn rotate_refuses_an_execution_other_than_the_expected_one() {
    let fixture = Fixture::with_site_file();
    fixture.success(&["init"]);
    let admitted = fixture.success(&["watcher", "admit", WATCHER]);
    let lock_path = fixture
        .config
        .parent()
        .unwrap()
        .join("state/admissions")
        .join(format!("{WATCHER}.json"));
    let lock_before = fs::read(&lock_path).unwrap();

    // A package-style helper change, classified by doctor.
    reinstall(&fixture.helper, &helper_bytes("# package upgrade\n"));
    let (_, instance) = fixture.doctor_instance();
    let classified = instance["binding_differences"]["current_execution_digest"]
        .as_str()
        .expect("doctor reports the resolved execution digest")
        .to_owned();

    // The site file changes after classification, before rotation.
    fs::write(&fixture.site_file, "threshold = 2\n").unwrap();
    let refused = fixture.run(&[
        "watcher",
        "rotate",
        WATCHER,
        "--expect-execution",
        &classified,
    ]);
    assert!(!refused.status.success(), "{}", transcript(&refused));
    assert!(
        transcript(&refused).contains("nothing was committed"),
        "{}",
        transcript(&refused)
    );
    assert_eq!(fs::read(&lock_path).unwrap(), lock_before, "lock unchanged");

    // Restoring the classified bytes lets the same expectation rotate.
    fs::write(&fixture.site_file, "threshold = 1\n").unwrap();
    let rotated = fixture.success(&[
        "watcher",
        "rotate",
        WATCHER,
        "--expect-execution",
        &classified,
    ]);
    assert_eq!(rotated["outcome"], "activated");
    assert_ne!(rotated["admission_id"], admitted["admission_id"]);
}

/// `doctor --admissions-only` reports, per instance, exactly the admission
/// facts the full `doctor` reports (state, diagnostic, evaluator binding and
/// the whole binding difference), healthy or drifted, and says that it makes
/// no store-health claim. Package re-admission classifies on it.
#[test]
fn admissions_only_doctor_reports_the_same_instance_facts_as_doctor() {
    let fixture = Fixture::with_site_file();
    fixture.success(&["init"]);
    fixture.success(&["watcher", "admit", WATCHER]);
    let compare = |expect_healthy: bool| {
        let (full_ok, full) = fixture.doctor_instance();
        let (scoped_ok, scoped) = fixture.doctor_instance_with(&["doctor", "--admissions-only"]);
        assert_eq!(full_ok, expect_healthy, "{full}");
        assert_eq!(scoped_ok, expect_healthy, "{scoped}");
        assert_eq!(scoped, full, "scoped and full doctor must agree per instance");
    };
    compare(true);
    let output = fixture.run(&["doctor", "--admissions-only"]);
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["schema"], "nq.admission_doctor.v1");
    assert!(report["scope"].as_str().unwrap().contains("no full store"));
    assert!(report.get("database").is_none() && report.get("retention").is_none());

    reinstall(&fixture.helper, &helper_bytes("# package upgrade\n"));
    fs::write(&fixture.site_file, "threshold = 2\n").unwrap();
    compare(false);
}

/// An evaluator-only change (the common package upgrade once helpers keep
/// their bytes) leaves the helper binding healthy but the evaluator binding in
/// drift. `doctor --admissions-only` must not report that as ready.
#[test]
fn admissions_only_doctor_is_not_healthy_on_evaluator_only_drift() {
    let fixture = Fixture::new();
    fixture.success(&["init"]);
    fixture.success(&["watcher", "admit", WATCHER]);
    let other = fixture._root.path().join("nq-other-build");
    let mut bytes = fs::read(env!("CARGO_BIN_EXE_nq")).unwrap();
    bytes.extend_from_slice(b"\0another build\0");
    fs::write(&other, bytes).unwrap();
    fs::set_permissions(&other, fs::Permissions::from_mode(0o755)).unwrap();
    let output = fixture.run_as(&other, &["doctor", "--admissions-only"]);
    let report: Value = serde_json::from_slice(&output.stdout)
        .unwrap_or_else(|_| panic!("doctor JSON: {}", transcript(&output)));
    let instance = report["instances"]
        .as_array()
        .unwrap()
        .iter()
        .find(|value| value["instance_id"] == WATCHER)
        .cloned()
        .unwrap();
    assert_eq!(instance["state"], "healthy", "{report}");
    assert_eq!(instance["evaluator_binding"]["state"], "drift", "{report}");
    assert_eq!(report["healthy"], false, "{report}");
    assert!(!output.status.success(), "{}", transcript(&output));
}
