//! The scoped, append-only disposition of one inadmissible diagnostic
//! artifact: what it permits, what it refuses, and what it cannot cover.

use super::*;

const EXECUTABLE: &[u8] = b"disposition-executable";
const NEW_RELEASE: &str = "kernel-208";

struct Fixture {
    _directory: tempfile::TempDir,
    config: NqConfig,
    watcher: WatcherConfig,
    /// The artifact acquired under the admitted runtime.
    good: Sha256Digest,
}

fn admitted_identity() -> EvaluatorRuntimeIdentity {
    EvaluatorRuntimeIdentity::for_test(nq_protocol::sha256_bytes(EXECUTABLE))
}

fn new_kernel_identity() -> EvaluatorRuntimeIdentity {
    EvaluatorRuntimeIdentity::for_test_on_platform(
        nq_protocol::sha256_bytes(EXECUTABLE),
        NEW_RELEASE,
    )
}

fn open(
    fixture: &Fixture,
    identity: EvaluatorRuntimeIdentity,
) -> Result<CollectionEngine, EngineError> {
    CollectionEngine::open_with_evaluator_identity(&fixture.config, Ok(identity))
}

fn fixture(genesis: &str) -> Option<Fixture> {
    let directory = tempfile::tempdir().expect("temporary directory");
    let (mut engine, watcher, _) =
        admitted_host_diagnostic_fixture(directory.path(), genesis, EXECUTABLE)?;
    engine
        .diagnostic_execute(&watcher)
        .expect("initial artifact");
    let good = engine
        .diagnostic_acquire_successor_local(&watcher, "admitted-runtime")
        .expect("successor under the admitted runtime")
        .artifact_id()
        .as_digest()
        .clone();
    let config = engine.config.clone();
    drop(engine);
    Some(Fixture {
        _directory: directory,
        config,
        watcher,
        good,
    })
}

/// Commit one artifact under the admitted binary on another kernel release:
/// the incident shape. Only `platform_runtime_version` differs from the
/// admission.
fn poison(fixture: &Fixture, acquisition_id: &str) -> Sha256Digest {
    let mut engine = open(fixture, new_kernel_identity()).expect("engine on the new kernel");
    // The current engine refuses this dispatch; the binary that committed
    // the incident artifact did not.
    let refused = engine
        .diagnostic_acquire_successor_local(&fixture.watcher, "refused-by-the-dispatch-check")
        .expect_err("dispatch under an unadmitted build is refused")
        .to_string();
    assert!(
        refused.contains("differs from the producer build recorded by admission"),
        "{refused}"
    );
    UNADMITTED_PRODUCER_DISPATCH_FIXTURE.with(|fixture| fixture.set(true));
    let committed = engine.diagnostic_acquire_successor_local(&fixture.watcher, acquisition_id);
    UNADMITTED_PRODUCER_DISPATCH_FIXTURE.with(|fixture| fixture.set(false));
    committed
        .expect("the unadmitted producer commits its artifact")
        .artifact_id()
        .as_digest()
        .clone()
}

fn store(fixture: &Fixture) -> Store {
    Store::open_with_capacity(
        &fixture.config.database_path,
        fixture.config.retention.horizon_seconds,
        fixture.config.retention.byte_ceiling,
        fixture.config.retention.reserve_bytes,
        fixture.config.retention.auxiliary_bytes,
    )
    .expect("store-level open")
}

fn request(artifact: &Sha256Digest, release: &str) -> InadmissibleDispositionRequest {
    InadmissibleDispositionRequest {
        artifact_id: artifact.clone(),
        recorded_platform_runtime_version: release.to_owned(),
        reason: "emitted after a reboot onto an unadmitted kernel".to_owned(),
        authorization: "owner decision, option A".to_owned(),
        recorder: nq_store::DispositionRecorderV1 {
            uid: 1,
            gid: 1,
            login_hint: None,
            nq_version: "test".to_owned(),
            evaluator_artifact_digest: None,
            platform_runtime_version: None,
        },
        recorded_at: "2026-12-10T02:00:00.000Z".to_owned(),
    }
}

fn dispose(fixture: &Fixture, artifact: &Sha256Digest) -> InadmissibleDispositionPlan {
    let mut store = store(fixture);
    record_inadmissible_artifact_disposition(&mut store, &request(artifact, NEW_RELEASE))
        .expect("record the disposition")
}

fn raw(fixture: &Fixture) -> rusqlite::Connection {
    rusqlite::Connection::open(&fixture.config.database_path).expect("raw connection")
}

/// Run `edit` with one append-only trigger lifted, then restore the trigger
/// exactly so the schema fingerprint is unchanged. The validation watermark
/// is discarded so the next open validates every row, as `validate --full`
/// does; a watermark that still covered the edited row would refuse first.
fn with_trigger_lifted(fixture: &Fixture, trigger: &str, edit: impl FnOnce(&rusqlite::Connection)) {
    let _ = fs::remove_file(nq_store::watermark_path(&fixture.config.database_path));
    with_trigger_lifted_keeping_watermark(fixture, trigger, edit);
}

/// As [`with_trigger_lifted`], leaving the validation watermark sidecar in
/// place: what an editor with raw write access leaves behind.
fn with_trigger_lifted_keeping_watermark(
    fixture: &Fixture,
    trigger: &str,
    edit: impl FnOnce(&rusqlite::Connection),
) {
    let connection = raw(fixture);
    let sql: String = connection
        .query_row(
            "SELECT sql FROM sqlite_schema WHERE type='trigger' AND name=?1",
            [trigger],
            |row| row.get(0),
        )
        .expect("trigger");
    connection
        .execute_batch(&format!("DROP TRIGGER {trigger};"))
        .expect("lift trigger");
    edit(&connection);
    connection.execute_batch(&sql).expect("restore trigger");
}

fn history_error(fixture: &Fixture) -> String {
    match open(fixture, admitted_identity()) {
        Ok(_) => panic!("the store must refuse"),
        Err(error) => error.to_string(),
    }
}

fn count(fixture: &Fixture, table: &str) -> i64 {
    raw(fixture)
        .query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |row| row.get(0))
        .expect("count")
}

#[test]
fn poisoned_store_refuses_without_a_disposition_exactly_as_before() {
    let Some(fixture) = fixture("disposition-refuses") else {
        return;
    };
    let poisoned = poison(&fixture, "poison-a");
    let expected = format!(
        "local v2 diagnostic artifact {poisoned} substitutes its exact diagnostic semantic surface: producer.build"
    );
    assert!(history_error(&fixture).contains(&expected));
    // The admitted kernel does not help, and neither does the new one.
    assert!(
        open(&fixture, new_kernel_identity())
            .err()
            .expect("refuses on the new kernel too")
            .to_string()
            .contains(&expected)
    );
    // A dry run writes nothing, so the store still refuses.
    let plan = plan_inadmissible_artifact_disposition(&store(&fixture), &request(&poisoned, NEW_RELEASE))
        .expect("the predicate holds");
    assert!(plan.refusal_without_disposition.contains(&expected));
    assert!(history_error(&fixture).contains(&expected));
    assert!(
        store(&fixture)
            .inadmissible_artifact_dispositions()
            .expect("dispositions")
            .is_empty()
    );
}

#[test]
fn valid_disposition_opens_the_store_and_every_validation_reports_it() {
    let Some(fixture) = fixture("disposition-opens") else {
        return;
    };
    let poisoned = poison(&fixture, "poison-a");
    let rows_before = [
        "diagnostic_artifact_commitments",
        "diagnostic_artifact_payloads",
        "local_diagnostic_artifact_origins",
        "local_successor_acquisition_intents",
        "local_successor_acquisition_events",
        "watcher_runs",
        "provider_intake_attempts",
        "admission_records",
    ]
    .map(|table| (table, count(&fixture, table)));
    let plan = dispose(&fixture, &poisoned);
    assert_eq!(plan.disclosure.artifact_id, poisoned.as_str());
    assert_eq!(plan.disclosure.acquisition_id.as_deref(), Some("poison-a"));
    assert_eq!(plan.disclosure.recorded_platform_runtime_version, NEW_RELEASE);
    assert_eq!(plan.disclosure.admitted_platform_runtime_version, "test");
    for (table, before) in rows_before {
        assert_eq!(count(&fixture, table), before, "{table} is untouched");
    }
    assert_eq!(count(&fixture, "inadmissible_artifact_dispositions"), 1);

    let engine = open(&fixture, admitted_identity()).expect("open with a verified disposition");
    let full = validate_diagnostic_artifact_history(&engine.store).expect("full history");
    assert_eq!(full.inadmissible_dispositions, vec![plan.disclosure.clone()]);
    assert_eq!(full.commitments, 3, "the disposed artifact is still visited");
    drop(engine);

    // Full validation records a watermark covering the disposed artifact; a
    // later open that validates only beyond it still verifies and reports
    // the disposition.
    let store = Store::open_validating_fully(&fixture.config.database_path).expect("full open");
    let (verification, watermark) = validate_fully_and_record(&store).expect("validate --full");
    assert_eq!(verification.inadmissible_dispositions.len(), 1);
    let frontier = watermark.expect("watermark recorded").frontier;
    drop(store);
    let reopened = Store::open(&fixture.config.database_path).expect("watermarked open");
    assert!(reopened.applied_watermark().is_some());
    let since = validate_diagnostic_artifact_history_since(&reopened, &frontier)
        .expect("history beyond the watermark");
    assert_eq!(since.commitments, 0);
    assert_eq!(since.inadmissible_dispositions, vec![plan.disclosure]);
}

#[test]
fn disposed_artifact_is_refused_for_every_admitted_use_and_stays_fenced() {
    let Some(fixture) = fixture("disposition-refused-uses") else {
        return;
    };
    let poisoned = poison(&fixture, "poison-a");
    dispose(&fixture, &poisoned);
    let mut engine = open(&fixture, admitted_identity()).expect("open");
    let excluded = |error: EngineError| {
        let text = error.to_string();
        assert!(
            matches!(error, EngineError::DiagnosticUnsupported(_))
                && text.contains("is excluded as inadmissible evidence by disposition"),
            "{text}"
        );
    };
    let runs = count(&fixture, "watcher_runs");
    let intents = count(&fixture, "local_successor_acquisition_intents");
    excluded(
        engine
            .diagnostic_replay_local_successor(&fixture.watcher, "poison-a")
            .expect_err("replay as admitted"),
    );
    // The acquisition id stays fenced: it is neither replayed nor dispatched.
    excluded(
        engine
            .diagnostic_acquire_successor_local(&fixture.watcher, "poison-a")
            .expect_err("re-acquire under the fenced id"),
    );
    assert_eq!(count(&fixture, "watcher_runs"), runs, "no second dispatch");
    assert_eq!(
        count(&fixture, "local_successor_acquisition_intents"),
        intents
    );
    assert!(
        engine
            .store
            .local_successor_acquisition("poison-a")
            .expect("fence")
            .is_some()
    );
    excluded(qualify_diagnostic_admission(&engine.store, &poisoned).expect_err("qualification"));
    excluded(reopen_diagnostic_artifact(&engine.store, &poisoned).expect_err("support"));
    let purpose = crate::purpose_support::PurposeRequest {
        artifact_id: poisoned.clone(),
        consumer: "consumer".to_owned(),
        purpose: "purpose".to_owned(),
        subject_digest: nq_protocol::sha256_bytes(b"subject"),
        claim: "claim".to_owned(),
        evaluated_at: Utc::now(),
        maximum_artifact_age_seconds: 60,
        require_source_currentness: false,
        supporting_artifact_ids: Vec::new(),
        continuity_support: None,
    };
    assert!(
        crate::purpose_support::qualify(&engine.store, &purpose)
            .expect_err("purpose support")
            .contains("is excluded as inadmissible evidence")
    );
    let supporting = crate::purpose_support::PurposeRequest {
        artifact_id: fixture.good.clone(),
        supporting_artifact_ids: vec![poisoned.clone()],
        ..purpose
    };
    assert!(crate::purpose_support::qualify(&engine.store, &supporting).is_err());

    // Still historically observable, with the exclusion disclosed.
    let disclosure = inadmissible_artifact_disclosure(&engine.store, &poisoned)
        .expect("inspect")
        .expect("disclosed");
    assert_eq!(disclosure.artifact_id, poisoned.as_str());
    validate_referenced_diagnostic_artifact(&engine.store, &poisoned).expect("inspectable");
    assert!(matches!(
        engine
            .store
            .diagnostic_artifact(&poisoned, SUPPORTED_DIAGNOSTIC_EXECUTION_SCHEMAS)
            .expect("lookup"),
        DiagnosticArtifactLookup::Found(nq_store::DiagnosticArtifactAccess {
            byte_state: DiagnosticArtifactByteState::VerifiedAvailable { .. },
            ..
        })
    ));

    // Unrelated admitted evidence is unaffected, and new work proceeds.
    qualify_diagnostic_admission(&engine.store, &fixture.good).expect("good qualifies");
    engine
        .diagnostic_replay_local_successor(&fixture.watcher, "admitted-runtime")
        .expect("good replays");
    assert!(
        inadmissible_artifact_disclosure(&engine.store, &fixture.good)
            .expect("inspect good")
            .is_none()
    );
    let fresh = engine
        .diagnostic_acquire_successor_local(&fixture.watcher, "after-disposition")
        .expect("a fresh acquisition under the admitted runtime");
    qualify_diagnostic_admission(&engine.store, fresh.artifact_id().as_digest())
        .expect("fresh artifact qualifies");
}

#[test]
fn disposition_is_refused_when_anything_but_the_kernel_release_differs() {
    let Some(fixture) = fixture("disposition-predicate") else {
        return;
    };
    let poisoned = poison(&fixture, "poison-a");
    let refused = |artifact: &Sha256Digest, release: &str| {
        let mut store = store(&fixture);
        let error =
            record_inadmissible_artifact_disposition(&mut store, &request(artifact, release))
                .expect_err("the predicate must refuse")
                .to_string();
        assert!(
            store
                .inadmissible_artifact_dispositions()
                .expect("dispositions")
                .is_empty(),
            "a refused disposition records nothing"
        );
        error
    };
    // A release that does not reproduce the recorded build.
    assert!(refused(&poisoned, "kernel-209").contains("with only platform_runtime_version replaced"));
    assert!(refused(&poisoned, "test").contains("with only platform_runtime_version replaced"));
    // An artifact that validates is not disposable.
    assert!(refused(&fixture.good, NEW_RELEASE).contains("there is nothing to dispose"));
    // An artifact that is not committed.
    assert!(
        refused(&nq_protocol::sha256_bytes(b"absent"), NEW_RELEASE).contains("is not committed")
    );

    // A second build field differs: the admission's persisted target no
    // longer matches the one the artifact was built from.
    with_trigger_lifted(&fixture, "immutable_admission_records_update", |connection| {
        connection
            .execute("UPDATE admission_records SET target_triple = 'other-target'", [])
            .expect("alter admission");
    });
    assert!(refused(&poisoned, NEW_RELEASE).contains("with only platform_runtime_version replaced"));
    with_trigger_lifted(&fixture, "immutable_admission_records_update", |connection| {
        connection
            .execute(
                "UPDATE admission_records SET target_triple = ?1",
                [env!("NQ_TARGET")],
            )
            .expect("restore admission");
    });

    // Another semantic property of the same artifact differs: its producer
    // node is no longer this store's genesis.
    with_trigger_lifted(&fixture, "immutable_genesis_records_update", |connection| {
        assert_eq!(
            connection
                .execute("UPDATE genesis_records SET genesis_id = 'another-genesis'", [])
                .expect("alter genesis"),
            1
        );
    });
    let error = refused(&poisoned, NEW_RELEASE);
    assert!(
        error.contains("fails validation beyond its producer build")
            && error.contains("producer.node_id"),
        "{error}"
    );
    with_trigger_lifted(&fixture, "immutable_genesis_records_update", |connection| {
        connection
            .execute("UPDATE genesis_records SET genesis_id = 'disposition-predicate'", [])
            .expect("restore genesis");
    });

    // A custody property differs: the store itself refuses, so the operator
    // command cannot reach the predicate at all.
    with_trigger_lifted(
        &fixture,
        "immutable_local_diagnostic_artifact_origins_update",
        |connection| {
            assert_eq!(
                connection
                    .execute(
                        "UPDATE local_diagnostic_artifact_origins SET completed_at = '2026-01-01T00:00:00.000Z' WHERE artifact_id = ?1",
                        [poisoned.as_str()],
                    )
                    .expect("alter origin"),
                1
            );
        },
    );
    let error = Store::open_with_capacity(
        &fixture.config.database_path,
        fixture.config.retention.horizon_seconds,
        fixture.config.retention.byte_ceiling,
        fixture.config.retention.reserve_bytes,
        fixture.config.retention.auxiliary_bytes,
    )
    .err()
    .expect("store refuses")
    .to_string();
    assert!(error.contains("completion time differs from its origin"), "{error}");
}

/// Replace the stored document of disposition `sequence` with `edit` applied,
/// keeping the row internally consistent (digest and columns recomputed), as
/// an editor with raw write access would.
fn forge(
    fixture: &Fixture,
    sequence: i64,
    edit: impl FnOnce(&mut nq_store::InadmissibleArtifactDispositionV1),
) {
    with_trigger_lifted(
        fixture,
        "immutable_inadmissible_artifact_dispositions_update",
        |connection| {
            let bytes: Vec<u8> = connection
                .query_row(
                    "SELECT disposition_json FROM inadmissible_artifact_dispositions WHERE disposition_sequence = ?1",
                    [sequence],
                    |row| row.get(0),
                )
                .expect("document");
            let mut document: nq_store::InadmissibleArtifactDispositionV1 =
                serde_json::from_slice(&bytes).expect("decode");
            edit(&mut document);
            let forged = canonical(&document).expect("canonical");
            connection
                .execute(
                    "UPDATE inadmissible_artifact_dispositions SET disposition_json = ?1, disposition_id = ?2, artifact_id = ?3 WHERE disposition_sequence = ?4",
                    rusqlite::params![forged.as_bytes(), forged.digest(), document.artifact_id, sequence],
                )
                .expect("forge");
        },
    );
}

#[test]
fn edited_or_removed_disposition_fails_validation() {
    let Some(fixture) = fixture("disposition-tamper") else {
        return;
    };
    let poisoned = poison(&fixture, "poison-a");
    let plan = dispose(&fixture, &poisoned);
    open(&fixture, admitted_identity()).expect("valid disposition opens");
    let original: Vec<u8> = raw(&fixture)
        .query_row(
            "SELECT disposition_json FROM inadmissible_artifact_dispositions",
            [],
            |row| row.get(0),
        )
        .expect("document");
    let restore = |fixture: &Fixture| {
        with_trigger_lifted(
            fixture,
            "immutable_inadmissible_artifact_dispositions_update",
            |connection| {
                connection
                    .execute(
                        "UPDATE inadmissible_artifact_dispositions SET disposition_json = ?1, disposition_id = ?2, artifact_id = ?3",
                        rusqlite::params![original, plan.disposition_id, poisoned.as_str()],
                    )
                    .expect("restore");
            },
        );
        open(fixture, admitted_identity()).expect("restored disposition opens");
    };

    // The append-only triggers refuse an ordinary edit or delete.
    let connection = raw(&fixture);
    assert!(
        connection
            .execute("UPDATE inadmissible_artifact_dispositions SET recorded_at = 'x'", [])
            .is_err()
    );
    assert!(
        connection
            .execute("DELETE FROM inadmissible_artifact_dispositions", [])
            .is_err()
    );
    drop(connection);

    // Bytes edited under the recorded digest.
    with_trigger_lifted(
        &fixture,
        "immutable_inadmissible_artifact_dispositions_update",
        |connection| {
            let edited = String::from_utf8(original.clone())
                .expect("utf8")
                .replace("owner decision, option A", "owner decision, option B");
            connection
                .execute(
                    "UPDATE inadmissible_artifact_dispositions SET disposition_json = ?1",
                    [edited.as_bytes()],
                )
                .expect("edit");
        },
    );
    assert!(history_error(&fixture).contains("does not match its document digest"));
    restore(&fixture);

    // Persisted historical facts altered with the row kept self-consistent:
    // the pinned recorded build.
    forge(&fixture, 1, |document| {
        let preimage = document
            .predicate
            .recorded_build_preimage
            .replace(NEW_RELEASE, "kernel-209");
        document.predicate.recorded_build_digest =
            nq_protocol::sha256_bytes(preimage.as_bytes()).into_string();
        document.predicate.recorded_build_preimage = preimage;
    });
    assert!(history_error(&fixture).contains("not the pinned"));
    restore(&fixture);
    // ... the pinned admitted build.
    forge(&fixture, 1, |document| {
        let preimage = document
            .predicate
            .admitted_build_preimage
            .replace(r#""platform_runtime_version":"test""#, r#""platform_runtime_version":"other""#);
        document.predicate.admitted_build_digest =
            nq_protocol::sha256_bytes(preimage.as_bytes()).into_string();
        document.predicate.admitted_build_preimage = preimage;
    });
    assert!(history_error(&fixture).contains("is not admission"));
    restore(&fixture);
    // ... a preimage edited under its digest.
    forge(&fixture, 1, |document| {
        document.predicate.recorded_build_preimage = document
            .predicate
            .recorded_build_preimage
            .replace(NEW_RELEASE, "kernel-209");
    });
    assert!(history_error(&fixture).contains("does not hash to the recorded build digest"));
    restore(&fixture);
    // ... the admission the pin was taken from.
    with_trigger_lifted(&fixture, "immutable_admission_records_update", |connection| {
        connection
            .execute(
                "UPDATE admission_records SET platform_runtime_version = 'kernel-208'",
                [],
            )
            .expect("alter admission");
    });
    assert!(history_error(&fixture).contains("is not admission"));
    with_trigger_lifted(&fixture, "immutable_admission_records_update", |connection| {
        connection
            .execute("UPDATE admission_records SET platform_runtime_version = 'test'", [])
            .expect("restore admission");
    });
    open(&fixture, admitted_identity()).expect("restored admission opens");
    // ... the exclusion scope.
    forge(&fixture, 1, |document| {
        document.excluded_from.pop();
    });
    assert!(history_error(&fixture).contains("not the supported disposition form"));
    restore(&fixture);

    // Removed: the store refuses exactly as it did before the disposition.
    let expected = format!(
        "local v2 diagnostic artifact {poisoned} substitutes its exact diagnostic semantic surface: producer.build"
    );
    with_trigger_lifted(
        &fixture,
        "immutable_inadmissible_artifact_dispositions_delete",
        |connection| {
            connection
                .execute("DELETE FROM inadmissible_artifact_dispositions", [])
                .expect("remove");
        },
    );
    assert!(history_error(&fixture).contains(&expected));
    // The whole extension removed, likewise.
    raw(&fixture)
        .execute_batch("DROP TABLE inadmissible_artifact_dispositions;")
        .expect("drop extension");
    assert!(history_error(&fixture).contains(&expected));
}

#[test]
fn disposition_stays_valid_under_another_kernel_and_another_evaluator() {
    let Some(fixture) = fixture("disposition-lifecycle") else {
        return;
    };
    let poisoned = poison(&fixture, "poison-a");
    let plan = dispose(&fixture, &poisoned);
    for (case, identity) in [
        ("the kernel that produced the artifact", new_kernel_identity()),
        (
            "a later kernel",
            EvaluatorRuntimeIdentity::for_test_on_platform(
                nq_protocol::sha256_bytes(EXECUTABLE),
                "kernel-300",
            ),
        ),
        (
            "another evaluator binary on another kernel",
            EvaluatorRuntimeIdentity::for_test_on_platform(
                nq_protocol::sha256_bytes(b"a-later-evaluator"),
                "kernel-300",
            ),
        ),
    ] {
        let engine = open(&fixture, identity).unwrap_or_else(|error| panic!("{case}: {error}"));
        let verification = validate_diagnostic_artifact_history(&engine.store)
            .unwrap_or_else(|error| panic!("{case}: {error}"));
        assert_eq!(
            verification.inadmissible_dispositions,
            vec![plan.disclosure.clone()],
            "{case}"
        );
        assert!(
            qualify_diagnostic_admission(&engine.store, &poisoned).is_err(),
            "{case}: still excluded"
        );
    }
    // With no evaluator identity at all.
    let engine = CollectionEngine::open_with_evaluator_identity(
        &fixture.config,
        Err("no evaluator identity".to_owned()),
    )
    .expect("validation consults no runtime identity");
    assert_eq!(
        validate_diagnostic_artifact_history(&engine.store)
            .expect("history")
            .inadmissible_dispositions
            .len(),
        1
    );
}

/// The pinned history must be the persisted history. A record that is
/// internally consistent but claims another admitted kernel, or another
/// recorded build, fails against the stored admission and artifact.
#[test]
fn disposition_with_altered_historical_facts_fails_validation() {
    let Some(fixture) = fixture("disposition-history") else {
        return;
    };
    let poisoned = poison(&fixture, "poison-a");
    let plan = dispose(&fixture, &poisoned);
    let (original, _) = plan.document.predicate.verify_pinned().expect("pinned");
    open(&fixture, admitted_identity()).expect("valid disposition opens");

    // Another admitted kernel: still exactly one field apart from the
    // recorded build, and every digest matches its preimage.
    forge(&fixture, 1, |document| {
        let (admitted, _) = document.predicate.verify_pinned().expect("pinned");
        let preimage = document.predicate.admitted_build_preimage.replace(
            &format!("\"{}\"", admitted.platform_runtime_version),
            "\"kernel-000\"",
        );
        assert_ne!(preimage, document.predicate.admitted_build_preimage);
        document.predicate.admitted_build_digest =
            nq_protocol::sha256_bytes(preimage.as_bytes()).as_str().to_owned();
        document.predicate.admitted_build_preimage = preimage;
        document.predicate.verify_pinned().expect("still self-consistent");
    });
    let error = history_error(&fixture);
    assert!(error.contains("its admitted build preimage is not admission"), "{error}");
    assert!(open(&fixture, admitted_identity()).is_err());

    // Another recorded kernel: self-consistent, but not what the artifact
    // carries.
    forge(&fixture, 1, |document| {
        let (admitted, _) = document.predicate.verify_pinned().expect("pinned");
        let preimage = document.predicate.admitted_build_preimage.replace(
            &format!("\"{}\"", admitted.platform_runtime_version),
            &format!("\"{}\"", original.platform_runtime_version),
        );
        document.predicate.admitted_build_digest =
            nq_protocol::sha256_bytes(preimage.as_bytes()).as_str().to_owned();
        document.predicate.admitted_build_preimage = preimage;
        let (_, recorded) = document.predicate.verify_pinned().expect("restored admitted side");
        let preimage = document.predicate.recorded_build_preimage.replace(
            &format!("\"{}\"", recorded.platform_runtime_version),
            "\"kernel-999\"",
        );
        document.predicate.recorded_build_digest =
            nq_protocol::sha256_bytes(preimage.as_bytes()).as_str().to_owned();
        document.predicate.recorded_build_preimage = preimage;
        document.predicate.verify_pinned().expect("still self-consistent");
    });
    let error = history_error(&fixture);
    assert!(error.contains("not the pinned"), "{error}");
}

#[test]
fn disposing_one_artifact_does_not_cover_a_second_of_the_same_shape() {
    let Some(fixture) = fixture("disposition-scope") else {
        return;
    };
    let first = poison(&fixture, "poison-a");
    let first_plan = dispose(&fixture, &first);
    // The same unadmitted producer, the same build value, the same
    // admission: a second artifact of the exact incident shape.
    let second = poison(&fixture, "poison-b");
    assert_ne!(first, second);
    let build = |artifact: &Sha256Digest| -> String {
        let connection = raw(&fixture);
        connection
            .query_row(
                "SELECT json_extract(CAST(canonical_bytes AS TEXT), '$.producer.build.digest') FROM diagnostic_artifact_payloads WHERE artifact_id = ?1",
                [artifact.as_str()],
                |row| row.get(0),
            )
            .expect("build")
    };
    assert_eq!(build(&first), build(&second), "same producer build");
    let admission = |artifact: &Sha256Digest| -> String {
        raw(&fixture)
            .query_row(
                "SELECT run.admission_id FROM local_diagnostic_artifact_origins origin JOIN watcher_runs run USING (run_id) WHERE origin.artifact_id = ?1",
                [artifact.as_str()],
                |row| row.get(0),
            )
            .expect("admission")
    };
    assert_eq!(admission(&first), admission(&second), "same admission");

    let expected = format!(
        "local v2 diagnostic artifact {second} substitutes its exact diagnostic semantic surface: producer.build"
    );
    for identity in [admitted_identity(), new_kernel_identity()] {
        let error = open(&fixture, identity)
            .err()
            .expect("the second artifact refuses the open")
            .to_string();
        assert!(error.contains(&expected), "{error}");
        assert!(!error.contains(first.as_str()));
    }
    let full = Store::open_validating_fully(&fixture.config.database_path).expect("store open");
    let error = validate_fully_and_record(&full)
        .expect_err("validate --full refuses")
        .to_string();
    assert!(error.contains(&expected), "{error}");
    drop(full);
    // The first disposition still verifies on its own while the store refuses.
    assert_eq!(
        validate_inadmissible_artifact_dispositions(&store(&fixture)).expect("dispositions"),
        vec![first_plan.disclosure.clone()]
    );

    // Each artifact needs its own disposition; the second chains to the first.
    let second_plan = dispose(&fixture, &second);
    assert_eq!(second_plan.document.sequence, 2);
    assert_eq!(
        second_plan.document.previous_disposition_id.as_deref(),
        Some(first_plan.disposition_id.as_str())
    );
    let engine = open(&fixture, admitted_identity()).expect("both disposed");
    assert_eq!(
        validate_diagnostic_artifact_history(&engine.store)
            .expect("history")
            .inadmissible_dispositions,
        vec![first_plan.disclosure, second_plan.disclosure]
    );
    drop(engine);
    // Removing the first link is detected by the chain, not only by its artifact.
    with_trigger_lifted(
        &fixture,
        "immutable_inadmissible_artifact_dispositions_delete",
        |connection| {
            connection
                .execute(
                    "DELETE FROM inadmissible_artifact_dispositions WHERE disposition_sequence = 1",
                    [],
                )
                .expect("remove first");
        },
    );
    assert!(history_error(&fixture).contains("breaks the chain"));
}

#[test]
fn mis_targeted_disposition_fails_validation() {
    let Some(fixture) = fixture("disposition-mistarget") else {
        return;
    };
    let first = poison(&fixture, "poison-a");
    let plan = dispose(&fixture, &first);
    let second = poison(&fixture, "poison-b");
    let second_sha: String = raw(&fixture)
        .query_row(
            "SELECT canonical_bytes_sha256 FROM diagnostic_artifact_commitments WHERE artifact_id = ?1",
            [second.as_str()],
            |row| row.get(0),
        )
        .expect("commitment");
    let original: Vec<u8> = raw(&fixture)
        .query_row(
            "SELECT disposition_json FROM inadmissible_artifact_dispositions",
            [],
            |row| row.get(0),
        )
        .expect("document");
    let restore = || {
        with_trigger_lifted(
            &fixture,
            "immutable_inadmissible_artifact_dispositions_update",
            |connection| {
                connection
                    .execute(
                        "UPDATE inadmissible_artifact_dispositions SET disposition_json = ?1, disposition_id = ?2, artifact_id = ?3 WHERE disposition_sequence = 1",
                        rusqlite::params![original, plan.disposition_id, first.as_str()],
                    )
                    .expect("restore");
            },
        );
    };

    // The row pointed at the second artifact, document untouched.
    with_trigger_lifted(
        &fixture,
        "immutable_inadmissible_artifact_dispositions_update",
        |connection| {
            connection
                .execute(
                    "UPDATE inadmissible_artifact_dispositions SET artifact_id = ?1",
                    [second.as_str()],
                )
                .expect("retarget row");
        },
    );
    assert!(history_error(&fixture).contains("row columns differ from its document"));
    restore();

    // The document re-pointed at the second artifact and re-digested.
    forge(&fixture, 1, |document| {
        document.artifact_id = second.as_str().to_owned();
    });
    assert!(history_error(&fixture).contains("names other canonical artifact bytes"));
    restore();
    // ... with the second artifact's bytes named too: the run, intake and
    // acquisition are still the first artifact's.
    forge(&fixture, 1, |document| {
        document.artifact_id = second.as_str().to_owned();
        document.artifact_canonical_bytes_sha256 = second_sha.clone();
    });
    assert!(history_error(&fixture).contains("names another run or provider intake"));
    restore();

    // A copy of the first disposition appended for the second artifact,
    // chained and digested, without passing the record-time predicate.
    let mut copy: nq_store::InadmissibleArtifactDispositionV1 =
        serde_json::from_slice(&original).expect("decode");
    copy.sequence = 2;
    copy.previous_disposition_id = Some(plan.disposition_id.clone());
    copy.artifact_id = second.as_str().to_owned();
    copy.artifact_canonical_bytes_sha256 = second_sha;
    let forged = canonical(&copy).expect("canonical");
    raw(&fixture)
        .execute(
            "INSERT INTO inadmissible_artifact_dispositions VALUES (2, ?1, ?2, ?3, ?4)",
            rusqlite::params![forged.digest(), second.as_str(), forged.as_bytes(), copy.recorded_at],
        )
        .expect("append copied disposition");
    let error = history_error(&fixture);
    assert!(
        error.contains(&format!(
            "inadmissible-artifact disposition of {second} does not verify"
        )) && error.contains("names another run or provider intake"),
        "{error}"
    );
}

#[test]
fn unrelated_integrity_fault_is_reported_unchanged_beside_a_disposition() {
    let fault = |with_disposition: bool| -> Option<String> {
        let fixture = fixture(if with_disposition {
            "disposition-unrelated-with"
        } else {
            "disposition-unrelated-without"
        })?;
        if with_disposition {
            let poisoned = poison(&fixture, "poison-a");
            dispose(&fixture, &poisoned);
            open(&fixture, admitted_identity()).expect("disposed store opens");
        }
        // An unrelated fault in an undisposed artifact: its durable origin
        // no longer carries the completion time its bytes state.
        with_trigger_lifted(
            &fixture,
            "immutable_local_diagnostic_artifact_origins_update",
            |connection| {
                assert_eq!(
                    connection
                        .execute(
                            "UPDATE local_diagnostic_artifact_origins SET completed_at = '2026-01-01T00:00:00.000Z' WHERE artifact_id = ?1",
                            [fixture.good.as_str()],
                        )
                        .expect("alter origin"),
                    1
                );
            },
        );
        Some(history_error(&fixture).replace(fixture.good.as_str(), "<artifact>"))
    };
    let (Some(without), Some(with)) = (fault(false), fault(true)) else {
        return;
    };
    assert!(without.contains("completion time differs from its origin"), "{without}");
    assert_eq!(with, without, "the disposition changes nothing about another artifact's fault");

    // A custody fault: the committed bytes of an undisposed artifact changed.
    let Some(fixture) = fixture("disposition-unrelated-bytes") else {
        return;
    };
    let poisoned = poison(&fixture, "poison-a");
    dispose(&fixture, &poisoned);
    with_trigger_lifted(
        &fixture,
        "immutable_diagnostic_artifact_payloads_update",
        |connection| {
            assert_eq!(
                connection
                    .execute(
                        "UPDATE diagnostic_artifact_payloads SET canonical_bytes = CAST(replace(CAST(canonical_bytes AS TEXT), 'established', 'fabricated') AS BLOB) WHERE artifact_id = ?1",
                        [fixture.good.as_str()],
                    )
                    .expect("alter payload"),
                1
            );
        },
    );
    let error = history_error(&fixture);
    assert!(error.contains(fixture.good.as_str()), "{error}");
    assert!(!error.contains(poisoned.as_str()), "{error}");
}

/// Open through the engine twice so the second open applies a watermark
/// that certifies every artifact, the disposed one included.
fn watermark_covering_everything(fixture: &Fixture) -> nq_store::ValidationWatermark {
    drop(open(fixture, admitted_identity()).expect("open records a watermark"));
    let engine = open(fixture, admitted_identity()).expect("watermarked open");
    let watermark = engine
        .store
        .applied_watermark()
        .expect("the open applied a watermark")
        .clone();
    assert_eq!(
        watermark.frontier.max_rowid("diagnostic_artifact_commitments"),
        Some(count(fixture, "diagnostic_artifact_commitments")),
        "the watermark covers the disposed artifact"
    );
    watermark
}

/// Review finding 1. A watermark certified the disposed artifact; the
/// disposition is then removed while the sidecar stays. Every open must
/// refuse with the artifact's original error.
#[test]
fn removed_disposition_refuses_an_ordinary_open_under_an_applicable_watermark() {
    let Some(fixture) = fixture("disposition-watermark") else {
        return;
    };
    let poisoned = poison(&fixture, "poison-a");
    dispose(&fixture, &poisoned);
    let expected = format!(
        "local v2 diagnostic artifact {poisoned} substitutes its exact diagnostic semantic surface: producer.build"
    );
    let watermark = watermark_covering_everything(&fixture);
    assert!(
        watermark.inadmissible_dispositions.is_some(),
        "the watermark is bound to the disposition chain"
    );
    let sidecar = fs::read(nq_store::watermark_path(&fixture.config.database_path)).expect("sidecar");

    // The record removed, trigger restored, sidecar untouched.
    with_trigger_lifted_keeping_watermark(
        &fixture,
        "immutable_inadmissible_artifact_dispositions_delete",
        |connection| {
            assert_eq!(
                connection
                    .execute("DELETE FROM inadmissible_artifact_dispositions", [])
                    .expect("remove"),
                1
            );
        },
    );
    assert_eq!(
        fs::read(nq_store::watermark_path(&fixture.config.database_path)).expect("sidecar"),
        sidecar,
        "the applicable sidecar is still in place"
    );
    let error = history_error(&fixture);
    assert!(error.contains(&expected), "{error}");
    let error = history_error(&fixture);
    assert!(error.contains(&expected), "a second ordinary open: {error}");
    assert_eq!(
        fs::read(nq_store::watermark_path(&fixture.config.database_path)).expect("sidecar"),
        sidecar,
        "a refused open certifies nothing"
    );

    // The whole extension dropped: the base schema fingerprint is accepted,
    // the sidecar is still there, and the open still refuses.
    raw(&fixture)
        .execute_batch("DROP TABLE inadmissible_artifact_dispositions;")
        .expect("drop extension");
    let error = history_error(&fixture);
    assert!(error.contains(&expected), "{error}");
    let store = Store::open_validating_fully(&fixture.config.database_path).expect("store open");
    let error = validate_fully_and_record(&store).expect_err("validate --full refuses").to_string();
    assert!(error.contains(&expected), "{error}");
}

/// Review finding 1, second half: with two dispositions, removing only the
/// latest leaves a chain that still decodes. The watermark must not apply.
#[test]
fn removed_latest_disposition_refuses_under_an_applicable_watermark() {
    let Some(fixture) = fixture("disposition-watermark-tail") else {
        return;
    };
    let first = poison(&fixture, "poison-a");
    dispose(&fixture, &first);
    let second = poison(&fixture, "poison-b");
    dispose(&fixture, &second);
    watermark_covering_everything(&fixture);
    with_trigger_lifted_keeping_watermark(
        &fixture,
        "immutable_inadmissible_artifact_dispositions_delete",
        |connection| {
            assert_eq!(
                connection
                    .execute(
                        "DELETE FROM inadmissible_artifact_dispositions WHERE disposition_sequence = 2",
                        [],
                    )
                    .expect("remove the tail"),
                1
            );
        },
    );
    let error = history_error(&fixture);
    assert!(
        error.contains(&format!(
            "local v2 diagnostic artifact {second} substitutes its exact diagnostic semantic surface: producer.build"
        )),
        "{error}"
    );
}

/// The production shape: a sidecar written before the artifact existed is
/// still beside the database when the disposition is recorded. The first
/// open must not apply it; it validates in full and writes a bound one.
#[test]
fn watermark_written_before_the_disposition_is_not_applied_after_it() {
    let Some(fixture) = fixture("disposition-old-sidecar") else {
        return;
    };
    drop(open(&fixture, admitted_identity()).expect("open records a watermark"));
    let before = open(&fixture, admitted_identity())
        .expect("watermarked open")
        .store
        .applied_watermark()
        .expect("applied")
        .clone();
    assert_eq!(before.inadmissible_dispositions, None);

    let poisoned = poison(&fixture, "poison-a");
    assert!(history_error(&fixture).contains("producer.build"));
    let old_sidecar = fs::read(nq_store::watermark_path(&fixture.config.database_path)).expect("sidecar");
    let old: nq_store::ValidationWatermark = serde_json::from_slice(&old_sidecar).expect("watermark");
    assert_eq!(old.inadmissible_dispositions, None);
    assert!(
        old.frontier.max_rowid("diagnostic_artifact_commitments")
            < Some(count(&fixture, "diagnostic_artifact_commitments")),
        "the sidecar predates the artifact"
    );
    dispose(&fixture, &poisoned);
    assert_eq!(
        fs::read(nq_store::watermark_path(&fixture.config.database_path)).expect("sidecar"),
        old_sidecar,
        "recording a disposition does not touch the sidecar"
    );

    let engine = open(&fixture, admitted_identity()).expect("first open after the disposition");
    assert!(
        matches!(
            engine.store.open_validation(),
            nq_store::OpenValidation::Full(nq_store::FullValidationReason::InapplicableWatermark)
        ),
        "{:?}",
        engine.store.open_validation()
    );
    drop(engine);
    let engine = open(&fixture, admitted_identity()).expect("second open");
    let applied = engine.store.applied_watermark().expect("the new watermark applies");
    assert!(applied.inadmissible_dispositions.is_some());
    assert_eq!(
        validate_diagnostic_artifact_history(&engine.store)
            .expect("history")
            .inadmissible_dispositions
            .len(),
        1
    );
}

/// Review finding 3. A stored disposition that no longer verifies
/// semantically refuses a new one before anything is appended, and the
/// preview refuses whatever recording refuses.
#[test]
fn nothing_is_appended_when_recording_refuses_and_preview_matches() {
    let Some(fixture) = fixture("disposition-ordering") else {
        return;
    };
    let first = poison(&fixture, "poison-a");
    dispose(&fixture, &first);
    let second = poison(&fixture, "poison-b");

    // Blank operator text: the preview and the record refuse alike.
    for (reason, authorization) in [("why", " "), ("", "who")] {
        let mut blank = request(&second, NEW_RELEASE);
        blank.reason = reason.to_owned();
        blank.authorization = authorization.to_owned();
        let preview = plan_inadmissible_artifact_disposition(&store(&fixture), &blank)
            .expect_err("preview refuses")
            .to_string();
        let record = record_inadmissible_artifact_disposition(&mut store(&fixture), &blank)
            .expect_err("record refuses")
            .to_string();
        assert_eq!(preview, record);
        assert!(preview.contains("must be 1 to 2048 bytes of printable text"), "{preview}");
    }
    assert_eq!(count(&fixture, "inadmissible_artifact_dispositions"), 1);

    // The first record re-pinned to another admitted kernel: structurally
    // valid, semantically false.
    forge(&fixture, 1, |document| {
        let preimage = document
            .predicate
            .admitted_build_preimage
            .replace(r#""platform_runtime_version":"test""#, r#""platform_runtime_version":"other""#);
        document.predicate.admitted_build_digest =
            nq_protocol::sha256_bytes(preimage.as_bytes()).into_string();
        document.predicate.admitted_build_preimage = preimage;
    });
    store(&fixture)
        .inadmissible_artifact_dispositions()
        .expect("the forged chain still decodes at store level");
    let preview = plan_inadmissible_artifact_disposition(&store(&fixture), &request(&second, NEW_RELEASE))
        .expect_err("preview refuses")
        .to_string();
    assert!(preview.contains("is not admission"), "{preview}");
    for attempt in ["first attempt", "retry"] {
        let record =
            record_inadmissible_artifact_disposition(&mut store(&fixture), &request(&second, NEW_RELEASE))
                .expect_err("record refuses")
                .to_string();
        assert_eq!(record, preview, "{attempt}");
        assert_eq!(
            count(&fixture, "inadmissible_artifact_dispositions"),
            1,
            "{attempt}: nothing was appended"
        );
    }
}

const CERTIFIED_REWRITE: &str = "UPDATE status_events SET observed_at = '2001-01-01T00:00:00.000Z'
     WHERE status_sequence = (SELECT MIN(status_sequence) FROM status_events)";
const CERTIFIED_REFUSAL: &str = "history table status_events changed at or below the frontier certified";

/// What `nq admin validate --full` runs.
fn validate_full(fixture: &Fixture) -> Result<&'static str, String> {
    validate_full_snapshot_and_record(&fixture.config.database_path)
        .map(|full| full.prior_certification)
        .map_err(|error| error.to_string())
}

/// Review round 2, finding 1. A watermark certified unrelated history; a
/// disposition is then recorded, which makes that watermark inapplicable.
/// A rewrite of a row it certified, valid in shape and semantics, must still
/// be refused by the certified-content comparison: by the first ordinary
/// open, by `validate --full`, and with a second disposition appended to a
/// chain the watermark already bound.
#[test]
fn certified_history_is_still_compared_after_a_disposition_is_appended() {
    for dispositions_before_watermark in [0, 1] {
        let Some(fixture) = fixture(&format!("disposition-prior-{dispositions_before_watermark}"))
        else {
            return;
        };
        if dispositions_before_watermark == 1 {
            let earlier = poison(&fixture, "poison-earlier");
            dispose(&fixture, &earlier);
        }
        drop(open(&fixture, admitted_identity()).expect("open records a watermark"));
        let certified = open(&fixture, admitted_identity())
            .expect("watermarked open")
            .store
            .applied_watermark()
            .expect("applied")
            .clone();
        assert_eq!(
            certified.inadmissible_dispositions.is_some(),
            dispositions_before_watermark == 1
        );
        assert!(
            certified.frontier.max_rowid("status_events").is_some(),
            "the watermark certifies status history"
        );

        let poisoned = poison(&fixture, "poison-a");
        let sidecar_path = nq_store::watermark_path(&fixture.config.database_path);
        let sidecar = fs::read(&sidecar_path).expect("sidecar");
        dispose(&fixture, &poisoned);
        mutate_bypassing_triggers(
            &fixture.config.database_path,
            "status_events",
            CERTIFIED_REWRITE,
        );
        assert_eq!(
            fs::read(&sidecar_path).expect("sidecar"),
            sidecar,
            "the sidecar that certified the rewritten row is still in place"
        );

        // A read-only open makes no comparison with an earlier certification,
        // here as under an applicable watermark before dispositions existed:
        // it validates all history by its own rules, which this rewrite
        // passes. The comparison belongs to the paths that record one.
        drop(
            Store::open_read_only(&fixture.config.database_path)
                .expect("a read-only open does not compare certified content"),
        );
        let error = validate_full(&fixture).expect_err("validate --full refuses the rewrite");
        assert!(error.contains(CERTIFIED_REFUSAL), "validate --full: {error}");
        let error = history_error(&fixture);
        assert!(error.contains(CERTIFIED_REFUSAL), "ordinary open: {error}");
        let store = Store::open_validating_fully(&fixture.config.database_path).expect("store open");
        let error = validate_fully_and_record(&store)
            .expect_err("a full validating open refuses the rewrite")
            .to_string();
        assert!(error.contains(CERTIFIED_REFUSAL), "full open: {error}");
        drop(store);
        assert_eq!(
            fs::read(&sidecar_path).expect("sidecar"),
            sidecar,
            "a refused validation replaces no certification"
        );

        // The rewrite passes every other check: without the earlier
        // certification nothing refuses it, so the comparison is what did.
        fs::remove_file(&sidecar_path).expect("remove sidecar");
        assert_eq!(validate_full(&fixture).expect("no earlier certification"), "none");
    }
}

/// The same append with history untouched: full validation compares the
/// earlier certification, reports that it did, and the watermark it writes
/// binds the new chain and catches a later rewrite as before.
#[test]
fn full_validation_after_a_disposition_reports_the_comparison_it_made() {
    let Some(fixture) = fixture("disposition-prior-clean") else {
        return;
    };
    drop(open(&fixture, admitted_identity()).expect("open records a watermark"));
    let poisoned = poison(&fixture, "poison-a");
    dispose(&fixture, &poisoned);
    assert_eq!(validate_full(&fixture).expect("validate --full"), "compared");
    let engine = open(&fixture, admitted_identity()).expect("open");
    assert!(
        engine
            .store
            .applied_watermark()
            .expect("the new watermark applies")
            .inadmissible_dispositions
            .is_some()
    );
    drop(engine);

    // A removed disposition is no append: nothing of the watermark is kept,
    // and the artifact refuses as it did before it was set aside.
    with_trigger_lifted_keeping_watermark(
        &fixture,
        "immutable_inadmissible_artifact_dispositions_delete",
        |connection| {
            connection
                .execute("DELETE FROM inadmissible_artifact_dispositions", [])
                .expect("remove");
        },
    );
    let error = validate_full(&fixture).expect_err("validate --full refuses");
    assert!(error.contains("producer.build"), "{error}");
}
