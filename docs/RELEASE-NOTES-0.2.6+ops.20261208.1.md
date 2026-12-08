# NQ 0.2.6+ops.20261208.1 candidate

Jammy amd64 candidate for the canonical `dev/operator-beta` line. The
package revision is `0.2.6+ops.20261208.1`; `nq --build-info` reports
binary version `0.2.6` and the package's exact source commit. Use the
package and executable SHA-256 receipts to pin the selected bytes.

- Startup reports `collection binding readiness` for each configured watcher.
  A stale evaluator binding reports `ready=false` and
  `code="EvaluatorArtifactDrift"`. Collection refuses before dispatch,
  identifying the watcher, admitted and running executable digests, and
  the `watcher rotate` command. The service and success log messages remain
  `nqd started` and `collection admitted and evaluated`.
- Existing executable bindings remain valid for the original bytes.
  Rotation appends a new admission for the selected bytes and starts a new
  cursor namespace for checkpoint-enabled watchers. Old admissions and
  their recorded collections remain valid history.
- The candidate retains the Ops predecessor's store schema and declared
  profile semantics. The replay-activation interruption hook uses a debug-only
  compiler opt-in, preserving the original workspace manifest identity.
  Builds that included the transient qualification feature declaration have a
  different profile identity and require a separate compatibility assessment.
  The supported path requires the
  new binary to validate the retained store and the configured helper,
  protocol, profile and policy to verify at admission.

Plan a stopped window for writer and consumer drain, a verified quiesced
backup, full history validation, one explicit rotation per active watcher,
and the first successful collection on every watcher. The validation can
take a full scan when the existing watermark is inapplicable. Preserve the
matching admissions directory, old executable and configuration, the
activation receipts and the archived old locks. Package installation leaves
activation to the operator.

If interrupted, reconcile the completed and pending binding transitions
with writers and consumers stopped. After a partial or complete rotation,
the exact predecessor can reactivate its old locks with
`watcher rollback INSTANCE HISTORICAL_LOCK` when it can validate the
current store and verify the restored helper and configuration. Preserve
committed successor work in the live store, including when rolling back
after the successor collected. If compatibility fails, preserve the store
and receipts for recovery. A point-in-time backup restore and a separate
store-generation rollover have distinct rollback boundaries.

Follow the [retained-store upgrade procedure](OPERATIONS.md#historical-binary-and-schema-upgrade).
The routine regression uses three deterministic local watchers. The hosted
workflow rebuilds the pinned predecessor revision and exercises those bytes.
Production-size Ops validation and service cutover require separate evidence.
