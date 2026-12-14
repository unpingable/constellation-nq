# Operator-controlled archive rollover

The archive and carry procedure below preserves a sealed historical store and
prepares a separate inactive successor. For a replay-protected cutover, use
[Activate a replay-protected successor](#activate-a-replay-protected-successor)
to fence the source and commit the successor's exact replay index. Neither
procedure starts services, schedules acquisition, repeats an evaluation,
delivers a notification, deletes source data or grants authority.

The legacy preparation procedure was qualified for a schema-12 source
upgraded by the implemented backup protocol to schema 13. Use the supported
upgrade path for other source versions and the exact verifier for each archive.

## 1. Establish the operator boundary

Stop submissions and schedules, stop the owning service, and reconcile every
known operation. Record the service state, source configuration and database
path, NQ binary digest, database/WAL/SHM inventory, and chosen UTC inspection
coordinate. The scanner reports typed retained state; it explicitly does **not**
prove process quiescence.

Use absent destinations for the upgrade backup, archive, and successor store.
Keep all three on operator-owned storage with enough free blocks and inodes.
After an interruption, inspect those exact destinations before issuing another
command. Do not replace or reseal an existing archive.

```sh
NQ=/absolute/path/to/current/nq
SOURCE_CONFIG=/absolute/path/to/source.toml
UPGRADE_BACKUPS=/absolute/path/to/absent-upgrade-backups
ARCHIVE=/absolute/path/to/absent-archive
SUCCESSOR_CONFIG=/absolute/path/to/successor.toml
INSPECTED_AT=2026-09-14T16:30:00Z
```

## 2. Upgrade through an explicit backup when required

For a schema-12 source, run the current binary against the stopped source:

```sh
"$NQ" --config "$SOURCE_CONFIG" --json admin upgrade \
  --backup-directory "$UPGRADE_BACKUPS"
```

Require `from_schema_version:12`, `schema_version:13`, `result:"migrated"`, a
backup pathname and digest, and
`historical_local_successor_acquisitions:"absent_not_synthesized"`. Preserve
the backup and command result. This upgrades the selected source; it does not
activate a successor or convert an existing sealed archive.

## 3. Settle stranded custody before sealing

Use the settlement commands only on the stopped, unfenced source. Take a
quiesced snapshot or a regular `admin archive` and inspect it to identify
exact IDs. Reconcile those IDs with the evidence before applying any
settlement. [Notification settlement](NOTIFICATIONS.md#settle-stranded-notification-custody-before-rollover)
and [saved-check settlement](SAVED_CHECKS.md#settle-an-abandoned-claim)
describe the permitted dispositions and arguments.

Run each batch first with `--dry-run`. Review the proposed rows, apply using
a new receipt path, and retain both receipts. If the command was interrupted,
repeat the exact inputs with a fresh receipt path to reconcile what committed.
Both commands append existing ledger event rows. They make no SQLite schema
change and grant no delivery, evaluation or successor authority. Create and
verify a fresh archive after settlement and check its eligibility.

## 4. Create, verify, and inspect the archive

```sh
"$NQ" --config "$SOURCE_CONFIG" --json admin archive \
  --destination "$ARCHIVE"
"$ARCHIVE/bin/nq" --json admin archive-verify "$ARCHIVE"
"$NQ" --json admin rollover-inspect "$ARCHIVE/db/nq.db" \
  --inspected-at "$INSPECTED_AT"
```

Run the embedded archived binary for `archive-verify`. Require the verification
fields in [Historical reads](HISTORICAL_READS.md), then require inspection schema
`nq.rollover-inspection/v1`, `eligible:true`, no `refusals`,
`snapshot.opened_immutable:true`, and `grants_authority:false`.
`snapshot.archive_verification_claimed:false` is intentional: the scanner reads
the selected immutable database but does not replace independent seal
verification.

The scanner validates every definition and exact identity, saved-check terminal
outcome, notification terminal state, local-successor acquisition phase, and
maintenance declaration. `current_maintenance` is evaluated at `INSPECTED_AT`.
Pending, claimed-only and terminal `unknown` records refuse eligibility until
settled. A disposed timeout retains its original `unknown` outcome and a
separate `settlement` field in the inventory. Valid administrative notification settlement
detail and saved-check refusals close the corresponding custody. Missing,
malformed or contradictory history still refuses. Preserve this JSON as the
transfer inventory.

Each `local_successor_acquisitions` entry carries a `state`. `completed` is the
exact two-phase fence. `completed_unrecorded` is a fence whose artifact
committed but whose completion event was never written (NQ #14); the next
writable engine open on the live store records it, so run that open before
sealing if you want the archive to carry the event. `abandoned_before_intake`
is a fence holding only `provider_invocation_started` while no retained row
names its run or intake: the acquisition was refused or killed between its
fence transaction and its intake transaction, so the provider's capture was
never retained, and an existing acquisition never re-invokes the provider, so
no completion can follow; nothing in history depends on it. `failed_recorded`
is a fence holding only `provider_invocation_started` whose run belongs to the
fence's watcher and committed with a non-success acquisition outcome, exactly
one status row (an instance status for that watcher) that agrees with it
(`failed/collection_failed` for a failed acquisition; `degraded/helper_refused`
or `failed/report_rejected`, with a retained refusal, for a rejected
response), the fence's exact intake/run link, and no diagnostic artifact (NQ
#29): the collection finished with a recorded
failure, which stays as retained; no artifact, completion or success is
manufactured. All four are settled history. Every other fence is
`pending_or_unknown` and refuses eligibility, including contradictory
evidence: a status that disagrees with the run's outcome, more or fewer than
one status for the run, or a response outcome without a retained refusal.

These states are sound only for the sealed, quiescent, checkpointed snapshot
this procedure produces. An immutable open ignores a `-wal` file, so a copy
taken with frames still in its write-ahead log would show an older, partial
state in which a committed acquisition looks abandoned; the inspector refuses
any database that has a non-empty `-wal` beside it. Note that the pre-2026-10
inspector refused `completed_unrecorded` and `abandoned_before_intake` as
pending; this is a deliberate widening, and `state` is an additive field under
the unchanged `nq.rollover-inspection/v1` schema.

Record a before/after archive inventory and require every sealed path and byte
to remain unchanged. The seal detects content mutation; it is not a filesystem
write lock, so keep the archive read-only and its namespace stable.

For an archive created with a binary that supports replay commitments, retain
the independently derived inventory commitment with the archive seal:

```sh
"$ARCHIVE/bin/nq" --json admin archive-replay-commitment "$ARCHIVE" \
  --archive-seal "$ARCHIVE_SEAL"
```

This command runs full verification of the pinned archive and visits every
retained provider intake in ascending intake sequence. It includes retired
intakes even when their capture bytes and source rows have expired. The output
reports the intake, retired intake and replay-key counts and the projection
digest. The digest is SHA-256 over the UTF-8 schema name
`nq.archive-replay-commitment/v1`, one LF, then one canonical JSON record and
one LF per intake. Each record carries `intake_sequence`, `intake_id`,
`idempotency_key`, `attempt_id`, `request_id`, `run_id`, `submission_id`,
`report_id`, `report_semantic_digest`, `replay_digest`, `intake_digest`,
and `retired_identity_digest`. Nullable fields remain JSON null. The four
provider keys and the run key are always counted, plus any submission and
report keys.

This result commits to the provider-intake replay projection of the indicated
archive. Migrated v3 watcher runs without provider intake records are outside
that projection. Their preserved run, request, submission and report
identities still matter to successor verification. Treat the result as one
input to verifying a successor index. Successor admission still
requires an exact match for the complete predecessor set and a durable
activation boundary. The command installs no index and grants no authority.

## 5. Prepare the inactive successor

Create a new configuration whose `database_path` names an absent database and
whose socket, admissions, helper-runtime and route paths are new. Initialize
only that selected store:

```sh
"$NQ" --config "$SUCCESSOR_CONFIG" --json init
```

For each `definitions[]` entry, write its nested `definition` object as canonical
JSON to an operator-owned file, verify `definition_digest`, retain the old
`definition_id`, and install and inspect the exact definition:

```sh
"$NQ" --config "$SUCCESSOR_CONFIG" --json saved-check install \
  --definition /absolute/path/to/one-definition.json
"$NQ" --config "$SUCCESSOR_CONFIG" --json saved-check inspect REFERENCE
```

Record old and new definition IDs, reference, and common definition digest.
Installation does not copy evaluation history. Historical evaluation IDs remain
readable only by explicitly querying the archive.

Carry each `current_maintenance[]` entry with a new destination ID:

```sh
"$NQ" --config "$SUCCESSOR_CONFIG" --json maintenance carry-from-archive \
  --archive "$ARCHIVE" \
  --source-maintenance-id SOURCE_ID \
  --new-maintenance-id NEW_SUCCESSOR_ID
```

The command verifies the archive and preserves exact start, end, component,
kind, subject, actor, and reason. It records source ID/digest and archive
lineage. Run it while the source declaration is still active: carry performs a
fresh contemporaneous inspection rather than reusing `INSPECTED_AT`. Missing,
future, expired, or reused identities refuse. Repeating the identical successful
command returns `inserted:false`; this is idempotent readback, not a new
declaration or window renewal.

```sh
"$NQ" --config "$SUCCESSOR_CONFIG" --json maintenance list
"$NQ" --config "$SUCCESSOR_CONFIG" --json notification inspect
```

An empty successor notification list is expected: delivery custody remains in
the archive. Do not copy notification rows or saved-check results by hand.

## 6. Retain evidence; decide activation separately

Retain the upgrade result and backup, archive creation and verification,
rollover inspection, definition mapping, maintenance receipts, successor
configuration, and readbacks. Record locations and digests without publishing
retained private data.

The qualified disposable occurrence verified one definition, terminal saved-
check and notification history, one active maintenance carry, unchanged
archives, five explicit archive reads, and an inactive successor. Actual
missing/future/expired/same-ID maintenance carries refused. Product unit tests
cover pending and unknown retained-state refusal; that negative case was not
manufactured by interrupting the disposable occurrence.

Activation, service restart, scheduling, archive disposal, restoration, and
rollback are separate operator decisions. Eligibility and successor preparation
authorize none of them.

## Activate a replay-protected successor

Use a fresh store, distinct socket and re-admitted watcher bindings. Initialize
it with `nq --config "$SUCCESSOR_CONFIG" --json init --successor` and retain the returned
`genesis_id`. Keep acquisition and all scheduled source operations stopped
during the handoff. Inspect and carry the definitions and current maintenance
described above. Archived records retain their original identities and
authority limits.

Fence and seal the old database after the writer has stopped:

```sh
nq --config "$SOURCE_CONFIG" --json admin rollover-archive \
  --destination "$ARCHIVE" --successor-config "$SUCCESSOR_CONFIG"
"$ARCHIVE/bin/nq" --json admin archive-verify "$ARCHIVE"
```

Record the returned handoff ID, target genesis ID and archive seal. The source
and staged successor must be on the same host for this operation. The fence
binds the successor genesis and exact local database file. It
blocks subsequent store mutations while allowing verification and archival
checkpointing. A repeat with the same destination and target verifies and
returns the existing handoff. If sealing stops partway, the source remains
fenced. Repeat against the same destination. An archive from another handoff
cannot satisfy the retry.

Set `replay_predecessor` in the successor configuration to the exact archive
seal. The collection engine refuses to start until the database carries that
activation. Activate the inactive successor:

```sh
nq --config "$SUCCESSOR_CONFIG" --json admin activate-successor "$ARCHIVE" \
  --index-budget-bytes "$INDEX_BUDGET"
```

For the next rollover, add `--previous-index "$SOURCE_DB.replay.sqlite"`.
The new build copies the previously pinned index and appends only the newly
sealed generation in one SQLite transaction. It checks the prior bytes and
complete predecessor seal list, derives and compares the new provider
projection commitment, and indexes the present legacy and diagnostic
reservations. Duplicate key ownership refuses the append. Any known legacy
identity remains reserved. Already discarded legacy rows cannot be reconstructed from a newer archive.
A v3-migrated predecessor that has run expiry refuses replay-index construction
until its legacy coverage can be established from other retained evidence. Before declaring the first predecessor complete, account
for any earlier external rollovers or known gaps in custody.

The final adjacent index is published without replacement and durably synced
before the successor records activation in SQLite. Retry the same command after
interruption. If publication already happened, the exact rebuilt bytes must
match. If activation already happened, the command verifies its exact index.
Unknown partial staging files are neither activated nor used as evidence.
Preserve those belonging to an interrupted handoff until reconciliation.

Before resuming scheduled acquisition, confirm the printed seal chain and index
digest, confirm watcher re-admission and carry receipts, and run a full active
database validation. A configured predecessor mismatch or missing index causes
refusal. The first intake on each resident engine authenticates the entire
index file once. Subsequent point lookups use the admitted handle and open no
archives. One-shot collectors reopen and reauthenticate the index. Use the
resident collector for the bounded routine path. `nq observations locate
--report-id ID` gives the archive seal behind an exact historical report.
Use the archive observation export against that seal to retrieve and verify it.

### Interrupted handoff and disaster recovery

Before any successor acquisition, an operator may cancel the handoff using
`nq --config "$SOURCE_CONFIG" admin cancel-rollover --handoff-id "$HANDOFF_ID"
--successor-config "$SUCCESSOR_CONFIG"`. The command locks both databases,
checks the sealed target genesis identity, permanently fences the unused
successor, then removes the predecessor fence. Repeat after interruption if
the target is fenced and the source is still fenced. Once the successor has
acquired evidence, this rollback refuses. Preserve both generations and
reconcile their custody rather than switch back to the old writer.

Keep the most recent activated index and its exact archive chain. Keep the old
index and original database through the rollback and recovery window. For
disaster recovery from a verified copy of an activated database, use
`nq restore BACKUP DESTINATION --replay-index INDEX
--expected-current-backup-digest TRUSTED_DIGEST`. Retain the digest of the
latest quiesced active backup independently of the backup directory. An older
valid copy with the same predecessor index cannot satisfy that pin. The
command verifies the paired index against the database binding and publishes
it before the main file.
Use the expected current predecessor seal in the restored runtime configuration.
Restoring older bytes and deliberately substituting their matching configuration
and index together is an operator custody operation. Preserve the latest
acknowledged activation in independent records.

If an index is lost, `nq --config "$SUCCESSOR_CONFIG" admin
rebuild-replay-index "$OLDEST_ARCHIVE" ... "$NEWEST_ARCHIVE"
--index-budget-bytes "$INDEX_BUDGET"` verifies every pinned predecessor in
order. Publication requires the exact activated index digest. A different
existing file is never replaced. Keep recoverable copies of the current index
across upgrades, especially when predecessor archives use a different exact
verifier binary.

### Resource admission

Budget the old store and sealed archive, the fresh active store, both index
versions during cutover, and the staged index's rollback journal. The activation
preflight reserves twice the declared index budget on the destination filesystem
in addition to its configured reserve. Size the index for exact retained keys
and copied replay results. The earlier key-only benchmark does not size the
result-bearing index. Retain comprehensive archive verification inputs.

For the Ops migration, the recorded main-file margin is about 860 MiB. Keep the
5.01 GiB captured source on private off-host scratch and provision separate
working space for its writable restore, sealed archive and index. Do not stage
those files inside the current Ops envelope. Interruption for a real migration
remains subject to a production-shaped rehearsal and separate authorization.


## Integrated candidate migration

Use the same executable source pin for the writer, normal CLI, full validators
and scheduled jobs. Verify each package hash and all six `--build-info` sources
against the deployment manifest. Package installation leaves live configuration
and services untouched. Retain the installed binaries, service/timer definitions,
store configuration, admissions and matching artifact checksums before staging.
Keep the production enrollment for any path or executable that requires native
readmission until the separate guarded readmission is authorized. Match the
candidate Workbench historical read contract and its archive allowlist before
routing real operator reads.

1. Confirm the effective writer, publication jobs, validation timers, external
   consumers and permitted control paths. Record their current loaded
   configuration, invocation and version pins. Establish stand-down and
   restart ownership with every writer. Take a consistent backup and
   independently pin its contents. Preserve the database and any committed
   WAL as one state.
2. Reserve private off-host capacity for a verified backup, a working copy at
   least as large as the source, the sealed archive, the new active database
   and its WAL, and both index versions where applicable. Budget twice the
   proposed index ceiling for staging and rollback journals on its destination
   filesystem, in addition to the configured and operator free-space floors.
   Verify the independent backup and archive custody before changing the active
   path. The observed Ops margin of about 860 MiB cannot house the extra files.
   A rehearsal on an off-host copy does not authorize a storage move or prove
   the live cutover duration.
3. Start the interruption clock when writers and scheduled commands are stood
   down. Reconfirm the source and target file identities, retained obligations,
   carry receipts and watcher admissions. Follow
   [Activate a replay-protected successor](#activate-a-replay-protected-successor)
   with the verified executable, a separately configured staged successor and
   the declared capacity budget. Keep acquisition suspended until archive
   verification, the complete replay binding, and active validation agree.
   Treat a missing pin, unreadable required state, capacity refusal, pending
   carry, unexplained change or elapsed authorized window as a stop condition.
4. Before the first successor acquisition, recover a failed handoff using
   [cancel-rollover](#interrupted-handoff-and-disaster-recovery) and verify that
   the old configuration and source are authoritative before restoring their
   jobs. An exact retry may complete a known interrupted activation within the
   authorized window. After successor acquisition, preserve both stores and
   recover forward from the last independently pinned paired backup and replay
   index. Restoring old services against the predecessor at that point would
   omit successor records. Retain rollback inputs through acceptance.
5. At activation, record both source and target genesis, the handoff ID, seal
   chain, index and backup digests, retained work and carry state, and actual
   acquisition interruption. Verify resumed intake and report publication
   independently, an indexed lookup of a known old receipt, an explicitly
   retrieved archived observation, capacity and free space, and the effective
   service/timer schedules. Record ordinary validation duration and publication
   freshness before accepting the migration.

Run release-candidate rehearsal from the same packages as the proposed
deployment. Preserve its measured interruption, peak temporary allocation,
recovery result and checksums beside the deployment manifest. Only the owner
can authorize the live write boundary or effects of switching generations.
