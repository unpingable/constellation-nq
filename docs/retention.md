# Retention and capacity admission

This describes the schema-v15 implementation and operator controls. It does
not qualify a deployment, a filesystem, or seven days of a particular workload.
The intended ordinary-history window is **604800 seconds (seven days)**.
Capacity refusal never shortens that window automatically.

## Choose the envelope before initialization

The optional `[retention]` table uses integer bytes and seconds:

```toml
[retention]
horizon_seconds = 604800
# byte_ceiling = 8589934592
# reserve_bytes = 1073741824
# auxiliary_bytes = 67108864
```

Omit a key to select its automatic default. The commented values are examples,
not a recommended deployment envelope. In particular, an 8 GiB ceiling is a
qualification candidate, not a universal allocation or seven-day guarantee.

At the first admission NQ measures the database directory's filesystem total
and available bytes, free inodes, existing store occupancy, and the process's
actual soft `RLIMIT_FSIZE`. With automatic defaults:

- Reserve is `max(1 GiB, ceil(filesystem total / 5))`.
- Auxiliary allowance is 64 MiB.
- Aggregate budget is existing occupied store bytes plus **half** the available
  free bytes remaining above the reserve.

An explicit aggregate ceiling must fit the actual filesystem and file limits.
A larger configured ceiling does not override either limit. This reserve is
store admission policy; it does not replace a shared host's independently
established storage reserve or admit other allocations on that host.

The effective envelope, its admission observation, requested ceiling, horizon,
and reserve selection origin are persisted in the database. Normal open uses
that envelope without growing or shrinking it when free space changes.
Configuration is matched against its recorded admission observation. Changing
retention keys on an existing store does not resize it: differing policy is
refused. Set overrides before `init` or before an explicitly supported schema
upgrade establishes its first envelope. There is no live resize; the only
supported change to an established envelope is the offline, growth-only
`nq admin readmit-envelope` described in
[Raise the byte ceiling offline](#raise-the-byte-ceiling-offline). A crash
leaving initialized schema without a complete envelope is refused; ordinary
open does not guess a replacement policy.

## Initialize with the intended service limits

The shipped `nqd.service` has **`LimitFSIZE=1G`**, as well as `MemoryMax=2G` and
other runtime limits. Initializing in an ordinary login process with an
unlimited file-size limit can persist an envelope the service cannot use.
Initialization and writable maintenance must run with the intended service's
limits. Do not remove the shipped limit to make a mismatched store open.

For the intact packaged unit, define `nq_helper_command` exactly as shown in
[OPERATIONS.md, “Test and admit a watcher”](OPERATIONS.md#test-and-admit-a-watcher).
That existing transient `systemd-run --wait --pipe --collect` wrapper includes
`LimitFSIZE=1G` and the packaged memory, task, filesystem and process controls.
With `nqd` stopped, initialize through it:

```sh
nq_helper_command --config /etc/nq/nq.toml config check
nq_helper_command --config /etc/nq/nq.toml init
nq_helper_command --config /etc/nq/nq.toml doctor
```

These are operator commands, not package-install actions. `init` creates new
state; do not run it against an existing initialized database. If the intended
service has an explicitly admitted local override, keep the transient wrapper
and service limits identical before initializing. Check the effective unit,
including drop-ins, rather than assuming the packaged text is the active
configuration:

```sh
systemctl cat nqd.service
systemctl show nqd.service -p LimitFSIZE -p LimitFSIZESoft -p MemoryMax
```

A proposed qualification case is a dedicated approximately 32 GiB volume with
an 8 GiB per-file process limit, synchronized between initialization and the
service. That requires explicit local admission and a sustained workload run;
it is not a shipped setting or deployment claim. A constrained 10 GiB case is
not qualified for the seven-day target. Volume size alone is insufficient:
available space, other tenants, file limits, custody holds, and write rate all
matter. The formula does not establish a history duration.

## What the byte budget covers

The envelope reserves a full main database plus a full-database transaction
WAL. The WAL allowance includes SQLite frame/header bytes and conservative
FULL-commit sector padding; SHM sizing includes the smaller first WAL-index
region. Both main and WAL are constrained by the observed per-file limit.
Fixed allocation headroom and configured auxiliary bytes are charged
separately. Existing main, WAL, SHM, rollback journal, known lock/watermark
sidecars and owned watermark temporaries are counted using the greater of
logical size and allocated blocks.

Cooperating store operations serialize through the database operation lock.
Before an ordinary write NQ checks the current envelope and attempts a
TRUNCATE checkpoint. A held reader can prevent it; the write then proceeds
only under a page ceiling lowered by the frames the WAL file already holds, so
the WAL cannot pass its envelope allowance, and is refused when even that
ceiling is below the current database size (see
[Writes while a reader holds the WAL](OPERATIONS.md#writes-while-a-reader-holds-the-wal)).
Lock wait
and SQLite busy handling are bounded. SQLite page limits, disabled cache spill,
and explicit checkpoints provide the implemented bound under the supported
SQLite/filesystem assumptions. They do not impose a filesystem quota on
unrelated writers, or bound all process memory.

Ordinary read-only SQLite access can rebuild SHM. Bootstrap admission checks
its possible allocation and current file limit before inspecting the policy.
Rollback recovery is admitted against the journal's original main extent and
rewrite headroom before SQLite performs its own replay. Immutable sealed
archive reads do not consult WAL or create sidecars.

## Inspect the effective bounds

`nq --config /etc/nq/nq.toml --json admin capacity` inspects schema identity,
exact schema shape, at most 16 KiB of persisted capacity metadata and filesystem/
process limits without scanning or certifying operational history. Its
`nq.capacity_inspection.v1` output explicitly says
`history_validation: "not_performed"` and
`preflight_scope: "capacity_only_not_a_write_admission"`. It emits no healthy
verdict and cannot create a writable Store handle. A capacity refusal produces
the report and a nonzero exit. Unsupported schema or missing observation refuses
inspection; it does not create or initialize a store. The SQLite read transaction
keeps schema/envelope/page counters in one snapshot, with a five-second busy
wait; filesystem/process observations can change afterwards. This is no write
reservation or global liveness bound.

`nq --config /etc/nq/nq.toml --json doctor` also reports the existing persisted
`capacity` envelope: `requested_byte_ceiling`, `aggregate_bytes`, `main_bytes`,
`wal_bytes`, `max_pages`, occupancy/reserve and the current `preflight` result.
The aggregate allowance covers main, WAL and the documented sidecar/headroom
allowances. It is not one file's size limit; taking the smaller of aggregate
and `LimitFSIZE` would misstate the admitted footprint.

`admission_file_limit_bytes` is the original initializing process observation.
`inspection_file_limit_bytes` is the current doctor process limit. JSON null
means a measured unlimited limit in these two fields, not missing evidence.
An absent admission-limit observation refuses the report as unavailable; it is
never filled in as unlimited.
An ordinary login's limit does not establish a daemon's limit: inspect the
effective unit/drop-ins and `/proc/<MainPID>/limits` as well, or use the existing
helper sandbox with the same admitted limits. A lower caller limit yields an
explicit `preflight` refusal, not a resized envelope or a healthy database.
Inspection does not change capacity policy, schema or retention state; ordinary
read-only SQLite access can still rebuild SHM as described above.

Formalization consideration (Codex, 2026-10-18): this is a read projection of
existing admission and refusal semantics. A local store fixture inspects under
a lower process limit and verifies refusal, distinct limits, separate main/WAL
allowances and unchanged stored envelope/main bytes. Existing arithmetic and
per-file main/WAL tests cover derivation. A noncanonical-history fixture proves
capacity inspection is distinct from full history validation; a foreign
application identity refuses inspection. Practical tests and prose suffice for
this additive diagnostic change; no new capacity/liveness or workload-duration
guarantee is claimed, and the inspecting process is not proof of daemon state.

## Expiry, declared protected holes, and refusal

Ordinary collection performs dependency-aware expiry before collecting, at
most once per expiry quantum per collection engine: one 168th of the horizon,
clamped to 60 s..3600 s (one hour at the seven-day default). Daemon startup
always attempts expiry, and a capacity refusal by the admission preflight
allows one immediate attempt between quanta. `nq doctor` prints the quantum
and the earliest next attempt derived from the last committed expiry
(`expiry_schedule`).
One-shot local successor acquisitions adopt that derived last committed
expiry as their attempt time; see OPERATIONS.md.
An attempt expires in batches of at most 64 aged collections beyond the
existing islands, each batch its own guarded transaction (one generation),
releasing the operation lock between batches and giving concurrent writers
an opportunity to acquire it. One batch's locked work still grows with the retained
window (the full foreign-key check, the floor union and the run scan, about
405 SQLite ticks per retained collection in the S4 harness), and it has not
been measured at the production window in a release build, so a writer's
5-second wait bound is not yet established at that scale. Batches continue
within the default five-second soft attempt budget, checked only between
atomic batches so one batch may exceed it; whatever remains is
deferred. A long-lived collection engine continues that pending work at its
next collection rather than at the next quantum. A one-shot local successor
process does not retain the pending-continuation state across invocations;
its next attempt follows the derived quantum or the capacity-refusal bypass. A later batch refused by a concurrent commit is
retried up to three times within the budget; if it stays refused, the batches
already committed are kept and the rest is deferred. A refused first batch is
reported. History-change refusals retry at the next collection. If an earlier
attempt already established a pending continuation, contention preserves that
continuation for the next collection too, including checkpoint/WAL contention.
A successful drained attempt clears it. Initial contention with no known pending work, capacity refusals and
disk-full refusals retain the ordinary quantum and capacity-bypass policy;
they do not create a new per-collection retry loop. Batch size, attempt budget
and writer wait limits are unchanged. Persistent contention can therefore add
another bounded maintenance attempt to each collection while work remains
pending; continued acquisition and eventual drainage must be observed.

A commit visible in the pinned validation snapshot is included in its proof.
Expiry still refuses if the retention boundary advanced while the snapshot was
being established, or another commit changed the validated view before the
deletion transaction acquired its write lock.

Each evaluation records the lowest admitted-report sequence its envelope names
(`min_cited_report_sequence`, derived at insert and re-derived by validation),
so an expiry finds the evaluations that still name an aged report through an
index rather than scanning every envelope above the floor.
Eligibility uses local arrival/admission and completed-run times. Provider
sample time is not permission to discard a freshly received report.

Each history sequence (evaluations, admitted reports, provider intakes,
run-bound status) has an *expired-through* floor. Above a floor, history is
complete and contiguous. A floor advances over every aged collection, including
protected ones. At or below a floor a row survives in only two declared forms:

- **Island**: a whole collection kept in full because a live root needs it.
- **Compact source record**: the identity header of an evaluation, admitted
  report, or raw submission that a retained finding, finding-evidence, or
  saved-check row still names. Its bodies are cleared (`source_expired=1`). It
  records that a decision was made from a source that has since expired. It is
  never re-verified against that source and is never paged as history.

Roots that keep an island, and when they release it:

| Root | Holds while | After release |
| --- | --- | --- |
| Unresolved finding | the finding's latest event is not `explicitly_absent`; only the current episode's opening event and its latest event keep full closures | the events stay; their evaluations and cited reports become compact |
| Notification custody (only notifications bound to a finding event; see below) | any delivery for the finding event is pending; a delivery intent is terminal at `accepted`, `refused` or `failed`; a legacy outbox (no intent) when an attempt is `delivered` or its attempts reach `max_attempts`, exactly as `public_notification_status_v1` reports it (a `failed` attempt below `max_attempts` reads `pending` there and keeps custody) | as above |
| Notification outcome `unknown` | until [administrative settlement](NOTIFICATIONS.md#settle-stranded-notification-custody-before-rollover) is verified against the retained history | ordinary expiry may compact the finding closure. The original outcome and disposition stay in history |
| Saved-check claim | a claim without a terminal outcome | compact |
| Diagnostic origin, successor acquisition | always (consumer lifetime unknown) | — |
| Latest report per instance, latest acknowledged checkpoint per checkpoint contract, current status target, newest evaluation of each evaluation lineage | while it is the latest | an ordinary candidate |
| Reports named by a surviving full evaluation | while that evaluation survives | an ordinary candidate |

Released-island detection starts from finding and saved-check evaluation
references, deduplicates them, and applies the same closure, custody, native-origin
and newest-lineage conditions. The outer candidate enumeration no longer scans
unrelated retained evaluations; existing closure and lineage probes retain their
own costs. The cost can still follow the retained root references; other expiry
phases still follow the retained window, so this supplies no maintenance deadline.

The notification-custody hold engages only for a notification whose outbox
row is bound to a finding event (`finding_event_id`). No shipped path binds
one today: `nq notification submit` and `deliver-local` accept intents from an
external evaluator (Nightshift, an operator, a site script) whose
`stable_event_id` is that evaluator's identity, not an NQ finding event, and
NQ emits no intents of its own. Those notifications are retained and never
deleted, but they hold no history. `nq doctor` reports
`custody_bound_notifications` and `custody_unbound_notifications`. Custody
bound to a finding event whose closure an earlier expiry already compacted
keeps the finding event (finding rows are never deleted) but cannot restore
its released sources, so it holds nothing more.

Finding, notification, saved-check, diagnostic and successor rows are never
deleted. A resolved finding therefore keeps its own consequential history and
no longer pins any other history. When a released finding's detector later
cannot evaluate (stale, partial or missing testimony), its `updated` event
keeps the resolved condition and re-cites the released evidence by identity:
the citation names the retained decision, the compact report is not
re-verified, and the finding read model marks that evidence
`"source_expired": true`. Such a re-citation does not make the finding live
again and protects nothing. A live event may cite a compact report only in
that way (evidence first cited at or before the finding's latest resolution);
any other compact citation by a live event is under-retention and fails
validation. A lineage whose newest evaluation is old
keeps reporting that evaluation in status rather than disappearing. Islands
and compact records are charged to the byte budget. If protected dependencies
exhaust it, admission refuses rather than discarding them. The store also
keeps monotonic lineage anchors and compact provider-intake identity
commitments after removing large capture bytes. Those commitments preserve
retry/idempotency behavior and are not free metadata.

`nq doctor` reports the generation, the floors, the last cutoff, the horizon,
island counts by root kind (including islands released and pending
reclamation), compact record counts, pending and `unknown` notification
custody, and the persisted envelope against current occupancy. When the next
ordinary write would be refused, the `database` field reads
`capacity_refusing` instead of `healthy`.

### Permanent residue

Expiry does not return a store to the size of its window. Some rows survive
every retired collection permanently, are never reclaimed (not even after the
finding they serve resolves), and are charged to the byte budget:

- every retired collection leaves its provider-intake identity commitment;
- a collection that a finding event names (every collection while a finding
  is open writes an `updated` event) also leaves a compact evaluation, a
  compact report, a compact raw submission and an anchor run, besides the
  finding event and its evidence rows, which are never deleted.

Payload per retired collection under an open finding (sum of column lengths,
excluding indexes and page overhead; Phase 8 review, 60 retired collections):

| Row | Payload bytes |
| --- | --- |
| Compact evaluation | 430 |
| Compact report | 432 |
| Compact raw submission | 139 |
| Anchor run | 1,191 |
| Retired intake commitment | 1,709 |
| Finding event | 976 |
| Finding evidence | 168 |
| **Total** | **≈4,959** (≈1.7 KB without a finding: the commitment) |

Measured at file level (`(page_count - freelist_count) x page_size`, debug
build, slope between 20 and 60 retired collections;
`retired_collection_residue_stays_near_its_payload_at_file_level`):

| Case | Per retired collection |
| --- | --- |
| No finding | ≈2.46 KB (≈2.56 KB in the 0e167fe residue probe; 4.5 KB in the test before the repair below) |
| Finding open, compacted by in-place update (0e167fe) | ≈17.8 KB in the test; ≈22 KB in the residue probe (one-second horizon) |
| Finding open, compacted by delete and re-insert (current), test fixture | ≈6.9-7.0 KB |
| Finding open, current code, shipped `nq` with a real helper (f5b78a9 residue probe) | **≈11.9 KB**: the anchor run row of a real helper run is ≈5.5 KB and is kept in full |

Compaction, the anchor runs and the retired intake commitments are rewritten
by deleting and re-inserting the row with the same rowid and key columns, in
the same guarded transaction (foreign keys deferred to the commit and checked
explicitly before it). SQLite never rebalances a page when an update shrinks a
row, so an in-place compaction left each compact row holding the page it filled
when it was full. A compact or retired row can be inserted only inside an
expiry transaction and only in its compact form. The anchor run is re-inserted
byte-identical, so its page footprint is the full run row's; compacting the
anchor run's execution record as well is a follow-up that would bring the
file-level figure near the payload floor.

At 660 collections per hour across all watchers that is ≈40 MB/day of
permanent residue without a finding. A finding belongs to one instance, so an
open finding adds its residue only on that watcher's collections (≈66/h with
ten watchers, ≈19 MB/day per open finding at the measured ≈11.9 KB) plus its
freshness-sweep evaluations (a compact evaluation, event and evidence row each,
no run); if every watcher had an open finding the total would be ≈188 MB/day.
On the 8 GiB profile (≈1.67 GiB above a 4.11 GiB window) that headroom lasts
≈42 days of ordinary residue, or ≈9 days with a finding open on every watcher,
after which admission refuses. The seven-day horizon bounds the window, not the residue. `nq doctor`
reports the residue rows (`retention.residue`: compact evaluations, reports and
raw submissions, anchor runs, retired intake commitments, finding events and
evidence) next to the envelope occupancy.

The durable expiry boundary and its deletions and compactions commit together
in a FULL transaction. Validation proves every row below a floor is a declared
island or compact record; any other row is an undeclared retained row and
fails closed, as does a live root whose closure was compacted. A stale advisory
watermark is not authority to delete. Reclaimed pages can be reused without
reducing the main file's physical size.

The shared stdio daemon spaces pending continuation opportunities by its
smallest configured watcher collection interval, measured from completion of
the previous normal opportunity. Its captured finite ready cohort must also
finish or cancel. Deferred acquisitions do not postpone eligibility. The
normal expiry quantum and capacity bypass still override that deferral;
independent CLI and mixed/Unix engines keep their existing behavior. This
spacing may reduce reclamation throughput and does not bound a single batch,
writer contention or source-observation age. Observe committed retirement and
freshness separately.

### What an expiry validates, and what it relies on

Before retiring anything, an expiry validates, by type and by stored digest,
every row it relies on or changes:

- the history that the expiring handle's own certification does not cover
  (all of it when the handle has none), in a read snapshot;
- exactly the candidate closures the deletion plan selected (every
  evaluation at or below the new floor, whether deleted, compacted or kept as
  an island, and every aged run with its reports, provider intakes and
  status events), inside the guarded transaction before any row changes;
  when the plan retires nothing (every evaluation at or below the new floor
  is an island and every aged run is protected), only the candidates newly
  crossing the previous floors, as described below;
- the store-level laws and stored digests of rows beyond the handle's
  validated frontier, and the declared form of every candidate after the
  change.

A batch whose plan retires nothing deletes, compacts and repacks no history
row: it advances the floors and folds the evaluations newly crossing the
evaluation floor into the retired-lineage floors. It re-proves, by type and
digest, exactly the candidates newly crossing the previous floors
(evaluations, reports, provider intakes and status events beyond them, and
the aged runs that are not existing islands) and derives the lineage floors
from those evaluations only. Only an expiry compacts an evaluation, and only
at or below the floor it sets, so every batch that moves the floors, retiring
or not, refuses a compact evaluation above the previous floor before folding
anything (a batch that returns without moving the floors writes nothing). Islands already below the previous floors are
not re-proven by it: it neither changes them nor derives anything it writes
from them, and corruption in one of them can only make the plan keep more
rows, which is how it comes to retire nothing. A history mutation in such a
batch fails it closed. A batch that retires anything re-proves every
candidate, islands included, because kept rows decide which others are
retired. In a store where every run is protected (each acquisition leaves a
diagnostic origin), this keeps each batch's candidate validation
proportional to the batch rather than to the retained islands.

The certification relied on is a validation watermark that the handle
verified when it opened or recorded itself, under the current retention
boundary. Deletion selection never reads it. Covered rows that are not
candidates are not re-proven by each expiry; `nq admin validate --full` and
every reader that reopens them re-prove them. Without such a certification
(a handle that opened in full and recorded nothing), the expiry validates the
complete surviving history as before.

The validation watermark (`nq.validation_watermark.v4`) records, per history
table, an additive content accumulator: the sum modulo 2^256 of one digest
per covered row, each binding the table, the rowid and every column. It is
bound to the retention boundary (generation, floors, retired lineage floors)
and applies only while that boundary is current. The expiry that changes the
boundary carries the watermark forward in the same handle: it subtracts the
digests of the covered rows it deletes, replaces those of the rows it
compacts, re-anchors a bound whose row it deleted, keeps each lineage's
newest evaluation (always a protected island), and records the new boundary.
Before carrying, the expiring handle promotes the validation it just
performed (everything appended since its own certification, including rows
other handles wrote) into its certification, so a long-lived handle such as
the daemon's per-watcher collector carries the current frontier, not the one
it certified when it opened. A sidecar write never moves the shared sidecar's
frontier backwards under the same retention boundary: such a write is refused
and logged, and the writer keeps its certification in memory. The next open
is therefore incremental. A process that stops between the
expiry commit and that write leaves the old watermark, which no longer
applies: exactly one full validation follows, then opens are incremental
again. "Open" here is the library open (`Store::open` and an engine open);
`nqd` startup is incremental under the same conditions, and
`nq admin validate --full` is always full. Another long-lived handle adopts the carried watermark only after
proving it (same store, rules and boundary, intact commitment, bounding rows
present). Any inconsistency withdraws the shortcut, never trusts it: a
watermark whose commitment does not match refuses the open, one certified
under another boundary or inapplicable rules leads to full validation, and a
covered row changed since certification fails `nq admin validate --full`,
which recomputes every accumulator. The accumulator is advisory and unkeyed:
it detects accidental change of covered rows (a random change matches with
probability about 2^-256) and binds each row to its table and rowid. It is an
additive sum, so it does not resist rows chosen deliberately to collide, and
anyone able to rewrite rows can rewrite the sidecar too; full validation
re-checks every row by type regardless, so only the `prior_certification:
compared` claim rests on it.

A successful batch with foreign keys enforced can carry the clean reference
audit to a later batch on the same SQLite connection. Reuse requires an
unchanged SQLite data version, change count and schema cookie, with foreign
keys still enabled. A new handle, a foreign commit or an untracked local
write requires a fresh audit. The writer still reconciles the pinned
snapshot's frontier and exact retention witness, validates the affected
history and checks deferred foreign keys at commit.

`nq admin validate --full` always validates every row. It compares the
previous certification only when it holds under the same retention boundary
and otherwise reports `"prior_certification": "superseded_by_generation"`.
The command's history checks and retention report use one read snapshot.
An expiry or append that commits during that scan prevents publication of its
certificate; the already validated snapshot remains the reported result and
the newer sidecar is preserved. Full validation does not hold the operation
guard throughout those scans. The [operations guide](OPERATIONS.md#full-validation-during-collection)
describes publication and WAL capacity limits.

Expiry is maintenance. A refused expiry (capacity, checkpoint contention, or
history changed by a concurrent writer during validation) is logged with its
class, and the collection continues to admission. Admission applies its own
capacity preflight and refuses explicitly. Preserve the database and inspect
the reported cause; do not shorten the horizon, delete sidecars, or remove
identity rows to bypass it.

An explicit **expired** result refers to a committed retirement boundary. It
means the requested range starts in an expired region. It names the floor and
the protected evaluations retained below it, and the API answers `410` with
the contiguous interval that can be paged instead. An **unavailable** result or
ordinary missing/error condition does not prove retirement. A source-expired
record is reported as expired, never as verified. None of these results means
a successful full-history verification. `nq admin validate --full` reports
`history.coverage` as `bounded` after any expiry. Surviving-history
verification and sealed pre-expiry archive inspection have their respective
scopes. A cold archive of an expired store declares its retention boundary
(`complete_history: false`, generation, floors, cutoff, islands by root kind,
compact counts) and its verification re-derives that declaration; it never
claims complete history.

### What a consumer sees across a declared gap

- Above every floor, history is complete and contiguous.
- A paged history request (`/v1/evaluations`, `nq evaluations export`) whose range
  starts or ends at or below the evaluation floor is refused as `history_expired`,
  naming the floor, the islands retained below it and a contiguous resume interval.
- Current-state reads (status, findings) never cross the gap: a lineage whose newest
  evaluation is below the floor keeps reporting that island evaluation, and a finding
  whose evaluation or cited report is compact is marked `"source_expired": true`.
- Byte-level reads of a compact report or retired intake refuse with
  `historical evidence expired`.
- Lists of surviving records (rejected custody, rollover inspection) are not
  complete-history surfaces; `nq doctor` names the floors they are bounded by.
- Archives declare `complete_history` and the boundary; archive verification refuses
  a declaration that the sealed database contradicts.

[Historical reads](HISTORICAL_READS.md#reading-across-a-declared-retention-gap) lists
each surface.

## Raise the byte ceiling offline

`nq admin readmit-envelope --byte-ceiling BYTES [--dry-run]` replaces only the
persisted `byte_ceiling`. Horizon, reserve, reserve origin, auxiliary
allowance and the original admission observation are kept; every derived
field (`aggregate_bytes`, `max_pages`, `main_bytes`, `wal_bytes`) is derived
again from them. The command refuses, writing nothing, when:

- the daemon's owner lock, a watcher instance lock, the capacity lock, or
  SQLite reader or writer locks prevent exclusive access. The command does
  not wait;
- the database's application identity or schema differs from the supported
  store;
- the persisted envelope disagrees with its own derivation;
- the configuration does not already state the new policy: `[retention]
  byte_ceiling` must equal `--byte-ceiling` and the other retention keys must
  match the persisted policy;
- the new envelope would not admit the current filesystem reserve, per-file
  limit or existing files, exactly as an ordinary open checks them;
- it would lower `max_pages` or change the policy without increasing the
  aggregate ceiling. A repeat with the same policy reports `unchanged`.

On success it commits the canonical envelope in one transaction, truncates the
WAL, and prints an `nq.capacity_readmission.v1` receipt with the prior and
current envelopes, their SHA-256 digests, page and freelist counts, and the
current observation captured after admission preflight. `--dry-run` prints the
same receipt with `"applied": false` and leaves database and WAL data unchanged.
SQLite can create an empty WAL during inspection. The operator procedure is in
[OPERATIONS.md, “Raise the store byte ceiling”](OPERATIONS.md#raise-the-store-byte-ceiling).

## Backup and explicit restore

Backup destinations and supported migration writes require capacity admission
as well as source validation. A current-store backup, including the SQLite
copy for an archive, uses the source snapshot's persisted horizon, byte
ceiling and auxiliary allowance for destination admission. An explicit
reserve carries over in bytes. An automatic reserve is resolved from the
destination filesystem total. Incompatible-source custody and legacy
upgrade backups use automatic destination admission. The copied database
retains its source envelope. Read-only backup verification accepts that
envelope without treating the archive's filesystem as the live store.
Backup storage is an additional allocation; the live-store ceiling does not
reserve arbitrary backup or archive bundles.

The existing explicit `restore` workflow admits its temporary destination
before publishing it. If the original envelope still fits on the same
filesystem, it preserves the database bytes and envelope exactly. When a new
destination admission is required, the receipt records both prior and current
envelopes. An automatically selected reserve is resolved from the destination
filesystem total; an explicitly configured reserve stays fixed. The recorded
selection origin distinguishes these cases even when their original byte
values happened to be equal. Ordinary reopen never performs this re-admission.

Full runtime, filesystem, memory, concurrent-writer and sustained seven-day
qualification remain necessary for an operating claim. A passing bounded
local fixture or successful initialization is evidence only for that case.
