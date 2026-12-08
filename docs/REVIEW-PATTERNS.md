# NQ Rust review patterns

Use these questions when their conditions match a change under
[ordinary review](DEVELOPMENT.md#evidence-in-ordinary-review). Keep the source of
each finding and what it established. Promote a candidate when its use exposes
a consequential gap or avoids unnecessary work. Retire it when ordinary
coverage or guidance makes the separate question redundant.

## Filesystem effect before transactional activation

**Review question.** If the process stops after the filesystem effect is
visible or synced but before the transaction commits, what will an independent
reopen observe? Can an exact retry finish once, and will a mismatching artifact
refuse without changing authority?

**When it applies.** A file is linked, renamed, synced or removed separately
from the transaction that makes the new state authoritative. Identify the
effect, required sync, transaction and consumers of each intermediate state.
Check where existing tests actually interrupt the operation.

**Provenance.** NQ RUST-01 at `2584fed` identified the adjacent replay-index
hard link and directory sync before `activate_replay_index` commits. The
earlier shipped-binary interruption fixture stops archive staging. RUST-04
landed as `ffa8f52` through `edaa8fd` to exercise the later activation cut.
[Publication](../crates/nq-app/src/archive.rs#L1152) ·
[Activation](../crates/nq-store/src/lib.rs#L2320) ·
[Archive interruption fixture](../crates/nq-app/tests/archive_lifecycle.rs#L103)

### Worked note on successor activation after replay-index publication

RUST-04 observes the published sidecar and its matching staging inode before
sending SIGKILL. Ordinary writable cold opens show the predecessor fence,
the absent successor binding, and the exact fenced and staged refusals.
The first exact retry binds the published index once. The post-commit retry
returns that binding, with path, inode, digest and bytes preserved through
both retries. A valid foreign index refuses on digest mismatch and preserves
both stores' authority states and the foreign file.

Moving the pause after commit made the cold open see an unexpected binding.
Bypassing digest admission made the foreign-index case activate. These two
fault comparisons show that the test observes the intended cut and exercises
the refusal path. The feature-enabled run establishes process-termination
recovery. Panic unwinding, filesystem cache loss and power loss remain
outside its evidence.
[Activation recovery fixture](../crates/nq-app/tests/archive_activation_recovery.rs) ·
[Rollover invariant](INVARIANTS.md#rollover-seal-replay-index-and-activation)

## A test that passes in one environment and fails in another reveals an implicit policy

**Review question.** What policy did the failing operation actually use?
At the decision point, capture the effective threshold and its source, the
resource being measured, the available amount seen by the process and any
additional allocation included in the check.

**When it applies.** The same operation with the same explicit configuration
has different outcomes across environments, and admission may depend on a
host-derived default. Compare the effective policy before changing the fixture.
Once the controlling input is known, use a deterministic observation to
exercise both modes and the boundary.

**Provenance.** The RUST-04 fixture passed on nearly empty tmpfs and failed
during rollover archive creation on a 95%-used disk. The backup path had
substituted an automatic reserve for the source's explicit 1 MiB reserve.
The automatic reserve was 20% of total destination filesystem capacity,
rounded up to the next byte, with a 1 GiB minimum.
The tmpfs had enough headroom for the automatic reserve. `1ed3c8f` carried
over the source policy, and the integrated `edaa8fd` run passed on the
95%-used disk. `be529bb`, recorded in `57c7523`, added a deterministic 2 TB
destination with 111 GB available, tests for the full allocation bound, and
refusals that report the reserve, available bytes, known allocation and
policy source. The historical path fails the explicit-policy case in that
fixture.
[Capacity regressions](../crates/nq-store/src/capacity.rs#L921) ·
[Backup admission invariant](INVARIANTS.md#sqlite-backup-destination-admission)

## Work before a stop or recovery boundary

**Review question.** With the fast path unavailable, what work can run before
the stop record, checkpoint or recovery completion becomes observable? Which
resource bounds and observations apply on that path?

**When it applies.** Shutdown, recovery or handoff opens a new handle,
invalidates cached proof or falls back to historical work before recording
completion. Review drain, fallback, checkpoint and cold-copy eligibility at
their own observation points.

**Provenance.** NQ RUST-01 at `2584fed` records the prior private-copy
investigation in which the stop path was still in writable reopen after 945
seconds. The cancelled-waiter fixture exercises writer drain. An inapplicable
watermark can send the subsequent reopen through full validation, before the
stop record or checkpoint. The progress defect is already queued for
remediation. The precise phase of the live hangs remained unresolved.
[Drain fixture](../crates/nq-app/src/daemon.rs#L995) ·
[Stop path](../crates/nq-app/src/daemon.rs#L198) ·
[Stop invariant](INVARIANTS.md#daemon-drain-stop-record-and-checkpoint)

## Worked review notes

These are source-based examples using existing diffs and evidence.

### Consequential evidence change at `25b8b17`

- **Claim and scope.** The bounded expiry foreign-key audit for the canonical
  schema detects violations in its affected closure before expiry commits.
  An unaudited trigger write that lets the audit miss a violation would falsify
  the claim.
- **Assumptions.** The store pins the canonical schema and derives checked
  edges from it. The schema owner keeps triggers raise-only. Bundled SQLite's
  deferred constraint accounting can mask a new violation if an unaudited
  trigger removes an existing orphan.
- **Evidence.** `25b8b17` adds `canonical_triggers_never_write_rows`, a
  focused guard over the canonical schema. The adjacent edge fixture checks
  added edges and refusal when actions would affect untouched children. The
  .2 release notes separately record the bounded audit's measured read cost
  on ext4 with the Jammy amd64 package at its exact source pin.
  [Source fixtures](../crates/nq-store/src/retention/references.rs#L162) ·
  [Package evidence](RELEASE-NOTES-0.2.6+ops.20261206.2.md)
- **Limits and disposition.** The source guard checks the shipped trigger
  convention. The full audit still covers out-of-closure corruption and
  applies when the bounded assumptions fail. Carry the trigger assumption
  into the retention inventory and revisit it for schema or SQLite changes.
  [Retention invariant](INVARIANTS.md#retention-and-committed-expiry-cutoff)

### Ordinary covered Rust change at `6320dbd`

- **Claim and scope.** The edit clarifies a retention contract in Rust
  comments and documentation. A floor-moving batch refuses a compact
  evaluation above the previous floor. A batch that exits without moving
  the floors writes nothing.
- **Assumptions.** Reuse depends on unchanged code, applicable configuration
  and the existing fixture's ability to distinguish the intended refusal.
- **Evidence.** The diff changes comments and prose. The existing compact
  crossing fixture asserts the refusal's message and verifies unchanged
  generation and floors. The comment accounts for a separate status-event
  check that can also reject the tampered row.
  [Core refusal assertion](../crates/nq-core/src/engine.rs#L25439) ·
  [Retention contract](retention.md)
- **Limits and disposition.** Existing scoped coverage is sufficient for
  this clarification. No extra Rust test, CI, or evaluation revision update
  is needed.

## Fortnightly retrospective

Every two weeks, an NQ maintainer reviews a small sample of changes accepted on
`dev/operator-beta` since the last retrospective. Pick changes that exercise
different triggers when available and include an ordinary covered change so
the sample can expose unnecessary work. Read the diffs, their acceptance
notes and the relevant inventory entries. Use the sample to ask:

- Did ordinary review miss a consequential change?
- Was any evidence stale for the revision, assumptions or configuration?
- Was a consequential invariant overlooked?
- Did a test reach the observation point and exercise the failure it claimed?
- Did the process impose work that did not affect the acceptance decision?
- Has new tooling made a previously impractical technique feasible for a
  particular gap?

Add a dated entry under [Retrospective log](#retrospective-log) with the
sampled revisions and review references, the material findings, and each
resulting action and owner. Record when the sample supports keeping current
practice. Update affected inventory entries or patterns and route follow-up
work through the existing work item. Judge the practice by earlier detection
of consequential defects, specificity of evidence gaps, reuse of sufficient
coverage, and reduced recurrence of known defect classes.

### Retrospective log

Start the first entry after the first fortnight of ordinary use.
