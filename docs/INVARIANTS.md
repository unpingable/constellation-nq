# NQ Rust invariants

Use this inventory in [ordinary review](DEVELOPMENT.md#evidence-in-ordinary-review).
When accepting a consequential change, update the affected property, preserving
components, evidence, assumptions and remaining gaps. Record the revision at
which the property was meaningfully evaluated and the configuration the
evidence applies to. Keep the earlier revision and mark the evidence stale if
an assumption changes before the property is reevaluated. Reuse applicable
evidence and add an entry when a change exposes an invariant missing here.

## Survey baseline

The accepted NQ RUST-01 source and evidence survey of 2026-12-07 seeded these
entries at `2584fed844943cd0115111c6dd4eb9e2348a57cb`.
It examined the store, core, app, protocol SDK, helper sandbox, host helper
and host-resource helper. The scope includes selected dependency and OS
contracts. The [runtime crosswalk](internal/INVARIANT_CROSSWALK.md) records
earlier runtime laws and their own evidence pins.

The workspace baseline is Rust 1.94.0, schema 15, store rules.5 and
engine-rules.2. The pinned [workspace manifest](../Cargo.toml) and
[lockfile](../Cargo.lock) select rusqlite 0.36.0 with bundled SQLite,
Tokio 1.52.3, nix 0.29.0 and libc 0.2.186. The directly relevant Ops package
was a Jammy amd64 release build from `25b8b174`. Its surveyed source and Cargo
inputs match the baseline. The manifest uses Rust's default unwind strategy.
The package's exact effective compiler and panic settings were unverified.
See the [Ops .2 release notes](RELEASE-NOTES-0.2.6+ops.20261206.2.md).

Linked fixtures are source coverage identified by the survey. The survey
executed static checks and cited earlier execution records at their own pins.
Its limits include transitive dependency soundness, native ABI qualification,
power loss, broad migration and provider coverage, and live acceptance.

## Store watermark and engine certification

- **Property and components.** Store open and foreign-expiry adoption use
  applicable history coverage. A carried frontier stays inside this handle's
  validated frontier and retains the prior engine rule. The store binds genesis,
  schema, rules, retention witness, commitment and boundary rows. Core supplies
  the semantic certificate needed to resume.
- **Evidence.** Source fixtures cover foreign-store refusal, changed rules and
  bounds, stale retention and recertification after foreign expiry.
  [Store adoption](../crates/nq-store/src/lib.rs#L2952) ·
  [Core tests](../crates/nq-core/src/engine.rs#L25947)
- **Assumptions and gaps.** The public recording API relies on its caller to
  establish the proofs it asserts. The watermark assumes trusted store custody.
  A bounding-row check leaves changes to old unreferenced rows outside its
  coverage. Inapplicable certification can require a full pass. Its use with a
  resident replay cursor across mixed expiry histories remains open under RUST-03.
  [Watermark contract](OPERATIONS.md#the-watermark)
- **Last evaluated.** `2584fed` (RUST-01).

## Full-validation snapshot and receipt

- **Property and components.** Store and core validate a pinned read view and
  compare applicable chains and same-rule semantic heads when available.
  Publication for the live path rechecks file and store identity and database
  changes under the operation guard and an immediate SQLite transaction.
  The CLI reports the result and the deployment procedure applies its own gate.
- **Evidence.** Store fixtures cover concurrent commits, recovery writes,
  changed prior chains and path replacement. The prior rollover rehearsal
  reported `none` at a rules transition.
  [Snapshot and publication](../crates/nq-store/src/full_validation.rs#L47) ·
  [Store fixtures](../crates/nq-store/src/lib.rs#L17235)
- **Assumptions and gaps.** A result may describe a snapshot even when publication
  is superseded. A `compared` receipt has snapshot scope. Current-path freshness
  and a usable cold copy require the later operational checks, including holder
  and WAL observations.
- **Last evaluated.** `2584fed` (RUST-01).

## Retention and committed expiry cutoff

- **Property and components.** A committed expiry batch changes retained rows,
  compact identities, lineage floors, generation and cutoff atomically. Store
  age checks and candidate closure protect required islands. A no-op or refusal
  can leave the cutoff unchanged. A floor-only commit can advance it without
  deleting rows. Core schedules subsequent work from the committed state.
- **Evidence.** Source fixtures compare indexed and scalar plans and interrupt
  expiry around lookup, transaction and commit. The .2 release notes record
  measured savings from the bounded foreign-key audit.
  [Expiry code and fixtures](../crates/nq-store/src/retention.rs#L1550) ·
  [Crash fixtures](../crates/nq-store/src/lib.rs#L16645) ·
  [Ops .2 evidence](RELEASE-NOTES-0.2.6+ops.20261206.2.md)
- **Assumptions and gaps.** The bounded audit assumes the exact shipped schema
  and raise-only triggers and falls back to a full audit when required.
  A post-commit interruption can leave an old watermark, requiring full
  validation. The continuation budget is checked between work units. Permanent
  identity residue consumes pages. RUST-03 covers the open question of replay
  equivalence across batches and handles.
- **Last evaluated.** `2584fed` (RUST-01).

## Resident replay and bounded history pages

- **Property and components.** Ordered keyset pages visit applicable rows inside
  the captured bounds. At a committed boundary, resident replay and a fresh
  full replay agree on evaluation and finding heads, surviving islands and
  exact retained evidence. Store supplies the ordered pages and bounds. Core's
  `ReplayCursor` prunes or discards stale state and reanchors deleted reference
  rowids.
- **Evidence.** Store fixtures check seeks, ordering, limits and compact-source
  exclusion. Core fixtures exercise small expiry pages, alternating resident
  engines, repeated foreign expiry and bounded per-instance replay work.
  [Page fixtures](../crates/nq-store/src/history_paging_tests.rs#L172) ·
  [Core fixtures](../crates/nq-core/src/engine.rs#L16968)
- **Assumptions and gaps.** The comparison needs the same committed boundary.
  Foreign expiry can remove or reuse rowids, release an island and interact
  with a later append. RUST-03 is in progress to compare these mixed histories
  at each committed edge against an independent ordered-list model.
- **Last evaluated.** `2584fed` (RUST-01).

## Protocol framing and byte identity

- **Property and components.** Admission checks one bounded LF-terminated JSON
  exchange. Protocol framing rejects malformed input, duplicate keys and
  invalid lengths. Canonicalization provides semantic digests while the
  submitted bytes retain exact custody identity. Core assembles partial
  stdio and Unix reads and classifies EOF, disconnect, timeout and refusal.
- **Evidence.** Protocol fixtures and core carrier tests cover duplicate keys,
  partial EOF, extra output, timeout, output bounds and selected cross-carrier
  cases. [Wire contract](../protocol/README.md) ·
  [Protocol framing](../crates/nq-protocol/src/framing.rs) ·
  [Unix carrier fixtures](../crates/nq-core/src/unix_runner.rs#L1801)
- **Assumptions and gaps.** The SDK consumes a complete byte slice. A later
  unsolicited Unix write can only be detected at a later carrier observation
  boundary. Exhaustive partition and timing equivalence remains unexamined.
- **Last evaluated.** `2584fed` (RUST-01).

## Store page budget and watcher admission

- **Property and components.** Committed writes stay within the persisted
  envelope under the cooperating writer protocol. Core checks executable,
  configuration, profile, binding and exchange before admitting evidence.
  Store capacity guards serialize writes, check reserve and pages, and account
  for resident WAL frames. Operators own configured limits and holder inventory.
- **Evidence.** Capacity fixtures exercise held readers with and without
  headroom, writer wait restoration, exhaustion and readmission refusal.
  The surveyed readmission record reports a successful retry after an indirect
  reader was drained. [Capacity fixtures](../crates/nq-store/src/capacity.rs#L961) ·
  [Watcher admission](../crates/nq-core/src/admission.rs)
- **Assumptions and gaps.** This relies on bundled SQLite and cooperating
  writer settings. Readmission requires exclusive access and exact policy.
  Pinned readers, file limits and external allocation can prevent progress.
  Aggregate throughput and mixed pressure recovery are separate operational
  questions, with existing capacity and metastability work.
- **Last evaluated.** `2584fed` (RUST-01).

## SQLite backup destination admission

- **Property and components.** A current-store backup admits its SQLite
  destination under the horizon, byte ceiling and auxiliary allowance in
  the copied source snapshot. An explicit reserve carries over in bytes.
  An automatic reserve uses the destination filesystem total. The full
  envelope for the copy and its working files must fit above the reserve.
  Substituting destination defaults for a usable explicit policy or
  admitting the copy without room for the envelope violates this invariant.
- **Evidence.** The [capacity regressions](../crates/nq-store/src/capacity.rs)
  use a synthetic 2 TB destination with 111 GB available. They admit the
  explicit 1 MiB floor and refuse its automatic counterpart at 400 GB.
  They also refuse an explicit reserve above a small destination's
  available space. The historical `3af2656` path refused the first case
  at the automatic floor. Separate tests exercise the allocation bound
  during derivation and after a drop in available space at preflight.
  Bypassing either guard admits its fixture and fails the corresponding
  test. Refusal assertions cover the preserved prefixes, reserve, available
  bytes, allocation when known and policy source. The
  [cross-filesystem admin fixture](../crates/nq-app/tests/admin_lifecycle.rs)
  passed for both reserve modes on two distinct tmpfs devices, including
  writable restore re-admission. The RUST-04 activation recovery fixture
  passed after rollover archive creation with `TMPDIR` on 95%-used
  `/data` and on `/tmp`, on scratch revision `3579c5bb045fee126c489ffdabab6c3f603d99f4`.
- **Assumptions and gaps.** SQLite provides the read snapshot. The store
  provides a consistent persisted envelope. Incompatible custody and
  separate legacy upgrade backups use destination defaults, as do
  schema-initialized fixtures without a persisted policy. Destination
  admission governs the SQLite copy only. The copy retains the persisted
  envelope, and writable restore still requires explicit admission.
- **Last evaluated.** `be529bbed6789b391a36fb90cc9c38fc3bff0441`
  (Rust 1.94.0, Linux x86_64, `nq-store --all-targets` and isolated
  historical and allocation fault comparisons). The cross-filesystem
  admin fixture was evaluated on `1ed3c8f872945db12f9df39d532a4a00fd6a60cb`.

## Daemon drain, stop record and checkpoint

- **Property and components.** Shutdown drains work before closing the
  engine and recording stop. The blocking closure retains its writer permit.
  The daemon reopens a writable store, records stop, then requests a strict
  TRUNCATE checkpoint. A refused checkpoint preserves the consistent DB/WAL
  pair. Cold-copy eligibility requires the separate operational readback.
- **Evidence.** Source fixtures exercise SIGTERM, draining after waiter
  cancellation and preservation after checkpoint refusal. The prior
  private-copy stop investigation observed a writable reopen still running
  after 945 seconds.
  [Daemon stop](../crates/nq-app/src/daemon.rs#L174) ·
  [Drain test](../crates/nq-app/src/daemon.rs#L995) ·
  [Store checkpoint](../crates/nq-store/src/lib.rs#L5784)
- **Assumptions and gaps.** An applicable watermark permits a cheaper reopen.
  Otherwise full store validation can delay the stop record and checkpoint.
  This is a known progress defect with remediation already queued. Attribution
  of the live December 7 hangs remains unresolved. Successful process exit
  can follow a refused checkpoint.
- **Last evaluated.** `2584fed` (RUST-01).

## Rollover seal, replay index and activation

- **Property and components.** The predecessor is fenced before handoff. The
  archive seal binds the frozen validated store, configuration, verifier and
  lineage. App activation verifies the independent seal and exact fenced
  successor, publishes the replay index without replacement and syncs its
  parent. Store activation binds the exact digest and ordered seals in SQLite.
- **Evidence.** Source fixtures cover archive interruption and replay binding
  and pin checks. The prior quiesced rehearsal at `7b0cca2` exercised fresh
  activation, successor full validation and sealed historical export.
  [Archive activation](../crates/nq-app/src/archive.rs#L1078) ·
  [Archive interruption fixture](../crates/nq-app/tests/archive_lifecycle.rs#L103) ·
  [Replay fixtures](../crates/nq-store/src/lib.rs#L16403)
- **Assumptions and gaps.** Correctness depends on custody of the archive,
  exact file identity and the filesystem and SQLite contracts. RUST-04 is in
  progress for termination after the adjacent hard link and directory sync,
  before the activation commit, followed by cold reopen and exact retry.
  Power loss, cross-device custody and online convergence have separate scopes.
  [Rollover procedure](ROLLOVER.md)
- **Last evaluated.** `2584fed` (RUST-01).

## Settlement, receipt and custody

- **Property and components.** Quiesced settlement appends typed terminal
  dispositions for an exact evidence batch. Identical input recognizes the
  same terminal rows. The app holds ownership and custody locks, the store
  validates and commits the batch, and the CLI publishes the synced receipt
  without clobbering after commit.
- **Evidence.** Fixtures exercise batch atomicity, exact retry, active-owner
  refusal and changed claim digest. The prior quiesced rehearsal replayed
  the pending batch with zero additional appends.
  [Settlement implementation](../crates/nq-store/src/settlement.rs#L598) ·
  [Settlement CLI](../crates/nq-app/src/settlement_cli.rs#L114) ·
  [App fixtures](../crates/nq-app/src/rollover.rs#L1084)
- **Assumptions and gaps.** The operator owns quiescence, provenance and
  reconciliation. Commit can precede loss of the final receipt. Retry uses the
  identical input and a fresh receipt path. The survey found an argument and
  scoped retry evidence, with direct interruption at this edge still open.
  Verified external delivery needs separate evidence.
- **Last evaluated.** `2584fed` (RUST-01).

## Linux helper sandbox and its safe callers

- **Property and components.** Before exec, the supported sandbox launch
  establishes the configured identity, group, privileges and limits, and keeps
  the child waitable until group cleanup. A synchronous FD-based ACL probe
  borrows a live descriptor. The sandbox owns syscall argument lifetimes,
  initialized `siginfo_t` and post-fork ordering. Core owns launch descriptors,
  runtime and socket custody, and group kill and wait.
- **Evidence.** The source establishes the syscall argument and lifetime
  boundaries. Conditional fixtures exercise ACLs, waitability, group limits,
  descendants, debug same-ID launch and distinct identities where permitted.
  [Sandbox implementation and fixtures](../crates/nq-helper-sandbox/src/lib.rs) ·
  [Runtime contract](DEVELOPMENT.md#runtime-hardening-contracts)
- **Assumptions and gaps.** Linux and libc provide the ABI and syscall
  guarantees. Safe preparation must keep captured inputs valid through the
  child setup; the post-fork closure must stay within permitted operations.
  Privilege, architecture, FD replacement and filesystem ACL behaviour affect
  the argument. The survey contains no new runtime soundness check, no
  AArch64 execution evidence and no candidate for RUST-02 or RUST-05 here.
- **Last evaluated.** `2584fed` (RUST-01).

## Host helper observation identity

- **Property and components.** Bounded host-helper reads describe the selected
  host, filesystem or manager observation under the execution account's
  access and identity witnesses. The helpers use safe std/nix interfaces.
  The resource helper checks descriptor and mount identity and the relevant
  machine or boot witness. Core independently admits semantic evidence.
- **Evidence.** Source identity/access fixtures and bounded-read code.
  [Host helper](../crates/nq-host-helper/src/lib.rs) ·
  [Resource fixtures](../crates/nq-host-resource-helper/src/lib.rs#L2052) ·
  [Systemd boundary](../crates/nq-host-resource-helper/src/systemd.rs#L94)
- **Assumptions and gaps.** Native procfs, filesystem and systemd semantics
  are external. Missing access or mismatching identity must produce the
  applicable typed outcome. Host/profile qualification remains separate.
  Direct first-party unsafe review was inapplicable to these surveyed helpers.
- **Last evaluated.** `2584fed` (RUST-01).

## Current finding and status projections

- **Property and components.** After commit or rebuild, `finding_current` and
  `status_current` select the highest retained revision or sequence for each
  key. Store writes the event, support where applicable, and pointer in one
  transaction. Rebuild reselects and validates the pointers. Public reads and
  current evidence consume those selections.
- **Evidence.** A stale status pointer fixture checks refusal and rebuild.
  Finding expiry and citation-selection fixtures check retention of live
  closure, compaction of superseded support and changed citation membership.
  [Pointer rebuild](../crates/nq-store/src/lib.rs#L5742) ·
  [Status fixture](../crates/nq-store/src/lib.rs#L21529) ·
  [Current citation fixture](../crates/nq-store/src/current_evidence_tests.rs#L361)
- **Assumptions and gaps.** Expiry protects status heads and can compact released
  support while leaving the finding pointer intact. The direct pointer-damage
  fixture exercises status. Finding evidence uses the expiry and consumer
  cases. Mixed-history equivalence remains within RUST-03's replay scope.
- **Last evaluated.** `2584fed` (RUST-01).

## Prepared full and current evidence

- **Property and components.** Under the guarded writer transaction, a
  prepared source supplies either the complete instance source or the scoped
  absolute head with exact current-lineage citations, plus the exact
  just-inserted occurrence when applicable. Store captures a generation and
  pre-read database stamp and validates it under the writer transaction.
  Core selects the full path when current preparation is ineligible.
- **Evidence.** Full fixtures cover same-handle and foreign changes, unrelated
  commits, rollback and generation refusal. Current fixtures cover changed
  head, finding-only citation changes, exact compact membership and generation
  refusal. [Full preparation fixtures](../crates/nq-store/src/prepared_evidence_tests.rs) ·
  [Current preparation fixtures](../crates/nq-store/src/current_evidence_tests.rs)
- **Assumptions and gaps.** Generation changes refuse. The stamp permits reuse
  on its originating handle. Otherwise the writer compares the complete rows
  or reselects and compares the current head and support. A compact absolute
  head requires full preparation. The current proof is scoped to its eligible
  question. Mixed-expiry histories remain within RUST-03's replay scope.
- **Last evaluated.** `2584fed` (RUST-01).

## Watcher binding materialization

- **Property and components.** A committed binding event has a matching intent
  until completion. The next guarded operation can apply the exact pending
  plan after reopen. Store commits event and intent together and validates
  completion identity. Core holds the per-instance guard, checks the recorded
  admissions root and active digest, and applies and syncs the filesystem
  change before recording completion.
- **Evidence.** Store drop/reopen fixtures check pending intent, overtaking
  refusal and completion. Core fixtures check restart before filesystem
  application, changed-root refusal, retry at the original root and
  preservation of untracked drift.
  [Store intent fixture](../crates/nq-store/src/lib.rs#L21596) ·
  [Core recovery fixture](../crates/nq-core/src/engine.rs#L19734)
- **Assumptions and gaps.** Recovery needs the same admissions root and an
  expected active digest. The simulated reopen covers the interval after
  intent commit and before filesystem work. Direct interruption at either
  commit, between filesystem steps, or before directory sync or completion
  remains open, as does power-loss behaviour. RUST-04 concerns the separate
  successor-index activation.
- **Last evaluated.** `2584fed` (RUST-01).

## Open validation issues

- **RUST-03 (in progress).** Resident versus cold replay across batched
  local and foreign expiry, island release and append. Compare both
  implementation paths with the independent model after each committed edge
  on disposable SQLite. Record the history, bounds and sensitivity check.
- **RUST-04 (in progress).** Interrupted successor activation after replay-index
  publication. Independently reopen both stores, check the predecessor fence
  and inactive successor, then exercise exact retry, mismatch refusal and
  post-commit retry. The process interruption scope leaves power loss open.
- **Existing stop remediation.** The queued writable-reopen progress defect has
  its own owner and recovery evidence. The exact live hang attribution remains
  with that work.
