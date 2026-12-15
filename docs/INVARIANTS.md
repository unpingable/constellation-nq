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
  bounds, stale retention and recertification after foreign expiry. RUST-03
  starts both long-lived handles with production startup certification and
  checks the resident cursor against full replay and the list oracle after
  each mixed append or expiry commit.
  [Store adoption](../crates/nq-store/src/lib.rs#L2952) ·
  [Core tests](../crates/nq-core/src/engine.rs#L25947) ·
  [Mixed-history fixture](../crates/nq-core/src/engine/tests/mixed_replay.rs#L459)
- **Assumptions and gaps.** The public recording API relies on its caller to
  establish the proofs it asserts. The watermark assumes trusted store custody.
  A bounding-row check leaves changes to old unreferenced rows outside its
  coverage. Inapplicable certification can require a full pass. The mixed
  histories use serial commits and a pinned read snapshot for each advance.
  [Watermark contract](OPERATIONS.md#the-watermark)
- **Last evaluated.** `3af2656` (RUST-03, certification in mixed replay).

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
  measured savings from the bounded foreign-key audit. RUST-03 checks committed
  generation, floor, remaining candidates, surviving islands and exact retained
  evidence against the list oracle across local and foreign expiry batches.
  [Expiry code and fixtures](../crates/nq-store/src/retention.rs#L1550) ·
  [Crash fixtures](../crates/nq-store/src/lib.rs#L16645) ·
  [Mixed-history fixture](../crates/nq-core/src/engine/tests/mixed_replay.rs) ·
  [Ops .2 evidence](RELEASE-NOTES-0.2.6+ops.20261206.2.md)
- **Assumptions and gaps.** The bounded audit assumes the exact shipped schema
  and raise-only triggers and falls back to a full audit when required.
  A post-commit interruption can leave an old watermark, requiring full
  validation. The continuation budget is checked between work units. Permanent
  identity residue consumes pages. The mixed histories cover batch limits 1,
  2 and 4 on two handles with serial commits.
- **Last evaluated.** `3af2656` (RUST-03, committed expiry in mixed replay).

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
  RUST-03 compares resident and fresh full replay against an independent
  ordered-list oracle after every committed edge in 24 deterministic
  two-lineage histories of 12 edges each. It checks evaluation and finding
  heads, islands, exact retained sources and finding citations, and checks
  one-row and exact-size pages after the fresh appends. The island-head
  pruning mutant lost resident evaluation heads at edge 5.
  [Page fixtures](../crates/nq-store/src/history_paging_tests.rs#L172) ·
  [Core fixtures](../crates/nq-core/src/engine.rs#L16968) ·
  [Mixed-history fixture](../crates/nq-core/src/engine/tests/mixed_replay.rs#L619)
- **Assumptions and gaps.** The comparison needs the same committed boundary.
  Foreign expiry can remove or reuse rowids. The matrix exercises island
  release, compaction and subsequent appends on disposable SQLite. It assumes
  serial commits and a host clock that does not step backward across a cutoff.
- **Last evaluated.** `3af2656` (RUST-03, Linux x86_64, Rust 1.94.0,
  default `nq-core` features and bundled SQLite).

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

- **Property and components.** A current-store backup or archive admits its
  SQLite destination under the horizon, byte ceiling and auxiliary allowance
  in the copied source snapshot. An explicit reserve carries over in bytes.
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
  writable restore re-admission. On the integrated tree, the 53 store capacity
  tests passed and the RUST-04 fixture passed through rollover archive creation
  with `TMPDIR` on a 95%-used destination. The scratch comparison also passed
  with `TMPDIR` on the nearly empty tmpfs after the policy fix.
  [Archive backup call](../crates/nq-app/src/archive.rs#L867) ·
  [Recovery fixture](../crates/nq-app/tests/archive_activation_recovery.rs)
- **Assumptions and gaps.** SQLite provides the read snapshot. The store
  provides a consistent persisted envelope. Incompatible custody and
  separate legacy upgrade backups use destination defaults, as do
  schema-initialized fixtures without a persisted policy. Destination
  admission governs the SQLite copy only. The copy retains the persisted
  envelope, and writable restore still requires explicit admission.
- **Last evaluated.** `edaa8fd` (store capacity unit tests and the
  feature-enabled rollover archive path). The deterministic fixture,
  `nq-store --all-targets` and isolated historical and allocation fault
  comparisons were evaluated at `be529bb` and recorded at `57c7523`
  (Rust 1.94.0, Linux x86_64). The cross-filesystem admin fixture ran at
  `1ed3c8f` and the two-destination recovery comparison at `3579c5bb`.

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
  RUST-04 sends SIGKILL after replay-index publication and parent-directory
  sync, before the SQLite binding commit. Ordinary writable cold opens
  observe no successor binding. Both replay-predecessor checks and
  provider-intake preflights return `predecessor is fenced for rollover`
  and `staged successor has no active replay boundary` for the respective
  stores. Exact retry commits one binding. The fixture then replays the
  original historical intake and checks its receipt, acknowledgment and
  result. Both activation retries preserve the index path, inode, digest and
  bytes. A valid foreign index is refused on digest mismatch while its identity
  and both stores' authority states are preserved. The digest-admission mutant
  let the foreign index activate. The wrong-cut mutant exposed a binding on
  cold reopen when the pause was moved after commit.
  [Archive activation](../crates/nq-app/src/archive.rs#L1089) ·
  [Archive interruption fixture](../crates/nq-app/tests/archive_lifecycle.rs#L103) ·
  [Activation recovery fixture](../crates/nq-app/tests/archive_activation_recovery.rs) ·
  [Replay fixtures](../crates/nq-store/src/lib.rs#L16403)
- **Assumptions and gaps.** Correctness depends on custody of the archive,
  exact file identity and the filesystem and SQLite contracts. RUST-04
  establishes process-termination recovery. Panic unwinding, filesystem cache
  loss and power loss remain untested at this cut. Cross-device custody and
  online convergence have separate scopes.
  [Rollover procedure](ROLLOVER.md)
- **Last evaluated.** `edaa8fd` (RUST-04, Linux host, non-default
  `qualification-hooks` feature).
  For the current debug-only opt-in, run
  `RUSTFLAGS="--cfg nq_qualification_hooks" cargo test -p nq-app --test archive_activation_recovery`.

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
  RUST-03 checks finding event IDs and revisions and exact citations across
  mixed expiry and append histories.
  [Pointer rebuild](../crates/nq-store/src/lib.rs#L5742) ·
  [Status fixture](../crates/nq-store/src/lib.rs#L21529) ·
  [Current citation fixture](../crates/nq-store/src/current_evidence_tests.rs#L361) ·
  [Mixed-history finding assertions](../crates/nq-core/src/engine/tests/mixed_replay.rs#L350)
- **Assumptions and gaps.** Expiry protects status heads and can compact released
  support while leaving the finding pointer intact. The direct pointer-damage
  fixture exercises status. Finding evidence uses the expiry and consumer
  cases. The mixed-history oracle covers finding evidence and replay heads.
- **Last evaluated.** `3af2656` (RUST-03, mixed-history finding evidence).
  Status pointer evidence retains its `2584fed` survey pin.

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
  question. The RUST-03 oracle queries retained evidence directly and leaves
  prepared-source reuse to the dedicated fixtures above.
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
  remains open, as does power-loss behaviour.
- **Last evaluated.** `2584fed` (RUST-01).

## Live evaluator binding and retained-store upgrade

- **Property and scope.** A live collection uses the digest of the running
  evaluator and the exact active admission under the per-instance guard.
  A mismatched active binding cannot dispatch a helper or commit a collection.
  Startup reports binding readiness per watcher. Historical validation
  continues to authenticate each stored evaluation against its own admission.
- **Evidence.** The storage transaction fixture covers the last-line equality
  check. The two-binary fixture covers the earlier refusal and the mixed
  binding set, then verifies old and new commits, checkpoint namespaces,
  obligations and binding rollback on one retained store.
  [Storage fixture](../crates/nq-store/src/lib.rs#L19798) ·
  [Upgrade fixture](../crates/nq-app/tests/upgrade_lifecycle.rs)
- **Assumptions and limits.** The fixture uses one unchanged schema and profile
  catalog with local stdio helpers. The operator supplies compatible
  executable, configuration and helper bytes and preserves a quiesced
  backup. Production store size and host sandbox policy require separate
  qualification. [Upgrade procedure](OPERATIONS.md#historical-binary-and-schema-upgrade)

## Inadmissible-artifact disposition

- **Property and scope.** A local v2 diagnostic artifact must carry the
  producer build derived from its source admission, or be named by exactly one
  verified disposition. A disposition is an append-only, digest-chained record
  for one artifact identity. It holds only when the artifact's recorded build
  equals the admission's build with `platform_runtime_version` alone replaced
  and every other closure check passes unchanged. It never covers another
  artifact, whatever its build, admission or acquisition. A disposed artifact
  stays committed, inspectable and exportable with the exclusion disclosed, and
  is refused for qualification, replay, purpose support and any other admitted
  use. Its acquisition fence is unchanged. Every validation verifies every
  disposition, watermark or not, and reports them. A validation watermark is
  bound to the exact disposition chain it was written under and applies to no
  other, so a covered artifact is never accepted on the strength of a
  disposition that has since changed or gone. A disposition excludes no
  history row from certification. The comparison of stored history with what
  a watermark certified is made where a watermark is recorded: by `nq admin
  validate --full` and by a writable engine open that records one. When
  dispositions were only appended since the watermark was written (its chain
  is a strict prefix of the stored one), those paths still make the
  comparison and refuse a rewrite. Other opens never make it, with or without
  a disposition: under an applicable watermark they validate only the rows
  beyond it, and after an append they validate all history by its own rules
  without comparing. That is the store's behaviour before dispositions
  existed. Recording plans, appends and re-verifies in one transaction; the
  preview runs the same plan.
- **Persisted facts only.** Validation compares the artifact's recorded
  build, the admission row and the build preimages pinned in the record as the
  exact text that was hashed. It reads no kernel release, evaluator digest or
  other runtime identity, and does not re-derive the build under current
  rules. Record time additionally requires this evaluator's own derivation of
  the admitted build to equal the pin.
- **Falsifiers.** A store that opens with an undisposed artifact whose build
  differs from its admission; a disposition accepted when anything but the
  kernel release differs; a disposed artifact that qualifies or replays; a
  store that opens after a disposition was removed, re-pointed or edited so
  that it no longer verifies, on any open path and with any sidecar present;
  a rewrite of a history row certified before a disposition was appended that
  `validate --full` or a watermark-recording open accepts with that sidecar
  still in place (a read-only open accepting it is not a falsifier); a
  validation, backup, restore or archive verification report that omits a
  stored disposition, claims full replay beside one or counts the disposed
  artifact as reopened; an archive verification receipt printed for a
  supported store that `observations export` cannot read; a
  disposition that stops verifying under another kernel or evaluator; a row
  left behind by a refused record; a preview that succeeds where recording
  refuses on the same store.
- **Evidence.** The engine fixture commits the incident shape, then covers
  refusal without a disposition, the predicate, each refused use and the
  fence, edits and removal, re-targeting, a second undisposed artifact of the
  same build and admission, an unrelated fault beside a disposition,
  validation under other kernels and evaluators, removal of the only or the
  latest record and of the whole extension under a watermark that certified
  the artifact, a sidecar that predates the disposition, a certified status
  row rewritten beside a first and a second appended disposition, and a
  refused record beside a stored disposition that no longer verifies. Unit
  fixtures cover the backup and restore receipt, the archive verification
  report and its worst-case receipt size.
  [Receipt fixture](../crates/nq-app/src/cli.rs) ·
  [Archive report fixture](../crates/nq-app/src/archive.rs) ·
  [Engine fixture](../crates/nq-core/src/engine/tests/inadmissible_disposition.rs) ·
  [Pinned predicate](../crates/nq-store/src/inadmissible.rs)
- **Assumptions and limits.** The table is an optional schema-15 extension
  with its own schema fingerprint, installed by the first disposition; earlier
  binaries refuse a store that carries it. The record is not signed: an editor
  with raw write access who lifts the triggers and rewrites a row consistently
  can forge one only where the same machine predicate holds for that artifact.
  Keep the command's receipt off the host to detect that. A record rewritten
  that consistently still verifies; only its chain stops matching the
  sidecar. The earlier certification is compared only across an append: a
  watermark whose chain is not a prefix of the stored one certifies nothing
  here, exactly as a removed sidecar does. The archive verification report
  names each disposition by sequence, identity and artifact only. The
  guarantee is that `archive-verify` never prints a receipt larger than the
  65,536-byte reader of `observations export`; past that it refuses to print
  one. The store sets no limit. Tested capacity, not a promise, is 200
  dispositions with an archive path of at most 4,096 unescaped characters. The archive report fixture
  builds its disposition by hand;
  no unit fixture archives a store that carries one. Rollover and restore of
  such a store are not yet exercised.
  [Procedure](OPERATIONS.md#set-aside-an-inadmissible-diagnostic-artifact)

## Open validation issues

- **Notification fixture permissions.** Nine `nq-app` notification tests fail
  under inherited umask `0002` because the runtime ancestry guard refuses
  fixture ancestors created with group-writable mode `0775`. The backup lane
  reproduced the same nine failures on untouched `3af2656` and all 47 passed
  there with umask `0022`. This fixture gap predates the backup change.
  [Notification tests](../crates/nq-app/src/notification.rs#L1703)
- **Existing stop remediation.** The queued writable-reopen progress defect has
  its own owner and recovery evidence. The exact live hang attribution remains
  with that work.

## Notification page authority

For a new submission, each transport checks the installed policy's pinned
bytes, route and class, and the rule and component for a condition intent.
No compiled example grants permission. Without a binding, a well-formed page
must end in a retained refusal before replay, credentials or dispatch.
Notice delivery and observation remain available. An invalid pin fails
notification admission. Historical inspection requires no current grant.

[Policy checks](../crates/nq-app/tests/escalation_policy.rs) exercise the
Monitor page vector and full v9 registry against the example PagerDuty
and local notice routes.
[Condition delivery](../crates/nq-app/tests/condition_page_delivery.rs) and
[transport tests](../crates/nq-app/src/notification.rs) check refusal before
effects and the network gate. A new producer tuple outside the example, or
dispatch after revocation, falsifies this coverage. Operators must separately
verify the installed document, routes and provider response.

## Interrupted delivery

All three status versions, the bounded CLI status query and full doctor
age unclaimed intents using their creation times in the same read transaction
as delivery events. Each overdue intent, stale claim
and unresolved terminal unknown independently degrades delivery. A later
acceptance for the same condition cannot explain a missing outcome.
An exact repeat may reclaim only an intent with zero events, under current
authorization and the retained payload and destination binding. Dispatch
requires committing event 1. Concurrent contenders cannot both win that key.
The owner must still serialize condition changes across dispatch.

[Notification tests](../crates/nq-app/src/notification.rs) interrupt a
submission before claim, resume it once, and exercise dispatch loss,
matching resolves and local writes. [Rollover tests](../crates/nq-app/src/rollover.rs)
cover the age boundary. [Status tests](../crates/nq-app/tests/retention_lifecycle.rs)
run both binaries and fail if any version, export, query or full doctor
reports healthy delivery for any of these three cases. None of these checks
establish provider or human receipt.

## Unresolved delivery failures

Each distinct [delivery failure](NOTIFICATIONS.md#failure-visibility-in-status-export)
must remain counted on every configured status surface. A successful
retry matches the canonical intent except for its new event ID. The local directory binding, transition,
class, and any v2 action and condition remain part of the identity.
Administrative closure applies only to the exact IDs supported by evidence.
[CLI tests](../crates/nq-app/tests/condition_page_delivery.rs) exercise
missing-policy refusals, unrelated acceptances, doctor exit status,
partial settlement and matching retries. [Transport tests](../crates/nq-app/src/notification.rs)
also check a failed resolve followed by an accepted trigger. A healthy
outbox while any such failure remains live falsifies this property.

## Delivery projection

Schema 16, store rules.8. [Store writes](../crates/nq-store/src/delivery.rs)
must commit counts and open records atomically with custody. Only definite
failures have retry keys. Unknown records have independent notification IDs.
Settlement removes one ID and can expose a previous matching definite
failure. An acceptance cannot revive or dispose an unknown. The read
assumes trusted SQLite custody and the existing append order. Explicit
full validation must detect a deleted open row. Rebuild must preserve
settlements and original outcomes.

Rust writes the history counts and finding-linked legacy outbox entries
in the same transactions as the notification rows. Migration and explicit
rebuild derive both from retained history. Fresh and upgraded stores must
pass the [raise-only trigger guard](../crates/nq-store/src/retention/references.rs).
[Expiry](../crates/nq-store/src/retention.rs) preserves finding events,
notification history and non-run disposition records. It may compact a
resolved finding's source while a definite delivery failure remains open.
The [retention lifecycle tests](../crates/nq-app/tests/retention_lifecycle.rs)
check the legacy link, an unknown with protected history and a failure
with compacted history. Store tests exercise rollback on a failed counter
update, two expiry batches around settlement, reopen and full replay.

On the change following `b6807be`, Rust 1.94 with bundled SQLite, the
[store tests](../crates/nq-store/src/lib.rs) cover a failed migration
receipt after backfill, successful retry, settlement rollback, deletion
and rebuild. The query plan must use the open-record index. Increasing
accepted history tenfold with fixed live state must leave SQLite VM steps
unchanged in the summary and the [CLI checks](../crates/nq-app/src/cli.rs)
with a fixed applicable watermark. This does not bound full validation,
open records, other workloads or wall time. Production-scale migration and
power-loss recovery still need separate evidence.

## Disposition of a terminal unknown, failure or refusal

Store rules.7 extended rules.6 to definite failures and refusals. Schema 16
still prohibits another delivery event after a terminal outcome. The stopped-store
settlement command appends a non-run status pair under the existing
ownership, capacity, transaction and receipt guards. Ordinary status writes
cannot use the reserved IDs. Validation reopens both canonical rows and
checks the original claim when present, outcome, intent, disposition, timestamp and
evidence provenance. An unmatched pair, changed source, conflicting replay,
or blank evidence must fail closed. Neither a disposition nor a later
acceptance changes the original outcome.

[Rollover tests](../crates/nq-app/src/rollover.rs) check refusal, dry run,
receipt replay, immutable inspection and substituted outcome rejection.
After successor activation, the timeout fixture reopens the sealed predecessor
by its activation seal. The original claim and unknown outcome must retain
their timestamps and exact detail bytes. The separate disposition must match
the receipt, including its timestamp and evidence provenance.
[Retention tests](../crates/nq-core/src/engine.rs) check that expiry
releases the finding hold only after disposition. The
[archive round trip](../crates/nq-app/src/archive.rs) checks the sealed
copy and replay commitment. These checks assume an intact SQLite transaction
and trusted operator evidence. The reference is mandatory. Its contents are
operator-verified.
