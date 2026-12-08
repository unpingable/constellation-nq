# NQ 0.2.6+ops.20261206.1 release notes

Package `nq-ng_0.2.6+ops.20261206.1_amd64.deb` (Ubuntu 22.04, amd64) is built from `dev/operator-beta` at
the commit that adds these notes. The binary version stays **0.2.6**, and only the Debian package revision changes. A Cargo version bump
would rotate the evaluator source digest. That would change the persisted `profile_semantic_id`, the conformance
identities and the archive verifier identities, so it is deferred to a release with an explicit continuity plan.
Recorded historical admissions keep their original identities. A new executable
with different bytes requires `watcher rotate` for each active watcher on a
compatible retained store. See [the upgrade procedure](OPERATIONS.md#historical-binary-and-schema-upgrade).

Installing the package changes nothing that is running. Production units that point at pinned binaries keep running
them until an operator repoints them.

## Archive, backup, and historical reads

- Archive creation carries per-lineage finding state across evaluation pages
  and checks the resulting state against the store. SQLite backup pins one
  source read snapshot across page batches and allows the destination to
  spill through a bounded 64 MiB page cache.
- Archive creation runs one full structural and semantic proof on the frozen
  copy and checks that the sealed database digest matches the proven bytes.
  Standalone `admin archive-verify` independently verifies the archive. Use
  the archive's embedded `bin/nq` for its full verification.
- Ordinary `nq backup` avoids an extra full source validation. It still
  validates the source and copy, verifies diagnostic-artifact custody on both,
  and refuses an ordinary backup of an activated successor.
- `observations export --reference` can reopen exact observation evidence
  from an explicitly selected sealed archive. See
  [Historical reads](HISTORICAL_READS.md).

The January rollover rehearsal recorded the following results on retained
capture copies. The comparisons include different hosts or contention, as
indicated, and are measurements of the rehearsal.

| Operation | Earlier rehearsal | With the archive changes |
| --- | --- | --- |
| Whole `admin archive` run | 7h32m03s on Servo (partly contended) | 58m26s on idle Servo |
| Peak RSS during the whole archive run | 5,655,064 KiB (reported as 5.66 GB) | about 335 MB (334 MB recorded) |
| Standalone `admin archive-verify` | 2h08m28s on Crow | 46m30s on Servo |

On idle Servo the final archive change reduced creation from 2h17m01s to
58m26s. Standalone verification on that host went from 46m52s to 46m30s.

## Offline capacity growth

`nq admin readmit-envelope --byte-ceiling BYTES [--dry-run]` raises a stopped
store's persisted byte ceiling. Update the configured ceiling first and keep
the horizon, reserve and auxiliary policy. The command requires exclusive
access, verifies the store identity and schema, and checks available
filesystem capacity and the process file-size limit. A repeat reports
`unchanged`. Keep the JSON receipt, which binds the prior and current
envelopes by SHA-256, with the pre-change backup. See
[Raise the store byte ceiling](OPERATIONS.md#raise-the-store-byte-ceiling).

## Notification and saved-check settlement

Two new administrative commands let an operator close custody records that can never resolve on their own. Each command
appends a typed event; nothing is edited or deleted. Both commands:

- require a stopped, unfenced store;
- take exact IDs, an actor, a reason, an evidence reference and a fixed time;
- support `--dry-run`;
- write a receipt.

Exact retries are idempotent.

- `nq admin settle-notification`:
  - For a never-claimed intent, it appends a first-event `refused`.
  - For a claim with no outcome, it appends a terminal `unknown` with an `nq.notification_settlement.v1` detail.
  - The detail binds the intent and claim by digest and records one disposition: `never_dispatched`,
    `verified_delivered`, `verified_failed`, `ambiguous_dispatch`, `indeterminate_evidence_absent` or `superseded`.
  - A settlement never reads as `accepted` and never sends anything. Status export reports administrative
    dispositions separately from dispatcher outcomes.
- `nq admin settle-saved-check-claim` appends `refused` with `claim_abandoned_operator_settled` and the claim's exact
  binding. Readers still treat the check as not established.

Full validation, expiry, the retention report and rollover check each saved-check settlement against its exact
retained claim: binding, full claim digest and provenance. Settled records stop blocking retention and rollover. Unsettled pending, claimed-only or ordinary terminal `unknown`
records still block them. Archive verification checks each settlement binding, and the seal covers it. The schema stays
at v15. See [Notifications](NOTIFICATIONS.md), [Saved checks](SAVED_CHECKS.md) and [Rollover](ROLLOVER.md).

## Expiry I/O

- **Link materialization** for aged runs starts from the candidate runs and uses an indexed lookup, rather than scanning
  every live provider link.
- **Foreign-key audit reuse.** Before each expiry batch, a full foreign-key audit runs. A batch can now reuse the
  previous audit on the same connection only if all of these hold:
  - enforcement is still on;
  - the SQLite data version is unchanged;
  - the total change count is unchanged;
  - the schema cookie is unchanged.

  Any other state gets a fresh audit. The writer also reconciles the exact retention witness, including lineage-floor
  bytes, before committing.
- **What this addresses.** On the 5.4 GB capture under a 4 GiB cgroup, every expiry pass re-read about 5 GB, and the
  audit accounted for about 80% of it. This drove the hourly slow-collection episodes on Labelwatch Ops.
- **Full validation.** Daily full validation still runs the full page and foreign-key checks, with unchanged
  guarantees.

## Rollover and operation

- Replay-protected rollover fences the predecessor and requires the exact
  authenticated index before a successor admits intake. Restoring an
  activated successor requires its replay index and an independent pin of
  the current backup. See [Operator-controlled rollover](ROLLOVER.md).
- Bounded run lookups batch their queries within the pinned read snapshot.
  Historical report preparation runs before writer admission where its
  guard can reconcile the prepared evidence. Audited current-profile paths
  select the evidence they use, and full validation reuses immutable report
  context and provider proofs within their verified scope.
- Capacity inspection reports schema-checked envelope data and current process
  limits without scanning history. Status export preserves its wire format
  with bounded evaluation and status queries. Expiry reconciles its pinned
  read proof at writer admission and can skip redundant validation when the
  proof permits it.

## Known limits

- **One-time full validation after upgrade.** The validation rules identifier changes to `rules.5`. The first open by
  this build therefore validates the store in full once, before the watermark applies again. On Labelwatch Ops that is
  the length of a daily full validation, about 35 minutes. Schedule the switch for a planned stop.
- Each expiry batch, the retention report and rollover scan all notification delivery events and saved-check events
  for settlement markers. This cost grows with total history and has not been measured on a production-sized store.

- These suites fail identically on the 470898b base:
  - workspace formatting drift;
  - 48 `nq-profiles` Clippy diagnostics;
  - the `expiry_candidate_validation_does_not_grow_with_certified_islands` fixture, which is sensitive to the real clock;
  - the Nightshift timeout assertion.
- A fresh process still runs one full foreign-key audit on its first expiry batch. So does recovery after a crash
  between commit and watermark publication.
- The November destination-proof backup refactor (`6407c97`, `e197c09`) is deferred.
