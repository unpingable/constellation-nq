# NQ 0.2.7 draft release notes

These notes describe the integrated source changes since the 0.2.6
bounded-history candidate. The source version remains 0.2.6 pending review
of the semantic identity change described below.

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

Package installation is inert. The proposed version bump rotates
`profile_semantic_id` through the evaluator source digest and changes
conformance and archive verifier identities. A release needs an explicit
continuity decision for existing stores and admissions.
