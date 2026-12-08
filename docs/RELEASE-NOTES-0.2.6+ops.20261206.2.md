# NQ 0.2.6+ops.20261206.2 release notes

Package `nq-ng_0.2.6+ops.20261206.2_amd64.deb` (Ubuntu 22.04, amd64) is built from `dev/operator-beta` at 25b8b17
(sha256 `7d62404f11bf589043aed2618b62456731808f34051a5da2c90edfab7ebfa9f4`). It contains everything in
[0.2.6+ops.20261206.1](RELEASE-NOTES-0.2.6+ops.20261206.1.md) plus the change below. As before, the binary version
stays 0.2.6 and the Debian revision changes. Retained admission records retain
their original executable digests. The new executable needs explicit watcher
rotation for new collections on a compatible retained store. See
[the upgrade procedure](OPERATIONS.md#historical-binary-and-schema-upgrade).

Installing the package changes nothing that is running. Production units that point at pinned binaries keep running
them until an operator repoints them.

## Expiry checks only the rows it changes

Each expiry attempt used to run `pragma_foreign_key_check` over the whole store inside its read snapshot. On the
Labelwatch Ops capture that read about 4.6 GB from a cold cache. Under the production 4 GiB memory cap it was evicted
between hourly attempts and re-read each time. This was the cause of the hourly slow-collection episodes.

Expiry now checks referential integrity only for the rows the attempt deletes or retires and the rows that reference
them (32620b9).

- **Edges come from the schema.** The checked foreign-key edges are derived from `pragma_foreign_key_list` on every
  attempt, so a new edge cannot be skipped silently.
- **Fallback to the full audit.** The whole-store audit still runs, and the attempt fails closed, whenever:
  - foreign-key enforcement is off in the snapshot or the write transaction;
  - an edge is of a kind the bounded check does not support;
  - the schema does not match the canonical shape;
  - the bounded query errors.
- **Opens.** An open with an inapplicable validation watermark, including recovery after a crash between commit and
  watermark publication, still validates pages and foreign keys in full.
- **Daily validation unchanged.** Rows outside the expiry closure remain the responsibility of the daily
  `admin validate --full`, which is unchanged.
- **Guard test (25b8b17).** The bounded check relies on every canonical trigger being RAISE-only, so that no trigger
  writes rows outside the closure. `canonical_triggers_never_write_rows` fails if a trigger in the schema inserts,
  updates, deletes or replaces rows.

Measured on gojira against the production capture: three hourly cycles, ext4, swap disabled. Cycle 1 includes the
cold open in both builds.

| Build | Memory cap | Steady cycle time | Foreign-key audit reads per cycle |
| --- | --- | --- | --- |
| 0.2.6+ops.20261206.1 (whole-store audit) | 4 GiB | 25.9 s, 28.1 s | 73–83 MB |
| this build (bounded audit) | 4 GiB | 17.4 s, 19.2 s | 0.22–0.33 MB |
| either build | 5 GiB | 16.0–18.9 s | about 0 |

At 4 GiB the bounded audit reads about 250–370 times less, and steady cycles are about 30% faster. At 5 GiB the two
builds take the same time, so the extra cost at 4 GiB came from the whole-store audit pushing pages out of cache.
Raising MemoryMax is not needed.

## Known limits

- **One-time full validation after upgrade from production.** This applies when upgrading from 0.2.6 production
  binaries that predate `rules.5`, as described in the .1 notes. The first open by this build validates the store in
  full once, about 35 minutes on Labelwatch Ops. Schedule the switch for a planned stop.
- **Settlement marker scans.** These are unchanged from .1: each expiry batch, the retention report and the rollover
  scan all notification delivery events and saved-check events.
- **Orphans outside the closure.** A pre-existing orphan outside the expiry closure is no longer caught by the next
  expiry attempt. It is caught by the next daily full validation, which is now alerted on when stale, failed or
  unobserved (cartography `ops/obs-deploy`, `nq-validation.rules.yml`).
