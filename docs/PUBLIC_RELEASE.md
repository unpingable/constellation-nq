# Constellation NQ source and integration guide

## NQ 0.2.6+ops.20261208.1 candidate

See the [upgrade lifecycle candidate notes](RELEASE-NOTES-0.2.6+ops.20261208.1.md)
for the retained-store rotation procedure and rollback boundary.

## NQ 0.2.6 integrated candidate

The `dev/operator-beta` line combines maintained NQ packaging, the deployed
Main and Ops performance changes, and replay-protected rollover. The candidate
package revision is `0.2.6+integrated-candidate.1` for Jammy amd64. Its build
receipt and accompanying deployment manifest pin the six executables, exact
source, checksums and retained rollback inputs.

- Status export keeps bounded evaluation and status checks, including the
  indexed finding-event join. It preserves the status wire contract.
- Audited current-evidence paths for supported profiles select the evidence
  used by the current check and avoid duplicating report preparation. The
  existing guarded historical path remains available when proof is insufficient.
- Ordinary expiry skips redundant candidate revalidation where its exact
  source proof permits it. Qualified expiry moves the full baseline
  foreign-key check outside the writer lock and reconciles the read snapshot at
  writer admission. Full validation reuses provider proofs within its pinned
  snapshot and retains the complete independent validation path.
- A replay-protected successor denies intake until the exact predecessor
  index is authenticated and activated. Sealed archives remain independently
  verifiable. Explicit historical reads can retrieve and verify individual
  observations using the archived evidence and the archive seal.

Package installation is inert. Keep the Main native admission and the Ops
generation migration as separate changes. See the
[integrated migration procedure](ROLLOVER.md#integrated-candidate-migration)
and [historical reads](HISTORICAL_READS.md). Field acceptance and activation
require their own results and owner decision.

## NQ 0.2.6 bounded-history retention candidate

The source tree is version 0.2.6, an unreleased candidate: bounded history
retention with declared protected holes (schema v14 → v15), typed store
refusals, incremental validation carried across retention generations, batched
expiry, and archive and consumer declarations of the retention boundary, as
recorded in the NQ #27 repair campaign. The integrated candidate passed the full
workspace suite and an independent review with nothing blocking; it is
qualified for supervised operation only. The seven-day unattended qualification
and production recovery (a controlled generation rollover, not an in-place
migration) are separate, unstarted steps.

## NQ 0.2.5 combined source candidate

The neutral combined candidate adds the accepted boot-bound `nq.systemd_unit/v3`
profile/helper and exact historical `observations export --reference` interface
to the accepted 0.2.4 source line. Source time, evaluation time and present
reliance remain distinct. No store/schema migration, clock-tolerance change or
notification routing change is introduced. The patch version distinguishes exact
combined package bytes from the earlier spine package for upgrade/rollback.
This is combined-candidate preparation, not a component release tag or BC1.

## NQ 0.2.4 source candidate

The source tree is version 0.2.4, an unreleased candidate. A daemon
collection engine no longer replays the evaluation history from its open on
every collection, which made collection cost grow with `nqd` uptime (about
1 s an hour after start to about 400 s after nine hours on an operated store
with ten instances), kept the write-ahead log from restarting (293 MB at
stop), and raised spurious "does not continue the validated sequence"
integrity failures when commits interleaved. Each engine keeps a replay
cursor and, inside the transaction that commits each evaluation, validates the
evaluations appended since its previous one and the store-wide laws for every
row beyond the bounds it last recorded; an engine without a cursor replays the
history once in a read snapshot, outside the write lock. Open-time and
`admin validate --full` validation are unchanged. Every commit that advances
a handle's validated frontier checks the evaluation laws for the rows it
passes. Run-to-evaluation lookups and evaluation history pages read only what
was appended since, so in a ten-engine synthetic run one collection's SQLite
work stayed between 21,500 and 21,800 operations from 1,000 to 20,000
evaluations, where the 0.2.3 replay alone took 0.5 s to 10 s or more.
Evaluation history pages count refusal and finding-event associations with
grouped joins (identical rows). `nqd` stops on SIGTERM as on SIGINT, closing
its store connections after any in-flight collection. There is no schema
change and no migration. See
[Collection cost over uptime](OPERATIONS.md#collection-cost-over-uptime).
No 0.2.4 package or tag exists until the release owner publishes one.

## NQ 0.2.3 source candidate

The source tree is version 0.2.3, an unreleased candidate. `nq status export`
and `GET /v3/status` no longer reopen the complete evaluation history on every
call (and once more per admitted instance status), which made their cost grow
linearly with the store's age (17.7 s at 1,740 collections on an operated
0.2.1 store). The validation watermark (now `nq.validation_watermark.v3`)
additionally records each evaluation lineage's newest evaluation; a snapshot
over a certified store validates only the history beyond the watermark and
reopens one evaluation per lineage, and the findings exports validate only the
evaluation history beyond it. Output is unchanged. `nq admin validate --full`
re-derives the recorded heads and refuses a watermark whose heads disagree.
There is no schema change and no migration: as after any package upgrade, the
first engine open (or `admin validate --full`) validates the store in full once
and records the new watermark; until then the status export walks the complete
history. See
[Status and findings exports](OPERATIONS.md#status-and-findings-exports).
No 0.2.3 package or tag exists until the release owner publishes one.

## NQ 0.2.2 source candidate

The source tree is version 0.2.2, an unreleased candidate. Notification
intents carry a closed `response_class` (`informational`, `attention` or
`page`) assigned by the evaluator. A PagerDuty route sends only
`response_class: page`, for trigger and resolve alike, and retains every other
or absent class as the refusal `response_class_not_page` without contacting
PagerDuty; severity is never used to infer it. This breaks v2 intents written
for 0.2.1, which must add `"response_class":"page"`. v2 records retained by
earlier builds are read as legacy and their resubmission is refused. Slack,
Discord and local-inbox messages now start with the class, `[attention]` when
a v1 intent omits it. See
[Sinks are not interchangeable](NOTIFICATIONS.md#sinks-are-not-interchangeable).
No 0.2.2 package or tag exists until the release owner publishes one.

## NQ 0.2.1 source candidate

NQ 0.2.1 is an unreleased candidate. It bounds store
validation by a store-specific, content-bound validation watermark so that
replay, qualification, export, and inspection no longer revalidate the whole
retained history on every invocation; see
[Store validation](OPERATIONS.md#store-validation-and-the-validation-watermark).
Untouched historical rows are re-read only by `nq admin validate --full`, which
an operator should schedule periodically. There is no v0.2.1 tag or GitHub
release; 0.2.1 was deployed from a package only. The published release is
0.2.0 below.

## NQ 0.2.0 component package

NQ 0.2.0 is a release of the NQ component alone. The GitHub Release
[`v0.2.0`](https://github.com/unpingable/constellation-nq/releases/tag/v0.2.0)
carries a Debian 12 (Bookworm) amd64 package, `nq-ng_0.2.0_amd64.deb`, a
matching tarball, `SHA256SUMS`, the build receipt and the clean-VM acceptance
result. It is **not an installable Constellation suite**. It contains no
Monitor, Pulse, Nightshift, Docket or AG component, qualifies no composed
profile (including the host-posture operator profile), and creates or moves no
Constellation integration release. Those remain the alpha guides below.

The package was built twice offline by the pinned Bookworm builder, with
byte-equal results, and was installed and exercised in a clean Debian 12 VM
with no source tree. Install and operate it as described in
[OPERATIONS.md](OPERATIONS.md). Installation does not initialize, enable or
start NQ. Identify a deployed build by version, source commit and package
digest together: `v0.1.0` names an earlier, different package.

Known limitations:

- Store continuity across NQ builds is not qualified. A store made by another
  build, including 0.1.0, is not carried forward in place. Back up and export
  under the old build, quarantine the old database and `/var/lib/nq/admissions`,
  then `nq init` and re-admit, as described in
  [OPERATIONS.md](OPERATIONS.md#historical-binary-and-schema-upgrade). After
  `nq admin upgrade`, a store that already has history can refuse to reopen
  (nq#12 part B, open).
- `nq.http_endpoint/v1`, `nq.systemd_unit/v1`,
  `nq.synthetic_cache_executor_result/v1` and `nq.conformance/v1` are packaged
  but were not run as watchers in the acceptance VM. Memory `present` was not
  induced. Staleness has no NQ-level operator trigger.
- Only Debian 12 amd64 is built and qualified.

## Constellation integration releases

The current immutable Constellation integration release is
[0.1.0-alpha.6](https://unpingable.com/constellation/releases/0.1.0-alpha.6/guide.html).
Its `reviewed-local-copy/v1` profile pins NQ
`d3089a9787a27c50faf1e3f393a88f8e64bd412d` for bounded host-observation
admission before one reviewed, authorized-once, Docket-custodied local effect.
The public newcomer procedure verifies frozen evidence and refusal behavior; it
does not repeat the provider call or effect. This profile is not a general
monitoring deployment, a notification-delivery qualification, or a Classic NQ
cutover.

Use the published [integration profiles](https://unpingable.com/constellation/integration.html)
for reproducible combinations: saved-check attention (alpha.2) and objective
saved-check read (alpha.3) both pin NQ
`e259852ed58b8c0bf65a629b3c494afba28d9ce9`. Their manifests record companion
components, toolchains and qualification. The cache pin below belongs to a
different, narrower retained-result profile; it is not the current source for
every capability. Component versions remain independent.

The saved-check/maintenance and notification additions are documented in
[Saved checks](SAVED_CHECKS.md) and [Notifications](NOTIFICATIONS.md). Build
those capabilities from the public commit containing these guides; the older
cache pin below does not contain them. Their source integration is recorded in
[SOURCE-PROJECTION.json](../SOURCE-PROJECTION.json). Public schema5 upgrades
explicitly to12, then through a separately verified backup to13; other
development schema lines are not silently imported. Current source includes
the [bounded local-successor profile](LOCAL_SUCCESSOR.md). Its component tests
do not by themselves qualify a new connected integration release.
These additions do not move a release tag or establish a complete consumer
monitoring migration. Local-file notification delivery has a qualified disposable
four-component example; live Slack/Discord delivery remains unverified.
The additive [sealed configuration interface](SEALED-CONFIGURATION.md) supports
the Nightshift saved-check caller on Linux. It does not change ordinary named
configuration handling. Qualification of the multi-component profiles above is
separate from that interface's component tests.

The [historical-read guide](HISTORICAL_READS.md) separately pins an archiver with
typed saved-check, maintenance and notification history validation. It was
exercised against a copy of the saved-check profile's populated store. The
related [operator-controlled rollover](ROLLOVER.md) was separately exercised for
an explicit schema-12 backup upgrade to 13, verified archive, eligibility scan,
and inactive successor preparation. Neither procedure creates a new suite
release, upgrades an active profile in place, activates the successor, provides
transparent cross-store lookup, or transfers classic-NQ authority.

## Release pin

The frozen public source tag `constellation-public-source-20260912` resolves to
`f6b734db2e97ed4ca0c568ec9fccf5223fdecb40` and remains unchanged. The retained
cache-result developer-preview runtime pin is
`ce0a04a175b6d87ac17395f08fd7bc70ddf1e7b3`. Its retained synthetic-cache-result
profile is documented in [SYNTHETIC_CACHE_RESULT.md](SYNTHETIC_CACHE_RESULT.md).
That profile retains one already settled Docket result; it is not a completed
consumer cache workflow or a new release tag.

The earlier source candidate `e0151d0c090be7ce56e00f7d293440dbe43bf4a4`
and its Nightshift admission repair are historical inputs to the frozen public
pin, not the current release target. The cache pin above is profile-specific;
it is not the latest source for saved checks or notifications. For the tested
local-inbox implementation use `1ef98c9c9934ea9dac481d3dcdc42fb7dd2bd073` and
the exact companion pins in its notification guide. Do not move `constellation-public-source-20260912`
or `v0.1.0`, force-push, or rewrite history.

The integration profiles above are source-only developer previews; they supply
no binary package or installation artifact. The separate NQ 0.2.0 component
package is described at the top of this guide. Publication does not authorize a
production deployment, classic-NQ authority transfer, or a claim of complete
host coverage.

## Source preview

Use the public repository at `https://github.com/unpingable/constellation-nq.git`
and a clean checkout at the current developer-preview pin with Rust 1.94. Source builds
are for developer preview and qualification; a completed package gate is
required before presenting a package as an installation artifact.

```sh
git clone https://github.com/unpingable/constellation-nq.git
cd constellation-nq
git checkout --detach ce0a04a175b6d87ac17395f08fd7bc70ddf1e7b3
cargo build --workspace
target/debug/nq --help
target/debug/nqd --help
```

The package and operational walkthrough is in [OPERATIONS.md](OPERATIONS.md).
It deliberately requires explicit configuration, initialization, and helper
admission; installation alone does not start or enable NQ.

## Focused release gate

Run this gate from the exact candidate checkout before creating a release tag.
The first two commands are source-only checks; the remaining Rust tests/build
steps must run under the release owner's recorded resource envelope.

```sh
cargo fmt --all --check
python3 -B scripts/test_release_verifiers.py
cargo test -p nq-core --lib
cargo test -p nq-profiles --test profile_validation
cargo test -p nq-system-contract --all-targets
cargo test -p nq-store --lib
cargo test -p nq-app --test admin_lifecycle
python3 -B helpers/python-conformance/test_helper.py
cargo build --workspace
target/debug/nq protocol check
python3 -B profiles/verify_catalog.py target/debug/nq
python3 -B scripts/verify_protocol_assets.py protocol target/debug/nq 0.2.2
```

Before publishing a package, additionally run the existing reproducibility and
failure-atomicity checks against the exact staged release payload. Record the
candidate commit, toolchain, command results, artifact digests, and any
environmental limitation. A passing source gate does not turn a local build
into a published package.

## Trust and limits

NQ is a scoped deterministic diagnostic engine and recursive evidence fabric.
It retains bounded evidence and returns a supported diagnostic disposition or a
typed refusal. It does not grant authorization, initiate actions, provide a
general remote-provider service, or own estate-wide recurrence; Nightshift
owns recurrence and the operational portrait.

The successor candidate's compiled descriptors are the ones listed in
`profiles/manifest.json`; the catalog verifier keeps that list exact against
the binary, so this document does not repeat the count. The
`nq.synthetic_cache_executor_result/v1` retained-result behavior has been
qualified separately; it does not establish a connected current-state or
successor workflow. Each profile has its own exact
scope, vantage, size and freshness limits. This does not establish an aggregate
host or service-health claim. Classic NQ remains authoritative pending a separate switch;
the current host-portrait subjects are not complete; persistent helper resource
limits are bounded controls rather than a per-instance quota; and runtime
qualification does not inventory later dynamic/plugin/module loading. See
[IMPLEMENTATION_STATUS.md](IMPLEMENTATION_STATUS.md) and
[OPERATIONS.md](OPERATIONS.md) for the exact boundaries.

The 0.2.0 package includes `nq-host-resource-helper`, which serves
`nq.host_filesystem_capacity/v1`, `nq.host_filesystem_inodes/v1`,
`nq.host_memory/v1`, `nq.host_io/v1` (since 0.2.6; kernel PSI I/O `full avg60`,
NQ #28) and `nq.systemd_unit/v2`, and
`nq-synthetic-cache-result-helper`, which serves
`nq.synthetic_cache_executor_result/v1`, under `/usr/lib/nq/helpers/`. The
assembler runs `verify_catalog.py --helper` against the packaged
`nq-host-resource-helper`, so a helper whose failure-code vocabularies disagree
with `nq` is refused at assembly. `nqd` runs `nq daemon`, so watchers admitted
with the `nq` CLI are evaluated by the service, and `/run/nq` survives an `nqd`
stop.
