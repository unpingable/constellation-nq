# NQ operations: current scope and historical runbook

The current source has SQLite schema v16, including retained saved-check,
maintenance-declaration, and notification-delivery custody. The small supported
starting path is the credential-free local saved-check example in
[`SAVED_CHECKS.md`](SAVED_CHECKS.md). Notification delivery is documented in
[`NOTIFICATIONS.md`](NOTIFICATIONS.md): local deterministic transport and the
Nightshift replay boundary have been exercised. Live destination delivery has
been verified with a person confirming receipt: Slack on 2026-10-01 (disposable
VM and the Linode host), Discord on 2026-10-02 (qualification host, released 0.2.0 binary),
and PagerDuty on 2026-10-02 (non-production service: trigger, dedup, resolve).
The records are in Cartography `audit/2026-10-01-observation-profile-vm-result.md`,
`audit/2026-10-01-linode-observation-profile-live.md` and
`audit/2026-10-02-notification-sinks-live.md`.
A recurring Monitor/NQ/Nightshift profile has not been exercised. The
PagerDuty Events API v2 route, its routing-key provisioning and its
trigger/resolve/resubmit procedure are in
[`PAGERDUTY_RUNBOOK.md`](PAGERDUTY_RUNBOOK.md). See the
[condition map](PAGERDUTY_ALERT_MAP.md) for example grants. `nq status export`
derives the `notification`/`outbox` component from retained delivery records
at read time, so its output changes for any store that has delivery records,
Slack-only stores included. A PagerDuty record left `unknown` (for example
after a timeout) blocks rollover until an operator records a validated
[disposition](NOTIFICATIONS.md#settle-stranded-notification-custody-before-rollover).
Definite failures and refusals can also be settled with evidence. They
degrade delivery independently of unrelated successes and retain their
original outcomes. Existing stores require the explicit
[delivery projection upgrade](#delivery-projection-upgrade).

Operator-installed escalation authorization, exact digest pins, effective-policy
inspection, notification admission refusal, observation diagnostics and rollback are described in
[`ESCALATION-POLICY.md`](ESCALATION-POLICY.md). No document is installed or
activated by package installation.

## Delivery projection upgrade

Schema 16 and store `rules.8` require a stopped maintenance window.
Normal open and package installation never migrate a store. Plan separately
for each Main and Ops store, with its own configuration and capacity limits.

1. Rehearse on a representative verified copy first. Allow space for a
   complete backup on the selected backup filesystem and for WAL and index
   growth under the persisted operating envelope. Measure elapsed time and
   peak memory on the copy. Backup verification and final validation read
   the whole store, including non-delivery history. A small fixture gives
   no upper bound for a large Ops store.
2. Follow the binary replacement procedure below. Drain consumers and stop
   writers, including scheduled delivery and the selected daemon. Preserve
   and verify a quiesced backup with the predecessor, together with its
   executable, configuration, admissions and any replay index.
3. Under the service account and maintenance limits use the selected new
   executable and store-specific paths.

   ```sh
   nq --config "$CONFIG" --json admin upgrade --backup-directory "$BACKUPS"
   nq --config "$CONFIG" --json admin validate --full
   nq --config "$CONFIG" --json status export
   nq --config "$CONFIG" --json doctor
   ```

   Retain the digest-addressed backup and receipts. The v15 step verifies
   the pinned source and online backup, then checks the locked source
   against that backup. It streams pending intents and final observations
   in event append order, including prior dispositions. It commits the
   indexes, projection, version and receipt together. The envelope stays
   unchanged. Storage for the projection depends on routes, outstanding
   attempts (including earlier live retries) and finding-linked legacy
   rows. Allow index space for finding-linked outbox rows and settlement
   events. Explicit full validation compares a separate in-memory replay
   with the stored totals and open attempts. Budget memory for peak
   outstanding attempts during replay.
4. On interruption keep writers stopped and preserve the database and WAL
   together. After SQLite recovery a v15 store can retry the upgrade from
   the beginning. A v16 store has committed the transition. Retain the
   original v15 backup, check the receipt and repeat full validation.
   Resolve capacity or validation refusals before continuing. Compare
   counts and unresolved IDs against the retained history. A real unresolved
   notification still causes a nonzero doctor exit. Complete watcher
   rotation and fresh checks under the normal replacement procedure.
   Downgrade requires the matching old backup and binary. Preserve any
   post-upgrade evidence before recovery.

Status and doctor use normal validated open. With an applicable watermark
this verifies structure, certified boundaries and new history. Without one,
open can require full history validation. Doctor no longer repeats an
unconditional whole-store page and history check after open. It still checks
provider intake, diagnostic artifacts, retention, capacity and admissions.
Use `admin validate --full` for an unconditional audit. Growth in other
history, settlement checks and open delivery records can affect elapsed time.

The remainder of this runbook preserves the earlier NQ-ng developer-preview
service procedures. It remains useful for its named daemon, package and
diagnostic surfaces, but its schema-v5 and “not implemented yet” statements are
historical. Do not treat those statements as a description of saved checks or
notification delivery, and do not infer that every historical service procedure
has been requalified for schema v12.

## Historical developer-preview runbook

Package installation creates a service identity and empty standard directories
only. It never creates or replaces configuration, initializes a database,
admits a helper, migrates data, enables the service, or starts it.

The walkthrough below uses the one-shot `stdio` conformance specimen; the same
protocol exchange is also supported by a supervised persistent `unix` helper
carrier with private sockets and peer-credential checks. The preview includes
compiled profiles, admission locks, explicit collection, a resident scheduler,
SQLite schema v5, verified SQLite backup/restore, exact qualified
v3-to-v4-to-v5 migration, immutable diagnostic-artifact custody and
export/import, read-only exports, the Unix API, and an opt-in loopback console.
Broader historical migration chains, notifications, retention automation,
privileged hardware helpers, and package-driven upgrades are not implemented
yet.

Two distinct local surfaces, deliberately separated:

- the **Unix socket API** (`/run/nq/nqd.sock`, mode 0660) — always enabled,
  group-bounded by filesystem permissions (DAC); and
- the **loopback HTTP console** — host-local and UID-agnostic (any local user
  can reach it), and therefore **off by default**. The packaged unit ships no
  console address, so `nqd` binds no INET listener. Opt in by adding
  `--console-address=127.0.0.1:8787` to the `nqd` invocation.

## Paths and identities

The packaged defaults are:

| Purpose | Path |
|---|---|
| Human configuration | `/etc/nq/nq.toml` |
| SQLite evidence store | `/var/lib/nq/nq.db` |
| Admission locks/history | `/var/lib/nq/admissions/` |
| Operator-created backups | `/var/lib/nq/backups/` |
| Local read API | `/run/nq/nqd.sock` |
| Private supervised-helper runtime directory | `/run/nq/helpers/` |
| Loopback console (opt-in; off by default) | `http://127.0.0.1:8787/` when enabled |

`nq --config FILE --json watcher inspect INSTANCE` verifies a current admission
without opening the NQ database, running a helper, collecting evidence, changing
the lock or creating directories. It reuses admission's config, profile,
protocol/corpus, capability and execution-identity checks, and refuses a lock
replacement during inspection. Success is `nq.watcher_inspection.v1`, including
the exact admission and binding identities and observation time. Missing,
malformed, unsupported or drifted inputs are non-successful; no current service
health or fresh collection is inferred. The shared golden vector is
`crates/nq-app/tests/fixtures/watcher-inspection-v1.json`.

This read is a point-in-time check, not a held lease or an authorization grant.
Formalization consideration: existing admission verification supplies the
binding rules; CLI tests establish that the read works with an absent database,
does not invoke the helper, preserves lock/store bytes, and refuses missing,
malformed or drifted bindings. The producer/consumer vector fixes the new read
shape. These bounded tests suffice for the additive command; they do not prove
future currentness, multi-writer exclusion or service recovery.

`nqd` runs as `nq:nq` and immediately execs the installed `nq daemon`, so the process that evaluates a watcher is the same `nq` executable that admitted it (admission binds the evaluator's exact bytes); packaged watchers default to the separate
`nq-helper:nq-helper` identity. Configuration may name another local account
or decimal UID, but it must resolve through the account database to an exact
non-root UID and primary GID. Admission records both. A helper may share
neither the daemon UID nor its primary GID. State and admissions are mode
`0700`; membership in the `nq` group grants access to the local API socket, not
direct database access. Only add trusted local readers to that group.

The packaged `nq-helper` account is a convenient default, not per-instance
containment. Helpers that share it also share a Unix identity and therefore a
failure and denial-of-service domain: a compromised helper can consume that
identity's resources and may interfere with peer processes permitted to the
same UID. Use distinct dedicated execution accounts when watchers have
different trust, availability, backend, or privilege boundaries; each account
is admitted independently.

Configured resource limits install per-process address-space, CPU,
file-descriptor, and regular-file-size ceilings plus Linux's per-real-UID
process/thread ceiling; core dumps are disabled. For a persistent Unix helper,
the CPU ceiling is cumulative across its lifetime. These are intentionally
recorded bounds, not a per-instance cgroup claim: processes sharing an account
also share its NPROC accounting, and many children/files can multiply
per-process/per-file ceilings. The service adds aggregate 2 GiB memory, no
swap, and 200% CPU and 256-task ceilings, plus separate 64 MiB private
filesystems for `/tmp` and `/var/tmp`. Use distinct helper accounts where that
shared failure domain is unacceptable.

## Verify and install an artifact

Verify release checksums before installing anything:

```sh
sha256sum --check SHA256SUMS
dpkg-deb --info nq-ng_VERSION_ARCH.deb
sudo dpkg -i nq-ng_VERSION_ARCH.deb
```

Debian's unrelated `nq` package also owns `/usr/bin/nq`. The NQ-ng package
declares that conflict, so `dpkg` refuses rather than overwriting it. Remove the
other package only as an explicit cutover decision; this packaging does not
provide side-by-side executable renaming.

For a tarball, verify both the outer checksum and every inner file in an
unprivileged staging directory:

```sh
sha256sum --check nq-ng-VERSION-linux-ARCH.tar.gz.sha256
mkdir nq-stage
tar -xzf nq-ng-VERSION-linux-ARCH.tar.gz -C nq-stage
cd nq-stage/nq-ng-VERSION-linux-ARCH
sha256sum --check share/nq/MANIFEST.sha256
```

The archive paths are relative to `/usr`. Review them before copying into the
host filesystem. After a manual tar installation, create only the account and
empty layout, then reload systemd:

```sh
sudo systemd-sysusers /usr/lib/sysusers.d/nq.conf
sudo systemd-tmpfiles --create /usr/lib/tmpfiles.d/nq.conf
sudo systemctl daemon-reload
```

These commands do not initialize NQ. The Debian package also deliberately
leaves `nqd` stopped and disabled.

To read which build is deployed, ask the installed binary rather than the
package name: `nq --version` prints `nq 0.2.4 (<commit>)` (and `nqd --version` prints `nqd 0.2.4 (<commit>)`),
where `<commit>` is the full git commit id release automation recorded at
compile time through `NQ_SOURCE_COMMIT`; `nq --build-info` prints the same
commit as `source_commit` in a one-line JSON document
(`nq.build_info.v2`) alongside the component, version, and helper isolation
policy, without reading any configuration. Every binary in a release carries
the same commit because the assembler refuses a cohort whose commits differ or
are absent, and the qualification package receipt binds that commit through the
recorded build environment. A development build without `NQ_SOURCE_COMMIT`
prints `nq 0.2.4` and `"source_commit":null`, and is not packageable.

At every service start under the intact packaged unit, systemd runs the
installed inner-manifest check from `/usr` before `config check --observation-only`. Missing or
changed packaged bytes fail startup:

```sh
cd /usr
sha256sum --quiet --check /usr/share/nq/MANIFEST.sha256
```

This detects local package drift; it is not a signature and does not replace
verification of the outer release checksum before installation. A privileged
actor able to replace and reload the unit can remove the startup gate; verify
the unit through the package or inner manifest when that threat is in scope.
Restore drift by reinstalling the exact verified package, never by
recalculating the shipped manifest in place.

The explicit observation-only check validates normal configuration shape and
compiled observation profiles, without loading the installed notification policy.
Its JSON identifies `scope: observation`, `observation_valid: true` and
`notification_policy_checked: false`; it does not print `valid: true` or establish
delivery readiness. A missing or broken policy therefore does not prevent the
packaged service from observing. The daemon still reports that problem. An absent
policy binding leaves existing informational/attention notices available through
configured routes; Page admission requires an installed document. An invalid
configured policy, including a missing pinned file, refuses notification admission.
These delivery checks remain separate from observation startup. Malformed configuration and uncompiled
profiles still refuse. Default `config check`, `config diff` and `config apply`
remain strict; run the owning policy checks before relying on Page delivery.

## Configure and initialize

The package installs its sample outside `/etc`. Install it only when no active
configuration exists:

```sh
sudo test ! -e /etc/nq/nq.toml
sudo install -o root -g nq -m 0640 \
  /usr/share/doc/nq-ng/examples/nq.toml /etc/nq/nq.toml
sudo -u nq nq --config /etc/nq/nq.toml config check --observation-only
```

Review and replace the sample nonce before admission. The sample's helper path
is `/usr/lib/nq/helpers/nq_conformance_helper.py`; a source-tree execution must
use a candidate configuration with the helper's absolute source path instead.
One daemon accepts at most 32 watcher instances. Each admitted launch chain is
also bounded to 32 byte artifacts, 32 MiB per artifact, and 64 MiB in total;
live sealed launch snapshots share a 512 MiB process ceiling. `config check`,
admission, and daemon drift verification fail closed when the relevant boundary
is exceeded.

Initialization is explicit and fails rather than taking ownership of an
existing incompatible database. First define the existing
[`nq_helper_command` transient maintenance wrapper](#test-and-admit-a-watcher)
below. Use its intended service limits for initialization: the shipped
`nqd.service` and wrapper both have `LimitFSIZE=1G`. An unlimited login process
can establish a capacity envelope that the service cannot use. Keep any
explicitly admitted service override and the wrapper synchronized before
initialization. See [retention and capacity admission](retention.md) for the
seven-day target, initialization-only overrides and persisted reserve intent:

```sh
nq_helper_command --config /etc/nq/nq.toml init
```

With the sample watcher configured, `doctor` is expected to report a missing
admission until the next section is complete. That is a useful failed state,
not a reason to create a lock by hand.

At the time this historical section was written, the binary normally opened
only SQLite schema v5. The current source opens schema v16 and has an explicit
upgrade from the published v5 schema. For a v5 store, the v5→v12
transition takes a separate verified backup and adds empty saved-check custody;
it also adds empty notification-delivery custody, without synthesizing historical
checks or delivery records. Development schema versions6–11 are not accepted
inputs to this public migration. The subsequent v12→v13 transition takes its
own verified backup and adds empty local-successor acquisition custody. The
v13→v14 transition adds bounded retention state and establishes the configured
capacity envelope under the maintenance process limits. The v14→v15 transition
takes its own verified backup and adds declared protected holes under the
persisted envelope, unchanged. The v15→v16 step adds the delivery projection.
Use the current binary's `admin
upgrade` output and preserve every recorded backup before relying on an older
schema procedure below.

The historical v3/v4 discussion records the then-supported migration sources:
schema v4, and the exact schema-v3 artifact shipped in the qualified `v0.1.0`
release. `admin upgrade` validates the complete source schema and stored
semantics, creates and reopens a digest-addressed backup for each transition,
and applies v3-to-v4 and then v4-to-v5 transactionally.
Status verification of the exact v3 source reads the legacy status and
evaluation history in one snapshot before any migration backup or write.
Historical v3 watcher runs retain explicit `provider_intake_not_recorded`
gaps; the migration manufactures neither provider identities, raw captures,
durable acknowledgments, nor diagnostic artifacts that the source never
stored. Any historical v3 checkpoint bytes remain preserved for reopening,
but cannot advance the live cursor because no exact provider-intake
acknowledgment exists for them.

Schema v1, schema v2, stale or modified v3/v4 databases, and every other
incompatible representation remain fail-closed and byte-preserved. `init`,
normal open, backup/restore, and daemon startup refuse them without rewriting
their meaning. Preserve incompatible bytes with a cold archive; such an archive
records `source_openable=false` and makes no semantic-reopen claim.

At a hard successor cut, provide the already-created immutable legacy manifest
digest; this records a reference and imports no legacy finding state:

```sh
nq_helper_command --config /etc/nq/nq.toml init \
  --legacy-manifest-digest sha256:LOWERCASE_64_HEX_DIGEST
```

## Test and admit a watcher

Test performs a bounded dry exchange but creates no admission state. Admit
runs the same bounded exchange, records admission history, and commits an
authoritative binding event plus a recoverable active-lock materialization:

The `nq` account deliberately has no capabilities in an ordinary login shell,
so a direct `sudo -u nq nq watcher test/admit/rotate` cannot enter the separate
watcher identity. Define this maintenance helper in the operator's current
shell. `systemd-run` passes the argv directly—there is no shell evaluation—and
runs `nq` as `nq:nq` with the same four-capability ceiling as `nqd`:

```sh
nq_helper_command() {
  sudo systemd-run --quiet --wait --pipe --collect \
    --property=User=nq \
    --property=Group=nq \
    --property=UMask=0077 \
    --property=NoNewPrivileges=yes \
    --property=PrivateTmp=yes \
    --property='TemporaryFileSystem=/tmp:rw,nosuid,nodev,noexec,mode=1777,size=64M /var/tmp:rw,nosuid,nodev,noexec,mode=1777,size=64M' \
    --property=ProtectSystem=strict \
    --property=ProtectHome=yes \
    --property=ProtectClock=yes \
    --property=ProtectControlGroups=yes \
    --property=ProtectKernelLogs=yes \
    --property=ProtectKernelModules=yes \
    --property=ProtectKernelTunables=yes \
    --property=ProtectHostname=yes \
    --property=RestrictNamespaces=yes \
    --property=RestrictRealtime=yes \
    --property=RestrictSUIDSGID=yes \
    --property=LockPersonality=yes \
    --property=RemoveIPC=yes \
    --property=KeyringMode=private \
    --property=SystemCallArchitectures=native \
    --property='RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6' \
    --property=ReadOnlyPaths=/etc/nq \
    --property='ReadWritePaths=/var/lib/nq /run/nq' \
    --property='CapabilityBoundingSet=CAP_SETUID CAP_SETGID CAP_CHOWN CAP_KILL' \
    --property='AmbientCapabilities=CAP_SETUID CAP_SETGID CAP_CHOWN CAP_KILL' \
    --property=LimitNOFILE=4096 \
    --property=LimitFSIZE=1G \
    --property=LimitCORE=0 \
    --property=TasksMax=256 \
    --property=MemoryMax=2G \
    --property=MemorySwapMax=0 \
    --property=CPUQuota=200% \
    -- /usr/bin/nq "$@"
}
```

`CAP_SETUID` and `CAP_SETGID` enter the admitted account and clear groups;
`CAP_CHOWN` transfers exact Unix-socket custody; `CAP_KILL` terminates and
reaps a distinct-UID helper. The child clears every capability and enables
`no_new_privs` before helper exec. The transient unit also mirrors the daemon's
filesystem, home, temporary-directory, namespace, kernel, and address-family
restrictions; keep it synchronized with `nqd.service`. Use it for commands that
execute or runtime-verify a watcher: `watcher test/admit/rotate/rollback`,
`collect`, and `doctor`. In particular, `doctor` and rollback trace the current
runtime loader under the admitted watcher UID, so they are not capability-free
inspection operations. Initialization, backup, restore, archive creation,
upgrade and validation-watermark writes also use this wrapper so their actual
file-size and memory limits match the intended service; that requirement does
not mean they execute a watcher or require its capabilities. For destinations
outside `/var/lib/nq`, admit the exact writable destination in the transient
unit's `ReadWritePaths` before running the operation, retaining its other
limits. Configuration checks and ordinary read-only query, status, findings,
exports and immutable archive verification can remain `sudo -u nq nq ...`
operations. Ordinary SQLite read-only opens may need bounded SHM allocation;
they check that bootstrap allocation without silently redefining the store's
persisted capacity policy.

```sh
sudo -u nq nq protocol check
nq_helper_command --config /etc/nq/nq.toml \
  watcher test conformance-local
nq_helper_command --config /etc/nq/nq.toml \
  watcher admit conformance-local
nq_helper_command --config /etc/nq/nq.toml doctor
```

Admission identifies bytes and binds the compiled profile; it does not grant
authority. Never hand-edit an admission JSON document.

Collection, test, admission, rotation, rollback, revocation, and freshness
evaluation take one cross-process lock per instance. A daemon collection and
an operator mutation therefore cannot overlap, while unrelated instances stay
independent. The lock directory is derived from the canonical database
path/device/inode and refuses a symlinked lock directory, so a second process
cannot evade serialization by using a database symlink alias or a drifting
admissions directory.

The append-only database binding event is authoritative. Its filesystem
materialization intent commits in the same transaction; completion is appended
only after the active lock/history and containing directory are durable. If a
process dies in that window, the next lock holder replays the pending intent.
The intent binds the canonical admissions-root path/device/inode/mode; recovery
refuses to write into a newly configured or replaced directory.
NQ never uses this recovery path to hide ordinary lock tampering: without a
pending intent, a missing or different active file is reported as drift.

Checkpoint-enabled helpers resume only inside the exact cursor namespace that
produced the checkpoint: admission/binding, profile digest, subject, scope,
vantage, and granted capabilities. V1 profiles cannot declare a cursor portable
across implementations, so every admission rotation deliberately starts with
no inherited checkpoint.

For each later launch, NQ opens and compares the configured executable chain,
then starts the helper from the retained opened files. Replacing a pathname
cannot redirect the qualified launch, and changing the retained bytes in place
causes refusal before spawn. The same rule applies to one-shot stdio helpers
and to persistent Unix-helper restarts. Executable/interpreter snapshots have
read/execute-only `0555` mode and fixed data snapshots have read-only `0444`
mode, so an isolated UID can use the sealed copies without broadening access to
the original source files. The retained working-directory descriptor closes on
exec; packaged helpers use the read-only `/usr/lib/nq/helpers` directory, never
NQ's state directory. This protects the admitted byte chain; it does not turn a
digest into a qualification or replace the separate profile, protocol,
capability, and conformance checks.

For native ELF startup, NQ first parses the exact retained executable, the
known glibc loader, and the complete bounded `DT_NEEDED` graph without running
the loader. Bare sonames resolve only through a fixed architecture-specific
system-directory order. Every object is byte-identified before NQ invokes the
loader's bounded `--list` operation with the cache and glibc hardware-capability
directories disabled; the loader's real-object set must then equal the
prequalified closure exactly. The closure and all identities are repeated
before spawn. V1 supports only host-machine ELF64 little-endian glibc layouts
on AMD64/ARM64 and system libraries under `/lib`, `/lib64`, `/usr/lib`, or
`/usr/lib64`; unresolved objects, custom loaders/roots, RPATH/RUNPATH, audit or
filter tags anywhere in the closure, and any `/etc/ld.so.preload` are refused.
Runtime artifacts, their path ancestry, and the configured working directory
ancestry must be root-owned, not writable by group/other, and have no POSIX
access/default ACL. Admission also refuses loader-redirection environment
keys. A package deployment should therefore
keep `/usr/lib/nq/helpers` and all parents root-owned `0755` (or stricter) and
must not place a helper working directory under `/tmp`, a service-owned state
directory, or another writable tree.

The runtime list is a startup guarantee only. NQ v1 does not identity-bind
later `dlopen`, Python/native-extension imports, NSS/PAM modules, GPU plugins,
or similar module systems. `$ORIGIN` and custom RPATH/RUNPATH layouts are not
supported. Only helpers that avoid later code/module loading are supportable;
the packaged Rust host helper follows that constraint. The Python specimen is
for protocol conformance and cross-language testing only, not a supported
production helper or SDK.

After executable, configuration, or profile drift, keep the daemon stopped and
use `watcher rotate`. It archives the previous active lock under the admissions
history:

```sh
sudo systemctl stop nqd.service
nq_helper_command --config /etc/nq/nq.toml \
  watcher rotate conformance-local
nq_helper_command --config /etc/nq/nq.toml doctor
sudo systemctl start nqd.service
```

The package also ships `examples/nq-host.toml`, which uses the native
`nq-host-helper` and the compiled `nq.host/v1` profile. Merge its watcher table
into the active configuration (or use it as the initial alternative), then run
the same test/admit workflow. Its capability ceiling is explicit; the helper
cannot expand it at runtime.

Rollback requires an exact retained lock path and re-verifies it against the
current bytes, configuration, protocol, and compiled profile:

```sh
nq_helper_command --config /etc/nq/nq.toml watcher rollback \
  conformance-local \
  /var/lib/nq/admissions/history/conformance-local/ADMISSION_ID/conformance-local.json
```

`watcher revoke INSTANCE` retains the admission under durable history and the
derived history path, then removes the active materialization. It is safe to
run while `nqd` is active: the per-instance transition waits for an already
bound collection to finish, prevents a new one from starting, and the daemon
quiesces its persistent helper when it observes the binding change.

## Start and inspect the service

Enable the service only after every configured instance passes `doctor`:

```sh
nq_helper_command --config /etc/nq/nq.toml doctor
sudo systemctl enable --now nqd.service
systemctl status nqd.service
journalctl -u nqd.service
```

The console and API are read-only and never trigger collection. CLI exports
read the same durable model:

```sh
sudo -u nq nq --config /etc/nq/nq.toml status export
sudo -u nq nq --config /etc/nq/nq.toml evaluations export --limit 1000
sudo -u nq nq --config /etc/nq/nq.toml findings export --format jsonl
sudo -u nq nq --config /etc/nq/nq.toml refusals export --limit 100
sudo -u nq nq --config /etc/nq/nq.toml query \
  'select * from public_finding_snapshot_v3' --limit 100
curl --unix-socket /run/nq/nqd.sock http://localhost/v3/status
curl --unix-socket /run/nq/nqd.sock \
  'http://localhost/v1/evaluations?limit=1000'
curl --unix-socket /run/nq/nqd.sock 'http://localhost/v3/findings?limit=100'
curl --unix-socket /run/nq/nqd.sock \
  'http://localhost/v1/rejected-custody?limit=100'
```

The SQL command accepts exactly a bounded `SELECT *` from
`public_finding_snapshot_v3` or `public_status_snapshot_v1`. It is an
inspection surface, never detector semantics. Finding and rejected-custody API
pages use stable `after` cursors; repeat the request with the last returned
`finding_id` or `submission_id`. Evaluation history uses a store-wide monotone
`evaluation_sequence`: retain the first page's inclusive `through_sequence`,
then pass its `next_after_sequence` as exclusive `after` with that same
`through` value. This freezes one finite logical snapshot while later
evaluations append beyond it. `nq evaluations export` accepts the equivalent
`--after` and `--through` options. Limits are 1–1000 and malformed, repeated,
escaped, out-of-range, or unfrozen cursors fail closed. `/v1/status` remains a
compatibility surface and returns an explicit upgrade response when typed
results cannot be represented. `/v2/status` returns 409 with `/v3/status` as
the required endpoint whenever governed evaluation history exists.
`/v2/findings` likewise returns an explicit response requiring `/v3/findings`;
none of these routes flatten the current carrier.

Reports are ordered by a sequence allocated when SQLite commits them. Detector
recency therefore does not depend on observation clocks or digest sorting.
For an admitted collection, sequence allocation happens inside the same
immediate transaction that writes raw custody, the report, its exact detector
evaluation/refusal/finding set, and the canonical V2 run-linked status. No
reader can observe a report without its result chain; historical stores with a
missing result, a partial/extra evaluation set, detector-suite omission or
duplication, or an evaluator artifact that differs from the admission fail
semantic reopening. Matching carrier and row edits cannot bypass those
admission-bound identities.
Evaluations receive a database-assigned revision for each detector version and
a gap-free store-wide `evaluation_sequence`; the store independently orders
each finding's internal event history. Failed transactions do not create
durable revisions or append-sequence values. Every persisted evaluation is an
`EvaluationEnvelopeV2` binding its optional triggering run, responsible
instance, subject, full scope and vantage, detector and evaluator identities,
profile identity, times, watermark, and inner `EvaluationResultV1`. Evidence
is accepted only from the exact committed report occurrence in the evaluation
snapshot, including its report identity and semantic digest. Public snapshots
expose the NQ-owned identity, digest, and relevant times. Consumers must not
reconstruct finding identities or infer evidence order from clocks or hashes.

A first-ever `CannotEvaluate` intentionally creates no finding: missing
testimony cannot manufacture a condition or a green absence. It still appears
as an authoritative evaluation component in `nq.status_snapshot.v3` and as an
immutable record in `nq.evaluation_history.v1`. A later refused evaluation for
an existing condition may retain that finding with refused visibility, but the
finding is not the source from which the evaluation is reconstructed.

## Execute, qualify, inspect, export, and import a diagnostic artifact

The bounded diagnostic command runs the configured instance, commits its
ordinary run/evaluation history and `nq.diagnostic_execution.v2` artifact in
one transaction, reopens the committed artifact, and writes the exact
canonical bytes with no trailing newline:

```sh
sudo -u nq nq --config /etc/nq/nq.toml diagnostics execute host-local \
  > diagnostic.json
```

The current producer is intentionally narrow: the existing
`nq.host.load_pressure/v1` diagnostic may emit a determinate result, a
governed received-input or detector refusal, or a typed no-byte provider
no-response/acquisition failure. An admission refusal creates no execution
artifact. Other profiles and historical runs do not receive reconstructed
artifacts. The frozen v1 contract remains a supported compatibility boundary,
not the current live-emission format.

After process restart, use the contract-owned artifact ID from the document:

```sh
sudo -u nq nq --config /etc/nq/nq.toml --json \
  diagnostics qualify sha256:LOWERCASE_64_HEX_DIGEST
sudo -u nq nq --config /etc/nq/nq.toml --json \
  diagnostics inspect sha256:LOWERCASE_64_HEX_DIGEST
sudo -u nq nq --config /etc/nq/nq.toml \
  diagnostics export sha256:LOWERCASE_64_HEX_DIGEST > exported.json
```

`qualify` is the narrow NQ-NG → Nightshift admission-provenance boundary. It
reopens the store's semantic history beyond the validation watermark (all of
it when the watermark certifies none; see
[Store validation](#store-validation-and-the-validation-watermark)),
re-proves the qualified artifact's own closure, and emits one
`nq.diagnostic_admission_provenance.v1` only for a locally produced v2
artifact. The carrier binds exact canonical bytes, the store-genesis source,
run/evaluation origin, provider intake, raw-byte and admission-context
identities, profile semantic identity, and the admitted judgment when one
exists. Governed refusal and acquisition-failure artifacts remain eligible
evidence with their distinct dispositions. Imported custody, v1 compatibility
artifacts, unavailable/corrupt bytes, and inconsistent history refuse.

Qualification is historical evidence admission only. It does not establish
freshness, present reliance, authorization, or action. Its content hash is not
a source signature; consumers must acquire it from their configured NQ-NG
source and bind the separately configured store-genesis identity.

`inspect` reports commitment, origin, schema support, exact byte state, and
the decoded diagnostic when supported. `export` returns only verified
canonical bytes; committed-unavailable and corrupt states fail explicitly.
The query index locates an artifact but never redefines its identity.

Import is a bounded custody operation over one physical regular file:

```sh
sudo -u nq nq --config /etc/nq/nq.toml --json \
  diagnostics import exported.json
```

The import receipt records committed, existing, or rematerialized custody.
Import does not authenticate the producer, qualify a profile, establish
reliance, make the artifact current, or grant authorization. Supported v1 and
v2 documents receive strict semantic and self-identity validation. Canonical
unknown schemas may be retained only as explicitly unsupported custody and
cannot enter diagnostic evaluation. Locally emitted artifacts are additionally
checked against their retained semantic history before qualification,
inspection, or export;
that local correspondence is not inferred for imported bytes.

## Replay Nightshift attention before notification delivery

An operator-asserted notification remains available without Nightshift. A
route that accepts `nightshift_receipt` intents must additionally configure
`nightshift_attention_replay` with the absolute canonical Nightshift executable,
its exact `sha256:` digest, the absolute Nightshift store locator required by
the CLI, the one approved attention-policy digest, and the local execution
account. `nq config check` validates the closed field shapes and paths.

Before NQ writes notification custody, resolves an endpoint secret, constructs
an HTTPS client, or performs transport I/O, it runs exactly
`nightshift --store STORE attention replay --bundle-stdin`
through NQ's descriptor-bound bounded process runner. NQ requires the nested
policy and receipt to match the configured policy and delivery intent, requires
`ATTENTION_REQUIRED`, and accepts only a successful replay whose expected and
recomputed receipt digests both equal the owner receipt digest. Missing
configuration, changed executable bytes, timeout, malformed output, or any
mismatch fails closed before notification state or transport effects.
NQ sends the retained canonical bundle followed by one newline on stdin and
closes the stream. Nightshift accepts one bounded JSON value. This explicit
interface avoids converting sealed descriptors into pathnames rejected by
Nightshift's existing no-symlink file reader. Older Nightshift versions without
`--bundle-stdin` are incompatible with this adapter and refuse; there is no
fallback to unchecked pathname or synthetic replay. Failure reporting retains
only a closed outcome class and never includes helper stderr.

For a Nightshift receipt, the intent's policy digest must equal that approved
digest and its stable event and transition identities must both equal the exact
attention receipt digest. This prevents one receipt from being assigned
arbitrary deduplication or transition identities. `route_reference` selects the
configured transport route. `destination_identity` is a bounded operator label
used with the stable event for deduplication; the route does not independently
verify that label as destination provenance.

Replay proves only that canonical Nightshift recomputed the exact receipt from
the supplied policy and history. It does not prove that an upstream condition
is currently true, that source testimony is correct, or that delivery occurred.
An `operator_assertion` remains a separate explicit attention kind and is never
silently converted to a Nightshift receipt.

## Apply configuration safely

For an observation preflight, run `nq --json config check --observation-only
/path/to/candidate.toml`. The result includes `scope: observation`,
`observation_valid`, `notification_policy_checked: false`, and the configuration
digest. NQ parses the complete candidate and verifies its configured profiles.
Establish notification authorization through the installed notification workflow.

There is no daemon reload in this preview. Validate a root-owned candidate,
stop scheduling, apply it atomically, restore the intended ownership (the
atomic temporary is owned by the invoking operator), admit affected
instances, and restart:

`config apply` accepts only a regular, final-non-symlink candidate of at most
1 MiB. It retains the exact bytes it validates, refuses source mutation or
path replacement observed before activation, and renames only those retained
bytes into place. A pathname race cannot substitute a different document.

```sh
sudo nq --config /etc/nq/nq.toml config check /tmp/nq.toml.candidate
sudo nq --config /etc/nq/nq.toml config diff /tmp/nq.toml.candidate
sudo systemctl stop nqd.service
sudo nq --config /etc/nq/nq.toml config apply /tmp/nq.toml.candidate
sudo chown root:nq /etc/nq/nq.toml
sudo chmod 0640 /etc/nq/nq.toml
sudo -u nq nq --config /etc/nq/nq.toml config check
nq_helper_command --config /etc/nq/nq.toml watcher admit INSTANCE
nq_helper_command --config /etc/nq/nq.toml doctor
sudo systemctl start nqd.service
```

Repeat admission for every new or changed instance. If a step fails, keep the
daemon stopped and retain both the candidate and admission history for review.

## Store validation and the validation watermark

Every open refuses an unsupported schema version, a foreign application ID,
mismatched schema metadata, a stale schema artifact digest, a missing required
object, or a schema-fingerprint difference (which also proves that every
append-only trigger is present). These checks cost O(schema) and run on every
open, read-only or writable.

### The watermark

History validation is bounded by a *validation watermark*: the sidecar
`<database>.validation-watermark.json` (for the packaged layout,
`/var/lib/nq/nq.db.validation-watermark.json`, mode `0600`). It is written only
after a validation succeeds and records:

- the store's genesis identity, schema version, and schema artifact digest;
- the store rule set (`VALIDATION_RULES`, bound to the `nq-store` package
  version) and the engine rule set (the `nq-core` package version and a digest
  of the compiled profile catalog);
- for every append-only history table, the highest validated rowid, the number
  of rows at or below it, a SHA-256 hash chain over the complete stored
  encoding of each of those rows in rowid order (the rowid and every column
  value, payload bytes included), and the digest of the bounding row;
- when the complete semantic history is also certified, the finding-lineage
  replay state at the frontier and, for every evaluation lineage, the sequence
  and revision of its newest evaluation (the evaluation heads the status
  export resumes from);
- a commitment digest over all of the above, which every open recomputes from
  the file, so an accidentally or partly edited watermark is refused.

The commitment is store-specific and detects accidents; it is not an
authenticator. It is an unkeyed SHA-256 that anyone able to write
`/var/lib/nq` can recompute, so a coherent reseal of the database and the
watermark together passes an ordinary open, and the recorded lineage heads are
trusted as written rather than re-derived from the database on open. The
status export reopens and re-validates the evaluation each recorded head
names, but it cannot see a head that consistently names an older evaluation of
its lineage or a lineage omitted from the file; full validation recomputes the
heads and refuses such a watermark. History
that an operation consumes does not depend on it: the referenced closure is
re-proven from the stored bytes, and full validation applies every law to
every row. Pinning the commitment outside the host is tracked separately.

NQ's writers only append, so the rows above a table's bound are the rows
appended since the watermark was recorded. An ordinary open does not prove
that nothing changed at or below the bound: it reads only each bounding row.
Chains are extended only over newly validated rows, so recording a watermark
costs O(new rows).

### What each open validates

With an applicable watermark (this store's genesis, this schema, these rule
sets), an open:

1. proves that each table's bounding row is present with its recorded encoding
   (one point read per table). Removing or rewriting a bounding row (a
   truncated table tail, a rolled-back database, a watermark from a later
   state of the store) refuses the open. A row inserted, removed, or rewritten
   at or below the bound elsewhere in a table is not seen by an ordinary open;
   it is refused when an operation references it and by full validation;
2. validates only rows beyond the frontier, with the same store laws full
   validation applies (stored digests, provider-intake custody and run
   correspondence, local-successor phases, refusals, run results and
   evaluation closures, evaluation/finding linkage, evaluation sequence and
   lineage contiguity, diagnostic-artifact origins and provenance, report
   associations, status sequences, current-state pointers). Each check
   selects a row when it is new or when a new row names it, so an old run that
   gains a new evaluation, status event, or submission is re-checked.
   Configuration-scale tables (descriptors, admissions, bindings, upgrade
   receipts) are validated in full on every open.

It does not re-read covered rows that no operation references. Untouched
historical row contents are not continuously reread: a referenced row is
re-proven before use, and whole-store latent corruption is found by explicit
full validation, which should be scheduled periodically. One bounded
exception: an expiry batch that retires nothing reads the islands already
below its floors only to find that it retires nothing, and does not re-prove
them (see `docs/retention.md`).

Every engine open (`collect`, `diagnostics execute`, `acquire-next-local`,
`replay-local-successor`, watcher actions, and the daemon's collection engine)
then reopens the provider intakes and diagnostic artifacts beyond the frontier
and the remaining semantic planes (admitted reports, watcher runs, status
events, rejected custody, evaluation and finding replay) beyond the semantic
certification, resuming the finding-lineage replay from the recorded state.
Without an applicable watermark, when the watermark was certified under other
engine rules, or when it does not certify semantic history (an earlier failure
withdrew it), it validates them in full and certifies them again. A writable
engine open then extends the watermark to the frontier it captured before
validating; the recorded lineage heads are replayed only through that same
frontier, so a writer appending concurrently cannot make them disagree, and
its rows are validated by the next open. Other writable commands never write a
watermark, and read-only opens never do.

Operations that use history re-prove what they reference, whether or not the
watermark covers it:

- `replay-local-successor`, `diagnostics qualify`, `diagnostics export`, and
  `diagnostics inspect` validate the history beyond the watermark and then the
  named artifact's own closure: its bytes, origin run, provider intake,
  evaluation, and status correspondence;
- collection re-verifies the digest of every admitted report it evaluates,
  so an edited covered report is refused rather than evaluated.

### Full validation during collection

`admin validate --full` remains the one explicit whole-store operation.
It validates SQLite, store history, semantic replay, provider intake, diagnostic
artifacts, and content accumulators in one query-only WAL read snapshot. Its
retention report describes that same snapshot. The operation guard is released
while those checks run, so ordinary admitted writers can proceed. Bootstrap and
certificate publication still use short serialized sections. A non-WAL database
retains full serialized validation before WAL conversion; hot-journal recovery,
capacity and identity refusal remain unchanged.

Full validation checks run-only diagnostic origins against one set of
evaluation trigger identities. This avoids repeating an evaluation history
scan for each run-only origin. A run-only origin that names a run with a
triggered evaluation still fails validation.

A certificate is published only if the database file, connection change counters,
store identity and retention boundary still match the validated snapshot after
successor recovery. A concurrent commit or a recovered completion leaves the
existing sidecar unchanged and returns a null `commitment_digest`; the full
snapshot's checks still succeeded. Run again on a stable store when a new
certificate is required. When a changed database or incomplete recovery already
rules out publication, the operation declines without writer admission and still
checks path identity and foreign-sidecar ownership. A still-applicable proof
retains the existing guarded publication checks and bounded contention refusal.
A replaced database path or foreign sidecar refuses.
A long read snapshot can retain WAL pages and cause the existing writer capacity
or checkpoint admission to refuse; this is not an unconditional writer progress
guarantee. Ordinary cold opens without an applicable watermark keep their
serialized store-open checks; their later engine semantic pass does not use
this whole-operation read snapshot.

### Status and findings exports

`nq status export`, `GET /v3/status`, `nq findings export`, and
`GET /v3/findings` read current state. When the watermark certifies semantic
history under the running engine's rules, the status snapshot validates only
the evaluations, watcher runs, and status events beyond the watermark frontier,
folds the new evaluations into the recorded evaluation heads (the newest
revision of each lineage wins, as in the complete walk), and reopens and
validates exactly one evaluation per lineage. The findings exports validate the
evaluation history beyond the frontier. Their cost follows the number of
lineages, the current status rows, and the history appended since the last
engine open, not the store's age. Each instance's freshness sweep opens an
engine at least once a minute and advances the watermark, so the uncovered
tail stays short while `nqd` runs.

Without such a certification (no watermark, a withdrawn certification, or one
recorded under other engine rules, as after every package upgrade until the
first engine open), the status snapshot reopens the complete history as
before, which is linear in retained evaluations. The stable-snapshot rule is
the same on both paths: the whole capture (certification check, status rows
read before the evaluation bound, history validation and projections) runs in
one SQLite read transaction. Status events committed while it runs are not
part of that snapshot and do not force a retry; the next export reports them.
Validation is unchanged, and no earlier result is reused. While the export
runs, its read transaction keeps a checkpoint from resetting the WAL; a
concurrent write is then admitted only within the envelope's WAL allowance
(see [Writes while a reader holds the WAL](#writes-while-a-reader-holds-the-wal))
and is otherwise refused as contention. This is not an unconditional reader
or writer progress guarantee. The
complete history stays available explicitly through `evaluations export`
pages and `admin validate --full`.

Measured on the reference machine with release builds, wall time of one
`status export` on synthetic stores of ten evaluation lineages certified by
full validation with 100 evaluations beyond the watermark: NQ 0.2.2 took
1.3 s at 5,000 evaluations and 13 s to 14.5 s at 50,000; this build took
0.04 s at both sizes (0.02 s with nothing beyond the watermark), with
identical output. Those stores carry no watcher runs; in production each
admitted instance status also reopened the complete evaluation history
before this change, which is why an operated NQ 0.2.1 store with 1,740
collections took 17.7 s.
On a debug-build store of 342 real collections and 683 evaluations, 0.2.2
took 3.6 s and this build 0.05 s (0.74 s with 459 history rows beyond the
watermark). The `status_snapshot_work_does_not_follow_covered_history` test
counts SQLite operations: the certified snapshot adds about 20 per covered
collection round against 640 for the complete walk, and it decodes no covered
evaluation other than each lineage's newest.

### Collection cost over uptime

`nqd` keeps one collection engine per instance for its whole uptime. Before a
collection or freshness sweep evaluates, the engine validates the evaluation
and finding history the new evaluations build on. Since 0.2.4 each engine
keeps a replay cursor: the evaluation sequence it has validated through and
the lineage state there. The cursor is seeded from the evaluation-history
replay its open performs (even when a later plane then withdraws the semantic
certification). Each evaluation then validates, inside the IMMEDIATE
transaction that commits it, only what was appended since the cursor: every
new evaluation through the same per-evaluation laws as before, and the
store-wide evaluation, refusal, and finding laws for every row beyond the
append bounds the cursor last recorded, whichever writer or commit path added
it. Every commit that advances a handle's validated frontier (admitted,
non-success, and sweep commits) now checks those laws for the rows it passes.
An engine whose open could not replay the evaluation history replays it in
full in a read snapshot, without the write lock, and then validates only the
tail under it. Open-time validation and `admin validate --full` are
unchanged. The evaluation history query reads only the refusal and
finding-event rows of each page's evaluations (grouped joins) instead of
scanning both tables per evaluation, with identical rows, and run-to-
evaluation lookups read only the evaluations appended since the handle's last
commit. There is no schema change.

Up to 0.2.3 every collection replayed the evaluation history from the
engine's open, so its cost grew with uptime: on an operated store with ten
instances it went from about 1 s an hour after start to about 400 s after nine
hours (about 6,300 evaluations), and the collections' constant reads kept the
write-ahead log from ever restarting (293 MB at stop). The replays also ran
outside any transaction, so a concurrent commit could make them report a
spurious integrity failure ("evaluation append sequence does not continue the
validated sequence", or a lineage whose "new revisions ... do not continue")
and, on an engine open, withdraw the semantic certification. Those checks now
read one snapshot.

Measured with ten long-lived host-diagnostic engines collecting in turn and a
sweeper growing the history (debug assertions, optimization level 2), one
engine's collection took 21,500, 21,700, and 21,800 SQLite operations
(0.13 s to 0.15 s, helper execution included) at 1,000, 5,000, and 20,000
evaluations; a sweep's transaction held the write lock 6 ms to 8 ms. The
0.2.3 per-collection replay took 0.5 s, 2.5 s to 2.8 s, and 10 s to 15 s at
those sizes. An engine
without a cursor spends that replay once, unlocked, and then holds the lock
about 2.5 ms. On a copy of the incident store (6,311 evaluations, release
build), the 0.2.3 per-collection replay took 17.5 s to 19.7 s; validating 30
evaluations behind the cursor took 0.05 s, and 0.003 s once current. Periodic
restarts are not needed. What a collection's own evaluation reads (for
example a profile that reads every retained report of its instance) is not
bounded by this change.

The cursor detects a history shorter than the sequence it has validated, but
not a store replaced in place with a different history of the same or greater
length: rows at or below the cursor are revalidated only by the next engine
open (as rows at or below the open frontier were before 0.2.4). After
restoring or replacing the database file, restart `nqd`.

`nqd` also stops on SIGTERM (as `systemctl stop` sends) as it does on SIGINT:
it records its stopped status, runs one bounded `TRUNCATE` checkpoint through
the same guarded, envelope-checked path that precedes every write, and closes
its store connections. Up to 0.2.3 SIGTERM killed the process without closing
them. Since bounded retention, closing a connection never checkpoints (that
would be a main-file write outside the capacity envelope), so the stop
checkpoint is what leaves the main file complete: after a clean stop
`nq.db-wal` is empty (0 bytes) and `nq.db-shm` and `nq.db.capacity.lock`
remain. The lock file is persistent; every writer locks it and the kernel
releases it when the process exits. Do not delete it while any `nq` process
may run. If the stop checkpoint is refused (a concurrent reader or writer, or
the envelope; the guard and the reader wait are each bounded at 5 s), `nqd`
logs `bounded stop checkpoint refused` and `nq.db-wal` keeps committed frames.
Every `nq` CLI write also leaves its last commit in the WAL. `nq.db` together
with `nq.db-wal` is always one consistent store, but `nq.db` alone may be
missing the newest commits: see [Backup](#backup). A collection already running in a helper is
not interrupted: the process exits after it finishes, which can follow the
`stopped` record, and systemd's `TimeoutStopSec` (45 s in the packaged unit)
bounds the wait, after which SIGKILL rolls back any open transaction.

Qualified ordinary expiry reconciles its read snapshot's SQLite data
version, append frontier and retention witness under the writer guard.
Once it selects the mutation closure, it probes the referenced parent keys
of those rows before changing history. SQLite enforces surviving references
at commit, after deletes and repacking. Unknown or disabled enforcement
requires a full audit. Full opens, recovery when a commit outruns watermark
publication, and `nq admin validate --full` audit the entire store.
Planning, typed validation and mutation have separate costs. The phase log
identifies the bounded and full paths as
`expiry.bounded_foreign_key_check` and `expiry.foreign_key_check`.

### Operational phase timing

For a bounded investigation, the exact environment opt-in
`NQ_DIAGNOSTIC_PHASE_TIMING=1` emits `nq_phase` records to stderr. Apply it only
to the selected command or, for a deployed unit, through its owning deployment
procedure. It is off by
default. New spans stop automatically thirty minutes after the process first
enables timing; existing spans may still emit their finish records. Retire the
opt-in after identifying the dominant phase and verifying
the resulting fix; do not leave diagnostic capture running indefinitely.

Records contain static phase names, process-local span IDs, start/finish,
monotonic elapsed nanoseconds and already computed numeric results. They contain
no report contents, SQL or bind values and add no counting scans. A finish means
that the scope ended, including error exits; it is not a success or validation
verdict. These operational records are not admitted evidence.

Durations are inclusive. Nested phases overlap, and concurrent IDs are separate
spans rather than a parent operation tree; do not sum them into a total. Outer
operation records expose gaps, while queue, blocking-pool, capacity/checkpoint,
transaction, retention and evaluation phases locate delays. Context timing also
includes selection and cloning. For `nq admin validate --full`, the
`full_validation.snapshot_read` span includes `full_validation.store_checks`,
`full_validation.semantic_checks` and `full_validation.history_certification`.
Use their timings to distinguish Store checks, Core history validation and
commitment calculation. The Core phase breaks down into `full_validation.core_replay`,
`full_validation.core_provider` and `full_validation.core_artifacts`. Keep the exit status and publication result alongside
the timings. Within a pinned SQLite transaction, the admitted-run closure
and result checks share the evaluation-to-run lookup. Each still reads and
validates its exact evidence. Autocommit audits rebuild the lookup between
checks. No lookup is carried across validation calls. Logging errors are ignored, but stderr writes
can block and diagnostic overhead is part of the observation. Limits, validation
rules, scheduling and detector decisions remain governed by their existing
contracts.

### Full validation

Full validation runs when no watermark exists, when it cannot be decoded, when
it was written for another schema or store rule set, on `init`, on every
`admin upgrade` result, and on demand:

```sh
nq_helper_command --config /etc/nq/nq.toml --json admin validate --full
```

It adds SQLite `quick_check` and `foreign_key_check`, revalidates every
history row and the complete semantic history, recomputes every table's chain
from the stored rows, and refuses if any row certified by the existing
watermark was added, removed, or rewritten since, or if the finding-lineage or
evaluation heads it recorded differ from the ones the complete replay derives
at its frontier ("certified semantic state ... disagrees"). On success it records a new
watermark and prints its commitment digest. An existing store has no
watermark until its first engine open or explicit full validation; that first
validation costs a full validation.

The full engine semantic pass uses the status-history validator's complete
watcher-run audit without repeating it in the outer orchestrator. Run-result
linkage, resource outcomes, profile identities, and status/refusal correspondence
remain checked. This removes one duplicate traversal from exhaustive engine
paths, including an engine open without semantic certification and an expiry's
full-validation fallback. It does not change certified warm collection or make
whole-store validation constant-cost. The snapshot and change-reconciliation
boundaries of each caller remain unchanged.

### Retention lookup allocation

Proof-bearing expiry batches build a transaction-scoped lookup for evaluation
trigger references after validating the original history proof and before
planning. Planning probes each candidate's linked evaluation, report, intake
and status rows instead of enumerating the entire retained tail. The same lookup
avoids scanning retained evaluations for each parent run deletion or repacking.
The lookup is dropped before final validation and commit; a no-op plan rolls it
back. The committed schema remains unchanged. Foreign-key enforcement and the
baseline or resulting checks described above still apply.

The lookup needs temporary main-database pages and can leave reusable free pages
in the committed file. If an indexed attempt fails with a capacity or contention
error before commit starts, the entire transaction is unwound and expiry retries
once through the scalar path. The retry repeats capacity admission and checks the
same snapshot frontier, retention boundary and data version. Successfully
validated typed candidates are reused only when the exact candidate set matches;
changed history refuses. A failed candidate validation is never reused. Commit
and post-commit errors receive no scalar retry. This is an allocation fallback,
not a guarantee that every capacity failure can be recovered. The scalar retry
uses the original global planning scan when the lookup could not be allocated.
An allocation failure before candidate validation leaves that validation pending
for the scalar attempt; it never treats unvalidated candidates as certified.

Current compact-evidence lookup starts with current finding events and their
current evidence references, then looks up the matching report identities.
Its access path avoids scanning retained reports or historical citations to
find those references. The result keeps the same instance, digest and
source-expired predicates, deduplication and sequence order. Compact identities
remain retained decision references and never become detector evidence. This
query optimization changes neither stored verdicts nor full validation.

### Retention promotion validation rules (engine-rules.2)

A resident collector can outlive other writers. Retention now validates semantic
heads through the exact read-snapshot frontier it promotes, including evaluations
and status events appended after the collector opened. Earlier `engine-rules.1`
could promote newer row commitments with older semantic heads; a subsequent full
validation correctly refused that disagreement. This is a certificate-generation
bug, not by itself evidence that the stored history was changed.

The corrected engine uses `engine-rules.2`. Its first validation recomputes the
semantic heads from surviving history instead of trusting the old-rule heads.
This changes no profile identity, catalog, schema, or stored verdict. Full
validation still compares all certified row commitments, and a disagreement in
semantic heads certified under the new rules still refuses.

For a store affected by this defect, preserve the original watermark and failure
log as incident evidence. Stop the known writers using the owning deployment
procedure, install the corrected evaluator, and run the documented
`nq_helper_command --config /etc/nq/nq.toml --json admin validate --full` against
the exact affected configuration before resuming producers. Keep the old sidecar
in place during validation: do not delete it or rewrite its heads. A changed
certified row must refuse migration. Full replay can take substantially longer
than an ordinary bounded open; supervise the original validation to its terminal
result. Verify fresh scheduled observations after producers resume. Neither a
rule migration nor a successful validation repairs an unrelated stalled producer.

A resident collector can also fall behind a retention generation committed by
another writer. When the carried watermark lies beyond its locally validated
frontier, the collector performs one full snapshot replay instead of adopting
that ahead-of-validation certificate. The replay now establishes a reusable
resident certification: it compares the current generation's sidecar semantic
heads and row commitments before promoting the snapshot. Previously that work
was discarded, so every later expiry could repeat the full history walk. A
changed certified row or same-rule semantic head still refuses; concurrent
writes still defer the expiry. This removes repeated full validation after a
successful recertification, not the cost of the first full replay.

A daemon whose configured watchers all use stdio shares one resident engine
for collections and freshness sweeps. Watcher schedules and retry backoff remain
independent; the existing writer queue serializes store operations. Sharing the
store-wide replay and retention cadence prevents these watchers from repeatedly
forcing each other into full replay after expiry.

Default expiry at daemon startup and before ordinary collection uses a
five-second soft attempt budget. This limits additional atomic batches in an
opportunity so acquisition has more scheduling margin. A complete first batch,
replay, planning or foreign-key check can exceed that budget. Pending work
remains pending; explicit callers of `expire_ordinary_history_within` retain
their chosen duration. The horizon, expiry quantum, candidate selection,
validation and capacity checks are unchanged. Actual retirement and freshness
still require observation; this is not a five-second maintenance latency bound.

A one-shot `nq diagnostics acquire-next-local` process has no expiry attempt
memory of its own. Before its collection it adopts the store's last committed
expiry (the retention cutoff plus the configured horizon, which `nq doctor`
reports as `last_committed_at`) as a scheduling hint, so the existing quantum
also applies across those processes. An absent, unparsable, overflowing or
future value leaves the attempt due. When an attempt runs, the capacity bypass,
batch selection, validation, final boundary validation and the full
foreign-key check are unchanged. The daemon and ordinary `collect` keep their
existing first-attempt behavior. This is not a latency bound: the acquisition
that finds the quantum elapsed still performs the batch, and pending
continuation is not carried between processes. If an attempt ends with work
pending, successor CLIs alone defer that work until another quantum or the
capacity-refusal bypass, rather than continuing it on their next invocation.

`nq admin expire-due` runs that same scheduled expiry on its own, so a caller
can perform due maintenance before it begins a time-critical acquisition. When
the store's last committed expiry is younger than the quantum, it reports
`deferred` with scope `schedule_hint_only` from a read-only schedule read; it
opens no engine and validates nothing. When due, it opens the engine and runs
the unchanged expiry (scope `engine_validated_expiry`): candidate selection,
typed validation, final boundary validation, the full foreign-key check and
capacity refusals are unchanged, and integrity failures exit non-zero. A
batch that retires nothing re-proves the candidates newly crossing the floors
rather than every island already below them (see `docs/retention.md`). The
capacity bypass remains with collection. Output is one
`nq.admin.expire_due.v1` document with `attempt` `deferred`, `completed` or
`refused`. Only an expiry that commits records a cutoff and advances the
retention generation (`generation_after` > `generation_before`); after it, a
fresh `acquire-next-local` defers its own scheduled expiry for one quantum. A
commit can delete zero rows when only retention floors move, so commitment is
read from the generation, not `deleted_rows`. A completion with an unchanged
generation, or a refusal, commits nothing: `scheduled_expiry_pending` stays
`true` and the next acquisition would attempt again, including any validation
that attempt performs. A partial attempt that commits a batch records the
cutoff; the remaining candidates wait for the next quantum. The report format
is pinned by `crates/nq-app/tests/fixtures/expire_due_report_v1.json`. The command does not change
`acquire-next-local` and is not a latency bound: a due batch takes as long as
it takes, and a caller that stops it loses only that uncommitted batch.

Already-ready stdio collections get a finite turn between pending retention
continuation attempts. Each request registers before waiting for the writer.
After an ordinary maintenance opportunity, the daemon captures the other ready
requests. Pending continuation becomes eligible only after that cohort finishes
or cancels and the smallest configured watcher collection interval has elapsed
since the previous normal opportunity completed. Deferred collections never
extend that interval. This also gives staggered requests a turn when no peer
was ready at completion. Later arrivals do not extend the captured cohort.
Cancellation of an
async observer does not retire work already submitted to the blocking pool:
its request and writer ownership last until the operation ends. Sweeps remain
serialized and do not create collection requests.

An elapsed normal expiry quantum or the existing one-use capacity bypass still
attempts maintenance during a cohort or continuation-spacing interval. Deferral preserves pending work and does
not reset its attempt time or capacity allowance. Admission always applies its
own capacity checks. This gives queued acquisitions a turn, not a latency
bound: a single batch, capacity refusal or foreign writer can still delay or
refuse collection. A foreign process can still require recertification; this
does not bound the first full replay.

Retention reopens adjacent candidate evaluations in bounded pages so their
association checks share a database scan. It splits pages at sequence gaps,
requires every requested row to reopen exactly, and applies the same typed
and prior-finding transition checks to each row. This reduces repeated scans
without certifying unrelated history. Sparse candidates, expiry planning,
and the remaining retention checks can still be expensive; this is not a
collection latency bound.

A configuration containing any persistent Unix helper retains independent
resident engines. Its idle helper binding checks must remain able to quiesce a
revoked helper while another watcher is collecting. Such configurations can
still incur repeated foreign-expiry replay; the stdio improvement does not
claim otherwise. On ordinary shutdown the daemon drains its blocking store
operation before closing the shared engine and recording stopped status. The
service manager's configured stop timeout remains an outer limit.

### Refusals and warnings

- A watermark written for another store (another genesis) refuses every open
  and is never overwritten. Confirm which database belongs at the path, move
  the watermark aside, and open again.
- A changed bounding row, or an edited watermark, refuses the open with
  "run `nq admin validate --full`". Full validation then refuses if certified
  rows are missing or changed. If the database was deliberately restored or
  rolled back, move the watermark aside first; the next open validates in
  full. A power loss can also produce this state: commits are durable at WAL
  `synchronous=NORMAL`, so the last commits before a power loss may be lost
  while a watermark that already covers them survives.
- A semantic-history failure on an engine open withdraws the semantic
  certification and prints a warning; the open proceeds because it never
  required semantic history. Qualification, export, inspection, and
  collection then validate semantic history in full until an engine open or
  full validation certifies it again; every engine open retries.
- A watermark that cannot be written (for example a full or read-only
  directory) prints a warning; the open proceeds and the next open validates
  the same history again. Temporary files carry a unique name and are removed
  on failure; files left by a killed writer are removed by the next successful
  write once they are ten minutes old.

`nq --json doctor` reports the state under `validation_watermark`: `state`
(`certified`, `core_only`, `absent`, `unreadable`, `inapplicable`),
`semantic_certified`, `validated_at`, `age_seconds`, `uncovered_history_rows`
(what the next engine open must validate), and `commitment_digest`. Alert on a
state other than `certified`, or on an age or uncovered count that keeps
growing; `uncovered_history_rows` is normally above zero between an
acquisition and the next replay, so alert on growth, not on non-zero. `init`
refuses a directory holding another store's sidecar; remove the sidecar with
the old store when re-initializing. The qualification carrier deliberately does not carry this state: its
content identity must be the same on every replay of the same artifact.

### Remaining linear costs

The following still grow with retained history; every other part of an open
is bounded by the new rows, the referenced closure, and the schema:

- The closure of an artifact the watermark already covers counts and reads
  the evaluations of its run. `evaluation_runs.trigger_run_id` is not indexed
  in schema 13, so the first such lookup in a process scans the evaluation
  table once to index evaluations by run. Reopening a covered evaluation
  likewise joins `refusals` and `finding_events` on their unindexed
  `evaluation_id`, O(refusals + finding events). This is the Monitor order:
  `acquire-next-local`, then `replay-local-successor` (which records the
  watermark), then `qualify` and `export` of an artifact that is now covered.
  Measured: about 9 SQLite virtual-machine operations per retained
  acquisition, and on the reference machine 16 ms to 27 ms for such a `qualify`
  between 500 and 5,000 retained acquisitions (roughly 0.25 s at 100,000).
  Indexing these columns needs a schema change.
- Full-input evaluation paths read every retained admitted report of their instance
  and compare each immutable binding against the current configured context.
  This is evaluation input, not open validation. Earlier cold-pass measurements
  on the reference machine found one `acquire-next-local` took
  about 0.2 s, 0.6 s, and 2.1 to 2.6 s with 500, 2,000, and 5,000 retained
  acquisitions, about 0.45 ms per retained report. At that slope an
  acquisition reaches a 60-second bound at roughly 100,000 retained
  acquisitions, about 70 to 80 days at one acquisition per minute. These
  measurements predate the scoped current-question path described below.
  Within one process, successful immutable canonical/protocol context validation
  and profile reconstruction share the existing bounded memo. Repeated selection
  reuses validated binding fields, then compares every current watcher field;
  it never reuses a previous match decision or present admission authority.
  Reuse requires equality of every stored metadata field and the canonical
  byte length, under the same compiled profile descriptor digest. The memo
  retains a SHA-256 commitment instead of a second copy of the canonical body;
  each candidate hit hashes the actual raw bytes again, without trusting the
  stored semantic digest or canonicalizing edited bytes. This internal cache
  binding depends on SHA-256 collision/second-preimage resistance, rather than
  literal body equality. A mismatch runs the original validation and preserves
  its refusal. Store prepared-source reconciliation and its fallback still use
  literal byte equality; this cache supplies no current authority. Refusals are
  never reused. Ordinary historical preparation computes one fresh raw-body
  memo commitment for each profile-eligible row. Its private operation-local
  selection retains the exact immutable cached reconstruction, when present,
  until all context selectors have succeeded. Reconstruction then consumes
  that result without hashing the same body again. Misses retain the original
  canonical, protocol and profile validation; these validations can themselves
  compute digests. Cache replacement or eviction between the two phases cannot
  substitute another row's testimony. This removes redundant memo hashing,
  not the complete source read or per-row selection.

  For the specifically audited compiled I/O-pressure v1, memory-pressure v1
  and systemd-unit v2/v3 semantic identities, ordinary non-diagnostic preparation
  uses a separate current-question proof. It reads the absolute instance head
  and the exact current finding lineage's cited reports. Full selected reports
  receive canonical, protocol, current-context and cold profile validation;
  compact citations retain their historical identity without becoming detector
  testimony. The newest same-instance report alone enters the detector input,
  including a failed or stale newest occurrence. The newly admitted report
  participates in that same durable-sequence selection.
  Systemd v2 keeps its existing manager-state testimony without a boot identity;
  v3 retains its separate boot-bound contract. This eligibility change requires
  no profile-version upgrade. A partial v2 report is still profile-refused before
  admission and adds no detector evaluation. Selecting a candidate binary here
  does not update another resident evaluator: each installed consumer still
  needs its own pinned upgrade, admission and guarded deployment procedure.

  The scoped proof does not establish the integrity of unreferenced older raw
  bytes. The complete-source API and full audit retain that contract. A compact
  absolute head, mismatching current context, or unknown compiled semantic or
  detector identity selects the full path. Diagnostics and named successor
  paths keep their existing full proof and snapshot restrictions.

  This bounds historical detector-input copying for those four compiled laws,
  not total collection cost. The selected head/citation closure can itself grow;
  replay after cursor loss, full fallback and current-finding projection still
  have broader costs. No whole-operation constant-cost claim follows.
  Shared parsed payloads can outlive memo eviction until the current operation
  releases its handles. The memo's estimate charges the Arc counter allocation
  conservatively while retaining the existing report allowances; it remains
  an estimated entry-retention budget, not a process RSS or operation peak bound.
  A per-profile/per-instance memo membership index prunes entries outside the
  currently selected full sources. It visits only that question's keys; a
  previously established full cache may require one larger prune. Compact
  citations need no parsed payload entry. Index strings and control storage
  are charged conservatively within the existing estimate, including cleanup
  on replacement, eviction and clear.
  The memo is in memory only,
  is not persisted, and starts empty at every process start. A one-shot
  command starts with cold validation of its selected source closure. Full
  fallback retains the per-report cost above. The long-lived daemon's
  collection engine benefits on later collections and sweeps. The memo is
  limited to an estimated 512 MiB of row weight. The estimate is not an exact
  allocation or RSS bound: it counts the row's variable fields and a fixed
  per-entry allowance, not the exact validated report payload. Added binding
  strings, JSON storage and fixed optional-field slots (even when empty) are
  explicitly included within that same estimate. Removing the retained body
  subtracts only one body-length allowance from the previous estimate; both
  reconstruction allowances and all other headroom remain. The commitment,
  length and saved accounting word are added to the estimate. This does not
  make the estimate an exact heap bound or establish that a deployed working
  set fits. Raw-byte hashing still traverses each selected source on warm hits.
  Full-input fallback also clones every selected detector report; the three
  audited current-only laws share old parsed payloads and copy only their
  selected historical detector input.
  A row heavier than
  the limit is never stored, and the memo is cleared when it fills. When an
  instance's retained reports exceed the memo, repeated clearing can
  eliminate most reuse. Entries retain row metadata, a body commitment and any
  successful shared reconstruction within that budget. The opt-in `core.historical_snapshot`,
  `core.historical_selection` and `core.historical_reconstruction` timings
  separate source loading, selection and reconstruction; a combined preparation
  duration alone does not attribute the cost or establish effective reuse. The memo changes no validation rule, profile,
  schema, `profile_semantic_id`, retention horizon or capacity policy.
  Before a
  store approaches that size, archive it (`nq admin archive`) and initialize a
  new store. Archive with the binary that produced the store, before any
  package upgrade: a build whose compiled profile catalog differs (any change
  to the workspace `Cargo.toml` or `Cargo.lock` moves every
  `profile_semantic_id`) refuses the old store and cannot archive it, and a
  refused writable open still checkpoints the WAL. The sealed archive is the
  provenance link between the retired generation and the new store.
- Ordinary collection and freshness sweeps prepare context selection
  and report reconstruction before taking the common writer guard. The guarded
  transaction rechecks the captured retention generation. A consumed Store-owned
  proof binds its prepared source to its originating handle and
  pre-read SQLite data version, total-change counter and schema cookie. If those
  stamps still match after guarded validation, the existing source vector moves
  into the transaction's resolved snapshot. For a complete-source proof, a
  changed stamp or different handle rereads the complete current source and
  compares exact ordered membership and bytes. For a current-question proof,
  it reselects the absolute head and the exact lineage's current citations,
  comparing full bytes and compact metadata literally. A finding citation
  replacement is observed even when no report was appended. An unrelated commit
  or rollback can therefore reconcile and succeed.
  The newly inserted report is read by its exact instance, report identity and
  receipt sequence; its watermark and finding construction remain in the
  current transaction. A changed same-instance absolute head refuses,
  including an appended report outside the matching profile/context; an append
  for another instance alone does not. This is conservative optimistic admission,
  not a fairness or latency guarantee. The five-second guard refusal and the
  existing memo budget remain unchanged. `core.historical_preparation` records
  the preparation cost. Its source vector, matching indices and reconstructed
  reports belong to one operation. Selection borrows canonical source rows
  rather than cloning their bodies. Prepared matching indices are resolved
  only against the Store proof's ordered source; finding and citation consumers
  then borrow those resolved rows. Cold local-successor context checks also
  borrow selected rows. This does not skip raw-byte hashing, canonical/protocol
  validation or reconciliation within the selected proof's scope. A complete
  proof still checks all retained source; ordinary current support checks its
  selected head and citation closure. Prepared
  evaluations retain an additional
  report copy only for diagnostic artifact emission; ordinary collection and
  freshness sweeps do not keep that unused diagnostic copy. This reduces
  temporary report copies, without an RSS bound or measured reduction claim.
  Complete history walks page report identities, watcher outcomes, diagnostic
  commitments and legacy intake gaps with indexed cursor ranges. A later page
  seeks past its cursor instead of scanning the already-consumed prefix again.
  Filters, ordering, page limits and refusal behavior are unchanged. Full
  validation still visits all required rows; neither a bounded response page
  nor this query correction establishes a whole-operation time or resource bound.
  Named local successors select the guarded post-insertion context once,
  sharing the borrowed matching rows between their retained-prior witness
  check and evaluation. Their separate pre-dispatch prior-history check and
  complete raw-source validation remain. Exact-current detector selection
  still reconstructs only the newly admitted report; this change removes a
  duplicate context traversal, without narrowing diagnostic integrity or
  establishing a whole-operation time or resource bound.
- Store also exposes a separate opt-in `PreparedCurrentEvidenceSnapshot` for
  ordinary current questions. `prepare_current_evidence_snapshot` captures the
  absolute instance head, including compact rows as an append sentinel, and the
  exact finding lineage's current citation closure. A compact absolute head
  returns `None` for complete-source fallback. The caller still owns eligibility
  of the exact compiled detector law, canonical context/profile validation and
  fallback. Core selects it only for the audited ordinary laws described above;
  diagnostic and complete-source fallback paths keep the full proof.
  Its two `*_current_prepared_validated` commit methods consume this distinct
  proof under the existing writer guard. Retention-generation changes refuse.
  Changed handle/stamp paths reselect both the absolute head and current
  citation membership, comparing selected report bodies, metadata, compact
  citation identities and ordered references literally. Missing citation
  targets or mismatched digests refuse. A same-instance append changes the
  absolute sentinel even if its context differs; an unrelated change or an
  operator update retaining identical support may succeed. An admitted commit
  adds only its exact new occurrence, and refuses a diagnostic artifact.
  Unreferenced older report bytes are explicitly outside this new proof:
  changing them need not conflict here. `PreparedEvidenceSnapshot`, its full
  commit APIs and the complete administrative audit keep their existing
  historical-integrity obligations. This does not skip those independent
  integrity checks or narrow their claims. Current-finding pointer selection
  still depends on the number of current lineages, and replay/open work is
  unchanged; no whole-operation CPU, RSS, latency or constant-cost guarantee
  follows from selecting fewer evidence bodies.
- Each scoped admitted-run validator groups the uncovered evaluations by run
  once, then reads each newly appended run's exact evaluation rows by rowid.
  A covered run selected by newly linked history still reopens its complete
  evaluation set. This changes neither validation membership nor refusal rules,
  and does not refresh the watermark or remove the remaining lookups below.
- The certified status export reopens each lineage's newest evaluation,
  which joins the same unindexed `refusals.evaluation_id` and
  `finding_events.evaluation_id`: one SQL scan of those tables per lineage
  head, without decoding. A current instance status whose run the watermark
  already covers builds the evaluations-by-run index above once. The
  notification delivery summary reads route totals and indexed open records.
  Within one read snapshot, newly admitted run lookups share one scan of
  uncovered evaluations through its captured upper bound, including commits
  since the handle opened. This relation is discarded on snapshot exit,
  including errors; covered runs retain their complete lookup.
- Full validation is linear in history apart from those lookups: about 7 s,
  27 s, and 81 s at those sizes, and 3.5 s on a 208-acquisition production
  store copy. Those retained timings predate removal of the duplicate
  watcher-run audit; they are not a timing bound for the current path.

The `hot_path_work_does_not_grow_with_covered_history` test counts every
SQLite virtual-machine operation and asserts that a read-only open plus
`qualify`, and an engine open plus `replay-local-successor`, of an artifact
beyond the watermark take exactly the same number of operations however much
history the watermark covers; any per-open scan of covered history fails it.
The counter sees SQLite virtual-machine operations only: a scan expressed as
one opcode per page (an unfiltered `COUNT(*)` over a table), Rust-side work,
and tables the fixture leaves empty are invisible to it, so the invariant is
necessary, not sufficient. Keyed lookups vary by a few operations with key
position, so the test restores each certified store between 16 trials
and compares the maxima, which are exact. The same equality held at 151 against 1,502 and at 501 against 5,002 retained
acquisitions. Wall times on the reference machine were 0.03 to 0.06 s for a
bounded `qualify` and 0.07 to 0.12 s for a bounded replay at 500 to 5,000
retained acquisitions; on the 208-acquisition production store copy,
`qualify`, `export`, and `inspect` took 0.03 s and a replay 0.10 s, against
93 s, 92 s, and 60 s for NQ 0.2.0 on the same copy.

`nqd` startup validates the store and the typed provider-intake and
diagnostic history beyond its certified validation watermark when one applies,
and in full otherwise (the log line `startup history validated` names which);
`nq admin validate --full` is the explicit deep pass. `backup`, `restore`, `admin archive`, and archive verification keep their
exhaustive validation.

## Backup

Use the CLI, not a filesystem copy of a live WAL database. The current command
uses SQLite's online backup operation, includes committed pages that still
reside in the source WAL, and opens and validates the standalone result;
stopping the daemon also gives the operator an unambiguous maintenance
boundary:

```sh
sudo systemctl stop nqd.service
nq_helper_command --config /etc/nq/nq.toml backup \
  /var/lib/nq/backups/nq-before-maintenance.db
sha256sum /var/lib/nq/backups/nq-before-maintenance.db
sudo systemctl start nqd.service
```

The destination must not exist. Copy a retained backup off the host together
with its reported digest and protect it like the evidence database.

A file-level copy, snapshot, or digest of `nq.db` alone is not the store:
connections do not checkpoint on close, so the newest commits can reside only
in `nq.db-wal` (after a refused stop checkpoint, or after any `nq` CLI write).
If a file-level copy is unavoidable, take it while no `nq` process runs and
copy `nq.db` and `nq.db-wal` together; `nq backup` has no such caveat.

## Set aside an inadmissible diagnostic artifact

One case is supported. A diagnostic artifact was committed by the admitted
binary, configuration and watcher while the host ran a kernel release other
than the one its admission recorded. The artifact names its producer
truthfully, but its `producer.build` is not the admission's, so every engine
open refuses with `substitutes its exact diagnostic semantic surface:
producer.build`. This binary refuses that dispatch before anything is fenced
(`running producer build … differs from the producer build recorded by
admission`), so the command below is for an artifact an earlier binary already
committed.

`nq admin dispose-inadmissible-artifact` appends one record naming that one
artifact. It changes no other row.

Stop every writer first: the daemon, every timer and service that runs an
`nq` command against this store, and any operator session. The command takes
the database owner lock, the exclusive custody lock and each instance guard
without waiting, but those locks do not exclude every writer. `nq admin
expire-due`, for one, takes none of them. The plan, the append and the
read-back run in one SQLite transaction, so a writer that slips through
cannot split them; it can still make the command fail, or change the store
between your dry run and the record.

```sh
nq --config /etc/nq/nq.toml --json admin dispose-inadmissible-artifact \
  --artifact sha256:<artifact id> \
  --recorded-platform-runtime-version <kernel release the producer ran on> \
  --reason '<why>' --authorization '<decision reference>' --dry-run
```

The dry run prints the refusal the artifact causes today, each predicate check
and the exact record, and writes nothing. It refuses unless the recorded build
is the admission's build with only the kernel release replaced by the value
given, and every other check of the artifact passes: bytes, origin run,
provider intake and raw custody, admitted judging context and the rest of the
semantic surface. It also re-verifies every disposition already stored and
applies the same checks to the reason and authorization text as recording
does, so a dry run that succeeds is the plan the record will follow on an
unchanged store. Repeat without `--dry-run` to record. A refusal at any point
leaves the store as it was. Keep the printed receipt off the host.

Afterwards:

- the store opens, and `nq admin validate --full` and `nq doctor` list the
  disposition under `inadmissible_artifact_dispositions` on every run;
- a validation watermark applies only to the exact disposition chain it was
  written under, so whatever watermark is beside the database stops applying
  and every open validates all history. Run `nq admin validate --full` next:
  it writes a watermark bound to the new chain, and opens are incremental
  again. Leave the old watermark where it is until then. When it was written
  under this binary's store validation rules, that validation still compares
  the history it certified, reports `"prior_certification": "compared"`, and
  refuses if a certified row changed. A watermark written by a binary with
  other store validation rules is not compared, with or without a
  disposition, and the report says `"none"`. Among validations, only
  `validate --full` and opens that record a watermark make this comparison
  across an appended disposition; retention promotion compares only against
  a watermark whose chain matches exactly. A read-only command
  such as `nq doctor` or `diagnostics qualify` validates history by its own
  rules and does not compare it with an earlier certification, as before;
- backup and restore receipts list the disposition and report
  `full_replay_available: false`, because the excluded artifact is refused
  for replay although its bytes are preserved;
- `nq admin archive-verify` lists the disposition under
  `historical_inadmissible_artifact_dispositions` by sequence, disposition id
  and artifact id, counts the artifact under
  `historical_diagnostic_artifacts_refused_inadmissible` and leaves it out of
  `historical_diagnostic_artifacts_reopened`. The reason and authorization
  are not in that report; read them with `diagnostics inspect`. The printed
  receipt must fit the 65,536 bytes `observations export` reads. If it would
  not, `archive-verify` fails after verifying and prints no receipt. Tested
  capacity is 200 dispositions with an archive path of at most 4,096 plain
  characters; control characters in the path or a longer path reduce it;
- `diagnostics inspect` shows the artifact with
  `"admissibility": "excluded_inadmissible_evidence"`, and `diagnostics
  export` writes its exact bytes with a notice on standard error;
- `diagnostics qualify`, `replay-local-successor`, `purpose-support` and a
  repeated `acquire-next-local` with its acquisition id are refused. The
  acquisition id stays spent;
- any other artifact with the same fault still refuses the store. Each needs
  its own disposition.

The record pins the two build preimages it compared. Later validation checks
those against the stored artifact and admission only, so it holds across
kernel and evaluator upgrades. Removing the record, or editing it so that it
no longer verifies, makes the store refuse again on every open, with or
without a watermark. A binary without this
command refuses a store that carries a
disposition, so a rollback of the evaluator needs a restore of the
pre-disposition backup.

Re-admit the watcher on the running kernel (`nq watcher rotate`) before the
next acquisition.

## Raise the store byte ceiling

`nq admin readmit-envelope` raises the persisted capacity ceiling of an
existing store. It is offline and growth only; see
[retention.md](retention.md#raise-the-byte-ceiling-offline) for exactly what
it changes and refuses.

1. Stop the writer and every consumer of the store. Stopping a timer does not
   stop a service it already started: check that each timer-triggered service
   has exited, not only that its timer is inactive.

   ```sh
   sudo systemctl stop nqd.service
   systemctl list-units --state=active,activating,deactivating 'nq*'
   sudo fuser -v /var/lib/nq/nq.db /var/lib/nq/nq.db-wal  # expect no users
   ```

2. Take a backup (see [Backup](#backup)) and keep it with its digest. It is
   the only rollback.
3. Edit `[retention].byte_ceiling` in the configuration to the new value.
   Leave `horizon_seconds`, `reserve_bytes` and `auxiliary_bytes` as they
   are.
4. Dry-run, then apply, under the service's limits (the per-file limit check
   must see the same `LimitFSIZE` the service will run with):

   ```sh
   nq_helper_command --config /etc/nq/nq.toml --json \
     admin readmit-envelope --byte-ceiling 15032385536 --dry-run
   nq_helper_command --config /etc/nq/nq.toml --json \
     admin readmit-envelope --byte-ceiling 15032385536 \
     > /var/lib/nq/backups/readmission-$(date -u +%Y%m%dT%H%M%SZ).json
   ```

   Keep the receipt (`"applied": true`) with the backup.
5. Verify, then restart the writer and consumers:

   ```sh
   nq_helper_command --config /etc/nq/nq.toml doctor
   nq_helper_command --config /etc/nq/nq.toml admin validate --full
   sudo systemctl start nqd.service
   ```

There is no shrink. To roll back, restore the previous configuration and the
pre-change backup (see [Restore](#restore)); the old configuration is refused
against the grown store.

## Restore

Restore validates the source and refuses to replace an existing destination.
It copies through SQLite's online backup operation rather than copying only the
source's main file, so committed source WAL state is included. The copy holds
one source read snapshot across page batches, including for preserved stores
whose SQLite files are read-only. Keep the previous database and WAL sidecars
quarantined until validation and service startup both succeed.

```sh
sudo systemctl stop nqd.service
sudo install -d -o nq -g nq -m 0700 /var/lib/nq/restore-quarantine
sudo sh -c 'for p in /var/lib/nq/nq.db /var/lib/nq/nq.db-wal /var/lib/nq/nq.db-shm \
    /var/lib/nq/nq.db.validation-watermark.json; do
  if test -e "$p"; then mv -- "$p" /var/lib/nq/restore-quarantine/; fi
done'
nq_helper_command --config /etc/nq/nq.toml restore \
  /SAFE/BACKUP/nq.db /var/lib/nq/nq.db
nq_helper_command --config /etc/nq/nq.toml doctor
sudo systemctl start nqd.service
```

If validation fails, leave `nqd` stopped. Move the failed restored file aside
and restore the quarantined database and matching sidecars as one set.
`restore` removes a validation watermark left beside the absent destination,
so the first open of the restored database validates it in full; run
`admin validate --full` afterwards to certify its semantic history again.

For a current-schema restore, destination capacity admission is explicit. A
same-filesystem copy whose original envelope still fits preserves its database
bytes and envelope. A required destination re-admission records prior and
current envelopes: automatic reserve is resolved from the destination total,
while explicit reserve bytes stay fixed. Normal open never performs this
resize. Keep the configured reserve selection consistent with the receipt;
see [reserve provenance and restore](retention.md#backup-and-explicit-restore).
Full original-history replay is explicitly expired after committed retirement;
validate the surviving history without claiming the removed history was verified.
In backup and restore receipts, `diagnostic_artifacts.all_required_bytes_available`
reports byte availability. `diagnostic_artifacts.full_replay_available` also
requires the running binary to support every retained artifact schema. An
unknown schema can have complete byte custody while preventing full replay.
So can an artifact [set aside as inadmissible
evidence](#set-aside-an-inadmissible-diagnostic-artifact): the receipt lists
each disposition under `diagnostic_artifacts.inadmissible_artifact_dispositions`
and reports `full_replay_available: false`.

## Cold archive and historical reopen

For the saved-check/maintenance/notification read path, see
[Inspect saved checks in a sealed archive](HISTORICAL_READS.md). Use a separate
external inspection configuration: the sealed configuration retains its original
database path. For the separately qualified procedure that prepares an inactive
successor while retaining explicit archive reads, see
[Operator-controlled archive rollover](ROLLOVER.md). It provides no transparent
cross-store lookup and leaves activation as a separate decision.
The separate archiver pin in that guide adds bounded whole-history validation of
saved checks, maintenance declarations and notification delivery records. Older
archives keep their original verifier and validation scope; no release pin or
archived binary is replaced.

Create a cold archive at a new destination, then verify it with the exact
preserved verifier:

```sh
nq_helper_command --config /etc/nq/nq.toml admin archive \
  --destination /SAFE/ARCHIVES/nq-ARCHIVE-ID
/SAFE/ARCHIVES/nq-ARCHIVE-ID/bin/nq admin archive-verify /SAFE/ARCHIVES/nq-ARCHIVE-ID
```

Creation admits the live store by a full validation, takes an online backup,
checkpoints the standalone copy out of WAL mode, and then proves that frozen
copy once: full store validation followed by the exhaustive historical pass
described below for verification. A copy that fails either refuses the
archive. It normalizes the preserved verifier to mode `0755`, writes the
manifest, and re-checks the staged inventory, digests and seal before sealing
an exact file inventory. The staged copy's own capacity lock and any empty WAL or SHM
belong to the staging copy and are removed under that copy's lock once its
connections close; a staged WAL that still holds frames refuses the archive.
The live store's lock and sidecars are never touched, and a writer holding
the live lock makes the archive refuse after the bounded wait. Verification requires the archive format, schema artifact,
tool version, archived-binary digest, and executing verifier bytes to agree. It
opens `db/nq.db` through SQLite immutable mode and exhaustively reopens every
admitted judgment and materialized child row, watcher-run outcome, immutable
status event, rejected-custody refusal, and complete evaluation envelope with
any finding/refusal link. It also invokes the V3 status read model and pages
the public evaluation history through one frozen upper bound, requiring its
count to equal the exhaustive validator. Verification is read-only: repeated
checks must leave every sealed byte and path unchanged.

An archive of an expired store (retention generation above zero) seals the
surviving history and declares the boundary it was cut at. `ARCHIVE.json`
records `complete_history` (`false` after any expiry) and `retention`: the
generation, the four expired-through floors, the last cutoff, the protected
islands kept below the floors per root kind (`islands_by_root`), and the
compact record counts. Evaluation paging starts above the evaluation floor,
and the islands are reopened one by one, so the public count equals the typed
validator's. Verification re-derives the declaration from `db/nq.db` and
refuses any difference, an omitted declaration, or a `complete_history: true`
claim that the sealed database cannot support. The archive never presents
expired history as continuous. A writer holding the live store's lock makes
`nq admin archive` refuse with that contention, never fall back to the
incompatible-store path.

An archive of an incompatible database is integrity custody only. It records
`source_openable=false`, does not claim typed historical semantics, and cannot
be downgraded from a valid current store merely by resealing metadata. Archive
verification never grants current standing or authority.

## Historical binary and schema upgrade

An in-place executable upgrade on a retained store requires a planned
collection and consumer interruption. Use this procedure when the selected
binary can fully validate the retained history and the configured profiles,
helper protocol and execution policy are compatible. A byte-changing switch
requires explicit watcher rotation even when the Cargo version and evaluator
semantics are unchanged. A byte-identical replacement retains the binding.
Packaged `nqd` execs its sibling `nq daemon`, so pin and hash the actual
`nq` executable that will run.

1. Inventory the active and intentionally inactive watchers, exact old and new
   binaries and digests, configuration, helper/runtime artifacts, active
   admission IDs and binding digests. Stop and drain consumers, scheduled jobs
   and all writers. Confirm a clean daemon stop and inspect the DB/WAL state.
   Take and verify a quiesced database backup and preserve the entire matching
   admissions directory, configuration and predecessor executable. A verified
   SQLite backup includes committed WAL frames. For a cold copy, follow the
   [backup and recovery procedure](#backup) and keep any required
   WAL with its database. Do not copy a moving store.
2. Install or stage the selected bytes. The Debian scripts stop `nqd` before
   replacement and leave it stopped. Use the exact selected executable in the
   [transient helper command](#test-and-admit-a-watcher), with the same service
   account, policy, paths and file limits. If a supported schema transition is
   required, run `admin upgrade --backup-directory /var/lib/nq/backups` and
   retain the receipts and every backup. Run `admin validate --full` with
   the selected executable. A history refusal stops the upgrade. A pass
   certifies retained history against its recorded admissions.
3. For each previously active watcher, run `watcher rotate INSTANCE` with the
   selected executable. Rotation dry-collects with the configured helper and
   appends a new admission. Keep the zero exit and JSON `outcome: activated`
   receipt with `instance_id`, `admission_id`, `binding_digest`, `lock_path`
   and `previous_lock_archived: true`. Record the archived prior lock at
   `ADMISSIONS/history/INSTANCE/OLD_ADMISSION_ID/INSTANCE.json`. Update any
   external admission pins from the receipts. Checkpoint-enabled watchers start
   with an empty cursor under the new admission.
4. Each watcher commits separately. If interrupted, keep writers and consumers
   stopped and reconcile the last binding event and its materialization for
   each watcher in the original admissions root. Confirm the matching receipt
   and lock before counting a rotation as complete. A guarded watcher command
   can reconcile a pending materialization. Re-running `watcher rotate` after
   a successful but unrecorded activation creates another admission and cursor
   namespace, so account for the extra transition and keep all receipts. To
   continue forward, rotate only the remaining watchers once their state is
   known. To reverse, follow the binding rollback below.
5. Validate and explicitly start the selected daemon. Require one
   `collection binding readiness` line with `ready=true` for every intended
   active instance in the new process logs. `ready=false code="EvaluatorArtifactDrift"`
   identifies a watcher that still needs rotation and reports both digests.
   Binding readiness covers the authoritative active lock and evaluator bytes.
   Require a new `collection admitted and evaluated` result for each instance,
   with a run under the new admission and the selected evaluator digest, before
   resuming consumers. `nqd started` confirms service startup.


### Package-managed upgrade and helper re-admission

Admissions bind helper files by content identity. Exactly these facts are
compared:

- the execution account, configured executable path, canonical path and
  fixed argument vector;
- for the root helper: canonical path, SHA-256, size and complete mode
  (including setuid, setgid and sticky bits);
- for every interpreter, wrapper target and fixed-argument file: canonical
  path, role, SHA-256 and size;
- for every startup loader and shared object: canonical path, kind, SHA-256,
  size, complete mode, owning UID and GID, plus the native linkage of each
  retained object;
- the working directory and each configured ancestor, and every runtime
  library directory: device, inode, mode, owner and group (exact, inode
  included).

The device, inode and mtime of files are recorded in the lock but not
compared, so reinstalling the same package, or rolling back to a retained
package with the same bytes and metadata, keeps every admission, binding
digest and checkpoint namespace. A replaced directory is still drift. Any
other changed fact is drift (`binary drift for PATH: FIELD`) and the instance
refuses collection until it is re-admitted. Independently of the lock, the root
and every chain file are refused while they carry a setuid or setgid bit. Runtime-closure files (loader and shared objects) are not
refused for set-ID bits; their full mode, owner and group are recorded at
admission and compared, so adding or removing a set-ID bit after admission
is drift. Ownership and the mode of chain files are not
recorded: the lock keeps exactly the format of the retained predecessor
release, so that release can read, verify and roll back from every lock and
provider record written here (the CI `upgrade` job). Who can rewrite a bound
file is the host's file permissions; a rewrite changes its bytes and is drift.

A package that changes `/usr/bin/nq` changes the evaluator that every
admission binds, so every instance of every store needs `watcher rotate`
after the upgrade. A package that changes only a helper needs it for the
instances that run that helper. Helper bytes record a source commit
(`--build-info`). The package recipe (`packaging/build-jammy-deb.sh`) stamps
the helpers with the *helper source commit*: the newest commit at which the
helpers' own source closure is identical to the release's. The closure is
every repository path the helpers' Cargo dep-info lists (crate sources,
`include_bytes!` inputs such as `protocol/fixtures`, build-script inputs such
as every workspace manifest), plus `Cargo.toml`, `Cargo.lock`,
`rust-toolchain.toml` and the recipe; no file may differ and no file may be
added or removed under a listed directory. The recipe builds the stamped
helpers from the release tree and again from the helper commit's own tree and
refuses unless they are byte-identical, so a helper's embedded commit always
names a source revision that rebuilds it exactly. A release that does not
touch the helper closure therefore ships byte-identical helpers, and only the
evaluator change needs rotation. `nq` and `nqd` still record the release
commit; the build record names both commits
(`source_commit`, `helper_source_commit`) and the closure digest.
`doctor` reports both bindings per instance: `state`
for the helper binding and `evaluator_binding.state` (`current`, `drift` or
`unverified`) for the evaluator.

The package ships the re-admission step as a tool. Run it as root for each
store with that store's unit:

```sh
/usr/lib/nq/tools/nq-package-readmit --config /etc/nq/nq.toml --unit nqd.service
sudo systemctl stop nqd.service
/usr/lib/nq/tools/nq-package-readmit --config /etc/nq/nq.toml --unit nqd.service \
  --apply --receipt /var/lib/nq/backups/readmission-$(date -u +%Y%m%dT%H%M%SZ).json
```

It first requires `dpkg --verify nq-ng` to be clean and `/usr/bin/nq` to be
owned by `nq-ng`. It runs `doctor --admissions-only` through a transient
unit with the store unit's account and paths, the capability set above and
the store unit's own `LimitFSIZE` (soft and hard; a unit that reports neither
is refused rather than given a substitute). That scope reports exactly the
per-instance admission facts of a full `doctor`, and is `healthy` (exit 0)
only when every instance's helper binding is healthy *and* its evaluator
binding is `current`. Full `doctor` checks only helper drift for admission
and includes [delivery health](NOTIFICATIONS.md#failure-visibility-in-status-export)
in its overall result. The admissions-only command skips the
checks full `doctor` runs after opening the store (provider intake,
diagnostic artifacts, retention, capacity and delivery health). Opening the
store still runs its usual open-time validation, which is cheap when the
store's validation watermark applies and can include history validation
when it does not; each rotation also opens the store. How long a stopped
store takes is therefore a property of that store, measured in rehearsal,
not a guarantee of this scope. It claims nothing about store health:
validate the store with `admin validate --full` before or after the window.
The tool refuses a report without instances, an instance whose difference
report omits any of the facts it classifies on, and a post-rotation report
that does not cover exactly the planned instances. `doctor` reports, per
instance, `binding_differences` (`nq.admission_drift.v1`): every difference
between the admitted lock and the host, not only the first drift — each
changed execution fact by component (`root`, `execution_chain[N]`,
`startup_runtime.*`), path and field, and whether configuration, profile,
protocol, conformance corpus or the capability ceiling differ. The tool
classifies every instance on that whole difference. `unchanged` needs
nothing. `package_drift` means the package explains all of it: every
execution difference is the bytes (SHA-256, size) of a file owned by `nq-ng`
(whose installed bytes `dpkg --verify` just confirmed), profile, protocol and
conformance differences occur only with evaluator drift to the installed
`/usr/bin/nq`, and nothing else differs. `blocked` is anything else — for
example a changed site-owned fixed-argument file beside a package helper
change, a root mode change, a runtime library update, configuration
drift, or an unavailable difference report. While any instance is blocked
nothing is rotated. The receipt records, for every instance and whatever its
classification, the whole difference report, every blocker found (the
classifier does not stop at the first) and doctor's evaluator diagnostic
with the admitted and running evaluator digests.
Without `--apply` it prints the plan and exits 2 when rotation is needed.
With `--apply`, and only when no instance is blocked and the unit is
inactive, it runs `watcher rotate INSTANCE --expect-execution DIGEST` for
each `package_drift` instance, where `DIGEST` is the
`current_execution_digest` doctor reported in `binding_differences` and the
plan classified. `rotate` resolves the execution again under its instance
guard and refuses, committing nothing, unless the resolved identity has that
digest; the existing stability check across the dry exchange then binds the
commit to the same bytes. A bound file that changes between classification
and rotation is therefore refused, never admitted. The tool then runs
`doctor` again and requires every instance to be `unchanged`; any instance
that is not is recorded in the post-rotation result with the same complete
entry as the plan (whole difference report, blockers, admission diagnostic
and evaluator diagnostic). Exit 0 means
nothing to do or done, 3 means refused (nothing was rotated when the refusal
is before rotation; the receipt lists each completed rotation otherwise).
The JSON receipt (`nq.package_readmission.v1`) carries the plan, every
rotation receipt and the post-rotation result. Rotation is the same
requalification as above: a dry exchange and conformance, a new admission
ID and binding digest, an archived previous lock and an empty cursor for
checkpoint-enabled watchers. Consumers keyed on admission or binding
identities must follow the receipts.

`/usr/lib/nq/tools/nq-verify-units DECLARATION.json` compares the systemd
configuration of the NQ units on a host with a site declaration
(`nq.unit_declaration.v1`), both as loaded and as it is on disk: the loaded
fragment and the fragment a reload would select, `NeedDaemonReload`, the
exact drop-in set and digests (every `*.conf` in the unit's `UNIT.d`,
dash-prefix and `service.d` directories across every unit search directory,
loaded or not, so a drop-in written without `daemon-reload` is a finding),
resolved `ExecStart`/`ExecStartPre` argv, environment files (loaded, and
every `EnvironmentFile=` those unit files name; a path containing `*`, `?`
or `[` is refused at capture and verification as unsupported, because no
declaration can pin the files systemd's glob will match) and inline environment,
account, enablement, and for a running unit `/proc/MAINPID/exe`, which must
be the declared package-owned path, unmodified according to `dpkg --verify`
and identical to the installed file. `--static` omits the running state and
process, for units loaded but deliberately not yet started. It also lists
units matching declared name patterns that the declaration does not name.
Every difference is a finding (exit 1); nothing is changed or removed.

Schema v16 is current. `admin upgrade` creates and verifies a
digest-addressed backup before each supported transition and reports
`already_current` only for an exactly compatible v16 store. Current source
preserves the v3→v4→v5 chain, the explicit v5→v12 transition, and separately
backed-up v12→v13, v13→v14 bounded retention, v14→v15 declared holes
and v15→v16 delivery projection transitions. Each preserves recorded gaps. A profile or protocol source
change can change `profile_semantic_id` and historical diagnostic validation.
For incompatible builds, preserve and export the old history with the old
binary and follow the [archive rollover procedure](ROLLOVER.md).

### Roll back the evaluator and active bindings

Rotation changes the active lock and appends durable admission history. It
preserves runs, evaluations, findings, status and custody. With writers and
consumers stopped, first open and fully validate the current store using
the exact predecessor executable. For each watcher that was rotated, run
`watcher rollback INSTANCE HISTORICAL_LOCK` with the predecessor and verify
the `outcome: rolled_back` receipt names the original admission ID and binding
digest. Restore the corresponding external pins. A watcher still bound to
the predecessor needs no binding change. Rollback resumes that admission's
cursor when one survives ordinary retention. Confirm fresh predecessor
collections before resuming consumers.

The predecessor can resume even after the successor commits new work, provided
it still accepts the exact store schema and all retained successor history,
and the archived locks verify against the restored settings and helper bytes.
Keep those successor commits in the live store. If the predecessor refuses
the store or a lock, stop and preserve the store, WAL, admissions and receipts
for a forward repair or explicit recovery decision. A backup restore is a
point-in-time recovery operation with its own data boundary. Restoring it over
committed successor work would lose that work. A separately activated
generation has its own [rollover rollback boundary](ROLLOVER.md#interrupted-handoff-and-disaster-recovery).

For a second observation from the same admitted local watcher, use the
[bounded local-successor profile](LOCAL_SUCCESSOR.md). Do not initialize a
different evidence owner or repeat initial-only diagnostics to imitate
continuity. A completed acquisition replays exact recorded bytes; unresolved
acquisitions refuse without automatically invoking the helper again.

There is no arbitrary migration from modified or unknown schema artifacts.
`nqd` and the
command reject those representations before any rewrite. Validation compares
the compiled definitions of tables, indexes, triggers, and views as well as the
application and schema version, so a same-named object with changed SQL is
refused. Do not force startup, edit SQLite metadata, or relabel old rows as
provider intake, acknowledgment, or typed testimony.

Rolling back a schema transition means reinstalling the matching previous
binaries and using `nq restore` with the verified backup for that exact
transition. Reverse migration is not assumed; use a recorded backup rather than
altering a newer store in place. This is point-in-time recovery, not the
evaluator rollback path: never restore a backup over a live store that holds
successor commits merely to run the previous executable. For an
evaluator-only change on a compatible store, use the retained-store binding
rollback in [Roll back the evaluator and active
bindings](#roll-back-the-evaluator-and-active-bindings).

## Uninstall versus explicit data purge

`apt remove nq-ng` stops/disables the service and removes packaged files. Its
pre-removal hook fails the transaction if systemctl fails or cannot verify the
unit is exactly `inactive`.
`apt purge nq-ng` also leaves `/etc/nq`, `/var/lib/nq`, all admissions and
backups, and the `nq` and `nq-helper` accounts intact. Package lifecycle hooks
never interpret uninstall as authorization to destroy evidence.

An explicit local purge is manual and irreversible. First remove the package,
make and verify a backup outside every path below, and confirm no other service
uses either package identity. Then run the fixed-path removal deliberately:

```sh
sudo systemctl disable --now nqd.service 2>/dev/null || true
sudo rm -rf --one-file-system /etc/nq /var/lib/nq /run/nq
sudo userdel nq-helper 2>/dev/null || true
sudo groupdel nq-helper 2>/dev/null || true
sudo userdel nq 2>/dev/null || true
sudo groupdel nq 2>/dev/null || true
```

There is intentionally no `nq purge` command in the developer preview. Keep
the off-host backup and release checksums if later custody or audit is needed.

## Build offline release artifacts

Build or obtain `nq`, `nqd`, `nq-host-helper`, `nq-host-resource-helper`,
`nq-operator-beta-helper`, and `nq-synthetic-cache-result-helper` for each
target without allowing network access. They must be `--release` builds from
one reviewed source commit, compiled with `NQ_SOURCE_COMMIT` set to that
commit's full 40-character id so each binary records it. Verify the checked-in
descriptor catalog against that exact `nq` binary and the
`nq-host-resource-helper` it will ship with, then pass those inputs to the
assembler:

```sh
mkdir -p dist
export NQ_SOURCE_COMMIT=$(git rev-parse HEAD)
cargo build --release --locked
python3 profiles/verify_catalog.py target/release/nq \
  --helper target/release/nq-host-resource-helper
SOURCE_DATE_EPOCH=0 scripts/build-release-bundle.sh \
  0.2.4 amd64 target/release profiles dist
(cd dist && sha256sum --check SHA256SUMS)
```

`dist/` is the ignored workspace artifact bank for final release outputs.
Temporary directories may hold assembler scratch or verification extractions,
but do not publish or cite `/tmp` paths as durable release custody.

The assembler invokes no network client and no compiler. It creates a
reproducible tarball, a binary Debian package, per-artifact checksums, and
`SHA256SUMS`. Produce AMD64 and ARM64 artifacts from separately built binaries;
never relabel one architecture's executable as the other.

The assembler verifies the profile catalog (including that the packaged
`nq-host-resource-helper` serves exactly the failure-code vocabularies `nq`
compiles) and architecture, then executes
each binary's configuration-independent `--build-info` probe. It requires the
requested version exactly, rejects any binary with debug assertions or the
debug same-identity exception compiled in, requires production
separate-identity policy, and requires every binary to record the same full
source commit (a `null` or malformed `source_commit`, or two binaries
reporting different commits, is refused before staging; the accepted commit is
printed as `source_commit` in the assembler's final report). It refuses
profile files outside the strict manifest,
refuses protocol assets outside the exact v1 inventory, matches the fixture
byte digest to the packaged `nq` receipt, strictly verifies the bounded
system-contract schemas and fixtures against their manifest, binds their
compiled-profile fixture to the exact profile catalog being packaged, and
verifies an exact generated payload path/type/mode/digest allowlist before
either archive is assembled. The shared recorded commit establishes that the
six binaries name one source revision; it does not establish that the revision
was reviewed, so release automation must still build from a reviewed commit.

Only one assembler may own an output-directory inode at a time. Complete
outputs are built and fsynced under a hidden same-filesystem directory, then
published with atomic renames; `SHA256SUMS` is renamed last and is the bundle
commit marker. After an abrupt kill, ignore any new public files unless that
marker exists and verifies them. A hidden `.nq-release-publish.*` directory is
uncommitted scratch, never a release; after proving no assembler is running,
it may be removed and the build rerun. Exercise both the environmental and
failure boundaries without touching `dist/`:

```sh
scripts/test_release_reproducibility.sh \
  0.2.4 amd64 target/release profiles
scripts/test_release_failure_atomicity.sh \
  0.2.4 amd64 target/release profiles
```

### Validation watermark publication during concurrent reads

A validation watermark is a separate, bounded metadata file. Publishing it
uses the common cooperating-writer lock and checks the persisted operating
policy, retention identity, certified frontier and non-regression rules. Its
existing sidecar capacity preflight remains mandatory. Publication does not
write SQLite and therefore does not require a WAL truncation. Explicit
checkpoints retain their mandatory bounded checkpoint, including refusal while
a reader prevents truncation; ordinary SQLite transactions follow the WAL-bound
rule below.

The earlier implementation used the full SQLite write guard for this metadata
operation. An unrelated held reader could prevent a validated engine open from
recording its watermark and consequently prevent freshness work. Writer-lock
contention during optional metadata publication is now reported as a watermark
write failure; engine opening already reports that case without pretending the
new watermark was persisted. Identity, validation and operating-policy errors
still refuse. This does not bypass validation or certify unknown history.

Formalization consideration (decision owner: unpingable; implementation: Codex):
the bounded proposition is that serialized metadata publication preserves
SQLite main/WAL bytes and leaves database-write admission unchanged. The new
held-reader regression fails on source `05dacf2`, then passes with the fix,
including byte equality and the still-refused explicit checkpoint. Existing
store and core tests cover retention boundaries, concurrent writers, foreign
watermarks, changed covered history and capacity failures. Tests and prose
suffice for this guard separation because the underlying serialization,
certification and SQLite transaction protocols are unchanged. No general
concurrent-writer liveness, lossless storage, alternate-backend guarantee or
new incident Store semantics is claimed. Source/report context: cartography
#90 and NQ #27. Operational observation and qualification remain separate.

### Writes while a reader holds the WAL

Every write transaction first attempts a `TRUNCATE` checkpoint. On the
Store's ordinary write path, this optional attempt does not wait for a
conflicting reader or writer: it uses the existing bounded-WAL fallback below.
The Store restores its configured busy timeout before actual write admission,
including when the checkpoint query fails. Actual write-lock waits, the public
connection helper and strict explicit checkpoints retain their existing policy.
Checkpoint page copying and filesystem IO can still take time.

When a
concurrent reader (status export, saved checks, the telemetry exporter,
Nightshift) keeps the checkpoint from resetting the WAL, the write is no
longer refused outright. It is admitted when it provably cannot take the WAL
file past the envelope's `wal_bytes` allowance: the writer lowers its SQLite
page ceiling (`max_page_count`) for that transaction to the envelope's
`max_pages` minus the frames the current WAL file can hold (its whole length
past the header, valid or not). With `cache_spill` off one transaction appends
at most one frame per database page plus the sector padding the envelope
already reserves, so the file stays inside `wal_bytes`, and the main file and
shared-memory index stay inside the aggregate bound derived for a full WAL.
The write is refused with the unchanged contention refusal ("reader or writer
prevents bounded WAL checkpoint") only when the database already has more
pages than that lowered ceiling. A transaction that would grow the database
beyond the lowered ceiling commits nothing and is reported as the same
contention refusal, extended with "this write needs more pages than the page
ceiling the held WAL leaves", not as disk full: the held reader, not capacity,
stopped it. Without a lowered ceiling SQLite's disk-full stays a capacity
refusal. The capacity preflight still runs before and after, so the per-file
limit and aggregate ceiling refuse exactly as before. The next write whose
checkpoint succeeds truncates the WAL and restores the full ceiling.
`checkpoint_wal` (the daemon's stop checkpoint), initialization, restore,
archive preparation, and upgrades still require the truncation. A WAL kept
from resetting by continuously overlapping readers grows until this bound and
is then refused, as before.

### Resident store-writer queue

The resident daemon and its `--once` mode queue engine opening, complete
collection operations and freshness sweeps through one fair in-process writer
permit. Watcher schedules and configured helper deadlines remain separate;
slow helpers can delay another queued operation. The store's existing
cross-process operation guard, capacity checks and checkpoint refusals remain
authoritative. External CLI writers are not covered by the daemon queue.

This closes a second concrete source of ops contention: seven collection
workers and seven freshness workers were competing with one another for a
five-second store guard and backing off after refusal, allowing previously
collected evidence to expire. The metadata-only watermark correction above
remains independently necessary. Queueing does not manufacture observations,
extend reliance windows or turn an unknown evaluation into healthy state.

Formalization consideration (decision owner: unpingable; implementation: Codex;
source context: parent `12e039fc44ff07fb4cdd79d351d5d3d8c6ce7b7f`, NQ #27 and
cartography #90): the bounded proposition is mutual exclusion of the daemon's
own queued blocking operations, including when their async waiter is cancelled.
The owned permit lives inside the blocking closure until it ends. A deterministic
cancellation test holds one operation across waiter cancellation and checks that
the successor stays queued; a refused operation also releases the queue. Existing
process, evaluator-identity and cross-process serialization tests remain the
contract checks. These practical tests and the mutex's ownership structure are
sufficient for this local scheduling correction. This is not a proof that every
configured schedule meets freshness deadlines, that external readers cannot
refuse checkpoints, or that an arbitrary Store implementation supports recovery.
