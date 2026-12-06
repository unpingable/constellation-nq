# Expiry SQL memory benchmark

On gojira use a quiet NVMe filesystem, a user systemd session with cgroup v2
memory/CPU controllers, Python 3.10+ with SQLite and Git. Use an offline
SQLite copy with no WAL, SHM, or rollback journal files. Use the same snapshot
and scratch filesystem for every run. The scratch parent must already exist
and have at least twice the logical DB size free.

```bash
harness/expiry-pass-bench.sh /path/to/offline/nq.db \
  --scratch-root /path/to/nvme-scratch \
  --before 470898bd1ac050f3c35a0d3b0c2fbf0708d9171b --after HEAD --compare
```

The baseline above is the parent of the link access-path fix. Use
`--before 4f0c634` for the deployed writer's selected statements. The
default matrix is 3, 4, 5, 6 and 8 GiB, each with a cold control, a warm-up
and ten successive timed passes. Passes start as soon as the previous
pass completes. The scope enforces 200% CPU and zero swap. The two
variants run on separately copied inodes with paired order alternating
across caps. The harness verifies cold residency with `mincore` after
advising eviction for the private inode. It leaves the host cache policy
alone.

The full SQL suite times the actual baseline foreign-key audit, aged-run
selection and transaction-local evaluation-trigger index creation. It
also times expiry link materialization for the same 64 real linked runs
above the capture's status floor. The SQL is read from the recorded NQ
source commits. The pass rolls back and repeats against the same logical
database. It omits typed replay, the full candidate closure, the parent
deletes/repacking, the commit, watermark carry and normal watcher
activity. The standalone binary is Python using the host SQLite library.
The receipt includes binary digests, SQLite source ID and compile
options. NQ uses bundled SQLite. Compare the paired results within the
same host and SQLite build.

Use `--phase links --compare` to isolate the access-path change. For a
short scope smoke on crow, prefix the command with
`prlimit --as=8589934592 nice -n 10 taskset -c 0,1,6,7`, use the lane
scratch root and pass `--limits 4G --passes 1 --smoke`. A links-only
smoke also accepts `256M`.

The harness prints a private results directory. In each JSONL file
`state=measured` identifies the steady pass rows. Summarize their median
and p90 durations, read bytes, refaults, faults, scans and max events
by limit and variant. Inspect cold rows and per-phase metrics separately.
Use a result matrix only if `environment.jsonl` ends with
`type=complete`. Failed cases retain their private files and stderr;
successful cases remove the copied database. Keep production files
and configurations out of the benchmark.

## Committing expiry CLI benchmark on gojira

Run the shipped `nq admin expire-due` against the captured offline database
and its adjacent validation watermark. The harness builds the exact local
commit with its locked Rust dependencies from the local Cargo registry
cache. It creates a private run directory under the given NVMe scratch root.
If the capture's capacity envelope names another device, it uses the
shipped restore workflow on a private copy before timing. Allow space for
the build and up to five database copies.

```bash
harness/expiry-cycle-gojira.sh /path/to/offline/nq.db \
  --scratch-root /path/to/nvme-scratch --commit <full-commit-sha> \
  --at 2026-12-06T18:28:00Z \
  --faketime /usr/lib/x86_64-linux-gnu/faketime/libfaketime.so.1
```

Run the same command for the baseline and changed commit. The time override
affects only the CLI process's wall clock. It keeps the real monotonic clock
for phase timings and batch budgets. Without the override, the command is
due according to the host clock. Use `--cycles N` with an overridden clock
to exercise N separate CLI opens, one logical hour apart. A partial commit
can still leave candidates due when the daemon next collects. Inspect
`candidates_remaining` before calling any sample caught up. This workload
excludes acquisition and the daemon's resident continuation loop.

The default caps are 4G, 5G and 6G, with swap disabled and verified zero
resident pages on each private DB inode before its first run. A global
`type=complete` in `environment.jsonl` identifies an observed committing
run at each requested limit. Each `*.phases.jsonl` records inclusive elapsed
times and I/O sampled from `/proc/PID/io` when stderr reports phase
boundaries. Short or adjacent phases can race those samples. Samples after
the process has exited are unavailable. Use the final Linux process block
input count for total reads and the phase samples to locate large reads.
Use `--expect-fk-audit bounded` for the bounded build to require one
`expiry.bounded_foreign_key_check` phase and its read sample for each
committed batch. The cycle summary includes per-audit sampled read bytes
under `fk_audit_sampled_read_bytes`. For a cold baseline with one batch,
`--expect-fk-audit full` requires the corresponding full audit sample.
The process row also contains cgroup memory event deltas and file refaults.
Aborted or refused commands leave their private evidence without a complete
receipt.
