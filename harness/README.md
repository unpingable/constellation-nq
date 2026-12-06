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
