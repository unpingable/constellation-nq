"""Cgroup benchmark of selected NQ expiry SQL on isolated SQLite copies."""
import argparse
import ctypes
import hashlib
import json
import os
import pathlib
import re
import shutil
import socket
import sqlite3
import stat
import subprocess
import sys
import tempfile
import time


HERE = pathlib.Path(__file__).resolve().parent
GIB = 1 << 30
SOURCE_FILE = "crates/nq-store/src/retention.rs"
SIDECARS = ("-wal", "-shm", "-journal")
CGROUP_ROOT = pathlib.Path("/sys/fs/cgroup")
LIMITS = {"256M": 256 << 20, **{f"{n}G": n * GIB for n in (3, 4, 5, 6, 8)}}


def run(*args, **kwargs):
    return subprocess.run(args, check=True, text=True, **kwargs)


def digest(path):
    checksum = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(1 << 20), b""):
            checksum.update(chunk)
    return checksum.hexdigest()


def record(stream, **row):
    print(json.dumps(row, sort_keys=True), file=stream, flush=True)


def source_sql(ref):
    commit = run("git", "-C", str(HERE), "rev-parse", "--verify", "--end-of-options",
                 f"{ref}^{{commit}}", capture_output=True).stdout.strip()
    source = run("git", "-C", str(HERE), "show", f"{commit}:{SOURCE_FILE}", capture_output=True).stdout

    def extract(prefix):
        pattern = "(" + re.escape(prefix) + r'[^";]*)'
        matches = set(re.findall(pattern, source))
        if len(matches) != 1:
            raise ValueError(f"{commit} does not contain exactly one {prefix!r}")
        return matches.pop()

    return {
        "nq_commit": commit,
        "retention_source_sha256": hashlib.sha256(source.encode()).hexdigest(),
        "foreign_keys": extract("SELECT COUNT(*) FROM pragma_foreign_key_check"),
        "age_runs": extract("INSERT INTO expiry_runs SELECT run_id FROM watcher_runs"),
        "index": extract("CREATE INDEX expiry_evaluation_runs_trigger_lookup ON evaluation_runs(trigger_run_id)"),
        "links": extract("INSERT INTO expiry_links SELECT"),
    }


def require_snapshot(path):
    info = path.stat()
    if not stat.S_ISREG(info.st_mode) or any(os.path.lexists(str(path) + s) for s in SIDECARS):
        raise ValueError("source must be a regular, offline SQLite snapshot with no journal sidecars")
    return info


def copy_snapshot(source, destination, initial):
    def identity(info):
        return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)

    with os.fdopen(os.open(source, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as input_file:
        if identity(os.fstat(input_file.fileno())) != identity(initial):
            raise ValueError("snapshot changed before copy")
        sha = hashlib.sha256()
        with destination.open("xb") as output:
            while chunk := input_file.read(8 << 20):
                sha.update(chunk)
                output.write(chunk)
            output.flush()
            os.fsync(output.fileno())
        if identity(os.fstat(input_file.fileno())) != identity(initial):
            raise ValueError("snapshot changed while copying")
    if identity(require_snapshot(source)) != identity(initial):
        raise ValueError("snapshot changed after copying")
    return sha.hexdigest()


def kv(path):
    return {key.rstrip(":"): int(value) for key, value in
            (line.split() for line in path.read_text().splitlines())}


def cgroup(limit):
    paths = [line[3:] for line in pathlib.Path("/proc/self/cgroup").read_text().splitlines()
             if line.startswith("0::")]
    if len(paths) != 1:
        raise ValueError("cgroup v2 is required")
    cg = CGROUP_ROOT / paths[0].lstrip("/")
    if not cg.name.startswith("nq-expiry-bench-") or not cg.name.endswith(".scope"):
        raise ValueError("run inside the private benchmark scope")
    if (cg / "memory.max").read_text().strip() != str(LIMITS[limit]):
        raise ValueError("scope memory.max differs from requested limit")
    if (cg / "memory.swap.max").read_text().strip() != "0":
        raise ValueError("scope swap is enabled")
    for p in cg.parents:
        if p == CGROUP_ROOT:
            break
        for name in ("memory.max", "memory.high"):
            if (p / name).exists():
                value = (p / name).read_text().strip()
                if value != "max" and int(value) < LIMITS[limit]:
                    raise ValueError(f"ancestor {p} {name} clamps the requested cap")
    return cg


def counters(cg):
    memory = kv(cg / "memory.stat")
    events = kv(cg / "memory.events")
    proc_io = kv(pathlib.Path("/proc/self/io"))
    return {
        "file_refaults": memory["workingset_refault_file"],
        "pgmajfault": memory["pgmajfault"],
        "pgscan": memory["pgscan"],
        "read_bytes": proc_io["read_bytes"],
        "max_events": events["max"],
        "oom": events["oom"],
        "oom_kill": events["oom_kill"],
    }


def measured(cg, action):
    before = counters(cg)
    start = time.monotonic_ns()
    result = action()
    duration = time.monotonic_ns() - start
    after = counters(cg)
    delta = {key: end - before[key] for key, end in after.items()}
    if min(delta.values()) < 0 or delta["oom"] or delta["oom_kill"]:
        raise ValueError(f"invalid cgroup delta: {delta}")
    return result, dict(duration_ns=duration, **delta)


def cold_inode(path):
    """Evict only this private inode, then measure its resident page fraction."""
    libc = ctypes.CDLL(None, use_errno=True)
    libc.mmap.argtypes = (ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int,
                          ctypes.c_int, ctypes.c_int, ctypes.c_long)
    libc.mmap.restype = ctypes.c_void_p
    libc.mincore.argtypes = (ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p)
    libc.munmap.argtypes = (ctypes.c_void_p, ctypes.c_size_t)
    with path.open("rb") as file:
        size = os.fstat(file.fileno()).st_size
        os.posix_fadvise(file.fileno(), 0, 0, os.POSIX_FADV_DONTNEED)
        page = os.sysconf("SC_PAGE_SIZE")
        residency = (ctypes.c_ubyte * ((size + page - 1) // page))()
        # PROT_NONE, MAP_SHARED. mincore observes cache without faulting pages.
        address = libc.mmap(None, size, 0, 1, file.fileno(), 0)
        if address == ctypes.c_void_p(-1).value:
            raise OSError(ctypes.get_errno(), "mmap for cold control")
        try:
            if libc.mincore(address, size, residency) != 0:
                raise OSError(ctypes.get_errno(), "mincore for cold control")
        finally:
            libc.munmap(address, size)
    return sum(x & 1 for x in residency), len(residency)


def work_pass(conn, cg, sql, phase, cutoff):
    phases = {}
    conn.execute("BEGIN IMMEDIATE" if phase == "full" else "BEGIN")
    try:
        if phase == "full":
            violations, phases["foreign_keys"] = measured(
                cg, lambda: conn.execute(sql["foreign_keys"]).fetchone()[0])
            if violations:
                raise ValueError(f"snapshot has {violations} foreign-key violations")
            def aged_runs():
                conn.execute("DELETE FROM expiry_runs")
                return conn.execute(sql["age_runs"], {"1": cutoff}).rowcount

            aged, phases["age_runs"] = measured(cg, aged_runs)
            _, phases["index"] = measured(cg, lambda: conn.execute(sql["index"]))
        else:
            aged = None
        def links():
            conn.execute("DELETE FROM expiry_links")
            return conn.execute(sql["links"]).rowcount

        links_count, phases["links"] = measured(cg, links)
        if links_count < 1:
            raise ValueError("candidate probe produced no intake links")
        # Include the link identity and nullable fields in the paired check.
        rows = conn.execute("SELECT * FROM expiry_links ORDER BY intake_id").fetchall()
        link_digest = hashlib.sha256(json.dumps(rows).encode()).hexdigest()
    finally:
        conn.rollback()
    return {"phase_metrics": phases, "aged_runs": aged, "links": links_count,
            "links_sha256": link_digest}


def worker(limit, passes, phase):
    cg = cgroup(limit)
    cwd = pathlib.Path.cwd()
    if not cwd.name.startswith("nq-expiry-case-") or cwd.stat().st_mode & 0o077:
        raise ValueError("a private case directory is required")
    database = cwd / "nq.db"
    info = database.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != os.getuid():
        raise ValueError("database must be the private regular scratch copy")
    require_snapshot(database)
    parameters = json.loads((cwd / "sql.json").read_text())

    # Read the baseline and seed the bounded probe with real run IDs before
    # verifying cold residency. This is a reproducible sample, not the full
    # protected/dead-run closure that the daemon computes.
    with sqlite3.connect(database.as_uri() + "?mode=ro&immutable=1", uri=True) as seed:
        info_row = seed.execute(
            "SELECT generation,cutoff,intake_floor,status_floor FROM retention_state WHERE singleton=1"
        ).fetchone()
        if not info_row or not info_row[1]:
            raise ValueError("snapshot has no committed expiry cutoff")
        generation, cutoff, intake_floor, status_floor = info_row
        probe = seed.execute(
            """SELECT s.run_id FROM status_events s
               CROSS JOIN local_watcher_provider_intakes l ON l.run_id=s.run_id
               WHERE s.status_sequence>? AND s.run_id IS NOT NULL
               ORDER BY s.status_sequence LIMIT 64""", (status_floor,)
        ).fetchall()
        later_cutoff = seed.execute(
            "SELECT strftime('%Y-%m-%dT%H:%M:%fZ', ?, '+60 seconds')", (cutoff,)
        ).fetchone()[0]
        sqlite_id = seed.execute("SELECT sqlite_source_id()").fetchone()[0]
        page_count = seed.execute("PRAGMA page_count").fetchone()[0]
        compile_options = [r[0] for r in seed.execute("PRAGMA compile_options")]
    seed.close()
    if not later_cutoff or len(probe) != 64:
        raise ValueError("snapshot needs a valid cutoff and 64 linked runs above the status floor")
    resident, pages = cold_inode(database)
    record(sys.stdout, type="environment", cgroup=str(cg), limit_bytes=LIMITS[limit], phase=phase,
           sqlite_version=sqlite3.sqlite_version, sqlite_source_id=sqlite_id,
           sqlite_compile_options=compile_options, page_count=page_count,
           generation=generation, cutoff=cutoff, probe_cutoff=later_cutoff, intake_floor=intake_floor,
           status_floor=status_floor, candidates=len(probe), cold_resident_pages=resident,
           cold_total_pages=pages, cpus=sorted(os.sched_getaffinity(0)),
           cpu_max=(cg / "cpu.max").read_text().strip(), **parameters)
    if resident * 100 > pages:
        raise ValueError("more than 1% of the private inode is resident before the cold control")
    conn = sqlite3.connect(database.as_uri() + "?mode=rw", uri=True, isolation_level=None)
    try:
        conn.executescript("""
            PRAGMA foreign_keys=ON;
            PRAGMA synchronous=FULL;
            PRAGMA mmap_size=0;
            CREATE TEMP TABLE expiry_runs(run_id TEXT PRIMARY KEY);
            CREATE TEMP TABLE expiry_dead_runs(run_id TEXT PRIMARY KEY,anchor INTEGER NOT NULL);
            CREATE TEMP TABLE expiry_links(intake_id TEXT PRIMARY KEY,run_id TEXT NOT NULL,
                 submission_id TEXT,report_id TEXT,semantic_digest TEXT);
        """)
        conn.executemany("INSERT INTO expiry_dead_runs VALUES(?,0)", probe)
        for number, state in enumerate(("cold", "warm-up", *("measured" for _ in range(passes)))):
            result, metrics = measured(
                cg, lambda: work_pass(conn, cg, parameters, phase, later_cutoff))
            record(sys.stdout, type="pass", number=number, state=state, **result, **metrics)
    finally:
        conn.close()


def driver(args):
    source = args.source.resolve(strict=True)
    initial = require_snapshot(source)
    root = args.scratch_root.resolve(strict=True)
    if not root.is_dir() or root == pathlib.Path("/") or root.is_relative_to("/data"):
        raise ValueError("choose an existing scratch directory outside /data")
    host = socket.gethostname()
    if host.split(".")[0] == "crow" and not root.is_relative_to("/mnt/absd/scratch/nq-memory-20261206"):
        raise ValueError("crow scratch must stay under the lane scratch root")
    if args.passes < 1 or (args.passes < 10 and not args.smoke):
        raise ValueError("use at least 10 measured passes, or explicitly use --smoke")
    if len(set(args.limits)) != len(args.limits):
        raise ValueError("each limit must be specified once")
    if "256M" in args.limits and not (args.smoke and args.phase == "links"):
        raise ValueError("256M is available for the links-only smoke")
    baseline = source_sql(args.before)
    variants = {"before": baseline, "after": source_sql(args.after)} if args.compare else {"before": baseline}
    if args.compare:
        if baseline["links"] == variants["after"]["links"]:
            raise ValueError("before and after have identical links SQL")
        for key in ("foreign_keys", "age_runs", "index"):
            if baseline[key] != variants["after"][key]:
                raise ValueError(f"paired comparison would also change {key}")
    run("systemctl", "--user", "show", "--property=Version", capture_output=True)
    results = pathlib.Path(tempfile.mkdtemp(prefix="nq-expiry-results-", dir=root))
    print(results, flush=True)
    with (results / "environment.jsonl").open("x") as env:
        import _sqlite3
        linkage = run("ldd", _sqlite3.__file__, capture_output=True).stdout
        library = re.search(r"libsqlite3[^ ]* => (/[^ ]+)", linkage)
        record(env, type="environment", host=host, uname=list(os.uname()), utc=time.strftime("%FT%TZ", time.gmtime()),
               source=str(source), source_bytes=initial.st_size, scratch=str(root), smoke=args.smoke,
               limits=args.limits, phase=args.phase, passes=args.passes, variants=variants,
               driver_sha256=digest(pathlib.Path(__file__)), python=sys.version,
               python_exe=sys.executable, python_sha256=digest(pathlib.Path(sys.executable)),
               sqlite_extension_sha256=digest(pathlib.Path(_sqlite3.__file__)),
               sqlite_linkage=linkage, sqlite_library_sha256=digest(pathlib.Path(library[1])) if library else None,
               mount=run("findmnt", "-T", str(root), "-no", "SOURCE,FSTYPE,OPTIONS",
                         capture_output=True).stdout.strip())
        source_digest = expected_links = None
        for index, limit in enumerate(args.limits):
            # Alternate paired order across caps to reduce systematic order bias.
            order = list(variants) if index % 2 == 0 else list(reversed(variants))
            for label in order:
                case = pathlib.Path(tempfile.mkdtemp(prefix="nq-expiry-case-", dir=results))
                if shutil.disk_usage(case).free < initial.st_size * 2:
                    raise ValueError("scratch needs space for an independent copy and rollback files")
                recorded = copy_snapshot(source, case / "nq.db", initial)
                if source_digest is not None and recorded != source_digest:
                    raise ValueError("snapshot digest changed between cases")
                source_digest = recorded
                (case / "sql.json").write_text(json.dumps(variants[label]))
                record(env, type="case", variant=label, limit=limit, path=str(case), source_sha256=recorded)
                path = results / f"{limit}-{label}.jsonl"
                with path.open("x") as output, path.with_suffix(".stderr").open("x") as errors:
                    cmd = ["systemd-run", "--user", "--scope", "--quiet",
                           f"--unit=nq-expiry-bench-{case.name.removeprefix('nq-expiry-case-')}.scope",
                           "-p", f"MemoryMax={limit}", "-p", "MemorySwapMax=0", "-p", "CPUQuota=200%",
                           "--", "env", f"TMPDIR={case}", sys.executable, "-I", __file__,
                           "__worker", limit, str(args.passes), args.phase]
                    run(*cmd, cwd=case, stdout=output, stderr=errors)
                rows = [json.loads(line) for line in path.read_text().splitlines()]
                passes = [row for row in rows if row["type"] == "pass"]
                if [row["state"] for row in passes] != ["cold", "warm-up"] + ["measured"] * args.passes:
                    raise ValueError("case did not record every required pass")
                for row in passes:
                    if expected_links is None:
                        expected_links = row["links_sha256"]
                    if expected_links != row["links_sha256"]:
                        raise ValueError("expiry link result changed between passes or cases")
                shutil.rmtree(case)
                record(env, type="case_complete", variant=label, limit=limit, output=path.name)
        record(env, type="complete")


def main():
    if len(sys.argv) == 5 and sys.argv[1] == "__worker":
        worker(sys.argv[2], int(sys.argv[3]), sys.argv[4])
        return
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=pathlib.Path, help="offline SQLite snapshot")
    parser.add_argument("--scratch-root", required=True, type=pathlib.Path)
    parser.add_argument("--limits", choices=LIMITS, nargs="+", default=["3G", "4G", "5G", "6G", "8G"])
    parser.add_argument("--passes", type=int, default=10, help="measured passes after cold and warm-up")
    parser.add_argument("--before", default="4f0c634", help="NQ source revision for the pass")
    parser.add_argument("--after", default="HEAD", help="NQ source revision for the paired pass")
    parser.add_argument("--compare", action="store_true")
    parser.add_argument("--phase", choices=["full", "links"], default="full",
                        help="selected SQL suite, or only the link-selection query")
    parser.add_argument("--smoke", action="store_true", help="allow fewer than 10 passes")
    driver(parser.parse_args())


if __name__ == "__main__":
    main()
