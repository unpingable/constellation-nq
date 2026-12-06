"""Run the shipped expiry CLI against private copies, under measured cgroups."""

import argparse
from contextlib import closing
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time

# Share the SQLite copy and cgroup verification used by the SQL benchmark.
sys.path.insert(0, str(Path(__file__).resolve().parent))
from expiry_pass_bench import (  # noqa: E402
    cgroup, cold_inode, copy_snapshot, digest, kv, record, require_snapshot, run,
)

HORIZON = 604800
QUANTUM = dt.timedelta(hours=1)
WATERMARK = ".validation-watermark.json"
RETENTION_FIELDS = ("generation", "evaluation_floor", "report_floor", "intake_floor", "status_floor")
RUST = "1.94.0"


def metadata(db, *, quiescent=False):
    suffix = "?mode=ro&immutable=1" if quiescent else "?mode=ro"
    with closing(sqlite3.connect(db.as_uri() + suffix, uri=True)) as connection:
        *floors, lineage, cutoff, raw = connection.execute(
            f"SELECT {', '.join(RETENTION_FIELDS)}, lineage_floors_json, cutoff, capacity_json "
            "FROM retention_state WHERE singleton=1"
        ).fetchone()
    envelope = json.loads(raw)
    if envelope["policy"]["horizon_seconds"] != HORIZON:
        raise ValueError("the captured store must have a seven-day admitted horizon")
    witness = dict(zip(RETENTION_FIELDS, floors, strict=True))
    witness["lineage_floors_digest"] = "sha256:" + hashlib.sha256(lineage).hexdigest()
    return witness, cutoff, envelope


def config_file(case):
    _, _, envelope = metadata(case / "nq.db", quiescent=True)
    policy = envelope["policy"]
    config = case / "nq.toml"
    with config.open("x") as output:
        print('schema = "nq.config.v1"', file=output)
        for setting, name in {
            "database_path": "nq.db", "socket_path": "unused.sock",
            "admissions_dir": "admissions", "helper_runtime_dir": "helpers",
        }.items():
            print(f"{setting} = {json.dumps(str(case / name), ensure_ascii=False)}", file=output)
        print(f"[retention]\nhorizon_seconds = {HORIZON}", file=output)
        if policy["byte_ceiling"] is not None:
            print(f'byte_ceiling = {policy["byte_ceiling"]}', file=output)
        if not policy["reserve_is_automatic"]:
            print(f'reserve_bytes = {policy["reserve_bytes"]}', file=output)
        print(f'auxiliary_bytes = {policy["auxiliary_bytes"]}', file=output)
    return config


def scope(name, limit, cmd, **kwargs):
    return run("systemd-run", "--user", "--scope", "-q", f"--unit={name}",
               "-p", f"MemoryMax={limit}", "-p", "MemorySwapMax=0",
               "nice", "-n", "10", "timeout", "5400", *map(str, cmd), **kwargs)


def parse_clock(value):
    stamp = dt.datetime.fromisoformat(value)
    if stamp.utcoffset() != dt.timedelta(0) or stamp.microsecond:
        raise ValueError("the benchmark clock must be UTC at whole-second precision")
    return stamp


def installed_toolchain():
    status = run("rustup", "show", capture_output=True).stdout
    host = re.search(r"^Default host: (\S+)$", status, re.MULTILINE)
    native = f"{RUST}-{host[1]}" if host else None
    if not native or native not in status.split():
        raise ValueError(f"install the native Rust {RUST} toolchain before benchmarking")
    cargo = run("rustup", "which", "--toolchain", native, "cargo",
                capture_output=True).stdout.strip()
    return Path(cargo).resolve(strict=True).parent


def ignore_symlinks(directory, members):
    return [member for member in members if (Path(directory) / member).is_symlink()]


def process_io(pid):
    try:
        return kv(Path(f"/proc/{pid}/io"))
    except PermissionError:
        # Linux can deny /proc/PID/io for an exited child even before reap.
        # A queued stderr line can reach the observer after that point.
        state = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[0]
        if state != "Z":
            raise
        return None


def measure(binary, config, cg, case, cycle, clock, faketime, fk_audit):
    env = {**os.environ, "NQ_DIAGNOSTIC_PHASE_TIMING": "1"}
    if clock is not None:
        env.update(LD_PRELOAD=str(faketime), TZ="UTC",
                   FAKETIME=clock.strftime("%Y-%m-%d %H:%M:%S"),
                   FAKETIME_DONT_FAKE_MONOTONIC="1", FAKETIME_DONT_RESET="1")
    before = kv(cg / "memory.events")
    memory_before = kv(cg / "memory.stat")
    active = {}
    finished = []
    audits = {"bounded": [], "full": []}
    last_io = None
    started = time.monotonic_ns()
    with ((case / f"{cycle}.stdout.json").open("x+") as stdout,
          (case / f"{cycle}.stderr.log").open("x") as stderr,
          (case / f"{cycle}.phases.jsonl").open("x") as phases):
        child = subprocess.Popen(
            [str(binary), "--config", str(config), "--json", "admin", "expire-due"],
            cwd=case, env=env, stdout=stdout, stderr=subprocess.PIPE, text=True,
        )
        try:
            for line in child.stderr:
                # Read as soon as stderr reports a phase boundary. This delta
                # is sampled and inclusive. The final per-process count is exact.
                sampled = process_io(child.pid)
                if sampled is not None:
                    last_io = sampled
                print(line, end="", file=stderr, flush=True)
                if not line.startswith("nq_phase "):
                    continue
                event = dict(item.split("=", 1) for item in line.split()[1:])
                if int(event["pid"]) != child.pid:
                    raise ValueError(f"phase emitted by unexpected process: {event}")
                key = int(event["id"])
                phase = event["phase"]
                state = event["event"]
                row = dict(event, read_bytes_at_sample=sampled and sampled["read_bytes"],
                           rchar_at_sample=sampled and sampled["rchar"])
                if state == "start":
                    if key in active:
                        raise ValueError(f"duplicate phase ID: {event}")
                    active[key] = (phase, sampled)
                elif state == "finish":
                    begin_phase, begin = active.pop(key)
                    if phase != begin_phase:
                        raise ValueError(f"phase endpoints disagree: {event}")
                    for field in ("read_bytes", "rchar"):
                        delta = sampled[field] - begin[field] if sampled and begin else None
                        if delta is not None and delta < 0:
                            raise ValueError(f"process I/O counter regressed: {event}")
                        row[f"sampled_{field}"] = delta
                    finished.append(phase)
                    for path, audit_phase in (
                            ("bounded", "expiry.bounded_foreign_key_check"),
                            ("full", "expiry.foreign_key_check")):
                        if phase == audit_phase:
                            audits[path].append(row["sampled_read_bytes"])
                elif state != "value" or key not in active:
                    raise ValueError(f"unexpected phase event: {event}")
                record(phases, **row)
            _, wait_status, usage = os.wait4(child.pid, 0)
            child.returncode = os.waitstatus_to_exitcode(wait_status)
        finally:
            if child.returncode is None:
                child.kill()
                child.wait()
            child.stderr.close()
        after = kv(cg / "memory.events")
        memory_after = kv(cg / "memory.stat")
        delta = {name: value - before[name] for name, value in after.items()}
        # Linux ru_inblock is read_bytes in 512-byte accounting units.
        read_bytes = usage.ru_inblock * 512
        record(phases, type="process", pid=child.pid, status=child.returncode,
               read_bytes=read_bytes, last_live_proc_io=last_io,
               elapsed_ns=time.monotonic_ns() - started, memory_events=delta,
               file_refaults=memory_after["workingset_refault_file"]
               - memory_before["workingset_refault_file"])
        if (child.returncode or delta["oom"] or delta["oom_kill"] or min(delta.values()) < 0
                or active or last_io is None or last_io["read_bytes"] > read_bytes):
            raise ValueError(f"failed or incomplete CLI observation in {case} cycle {cycle}")
        stdout.seek(0)
        report = json.load(stdout)
        if (report["schema"] != "nq.admin.expire_due.v1"
                or report["attempt"] != "completed"
                or report["scope"] != "engine_validated_expiry"
                or "core.expiry_attempt" not in finished or "expiry.snapshot_validation" not in finished):
            raise ValueError(f"CLI did not complete and commit an observed expiry: {report}")
        generations = report["generation_after"] - report["generation_before"]
        if generations <= 0 or any(finished.count(phase) != generations for phase in (
                "expiry.certificate_carry", "expiry.commit", "expiry.after_commit")):
            raise ValueError(f"phase stream does not account for all committed batches: {report}")
        if fk_audit != "any":
            other = "full" if fk_audit == "bounded" else "bounded"
            if (len(audits[fk_audit]) != generations or audits[other]
                    or any(sample is None for sample in audits[fk_audit])):
                raise ValueError(f"expected one {fk_audit} FK audit sample per committed batch: {audits}")
    return report, audits


def worker(binary, case, limit, cycles, first_clock, faketime, fk_audit):
    cg = cgroup(limit)
    db = case / "nq.db"
    witness, _, envelope = metadata(db, quiescent=True)
    if envelope["observed"]["device"] != db.stat().st_dev:
        raise ValueError("copy's capacity envelope has not been admitted on this device")
    clock = first_clock
    config = case / "nq.toml"
    with (case / "cycles.jsonl").open("x") as summary:
        resident, pages = cold_inode(db)
        record(summary, limit=limit, memory_max=(cg / "memory.max").read_text().strip(),
               memory_swap_max=(cg / "memory.swap.max").read_text().strip(),
               cold_resident_pages=resident, database_pages=pages)
        if resident:
            raise ValueError("private DB inode still has resident pages before cold control")
        for i in range(1, cycles + 1):
            report, audits = measure(binary, config, cg, case, i, clock, faketime, fk_audit)
            after, cutoff, _ = metadata(db)
            if (report["generation_before"] != witness["generation"]
                    or report["generation_after"] != after["generation"]
                    or (clock is not None
                        and dt.datetime.fromisoformat(cutoff) + dt.timedelta(seconds=HORIZON) != clock)):
                raise ValueError(f"CLI report does not match the committed boundary or clock: {report}")
            watermark = json.loads(Path(str(db) + WATERMARK).read_text())
            if watermark["retention"] != after or watermark["semantic"] is None:
                raise ValueError("expiry did not publish a semantic watermark for its generation")
            record(summary, cycle=i, clock=clock.isoformat() if clock else None,
                   fk_audit_sampled_read_bytes=audits, **report)
            witness = after
            if clock is not None:
                clock += QUANTUM
        record(summary, type="complete")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("snapshot", type=Path)
    parser.add_argument("--scratch-root", required=True, type=Path)
    parser.add_argument("--commit", required=True, help="exact 40-character NQ commit SHA")
    parser.add_argument("--limits", nargs="+", choices=("4G", "5G", "6G"), default=("4G", "5G", "6G"))
    parser.add_argument("--at", type=parse_clock, help="first CLI UTC instant, with an explicit UTC offset")
    parser.add_argument("--faketime", type=Path, help="absolute path to libfaketime.so.1")
    parser.add_argument("--cycles", type=int, default=1, help="number of CLI attempts, one logical hour apart")
    parser.add_argument("--expect-fk-audit", choices=("any", "bounded", "full"), default="any",
                        help="require the given audit path and an I/O sample for every batch")
    args = parser.parse_args()
    if not re.fullmatch(r"[0-9a-f]{40}", args.commit):
        parser.error("--commit must be a full lowercase SHA")
    if (args.at is None) != (args.faketime is None) or args.cycles < 1 or (args.cycles > 1 and not args.at):
        parser.error("a simulated clock requires --at and --faketime together, and --cycles >1 requires it")
    if args.faketime and (not args.faketime.is_absolute() or not args.faketime.is_file()):
        parser.error("--faketime must be an absolute library path")
    if len(args.limits) != len(set(args.limits)):
        parser.error("limit entries must be distinct")
    if any(name.startswith("FAKETIME") or name in ("LD_PRELOAD", "LD_AUDIT") for name in os.environ):
        parser.error("unset inherited loader and clock overrides")
    snapshot = args.snapshot.absolute()
    original = require_snapshot(snapshot)
    watermark = Path(str(snapshot) + WATERMARK)
    watermark_info = require_snapshot(watermark)
    root = args.scratch_root.resolve(strict=True)
    if not root.is_dir() or shutil.disk_usage(root).free < (len(args.limits) + 2) * original.st_size:
        parser.error("scratch root lacks space for private copies and build")
    repo = Path(__file__).resolve().parent.parent
    if run("git", "-C", str(repo), "cat-file", "-t", args.commit,
           capture_output=True).stdout.strip() != "commit":
        parser.error("--commit must identify a local commit object")
    toolchain_bin = installed_toolchain()

    output = Path(tempfile.mkdtemp(prefix="nq-expiry-cycle-", dir=root))
    print(output, flush=True)
    unit = "nq-expiry-bench-" + output.name
    source = output / "source"
    source.mkdir()
    archive = output / "source.tar"
    run("git", "-C", str(repo), "archive", "--format=tar", "-o", str(archive), args.commit)
    run("tar", "-xf", str(archive), "-C", str(source))
    cargo_home = output / "cargo-home"
    cached = Path(os.environ.get("CARGO_HOME", Path.home() / ".cargo")).resolve()
    # Only public registry material is copied. Cargo writes all cache state to
    # its private home, with networking disabled.
    for directory in ("cache", "index"):
        shutil.copytree(cached / "registry" / directory, cargo_home / "registry" / directory,
                        ignore=ignore_symlinks)
    target = output / "target"
    tmp = output / "tmp"
    tmp.mkdir()
    env = dict(os.environ, CARGO_HOME=str(cargo_home), CARGO_TARGET_DIR=str(target),
               TMPDIR=str(tmp), CARGO_NET_OFFLINE="true",
               PATH=str(toolchain_bin) + os.pathsep + os.environ["PATH"],
               RUSTC=str(toolchain_bin / "rustc"))
    for key in ("RUSTC_WRAPPER", "RUSTC_WORKSPACE_WRAPPER",
                "RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS"):
        env.pop(key, None)
    toolchain = run(str(toolchain_bin / "rustc"), "-vV", cwd=source, env=env,
                    capture_output=True).stdout.strip()
    with (output / "build.log").open("x") as log:
        scope(unit + "-build", "8G",
              [toolchain_bin / "cargo", "build", "--release", "--offline", "--locked", "-j", "4",
               "-p", "nq-app", "--bin", "nq"],
              cwd=source, env=env, stdout=log, stderr=subprocess.STDOUT)
    binary = target / "release/nq"
    with (output / "environment.jsonl").open("x") as log:
        private = output / "input.db"
        checksum = copy_snapshot(snapshot, private, original)
        mark = Path(str(private) + WATERMARK)
        mark_checksum = copy_snapshot(watermark, mark, watermark_info)
        witness, cutoff, envelope = metadata(private, quiescent=True)
        if json.loads(mark.read_text())["retention"] != witness:
            raise ValueError("input watermark does not match the snapshot's retention witness")
        record(log, type="input", commit=args.commit, rustc=toolchain, binary_sha256=digest(binary),
               input_sha256=checksum, watermark_sha256=mark_checksum, initial_witness=witness,
               initial_cutoff=cutoff, logical_bytes=original.st_size, limits=args.limits,
               faketime_sha256=digest(args.faketime) if args.faketime else None,
               first_clock=args.at.isoformat() if args.at else None)
        if envelope["observed"]["device"] != private.stat().st_dev:
            admitted = output / "admitted.db"
            with (output / "restore.log").open("x") as restore_log:
                scope(unit + "-restore", "8G", [binary, "restore", private, admitted],
                      cwd=output, env=env, stdout=restore_log, stderr=subprocess.STDOUT)
            require_snapshot(admitted)
            restored_witness, restored_cutoff, restored_envelope = metadata(admitted, quiescent=True)
            if (restored_witness, restored_cutoff, restored_envelope["observed"]["device"]) != (
                    witness, cutoff, admitted.stat().st_dev):
                raise ValueError("restore changed the retention boundary or failed to readmit")
            record(log, type="readmission", admitted_sha256=digest(admitted))
            private = admitted
        pristine = require_snapshot(private)
        for limit in args.limits:
            case = output / limit
            case.mkdir()
            copied = copy_snapshot(private, case / "nq.db", pristine)
            if copy_snapshot(mark, case / ("nq.db" + WATERMARK), require_snapshot(mark)) != mark_checksum:
                raise ValueError("watermark changed between copies")
            config_file(case)
            record(log, type="case", limit=limit, database_sha256=copied)
            scope(unit + "-" + limit, limit,
                  [sys.executable, "-IB", Path(__file__).resolve(), "_worker", binary, case, limit,
                   args.cycles, args.at.isoformat() if args.at else "-", args.faketime or "-", args.expect_fk_audit],
                  cwd=case, env=env)
        record(log, type="complete")


if __name__ == "__main__":
    try:
        if len(sys.argv) > 1 and sys.argv[1] == "_worker":
            _, _, binary, case, limit, cycles, stamp, library, fk_audit = sys.argv
            worker(Path(binary), Path(case), limit, int(cycles),
                   parse_clock(stamp) if stamp != "-" else None, Path(library), fk_audit)
        else:
            main()
    except (ValueError, OSError, subprocess.CalledProcessError, sqlite3.Error) as error:
        sys.exit(f"expiry-cycle benchmark incomplete: {error}")
