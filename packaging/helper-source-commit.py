#!/usr/bin/env python3
"""Select the helper source commit for a release build (packaging/build-jammy-deb.sh).

Usage: helper-source-commit.py REPO RELEASE_COMMIT SRC_ROOT BUILD_ROOT DEPINFO...

The packaged helpers embed a source commit (`--build-info`). If that were the
release commit, every release would change every helper's bytes, and every
admission that binds a helper would drift on upgrade even when the helper's
source did not change. Instead the helpers embed the newest commit at which
their own source closure is the release's:

- The closure is what the compiler and Cargo record they read: every path in
  the helpers' Cargo dep-info files (DEPINFO, written by a build of the
  helpers alone from the release tree, exported at SRC_ROOT and mounted at
  BUILD_ROOT inside the build container). That includes
  include_bytes! inputs outside the crates and build-script rerun inputs. To
  it the recipe adds the workspace manifest, lockfile, toolchain file and the
  build recipe itself. Paths outside BUILD_ROOT (registry sources) are pinned
  by Cargo.lock.
- Listed files must be byte-identical between the selected commit and the
  release. A listed directory (a build script that scans a directory) must
  have no file added or removed under it, since a scan can see a new file.
- The selected commit must be an ancestor of the release.

If no earlier commit qualifies, the release commit itself is selected, which
is the previous behaviour. The recipe then rebuilds the helpers from the
selected commit's own tree and requires byte-identical output, so a closure
this script missed cannot go unnoticed.

Prints one JSON document: commit, files, directories and a digest of the
closure listing.
"""
import hashlib
import json
import os
import subprocess
import sys

# Inputs that shape every helper's bytes but need not appear in dep-info.
FIXED = ("Cargo.toml", "Cargo.lock", "rust-toolchain.toml", "packaging/build-jammy-deb.sh")


def git(repo, *args, check=True):
    result = subprocess.run(["git", "-C", repo, *args], capture_output=True, text=True)
    if check and result.returncode != 0:
        raise SystemExit(f"git {' '.join(args)} exited {result.returncode}: {result.stderr.strip()}")
    return result


def depinfo_paths(path):
    """Every dependency path of a Cargo dep-info file (make syntax, escaped spaces)."""
    text = open(path, encoding="utf-8").read().replace("\\\n", " ")
    paths = []
    for line in text.splitlines():
        if ":" not in line:
            continue
        _, _, deps = line.partition(": ")
        token, escaped = "", False
        for char in deps + " ":
            if escaped:
                token += char
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == " ":
                if token:
                    paths.append(token)
                token = ""
            else:
                token += char
    return paths


def closure(src_root, build_root, depinfos):
    files, directories = set(FIXED), set()
    prefix = build_root.rstrip("/") + "/"
    for depinfo in depinfos:
        for path in depinfo_paths(depinfo):
            if not path.startswith(prefix):
                continue
            relative = os.path.normpath(path[len(prefix):])
            if relative.startswith(".."):
                raise SystemExit(f"dep-info path escapes the source tree: {path}")
            host = os.path.join(src_root, relative)
            if os.path.islink(host):
                raise SystemExit(f"dep-info path is a symlink in the source tree: {relative}")
            (directories if os.path.isdir(host) else files).add(relative)
    return sorted(files), sorted(directories)


def unchanged(repo, older, newer, files, directories):
    """True if files are identical and no file was added or removed under directories."""
    if files and git(repo, "diff", "--quiet", "--no-renames", older, newer, "--", *files, check=False).returncode != 0:
        return False
    if directories and git(repo, "diff", "--quiet", "--no-renames", "--diff-filter=AD", older, newer, "--",
                           *directories, check=False).returncode != 0:
        return False
    return True


def select(repo, release, files, directories):
    release = git(repo, "rev-parse", "--verify", release + "^{commit}").stdout.strip()
    selected = release
    for candidate in git(repo, "rev-list", release, "--", *files, *directories).stdout.split():
        parents = git(repo, "rev-parse", candidate + "^@").stdout.split()
        if not parents or any(not unchanged(repo, parent, candidate, files, directories) for parent in parents):
            selected = candidate
            break
    ancestor = git(repo, "merge-base", "--is-ancestor", selected, release, check=False).returncode == 0
    if not (ancestor and unchanged(repo, selected, release, files, directories)):
        selected = release
    return release, selected


def main(argv):
    if len(argv) < 6:
        print(__doc__.split("\n\n")[1], file=sys.stderr)
        return 2
    repo, release, src_root, build_root, depinfos = argv[1], argv[2], argv[3], argv[4], argv[5:]
    files, directories = closure(src_root, build_root, depinfos)
    missing = [f for f in files if not os.path.isfile(os.path.join(src_root, f))]
    if missing:
        raise SystemExit(f"closure files missing from the source tree: {missing}")
    release, selected = select(repo, release, files, directories)
    listing = json.dumps({"files": files, "directories": directories}, sort_keys=True).encode()
    print(json.dumps({"schema": "nq.helper_source_closure.v1", "release_commit": release,
                      "commit": selected, "files": files, "directories": directories,
                      "closure_digest": "sha256:" + hashlib.sha256(listing).hexdigest()},
                     indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
