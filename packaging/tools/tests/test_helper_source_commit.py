"""Offline tests for packaging/helper-source-commit.py on a throwaway git repository.

Run: python3 -m pytest -q packaging/tools/tests
"""
import importlib.machinery
import importlib.util
import json
import os
import subprocess

import pytest

SCRIPT = os.path.join(os.path.dirname(__file__), "..", "..", "helper-source-commit.py")


def module():
    loader = importlib.machinery.SourceFileLoader("helper_source_commit", SCRIPT)
    spec = importlib.util.spec_from_loader(loader.name, loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


def git(repo, *args):
    return subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, text=True).stdout.strip()


def commit(repo, files, message, remove=()):
    for path, text in files.items():
        target = repo / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text)
    for path in remove:
        (repo / path).unlink()
    git(repo, "add", "-A")
    git(repo, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-q", "-m", message)
    return git(repo, "rev-parse", "HEAD")


@pytest.fixture
def repo(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    git(repo, "init", "-q")
    return repo


BASE = {"Cargo.toml": "[workspace]\n", "Cargo.lock": "lock\n", "rust-toolchain.toml": "1.94.0\n",
        "packaging/build-jammy-deb.sh": "recipe\n", "crates/helper/src/main.rs": "fn main(){}\n",
        "crates/proto/src/lib.rs": "pub fn p(){}\n", "protocol/fixtures/manifest.json": "{}\n",
        "crates/core/src/lib.rs": "pub fn c(){}\n", "docs/OPERATIONS.md": "docs\n"}
FILES = ["crates/helper/src/main.rs", "crates/proto/src/lib.rs", "protocol/fixtures/manifest.json"]


def select(repo, release, directories=()):
    mod = module()
    listed = sorted(set(FILES) | set(mod.FIXED))
    return mod.select(str(repo), release, listed, sorted(directories))[1]


def test_unrelated_changes_keep_the_helper_commit(repo):
    first = commit(repo, BASE, "base")
    commit(repo, {"docs/OPERATIONS.md": "more docs\n"}, "docs")
    release = commit(repo, {"crates/core/src/lib.rs": "pub fn c2(){}\n"}, "core change")
    assert select(repo, release) == first


def test_a_change_to_an_included_file_outside_the_crates_moves_the_helper_commit(repo):
    commit(repo, BASE, "base")
    changed = commit(repo, {"protocol/fixtures/manifest.json": "{\"v\":2}\n"}, "fixture")
    release = commit(repo, {"docs/OPERATIONS.md": "x\n"}, "docs")
    assert select(repo, release) == changed


@pytest.mark.parametrize("path", ["Cargo.lock", "packaging/build-jammy-deb.sh", "rust-toolchain.toml"])
def test_fixed_inputs_are_part_of_the_closure(repo, path):
    commit(repo, BASE, "base")
    changed = commit(repo, {path: "changed\n"}, "fixed input")
    release = commit(repo, {"docs/OPERATIONS.md": "x\n"}, "docs")
    assert select(repo, release) == changed


def test_a_file_added_or_removed_under_a_scanned_directory_moves_the_helper_commit(repo):
    commit(repo, BASE, "base")
    commit(repo, {"crates/core/src/lib.rs": "modified only\n"}, "modify under scanned dir")
    added = commit(repo, {"crates/new/Cargo.toml": "[package]\n"}, "add a manifest")
    release = commit(repo, {"docs/OPERATIONS.md": "x\n"}, "docs")
    assert select(repo, release, directories=["crates"]) == added
    removed = commit(repo, {}, "remove it", remove=["crates/new/Cargo.toml"])
    release = commit(repo, {"docs/OPERATIONS.md": "y\n"}, "docs")
    assert select(repo, release, directories=["crates"]) == removed


def test_the_release_commit_is_selected_when_it_changed_the_closure(repo):
    commit(repo, BASE, "base")
    release = commit(repo, {"crates/helper/src/main.rs": "fn main(){1;}\n"}, "helper change")
    assert select(repo, release) == release


def test_depinfo_closure_maps_the_build_root_and_ignores_registry_and_generated_paths(tmp_path):
    mod = module()
    src = tmp_path / "src"
    for path in ("crates/helper/src/main.rs", "protocol/fixtures/a b.json", "crates/helper/Cargo.toml"):
        (src / path).parent.mkdir(parents=True, exist_ok=True)
        (src / path).write_text("x")
    (src / "crates" / "other").mkdir(parents=True)
    depinfo = tmp_path / "helper.d"
    depinfo.write_text("/build/release/helper: /src/crates/helper/src/main.rs /src/protocol/fixtures/a\\ b.json \\\n"
                       " /cargo/registry/src/x/lib.rs /build/release/build/out/gen.rs /src/crates\n")
    files, directories = mod.closure(str(src), "/src", [str(depinfo)])
    assert "crates/helper/src/main.rs" in files and "protocol/fixtures/a b.json" in files
    assert set(mod.FIXED) <= set(files)
    assert not any(f.startswith(("cargo", "build")) for f in files)
    assert directories == ["crates"]


def test_main_prints_the_closure_record(repo, tmp_path, capsys):
    first = commit(repo, BASE, "base")
    release = commit(repo, {"docs/OPERATIONS.md": "x\n"}, "docs")
    depinfo = tmp_path / "helper.d"
    depinfo.write_text("/build/release/helper: " + " ".join("/src/" + f for f in FILES) + "\n")
    assert module().main(["x", str(repo), release, str(repo), "/src", str(depinfo)]) == 0
    record = json.loads(capsys.readouterr().out)
    assert record["schema"] == "nq.helper_source_closure.v1"
    assert record["release_commit"] == release and record["commit"] == first
    assert record["closure_digest"].startswith("sha256:")
