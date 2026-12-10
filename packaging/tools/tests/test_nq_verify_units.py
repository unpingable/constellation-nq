"""Offline tests for nq-verify-units: overrides staged on disk but not yet loaded are findings."""
import importlib.machinery
import importlib.util
import os

import pytest

TOOL = os.path.join(os.path.dirname(__file__), "..", "nq-verify-units")


def load(monkeypatch, tmp_path, loaded_dropins):
    loader = importlib.machinery.SourceFileLoader("nq_verify_units", TOOL)
    spec = importlib.util.spec_from_loader(loader.name, loader)
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    etc, lib = tmp_path / "etc", tmp_path / "lib"
    etc.mkdir()
    lib.mkdir()
    monkeypatch.setattr(module, "SEARCH_PATH", [str(etc), str(lib)])
    fragment = etc / "nqd-ops.service"
    fragment.write_text("[Service]\nExecStart=/usr/bin/nqd --config=/etc/nq/nqd-ops.toml\n")
    props = {"LoadState": "loaded", "ActiveState": "inactive", "FragmentPath": str(fragment),
             "DropInPaths": " ".join(loaded_dropins), "NeedDaemonReload": "no",
             "ExecStart": "{ path=/usr/bin/nqd ; argv[]=/usr/bin/nqd --config=/etc/nq/nqd-ops.toml ; ignore_errors=no }",
             "User": "nq", "Group": "nq"}
    monkeypatch.setattr(module, "show", lambda unit: props)
    return module, etc, fragment


def declaration(fragment, drop_ins=()):
    return {"unit": "nqd-ops.service", "fragment": str(fragment),
            "fragment_sha256": "sha256:" + __import__("hashlib").sha256(fragment.read_bytes()).hexdigest(),
            "drop_ins": list(drop_ins),
            "exec_start": [["/usr/bin/nqd", "--config=/etc/nq/nqd-ops.toml"]],
            "user": "nq", "group": "nq"}


def test_drop_in_written_without_daemon_reload_is_reported(monkeypatch, tmp_path):
    module, etc, fragment = load(monkeypatch, tmp_path, loaded_dropins=[])
    staged = etc / "nqd-ops.service.d"
    staged.mkdir()
    (staged / "60-staged.conf").write_text("[Service]\nEnvironmentFile=-/etc/default/nq-staged\n")
    findings = []
    module.verify_unit(declaration(fragment), "nq-ng", set(), findings, static=True)
    kinds = {(f["finding"], str(f["detail"] if isinstance(f["detail"], str) else f["detail"].get("path")))
             for f in findings}
    assert ("undeclared_drop_in", str(staged / "60-staged.conf")) in kinds
    assert ("drop_in_not_loaded", str(staged / "60-staged.conf")) in kinds
    assert ("undeclared_environment_file", "/etc/default/nq-staged") in kinds


def test_prefix_and_type_drop_in_directories_are_inventoried(monkeypatch, tmp_path):
    module, etc, _ = load(monkeypatch, tmp_path, loaded_dropins=[])
    for directory in ("nqd-.service.d", "service.d"):
        (etc / directory).mkdir()
        (etc / directory / "10-x.conf").write_text("[Service]\n")
    assert module.disk_dropins("nqd-ops.service") == sorted(
        [str(etc / "nqd-.service.d" / "10-x.conf"), str(etc / "service.d" / "10-x.conf")])


def test_higher_priority_fragment_on_disk_is_reported(monkeypatch, tmp_path):
    module, etc, fragment = load(monkeypatch, tmp_path, loaded_dropins=[])
    lib_fragment = tmp_path / "lib" / "nqd-ops.service"
    lib_fragment.write_text(fragment.read_text())
    findings = []
    module.verify_unit(declaration(lib_fragment), "nq-ng", set(), findings, static=True)
    assert any(f["finding"] == "fragment_on_disk_differs" for f in findings)


def test_declared_loaded_state_matches(monkeypatch, tmp_path):
    module, etc, fragment = load(monkeypatch, tmp_path, loaded_dropins=[])
    findings = []
    module.verify_unit(declaration(fragment), "nq-ng", set(), findings, static=True)
    assert findings == []


def test_declared_wildcard_environment_file_is_refused(monkeypatch, tmp_path):
    module, etc, fragment = load(monkeypatch, tmp_path, loaded_dropins=[])
    drop_dir = etc / "nqd-ops.service.d"
    drop_dir.mkdir()
    drop_in = drop_dir / "40-env.conf"
    drop_in.write_text("[Service]\nEnvironmentFile=-/etc/nq/x.d/*.conf\n")
    props = module.show("nqd-ops.service")
    props["DropInPaths"] = str(drop_in)
    props["EnvironmentFiles"] = "/etc/nq/x.d/*.conf (ignore_errors=yes)"
    digest = "sha256:" + __import__("hashlib").sha256(drop_in.read_bytes()).hexdigest()
    declared = declaration(fragment, [{"path": str(drop_in), "sha256": digest}])
    declared["environment_files"] = [{"path": "/etc/nq/x.d/*.conf", "sha256": None}]
    findings = []
    module.verify_unit(declared, "nq-ng", set(), findings, static=True)
    assert [f["finding"] for f in findings] == ["unsupported_environment_file_wildcard"]
    assert findings[0]["detail"] == "/etc/nq/x.d/*.conf"


def test_capture_refuses_a_wildcard_environment_file(monkeypatch, tmp_path):
    module, etc, fragment = load(monkeypatch, tmp_path, loaded_dropins=[])
    drop_dir = etc / "nqd-ops.service.d"
    drop_dir.mkdir()
    (drop_dir / "40-env.conf").write_text("[Service]\nEnvironmentFile=-/etc/nq/x.d/*.conf\n")
    monkeypatch.setattr(module, "package_owner", lambda path: None)
    with pytest.raises(OSError, match="wildcard"):
        module.capture(["nqd-ops.service"], "nq-ng")
