"""Offline tests for nq-package-readmit: rotation only when the package explains the whole drift.

The tool is loaded as a module with every host command stubbed (dpkg, systemctl,
the transient nq runs), so nothing touches the host. Run: python3 -m pytest -q packaging/tools/tests
"""
import importlib.machinery
import importlib.util
import json
import os
import sys

import pytest

TOOL = os.path.join(os.path.dirname(__file__), "..", "nq-package-readmit")
EVALUATOR = "sha256:" + "e" * 64
ADMITTED_EVALUATOR = "sha256:" + "d" * 64
CURRENT = "sha256:" + "c" * 64
EVALUATOR_DIAGNOSTIC = (f"evaluator artifact drift: admitted {ADMITTED_EVALUATOR}, "
                        f"running {EVALUATOR}")
HELPER = "/usr/lib/nq/helpers/nq-host-resource-helper"
SITE = "/etc/nq/site/thresholds.conf"
OWNERS = {HELPER: "nq-ng", "/usr/bin/nq": "nq-ng", "/usr/bin/python3.10": "python3.10",
          "/usr/lib/x86_64-linux-gnu/libc.so.6": "libc6"}


def load(monkeypatch, doctor_reports, rotations):
    loader = importlib.machinery.SourceFileLoader("nq_package_readmit", TOOL)
    spec = importlib.util.spec_from_loader(loader.name, loader)
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)

    class Result:
        def __init__(self, stdout="", returncode=0):
            self.stdout, self.returncode, self.stderr = stdout, returncode, ""

    def run(argv, check=True):
        if argv[:2] == ["dpkg-query", "-W"]:
            return Result("0.2.6+test")
        if argv[:2] == ["dpkg", "--verify"]:
            return Result("")
        raise AssertionError(f"unexpected command {argv}")

    def nq_as_unit(props, args, workdir, name):
        if "doctor" in args:
            assert args[-2:] == ["doctor", "--admissions-only"], args
            return 1, json.dumps({"schema": "nq.admission_doctor.v1",
                                  "instances": [doctor_reports.pop(0)]}), ""
        if "rotate" in args:
            index = args.index("rotate")
            rotations.append(args[index + 1])
            assert args[index + 2:] == ["--expect-execution", CURRENT], args
            return 0, json.dumps({"outcome": "activated"}), ""
        raise AssertionError(f"unexpected nq {args}")

    monkeypatch.setattr(module, "run", run)
    monkeypatch.setattr(module, "nq_as_unit", nq_as_unit)
    monkeypatch.setattr(module, "package_owner", lambda path: OWNERS.get(path))
    monkeypatch.setattr(module, "sha256", lambda path: EVALUATOR)
    monkeypatch.setattr(module, "unit_properties",
                        lambda unit: {"User": "nq", "ActiveState": "inactive", "LoadState": "loaded"})
    monkeypatch.setattr(module.os, "geteuid", lambda: 0)
    return module


def difference(component, path, field="sha256"):
    return {"component": component, "path": path, "field": field,
            "admitted": "sha256:" + "a" * 64, "current": "sha256:" + "b" * 64}


def instance(execution, evaluator_drift=True, **flags):
    report = {"schema": "nq.admission_drift.v1", "instance_id": "fs", "config_differs": False,
              "profile_differs": False, "protocol_differs": False,
              "capabilities_escape_ceiling": False, "conformance_differs": False,
              "execution": execution, "current_execution_digest": CURRENT}
    report.update(flags)
    healthy = not execution and not any(flags.values())
    return {"instance_id": "fs", "state": "healthy" if healthy else "failed",
            "diagnostic": None if healthy else f"binary drift for {HELPER}: sha256",
            "evaluator_binding": ({"state": "drift", "diagnostic": EVALUATOR_DIAGNOSTIC}
                                  if evaluator_drift else {"state": "current"}),
            "binding_differences": report}


def run_tool(module, monkeypatch, tmp_path, *extra):
    receipt = tmp_path / "receipt.json"
    monkeypatch.setattr(sys, "argv", ["nq-package-readmit", "--config", "/etc/nq/nq.toml",
                                      "--unit", "nqd.service", "--receipt", str(receipt), *extra])
    status = module.main()
    return status, json.loads(receipt.read_text())


def test_package_helper_change_with_a_changed_site_file_refuses_and_rotates_nothing(
        monkeypatch, tmp_path):
    rotations = []
    drifted = instance([difference("root", HELPER), difference("execution_chain[1]", SITE)])
    module = load(monkeypatch, [drifted], rotations)
    status, receipt = run_tool(module, monkeypatch, tmp_path, "--apply")
    assert status == 3 and receipt["outcome"] == "refused"
    assert rotations == []
    (plan,) = receipt["plan"]
    assert plan["classification"] == "blocked"
    assert any(SITE in reason for reason in plan["reasons"])
    # The receipt keeps the whole difference, both components.
    assert [d["path"] for d in plan["differences"]["execution"]] == [HELPER, SITE]


def test_only_package_helper_bytes_and_evaluator_rotate(monkeypatch, tmp_path):
    rotations = []
    drifted = instance([difference("root", HELPER), difference("root", HELPER, "size")],
                       conformance_differs=True)
    module = load(monkeypatch, [drifted, instance([], evaluator_drift=False)], rotations)
    status, receipt = run_tool(module, monkeypatch, tmp_path, "--apply")
    assert status == 0, receipt
    assert rotations == ["fs"]
    assert receipt["plan"][0]["classification"] == "package_drift"


@pytest.mark.parametrize("execution,flags,evaluator_drift", [
    ([difference("root", HELPER, "mode")], {}, True),
    ([difference("root", HELPER, "owner")], {}, True),
    ([difference("execution_chain[0]", "/usr/bin/python3.10")], {}, True),
    ([difference("startup_runtime.artifact", "/usr/lib/x86_64-linux-gnu/libc.so.6")], {}, True),
    ([difference("root", HELPER, "working_directory_identity")], {}, True),
    ([], {"config_differs": True}, True),
    ([], {"capabilities_escape_ceiling": True}, True),
    ([], {"profile_differs": True}, False),
])
def test_unexplained_differences_block(monkeypatch, tmp_path, execution, flags, evaluator_drift):
    rotations = []
    module = load(monkeypatch, [instance(execution, evaluator_drift, **flags)], rotations)
    status, receipt = run_tool(module, monkeypatch, tmp_path, "--apply")
    assert status == 3 and rotations == []
    assert receipt["plan"][0]["classification"] == "blocked"


def test_missing_whole_difference_report_blocks(monkeypatch, tmp_path):
    rotations = []
    drifted = instance([difference("root", HELPER)])
    drifted["binding_differences"] = {"unavailable": "helper cannot be resolved"}
    module = load(monkeypatch, [drifted], rotations)
    status, receipt = run_tool(module, monkeypatch, tmp_path, "--apply")
    assert status == 3 and rotations == []
    assert "unavailable" in receipt["plan"][0]["reasons"][0]


def test_byte_identical_reinstall_has_nothing_to_rotate(monkeypatch, tmp_path):
    rotations = []
    module = load(monkeypatch, [instance([], evaluator_drift=False)], rotations)
    status, receipt = run_tool(module, monkeypatch, tmp_path, "--apply")
    assert status == 0 and rotations == []
    assert receipt["plan"][0]["classification"] == "unchanged"


def test_success_receipt_keeps_the_admitted_and_running_evaluator_digests(monkeypatch, tmp_path):
    rotations = []
    drifted = instance([difference("root", HELPER)])
    module = load(monkeypatch, [drifted, instance([], evaluator_drift=False)], rotations)
    status, receipt = run_tool(module, monkeypatch, tmp_path, "--apply")
    assert status == 0 and rotations == ["fs"]
    (plan,) = receipt["plan"]
    assert plan["evaluator_binding"]["diagnostic"] == EVALUATOR_DIAGNOSTIC
    assert any(ADMITTED_EVALUATOR in r and EVALUATOR in r for r in plan["reasons"])
    assert receipt["rotations"][0]["expected_execution"] == CURRENT


@pytest.mark.parametrize("evaluator", [
    {"state": "unverified", "diagnostic": "store unreadable"},
    {"state": "drift", "diagnostic": f"admitted {ADMITTED_EVALUATOR}, running sha256:{'f' * 64}"},
])
def test_refusal_receipt_records_every_reported_difference(monkeypatch, tmp_path, evaluator):
    rotations = []
    drifted = instance([difference("root", HELPER), difference("execution_chain[1]", SITE)])
    drifted["evaluator_binding"] = evaluator
    module = load(monkeypatch, [drifted], rotations)
    status, receipt = run_tool(module, monkeypatch, tmp_path, "--apply")
    assert status == 3 and rotations == []
    (plan,) = receipt["plan"]
    assert plan["classification"] == "blocked"
    assert plan["evaluator_binding"] == evaluator
    assert [d["path"] for d in plan["differences"]["execution"]] == [HELPER, SITE]
    assert any(SITE in reason for reason in plan["reasons"])
    assert any(evaluator["diagnostic"] in reason for reason in plan["reasons"])


def test_missing_current_execution_digest_blocks(monkeypatch, tmp_path):
    rotations = []
    drifted = instance([difference("root", HELPER)])
    del drifted["binding_differences"]["current_execution_digest"]
    module = load(monkeypatch, [drifted], rotations)
    status, receipt = run_tool(module, monkeypatch, tmp_path, "--apply")
    assert status == 3 and rotations == []


def test_post_rotation_drift_receipt_records_every_reported_difference(monkeypatch, tmp_path):
    # The package-only rotation commits; a site writer then changes the
    # fixed-argument file before doctor-after. The tool refuses, and the
    # residual entry keeps doctor's whole report, not just the reasons.
    rotations = []
    residual_doctor = instance([difference("execution_chain[1]", SITE)], evaluator_drift=False)
    module = load(monkeypatch, [instance([difference("root", HELPER)]), residual_doctor], rotations)
    status, receipt = run_tool(module, monkeypatch, tmp_path, "--apply")
    assert status == 3 and receipt["outcome"] == "refused" and rotations == ["fs"]
    (residual,) = receipt["after"]["residual"]
    assert residual["classification"] == "blocked"
    (site,) = residual["differences"]["execution"]
    assert site["path"] == SITE and site["admitted"] and site["current"]
    assert residual["admission_diagnostic"] == residual_doctor["diagnostic"]
    assert residual["evaluator_binding"] == {"state": "current"}


def _limit_module(tmp_path, name):
    loader = importlib.machinery.SourceFileLoader(name, TOOL)
    spec = importlib.util.spec_from_loader(loader.name, loader)
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    seen = []

    class Result:
        returncode, stdout, stderr = 0, "", ""

    def run(argv, check=True):
        seen.append(argv)
        for stream in ("out", "err"):
            (tmp_path / f"probe.{stream}").write_text("")
        return Result()

    module.run = run
    return module, seen


@pytest.mark.parametrize("hard,soft,expected", [
    ("8589934592", "8589934592", "8589934592:8589934592"),
    ("infinity", "infinity", "infinity:infinity"),
    ("8589934592", "1073741824", "1073741824:8589934592"),
])
def test_nq_runs_under_the_store_units_soft_and_hard_file_size_limits(tmp_path, hard, soft, expected):
    # nq refuses a store whose capacity envelope exceeds the current per-file
    # limit (Labelwatch Ops runs under LimitFSIZE=8G), so the transient unit
    # carries the store unit's limits, soft and hard, rather than a fixed one.
    module, seen = _limit_module(tmp_path, "nq_package_readmit_limit")
    module.nq_as_unit({"User": "nq", "LimitFSIZE": hard, "LimitFSIZESoft": soft},
                      ["--json", "doctor"], str(tmp_path), "probe")
    (argv,) = seen
    limits = [argv[i + 1] for i, a in enumerate(argv) if a == "--property" and argv[i + 1].startswith("LimitFSIZE=")]
    assert limits == [f"LimitFSIZE={expected}"]


@pytest.mark.parametrize("props", [{}, {"LimitFSIZE": "8589934592"}, {"LimitFSIZESoft": "8589934592"},
                                   {"LimitFSIZE": "8G", "LimitFSIZESoft": "8G"}, {"LimitFSIZE": "", "LimitFSIZESoft": ""}])
def test_a_missing_or_unparsed_file_size_limit_refuses_instead_of_substituting(tmp_path, props):
    module, seen = _limit_module(tmp_path, "nq_package_readmit_nolimit")
    with pytest.raises(module.Refusal):
        module.nq_as_unit({"User": "nq", **props}, ["--json", "doctor"], str(tmp_path), "probe")
    assert seen == []


def test_a_doctor_report_without_the_admission_scope_schema_refuses(monkeypatch):
    module = load(monkeypatch, [], [])
    monkeypatch.setattr(module, "nq_as_unit", lambda *a: (1, json.dumps({"instances": []}), ""))
    with pytest.raises(module.Refusal):
        module.doctor("/etc/nq/nq.toml", {"User": "nq"}, "/nonexistent", "doctor-before")


@pytest.mark.parametrize("omit", ["config_differs", "capabilities_escape_ceiling", "profile_differs",
                                  "protocol_differs", "conformance_differs", "execution"])
def test_an_omitted_difference_fact_blocks_instead_of_meaning_no_difference(monkeypatch, omit):
    # Codex 2026-12-11: an omitted flag or execution list used to read as "no difference".
    module = load(monkeypatch, [], [])
    drifted = instance([difference("root", HELPER)])
    del drifted["binding_differences"][omit]
    classification, reasons, _ = module.classify(drifted, EVALUATOR)
    assert classification == "blocked"
    assert any("omits" in reason and omit in reason for reason in reasons)


@pytest.mark.parametrize("report", [{"schema": "nq.admission_doctor.v1"},
                                    {"schema": "nq.admission_doctor.v1", "instances": []},
                                    {"schema": "nq.admission_doctor.v1", "instances": [{"state": "healthy"}]}])
def test_a_report_without_instances_refuses_before_rotation(monkeypatch, tmp_path, report):
    module = load(monkeypatch, [], [])
    monkeypatch.setattr(module, "doctor", lambda *a: report)
    status, receipt = run_tool(module, monkeypatch, tmp_path, "--apply")
    assert status == 3 and receipt["outcome"] == "refused"
    assert "rotations" not in receipt
