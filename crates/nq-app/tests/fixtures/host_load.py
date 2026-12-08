import datetime
import json
import os
import sys

request = json.load(sys.stdin)
echo = dict(request)
del echo["schema"]
with open(os.environ["NQ_TEST_LOAD_FILE"], "r", encoding="utf-8") as source:
    load = float(source.read().strip())
observed_at = (
    datetime.datetime.now(datetime.timezone.utc)
    .isoformat(timespec="microseconds")
    .replace("+00:00", "Z")
)
binding = request["binding"]
capabilities = request["granted_capabilities"]
report = {
    "schema": "nq.evidence_report.v1",
    "profile": request["profile"],
    "binding": binding,
    "observed_at": observed_at,
    "status": "complete",
    "coverage": [
        {"kind": "host_identity", "state": "complete"},
        {"kind": "uptime", "state": "complete"},
        {"kind": "load", "state": "complete"},
    ],
    "observations": [{
        "ordinal": 0,
        "kind": "host_snapshot",
        "subject": binding["subject"],
        "observed_at": observed_at,
        "payload": {
            "evidence_basis": {
                "scope": binding["scope"],
                "vantage": binding["vantage"],
                "access_path": "procfs_sysinfo",
                "basis": "kernel_snapshot",
                "regime": "normal",
                "capabilities_used": capabilities,
            },
            "hostname": "retention-lifecycle",
            "uptime_seconds": 3600,
            "cpu_count": 4,
            "load_1m": load,
        },
    }],
    "errors": [],
    "used_capabilities": capabilities,
    "backend": {
        "implementation": {"name": "retention-lifecycle-fixture", "version": "1"},
        "tools": [],
    },
}
if "NQ_TEST_CURSOR_LOG" in os.environ:
    cursor = (request.get("checkpoint") or {}).get("value", 0)
    with open(os.environ["NQ_TEST_CURSOR_LOG"], "a", encoding="utf-8") as log:
        log.write(f"{cursor}\n")
    report["next_checkpoint"] = {"value": cursor + 1}
response = {"schema": "nq.helper.response.v1", "echo": echo, "outcome": {"kind": "report", "report": report}}
json.dump(response, sys.stdout, sort_keys=True, separators=(",", ":"))
sys.stdout.write("\n")
