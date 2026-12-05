"""TV4 kiểm tra CLI thật và báo cáo bằng fixture offline."""
import json
from pathlib import Path
import runpy
import subprocess
import sys
import pytest
from security_engine.engine import FILES, decide
from security_engine.reporting import write_reports


def raw_reports(root, high=False):
    root.mkdir(parents=True, exist_ok=True)
    data = {
        "bandit": {"errors": [], "results": []},
        "pip-audit": {"dependencies": []},
        "gitleaks": {"version": "2.1.0", "runs": [{
            "tool": {"driver": {"name": "gitleaks"}}, "results": [],
        }]},
        "trivy": {"SchemaVersion": 2, "Results": []},
    }
    if high:
        data["gitleaks"]["runs"][0]["results"] = [{
            "ruleId": "offline-demo", "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": "app/mock.py"}, "region": {"startLine": 1},
            }}],
        }]
    for tool, filename in FILES.items():
        (root / filename).write_text(json.dumps(data[tool]))
    manifest = {"sources": {
        tool: {"ok": True, "version": "offline-fixture"} for tool in FILES
    }}
    (root / "manifest.json").write_text(json.dumps(manifest))


@pytest.mark.parametrize("high,code", [(False, 0), (True, 1)])
def test_cli_exit_and_reports(tmp_path, high, code):
    raw = tmp_path / "raw"
    raw_reports(raw, high)
    out = tmp_path / "out"
    result = subprocess.run([
        sys.executable, "-m", "security_engine", "--input", str(raw),
        "--policy", "policy.yaml", "--out", str(out),
    ], check=False, capture_output=True)
    assert result.returncode == code
    assert (out / "summary.md").exists()
    assert (out / "security.html").exists()
    assert json.loads((out / "decision.json").read_text())["exit_code"] == code


@pytest.mark.parametrize("error", ["missing", "invalid", "scanner", "yaml"])
def test_operational_error_blocks(tmp_path, error):
    raw = tmp_path / "raw"
    raw_reports(raw)
    policy = Path("policy.yaml")
    if error == "missing":
        (raw / "trivy.json").unlink()
    elif error == "invalid":
        (raw / "trivy.json").write_text("")
    elif error == "scanner":
        path = raw / "manifest.json"
        value = json.loads(path.read_text())
        value["sources"]["trivy"]["ok"] = False
        path.write_text(json.dumps(value))
    else:
        policy = tmp_path / "policy.yaml"
        policy.write_text("[")
    result = decide(raw, policy)
    assert result["status"] == "ERROR"
    assert result["exit_code"] == 2


def test_scanner_missing_binary_sets_error(tmp_path):
    namespace = runpy.run_path("scripts/scan.py")
    collect = namespace["collect"]
    collect.__globals__["run"] = lambda *args, **kwargs: -1
    collect.__globals__["version"] = lambda *args, **kwargs: "unavailable"
    assert collect("lab:test", tmp_path / "raw") == 2
    assert decide(tmp_path / "raw", "policy.yaml")["status"] == "ERROR"


def test_real_yaml_waiver_changes_cli_result(tmp_path):
    from datetime import datetime, timedelta, timezone
    raw = tmp_path / "raw"
    raw_reports(raw, True)
    policy = tmp_path / "policy.yaml"
    today = datetime.now(timezone.utc).date()
    template = ("fail_on: [HIGH, CRITICAL]\nmax_allowed_medium: 2\nunknown: fail\nexceptions:\n"
                "  - id: 'offline-demo'\n    scope:\n      file: 'app/mock.py'\n"
                "    owner: 'TV3'\n    reason: 'Offline CLI integration test'\n    expires_on: '{expires}'\n")
    for expires, expected in ((today, 0), (today - timedelta(days=1), 1)):
        policy.write_text(template.format(expires=expires.isoformat()), encoding="utf-8")
        result = subprocess.run([sys.executable, "-m", "security_engine", "--input", str(raw),
                                 "--policy", str(policy), "--out", str(tmp_path / "out")],
                                check=False, capture_output=True)
        assert result.returncode == expected
