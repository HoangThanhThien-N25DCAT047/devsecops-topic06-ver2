"""TV2 kiểm tra parser với dữ liệu tổng hợp offline."""
import copy
import pytest
from security_engine.parsers import PARSERS


def samples():
    return {
        "bandit": {"errors": [], "results": [{
            "filename": "app/demo.py", "line_number": 1, "test_id": "B101",
            "issue_severity": "LOW", "issue_text": "Use of assert",
        }]},
        "pip-audit": {"dependencies": [{
            "name": "Example_Pkg", "version": "1.0", "vulns": [{
                "id": "GHSA-lab", "aliases": ["CVE-2099-0001"],
            }],
        }]},
        "gitleaks": {"version": "2.1.0", "runs": [{
            "tool": {"driver": {"name": "gitleaks"}},
            "results": [{
                "ruleId": "lab-marker", "message": {"text": "DO_NOT_COPY_THIS_VALUE"},
                "locations": [{"physicalLocation": {
                    "artifactLocation": {"uri": "app/demo.py"}, "region": {"startLine": 3},
                }}],
            }],
        }]},
        "trivy": {"SchemaVersion": 2, "Results": [{
            "Target": "app/requirements.txt", "Class": "lang-pkgs", "Type": "python-pkg",
            "Vulnerabilities": [{
                "PkgName": "example-pkg", "InstalledVersion": "1.0",
                "VulnerabilityID": "CVE-2099-0001", "Severity": "HIGH",
            }],
        }]},
    }


@pytest.mark.parametrize("tool", list(PARSERS))
def test_finding(tool):
    result = PARSERS[tool](samples()[tool])
    assert len(result) == 1
    assert result[0].tool == tool


@pytest.mark.parametrize("tool", list(PARSERS))
def test_invalid_report(tool):
    with pytest.raises((ValueError, KeyError, TypeError)):
        PARSERS[tool]({})


@pytest.mark.parametrize("tool", list(PARSERS))
def test_clean_report(tool):
    data = copy.deepcopy(samples()[tool])
    if tool == "bandit":
        data["results"] = []
    elif tool == "pip-audit":
        data["dependencies"][0]["vulns"] = []
    elif tool == "gitleaks":
        data["runs"][0]["results"] = []
    else:
        data["Results"][0]["Vulnerabilities"] = None
    assert PARSERS[tool](data) == []


def test_secret_message_dropped():
    finding = PARSERS["gitleaks"](samples()["gitleaks"])[0]
    assert "DO_NOT_COPY_THIS_VALUE" not in str(finding.to_dict())


def test_pip_unknown_and_alias():
    finding = PARSERS["pip-audit"](samples()["pip-audit"])[0]
    assert finding.severity == "UNKNOWN"
    assert finding.line is None
    assert finding.aliases == ["CVE-2099-0001"]
    assert finding.component == "example-pkg"


def test_skipped_dependency():
    with pytest.raises(ValueError):
        PARSERS["pip-audit"]({"dependencies": [{"name": "bad", "skip_reason": "Unavailable"}]})


def test_bandit_errors():
    with pytest.raises(ValueError):
        PARSERS["bandit"]({"errors": [{"filename": "missing.py"}], "results": []})


def test_multiple_sarif_runs():
    data = samples()["gitleaks"]
    data["runs"] *= 2
    assert len(PARSERS["gitleaks"](data)) == 2


def test_trivy_os_is_separate():
    data = samples()["trivy"]
    data["Results"][0]["Type"] = "debian"
    assert PARSERS["trivy"](data)[0].ecosystem == "os:debian"


def test_trivy_pip_manifest_is_python():
    data = samples()["trivy"]
    data["Results"][0]["Type"] = "pip"
    assert PARSERS["trivy"](data)[0].ecosystem == "pypi"
