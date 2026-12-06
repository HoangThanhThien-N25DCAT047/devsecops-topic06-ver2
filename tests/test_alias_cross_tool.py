"""TV3 kiểm tra gộp cùng một lỗ hổng do pip-audit và Trivy báo (dữ liệu tổng hợp)."""
from datetime import date

from security_engine.dedupe import deduplicate
from security_engine.parsers import parse_pip_audit, parse_trivy
from security_engine.policy import evaluate

POLICY = {"fail_on": ["HIGH", "CRITICAL"], "max_allowed_medium": 2,
          "unknown": "fail", "exceptions": []}


def pip_audit(version="3.0.0"):
    return parse_pip_audit({"dependencies": [{
        "name": "Werkzeug", "version": version,
        "vulns": [{"id": "GHSA-lab-0001", "aliases": ["CVE-2099-0001"]}],
    }]})


def trivy(version="3.0.0", severity="HIGH"):
    return parse_trivy({"SchemaVersion": 2, "Results": [{
        "Target": "Python", "Class": "lang-pkgs", "Type": "python-pkg",
        "Vulnerabilities": [{"VulnerabilityID": "CVE-2099-0001", "PkgName": "werkzeug",
                             "InstalledVersion": version, "Severity": severity}],
    }]})


def test_pip_audit_and_trivy_merge_into_one_finding():
    result = deduplicate(pip_audit() + trivy())
    assert len(result) == 1
    assert result[0].rule_id == "CVE-2099-0001"
    assert result[0].aliases == ["GHSA-lab-0001"]
    assert result[0].severity == "HIGH"
    assert result[0].sources == ["pip-audit", "trivy"]
    assert len(result[0].locations) == 2


def test_merged_finding_gives_one_reason_not_two():
    active, _, _, reasons = evaluate(deduplicate(pip_audit() + trivy()), POLICY, date(2026, 12, 6))
    assert len(active) == 1
    assert reasons == ["CVE-2099-0001 has severity HIGH"]


def test_different_version_is_not_merged():
    assert len(deduplicate(pip_audit("3.0.0") + trivy("3.0.1"))) == 2
