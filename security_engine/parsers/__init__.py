"""Bốn bộ đọc JSON/SARIF thuộc TV2. Thiếu cấu trúc bắt buộc là lỗi."""
import re

from security_engine.models import Finding, LEVELS


def object_value(value):
    if not isinstance(value, dict):
        raise ValueError("Expected object")
    return value


def array_value(value):
    if not isinstance(value, list):
        raise ValueError("Expected array")
    return value


def text_value(value):
    if not isinstance(value, str) or not value:
        raise ValueError("Expected nonempty text")
    return value


def severity(value):
    value = str(value or "UNKNOWN").upper()
    return value if value in LEVELS else "UNKNOWN"


def package_name(name):
    return re.sub(r"[-_.]+", "-", name).lower()


def parse_bandit(data):
    data = object_value(data)
    if array_value(data["errors"]):
        raise ValueError("Bandit reported file scan errors")
    findings = []
    for issue in array_value(data["results"]):
        findings.append(Finding(
            "bandit", text_value(issue["filename"]), issue["line_number"],
            text_value(issue["test_id"]), severity(issue["issue_severity"]),
            text_value(issue["issue_text"]),
        ))
    return findings


def parse_pip_audit(data):
    data = object_value(data)
    findings = []
    for dependency in array_value(data["dependencies"]):
        if dependency.get("skip_reason"):
            raise ValueError("pip-audit skipped a dependency")
        name = package_name(text_value(dependency["name"]))
        version = text_value(dependency["version"])
        for issue in array_value(dependency["vulns"]):
            aliases = array_value(issue.get("aliases", []))
            if not all(isinstance(alias, str) and alias for alias in aliases):
                raise ValueError("Invalid vulnerability alias")
            findings.append(Finding(
                "pip-audit", "app/requirements.txt", None,
                text_value(issue["id"]), severity(issue.get("severity")),
                "Vulnerable Python dependency", aliases=aliases,
                component=name, version=version, ecosystem="pypi",
            ))
    return findings


def parse_gitleaks(data):
    data = object_value(data)
    if data.get("version") != "2.1.0":
        raise ValueError("Expected SARIF 2.1.0")
    runs = array_value(data["runs"])
    if not runs:
        raise ValueError("SARIF has no scanner run")
    findings = []
    for run in runs:
        driver = object_value(run["tool"])["driver"]
        if text_value(driver["name"]).lower() != "gitleaks":
            raise ValueError("Expected Gitleaks SARIF")
        for invocation in array_value(run.get("invocations", [])):
            if invocation.get("executionSuccessful") is False:
                raise ValueError("Gitleaks invocation failed")
        for result in array_value(run["results"]):
            rule = text_value(result["ruleId"])
            # Scanner message/snippet có thể chứa secret, dùng tiêu đề cố định.
            for location in array_value(result.get("locations", [])) or [{}]:
                physical = location.get("physicalLocation", {})
                artifact = physical.get("artifactLocation", {})
                region = physical.get("region", {})
                findings.append(Finding(
                    "gitleaks", artifact.get("uri") or "(unknown source)",
                    region.get("startLine"), rule, "HIGH", "Potential secret detected",
                ))
    return findings


def parse_trivy(data):
    data = object_value(data)
    if data.get("SchemaVersion") != 2:
        raise ValueError("Unsupported Trivy schema")
    findings = []
    for result in array_value(data["Results"]):
        target = text_value(result["Target"])
        group = result.get("Class", "")
        python_types = {"python-pkg", "pip", "pipenv", "poetry", "uv"}
        ecosystem = "pypi" if result.get("Type") in python_types else "os:" + str(result.get("Type", group))
        for issue in array_value(result.get("Vulnerabilities") or []):
            name = text_value(issue["PkgName"])
            if ecosystem == "pypi":
                name = package_name(name)
            findings.append(Finding(
                "trivy", target, None, text_value(issue["VulnerabilityID"]),
                severity(issue.get("Severity")), "Vulnerable container dependency",
                component=name, version=text_value(issue["InstalledVersion"]),
                ecosystem=ecosystem,
            ))
    return findings


PARSERS = {
    "bandit": parse_bandit, "pip-audit": parse_pip_audit,
    "gitleaks": parse_gitleaks, "trivy": parse_trivy,
}
