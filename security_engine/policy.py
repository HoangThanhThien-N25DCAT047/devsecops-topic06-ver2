"""Đọc policy và đánh giá ngoại lệ theo ngày UTC."""
from datetime import date
import yaml

from security_engine.models import LEVELS


def read_policy(path):
    try:
        with open(path, encoding="utf-8") as stream:
            policy = yaml.safe_load(stream)
    except yaml.YAMLError as error:
        raise ValueError("Invalid policy YAML") from error
    if not isinstance(policy, dict):
        raise ValueError("Policy must be an object")
    if set(policy) != {"fail_on", "max_allowed_medium", "unknown", "exceptions"}:
        raise ValueError("Policy keys are missing or unsupported")
    levels = policy["fail_on"]
    if not isinstance(levels, list) or not all(level in LEVELS for level in levels):
        raise ValueError("Invalid fail_on")
    if type(policy["max_allowed_medium"]) is not int or policy["max_allowed_medium"] < 0:
        raise ValueError("Invalid medium threshold")
    if policy["unknown"] not in ("fail", "allow"):
        raise ValueError("unknown must be fail or allow")
    if not isinstance(policy["exceptions"], list):
        raise ValueError("exceptions must be a list")
    for waiver in policy["exceptions"]:
        required = {"id", "scope", "owner", "reason", "expires_on"}
        if not isinstance(waiver, dict) or set(waiver) != required:
            raise ValueError("Invalid waiver fields")
        for key in ("id", "owner", "reason", "expires_on"):
            if not isinstance(waiver[key], str) or not waiver[key].strip():
                raise ValueError("Waiver text/date must be quoted and nonempty")
        date.fromisoformat(waiver["expires_on"])
        scope = waiver["scope"]
        if not isinstance(scope, dict) or not scope or set(scope) - {"component", "file", "version", "ecosystem", "scope"}:
            raise ValueError("Waiver needs a supported nonempty scope")
        if not all(isinstance(value, str) and value.strip() for value in scope.values()):
            raise ValueError("Invalid waiver scope")
    return policy


def evaluate(findings, policy, today):
    active = []
    waived = []
    expired = []
    for finding in findings:
        matches = []
        for waiver in policy["exceptions"]:
            if waiver["id"] not in {finding.rule_id, *finding.aliases}:
                continue
            if not all(getattr(finding, key) == value for key, value in waiver["scope"].items()):
                continue
            if date.fromisoformat(waiver["expires_on"]) < today:
                expired.append({"finding": finding.to_dict(), "waiver": waiver})
            else:
                matches.append(waiver)
        if matches:
            waived.append({"finding": finding.to_dict(), "waiver": matches[0]})
        else:
            active.append(finding)
    reasons = []
    for finding in active:
        if finding.severity in policy["fail_on"]:
            reasons.append(f"{finding.rule_id} has severity {finding.severity}")
        if finding.severity == "UNKNOWN" and policy["unknown"] == "fail":
            reasons.append(f"{finding.rule_id} has unresolved UNKNOWN severity")
    medium_count = sum(item.severity == "MEDIUM" for item in active)
    if medium_count > policy["max_allowed_medium"]:
        reasons.append(f"MEDIUM count {medium_count} exceeds limit {policy['max_allowed_medium']}")
    return active, waived, expired, reasons
