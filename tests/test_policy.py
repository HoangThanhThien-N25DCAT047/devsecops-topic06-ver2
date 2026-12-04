"""TV3 kiểm tra gate, ngày miễn và alias bắc cầu."""
from datetime import date
from itertools import permutations
import pytest
from security_engine.dedupe import deduplicate
from security_engine.models import Finding
from security_engine.policy import evaluate, read_policy


def finding(level="HIGH", rule="CVE-2099-0001", **kwargs):
    return Finding(
        "pip-audit", "app/requirements.txt", None, rule, level, "Lab finding",
        component="example", version="1", ecosystem="pypi", **kwargs,
    )


def policy():
    return {"fail_on": ["HIGH", "CRITICAL"], "max_allowed_medium": 2,
            "unknown": "fail", "exceptions": []}


@pytest.mark.parametrize("levels,failed", [
    ([], False), (["HIGH"], True), (["CRITICAL"], True),
    (["MEDIUM"] * 2, False), (["MEDIUM"] * 3, True), (["UNKNOWN"], True),
])
def test_thresholds(levels, failed):
    items = [finding(level, f"LAB-{i}") for i, level in enumerate(levels)]
    assert bool(evaluate(items, policy(), date(2026, 1, 1))[3]) is failed


def test_alias_merge_order_independent():
    a = finding("UNKNOWN", "GHSA-lab", aliases=["CVE-2099-0001"])
    b = finding("HIGH")
    b.tool = "trivy"
    b.sources = ["trivy"]
    b.file = "container"
    for items in permutations([a, b]):
        result = deduplicate(items)
        assert len(result) == 1
        assert result[0].severity == "HIGH"
        assert result[0].sources == ["pip-audit", "trivy"]


def test_alias_bridge():
    items = [
        finding(rule="ID-A", aliases=["ID-B"]),
        finding(rule="ID-C", aliases=["ID-D"]),
        finding(rule="ID-X", aliases=["ID-B", "ID-D"]),
    ]
    outputs = []
    for order in permutations(items):
        result = deduplicate(order)
        assert len(result) == 1
        outputs.append(result[0].to_dict())
    assert all(item == outputs[0] for item in outputs)


@pytest.mark.parametrize("field,value", [
    ("component", "other"), ("version", "2"), ("scope", "other-app"),
    ("ecosystem", "os:debian"),
])
def test_different_component_version_scope_kept(field, value):
    a, b = finding(), finding()
    setattr(b, field, value)
    assert len(deduplicate([a, b])) == 2


def waived_policy():
    result = policy()
    result["exceptions"] = [{
        "id": "GHSA-lab", "scope": {"component": "example"}, "owner": "TV3",
        "reason": "Offline waiver demonstration", "expires_on": "2026-12-05",
    }]
    return result


@pytest.mark.parametrize("day,failed", [(4, False), (5, False), (6, True)])
def test_waiver_boundary(day, failed):
    result = evaluate([finding(aliases=["GHSA-lab"])], waived_policy(), date(2026, 12, day))
    assert bool(result[3]) is failed
    assert bool(result[2]) is failed


def test_waiver_wrong_scope():
    config = waived_policy()
    config["exceptions"][0]["scope"]["component"] = "other"
    assert evaluate([finding(aliases=["GHSA-lab"])], config, date(2026, 12, 4))[3]


@pytest.mark.parametrize("text", ["[", "unknown: fail", "[]"])
def test_bad_policy(tmp_path, text):
    path = tmp_path / "policy.yaml"
    path.write_text(text)
    with pytest.raises(ValueError):
        read_policy(path)


def test_policy_file():
    assert read_policy("policy.yaml")["max_allowed_medium"] == 2
