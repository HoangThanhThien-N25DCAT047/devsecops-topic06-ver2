"""Verify diagnostic locations and safe report output, owned by TV1."""
from security_engine.models import Finding
from security_engine.dedupe import deduplicate
from security_engine.reporting import write_reports


def test_reports_keep_both_locations(tmp_path):
    manifest_finding = Finding(
        "pip-audit",
        "app/requirements.txt",
        None,
        "GHSA-lab",
        "UNKNOWN",
        "Manifest",
        aliases=["CVE-2099-0001"],
        component="example",
        version="1",
        ecosystem="pypi",
    )
    image_finding = Finding(
        "trivy",
        "image:/example",
        None,
        "CVE-2099-0001",
        "HIGH",
        "Image package",
        component="example",
        version="1",
        ecosystem="pypi",
    )

    unique = deduplicate([manifest_finding, image_finding])
    decision = {
        "status": "FAIL",
        "exit_code": 1,
        "date_utc": "2026-12-04",
        "commit": "lab-sha",
        "image": "lab:image",
        "reasons": ["HIGH"],
        "raw_count": 2,
        "unique_count": 1,
        "active_count": 1,
        "sources": {},
        "findings": [item.to_dict() for item in unique],
        "waived": [],
        "expired": [],
    }

    write_reports(decision, tmp_path)

    for filename in ("summary.md", "security.html"):
        text = (tmp_path / filename).read_text(encoding="utf-8")
        assert "app/requirements.txt" in text
        assert "image:/example" in text
        assert "lab-sha" in text

    assert len(unique) == 1


def test_reports_escape_input(tmp_path):
    item = Finding(
        "gitleaks",
        "app/a.py",
        3,
        "lab",
        "HIGH",
        "<script>bad()</script>|x",
    )
    decision = {
        "status": "FAIL",
        "exit_code": 1,
        "date_utc": "2026-12-04",
        "reasons": ["<script>bad()</script>"],
        "raw_count": 1,
        "unique_count": 1,
        "active_count": 1,
        "sources": {},
        "findings": [item.to_dict()],
        "waived": [],
        "expired": [],
    }

    write_reports(decision, tmp_path)

    page = (tmp_path / "security.html").read_text(encoding="utf-8")
    summary = (tmp_path / "summary.md").read_text(encoding="utf-8")

    assert "<script>" not in page
    assert "&lt;script&gt;" in page
    assert "&#124;" in summary
