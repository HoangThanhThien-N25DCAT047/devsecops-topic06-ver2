"""Điểm nối giữa dữ liệu scanner và luật quyết định."""
import json
from datetime import datetime, timezone
from pathlib import Path

from security_engine.dedupe import deduplicate
from security_engine.models import TOOLS
from security_engine.parsers import PARSERS
from security_engine.policy import evaluate, read_policy

FILES = {
    "bandit": "bandit.json", "pip-audit": "pip-audit.json",
    "gitleaks": "gitleaks.sarif", "trivy": "trivy.json",
}


def decide(input_dir, policy_path, today=None):
    today = today or datetime.now(timezone.utc).date()
    root = Path(input_dir)
    decision = {
        "status": "ERROR", "exit_code": 2, "date_utc": today.isoformat(),
        "reasons": [], "raw_count": 0, "unique_count": 0, "active_count": 0,
        "findings": [], "waived": [], "expired": [], "sources": {},
        "commit": "", "image": "",
    }
    findings = []
    try:
        manifest = json.loads((root / "manifest.json").read_text(encoding="utf-8"))
        decision["commit"] = str(manifest.get("commit", ""))
        decision["image"] = str(manifest.get("image", ""))
        sources = manifest["sources"]
        if set(sources) != set(TOOLS):
            raise ValueError("Expected all four scanner statuses")
        for tool in TOOLS:
            state = sources[tool]
            ok = isinstance(state, dict) and state.get("ok") is True
            decision["sources"][tool] = {"ok": ok, "version": str(state.get("version", ""))}
            if not ok:
                decision["reasons"].append(f"{tool} collection failed")
                continue
            try:
                data = json.loads((root / FILES[tool]).read_text(encoding="utf-8"))
                findings.extend(PARSERS[tool](data))
            except (OSError, ValueError, KeyError, TypeError):
                decision["sources"][tool]["ok"] = False
                decision["reasons"].append(f"{tool} report is missing or invalid")
        decision["raw_count"] = len(findings)
        unique = deduplicate(findings)
        decision["unique_count"] = len(unique)
        policy = read_policy(policy_path)
        active, waived, expired, reasons = evaluate(unique, policy, today)
        decision.update(
            findings=[item.to_dict() for item in active],
            active_count=len(active), waived=waived, expired=expired,
        )
        if decision["reasons"]:
            return decision
        decision["reasons"] = reasons
        decision["status"] = "FAIL" if reasons else "PASS"
        decision["exit_code"] = 1 if reasons else 0
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        # Không in nội dung parser/YAML có thể mang dữ liệu nhạy cảm.
        decision["reasons"].append("Invalid manifest or policy. Check the documented schema.")
    return decision
