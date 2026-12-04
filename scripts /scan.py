"""TV4 chạy đủ bốn scanner. Yêu cầu Docker và hai CLI đã cài trên Linux."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]


def run(command, cwd, log_dir, name, timeout=600):
    """Ghi output vào thư mục tạm, tránh in giá trị secret vào Actions log."""
    try:
        with (log_dir / (name + ".log")).open("wb") as log:
            result = subprocess.run(
                command, cwd=cwd, stdout=log, stderr=subprocess.STDOUT,
                timeout=timeout, check=False,
            )
        return result.returncode
    except (OSError, subprocess.TimeoutExpired):
        return -1


def version(command):
    try:
        result = subprocess.run(command, capture_output=True, text=True, timeout=30, check=False)
        return result.stdout.strip().splitlines()[0][:120] if result.returncode == 0 else "unavailable"
    except (OSError, subprocess.TimeoutExpired, IndexError):
        return "unavailable"


def collect(image, output):
    from security_engine.engine import FILES
    from security_engine.parsers import PARSERS

    output.mkdir(parents=True, exist_ok=True)
    for name in [*FILES.values(), "manifest.json"]:
        (output / name).unlink(missing_ok=True)
    states = {}
    with tempfile.TemporaryDirectory(prefix="topic06-") as directory:
        temporary = Path(directory)
        commands = {
            "bandit": [
                sys.executable, "-m", "bandit", "-r", "app", "-f", "json",
                "-o", str(temporary / FILES["bandit"]),
            ],
            "pip-audit": [
                sys.executable, "-m", "pip_audit", "-r", "app/requirements.txt",
                "--aliases", "-f", "json", "-o", str(temporary / FILES["pip-audit"]),
            ],
            "gitleaks": [
                "gitleaks", "dir", ".", "--config", ".gitleaks.toml",
                "--redact=100", "--no-banner", "--exit-code", "10",
                "--report-format", "sarif",
                "--report-path", str(temporary / FILES["gitleaks"]),
            ],
            "trivy": [
                "trivy", "image", "--scanners", "vuln", "--exit-code", "0",
                "--format", "json", "--output", str(temporary / FILES["trivy"]),
                image,
            ],
        }
        versions = {
            "bandit": version([sys.executable, "-m", "bandit", "--version"]),
            "pip-audit": version([sys.executable, "-m", "pip_audit", "--version"]),
            "gitleaks": version(["gitleaks", "version"]),
            "trivy": version(["trivy", "--version"]),
        }
        for tool, command in commands.items():
            code = run(command, ROOT, temporary, tool)
            accepted = {
                "bandit": (0, 1), "pip-audit": (0, 1), "gitleaks": (0, 10), "trivy": (0,),
            }[tool]
            ok = code in accepted
            try:
                data = json.loads((temporary / FILES[tool]).read_text(encoding="utf-8"))
                findings = PARSERS[tool](data)
                if tool in ("bandit", "pip-audit"):
                    ok = ok and code == (1 if findings else 0)
                if tool == "gitleaks":
                    ok = ok and code == (10 if findings else 0)
                (output / FILES[tool]).write_text(json.dumps(data), encoding="utf-8")
            except (OSError, ValueError, KeyError, TypeError):
                ok = False
            states[tool] = {
                "ok": ok, "exit_code": code, "version": versions[tool],
            }
            print(f"{tool}: {'collected' if ok else 'ERROR'} (exit {code})")
    manifest = {
        "image": image, "commit": os.environ.get("GITHUB_SHA", "local"),
        "sources": states,
    }
    (output / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return 0 if all(state["ok"] for state in states.values()) else 2


if __name__ == "__main__":
    sys.path.insert(0, str(ROOT))
    parser = argparse.ArgumentParser()
    parser.add_argument("--image", required=True)
    parser.add_argument("--out", type=Path, default=ROOT / "reports/raw")
    args = parser.parse_args()
    raise SystemExit(collect(args.image, args.out.resolve()))
