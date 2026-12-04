"""Generate controlled lab flaws; no real secret or attack endpoint."""
import argparse
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
STATES = ("secure", "vulnerable", "secret", "sast", "dependency")
DEMO_REQUIREMENT = "requests==2.20.0"


def apply_state(state):
    if state not in STATES:
        raise ValueError("Unsupported demo state")

    app = ROOT / "app"
    marker = app / "lab_marker.py"
    insecure = app / "lab_insecure.py"
    requirements = app / "requirements.txt"

    marker.unlink(missing_ok=True)
    insecure.unlink(missing_ok=True)

    lines = [
        line
        for line in requirements.read_text(encoding="utf-8").splitlines()
        if line.strip() != DEMO_REQUIREMENT
    ]

    if state in ("vulnerable", "secret"):
        value = "TOPIC06_" + "DEMO_" + "KEY_" + "A" * 24
        marker.write_text(
            "# Synthetic marker; no authentication value.\n"
            + 'LAB_MARKER = "' + value + '"\n',
            encoding="utf-8",
        )

    if state in ("vulnerable", "sast"):
        # Never imported by the app; static-analysis fixture only.
        insecure.write_text(
            '"""Do not import or execute: static lab fixture."""\n'
            "def unsafe_expression(expression):\n"
            "    return eval(expression)\n",
            encoding="utf-8",
        )

    if state in ("vulnerable", "dependency"):
        lines.append(DEMO_REQUIREMENT)

    requirements.write_text(
        "\n".join(lines) + "\n",
        encoding="utf-8",
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("state", choices=STATES)
    apply_state(parser.parse_args().state)
