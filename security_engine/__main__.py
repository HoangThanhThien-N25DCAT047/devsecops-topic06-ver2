import argparse
from pathlib import Path

from security_engine.engine import decide
from security_engine.reporting import write_reports


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--input", type=Path, required=True)
    parser.add_argument("--policy", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    decision = decide(args.input, args.policy)
    write_reports(decision, args.out)
    print(f"Security gate {decision['status']} (exit {decision['exit_code']})")
    return decision["exit_code"]


if __name__ == "__main__":
    raise SystemExit(main())
