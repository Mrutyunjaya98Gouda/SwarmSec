"""Fails if a critical file of the services has less than 85 % of its branches tested.

    python -m pytest --cov --cov-report=json:coverage.json
    python scripts/check_coverage.py

The limits for the desktop app are in desktop/vitest.config.ts.
"""

import json
import sys
from pathlib import Path

LIMIT = 0.85
REPORT = Path(__file__).resolve().parent.parent / "coverage.json"
# Everything that decides who and what is trusted, and that keeps data. Not the command line,
# the terminal dashboard and the evaluation.
CRITICAL = ("swarmsec/crypto/", "swarmsec/node/", "swarmsec/registrar/", "swarmsec/service.py",
            "swarmsec/settings.py")


def main() -> int:
    files = json.loads(REPORT.read_text(encoding="utf-8"))["files"]
    failed = covered = total = 0
    for name, result in sorted(files.items()):
        summary = result["summary"]
        if not any(part in name.replace("\\", "/") for part in CRITICAL) or not summary["num_branches"]:
            continue
        share = summary["covered_branches"] / summary["num_branches"]
        covered += summary["covered_branches"]
        total += summary["num_branches"]
        failed += share < LIMIT
        print(f"{share:6.1%}  {name}{'  is under the limit' if share < LIMIT else ''}")
    if not total:
        print("The report has no critical file.")
        return 1
    print(f"{covered / total:6.1%}  {covered} of {total} branches")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
