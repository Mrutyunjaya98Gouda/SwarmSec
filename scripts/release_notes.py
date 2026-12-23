"""Prints the section of one version in CHANGELOG.md: python scripts/release_notes.py 0.4.0"""

import re
import sys
from pathlib import Path


def main(version: str) -> int:
    text = (Path(__file__).resolve().parent.parent / "CHANGELOG.md").read_text(encoding="utf-8")
    for section in re.split(r"^(?=## )", text, flags=re.MULTILINE):
        title, _, body = section.partition("\n")
        if title.split()[1:2] == [version]:
            print(body.strip())
            return 0
    print(f"CHANGELOG.md has no section for {version}.", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
