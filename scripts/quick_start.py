"""Runs the commands of a quick start in the README exactly as they are written there.

    python scripts/quick_start.py "registrar and node"
    python scripts/quick_start.py "the desktop app"

CI runs both from a fresh copy. What the reader's shell already did (git clone, cd) is left out.
"""

import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def commands(title: str) -> str:
    text = (ROOT / "README.md").read_text(encoding="utf-8")
    section = text.split(f"## Quick start: {title}\n", 1)[1].split("\n## ", 1)[0]
    block = re.search(r"```bash\n(.*?)```", section, re.DOTALL)[1]
    return "".join(
        line for line in block.splitlines(keepends=True) if not line.startswith(("git clone", "cd SwarmSec"))
    )


def main(title: str) -> int:
    script = commands(title)
    if title == "the desktop app":
        # The last command opens a window. The smoke test starts the same program and uses it.
        script, start = script.rstrip().rsplit("\n", 1)
        assert start == "npm run start:built", start
        script += "\nxvfb-run -a npm run smoke -- node bin/swarmsec.cjs"
        if os.geteuid() == 0:
            script += " --no-sandbox"  # Electron asks for it, for example in a container
    script = f"set -eu\ntrap 'kill $(jobs -p) 2>/dev/null || true' EXIT\n{script}\n"
    result = subprocess.run(["bash", "-c", script], cwd=ROOT, stdout=subprocess.PIPE, text=True, timeout=600)
    print(result.stdout)
    if title == "registrar and node" and not all(
        expected in result.stdout for expected in ("c2.evil.net", "8.8.8.8", "Google Public DNS")
    ):
        print("The feed does not show what the README promises.")
        return 1
    return result.returncode


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
