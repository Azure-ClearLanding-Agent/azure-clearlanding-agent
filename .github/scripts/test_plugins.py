"""Run the unit tests of every version under versions/ (stdlib unittest, from the version's own folder).

Run from the repository root:  python .github/scripts/test_plugins.py
"""

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def main() -> int:
    failed = []
    for tests in sorted((ROOT / "versions").glob("*/tests")):
        version = tests.parent
        print(f"::group::versions/{version.name}", flush=True)
        code = subprocess.call([sys.executable, "-m", "unittest", "discover", "-s", "tests", "-v"], cwd=version)
        print("::endgroup::", flush=True)
        if code:
            failed.append(version.name)
    for name in failed:
        print(f"::error::unit tests failed in versions/{name}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
