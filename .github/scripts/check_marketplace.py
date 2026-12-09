"""Validate the multi-version layout: every version under versions/ has a valid plugin.json, and the marketplace
publishes exactly one version per plugin, whose manifest agrees with the listing.

Run from the repository root:  python .github/scripts/check_marketplace.py
"""

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def main() -> int:
    problems = []
    versions = {}
    for manifest in sorted((ROOT / "versions").glob("*/plugin.json")):
        try:
            data = json.loads(manifest.read_text(encoding="utf-8"))
        except ValueError as exc:
            problems.append(f"{manifest.relative_to(ROOT)}: invalid JSON ({exc})")
            continue
        versions[manifest.parent.resolve()] = data
        for key in ("skills", "agents", "commands"):
            if data.get(key) and not (manifest.parent / data[key]).is_dir():
                problems.append(f"{manifest.parent.name}: {key} folder '{data[key]}' is missing")
    market = json.loads((ROOT / ".github" / "plugin" / "marketplace.json").read_text(encoding="utf-8"))
    published = {}
    for entry in market.get("plugins") or []:
        name, source = entry.get("name"), entry.get("source") or ""
        folder = (ROOT / source).resolve()
        if folder not in versions:
            problems.append(f"{name}: source '{source}' is not a version folder with a plugin.json")
            continue
        if name in published:
            problems.append(f"{name}: more than one version is published ({published[name]}, {source})")
        published[name] = source
        for key in ("name", "version"):
            if versions[folder].get(key) != entry.get(key):
                problems.append(f"{name}: {key} is '{entry.get(key)}' in marketplace.json but "
                                f"'{versions[folder].get(key)}' in {source}/plugin.json")
    for folder, data in versions.items():
        state = "published" if any((ROOT / s).resolve() == folder for s in published.values()) else "kept"
        print(f"versions/{folder.name}: {data.get('name')} {data.get('version')} ({state})")
    for p in problems:
        print(f"::error::{p}")
    return 1 if problems or not published else 0


if __name__ == "__main__":
    sys.exit(main())
