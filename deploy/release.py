#!/usr/bin/env python3
"""The version of all crates, which is also that of releases.

Usage: deploy/release.py                     prints it, if it is the same everywhere
       deploy/release.py patch|minor|major   raises it everywhere, and prints the new one
"""

import re
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MANIFEST = ROOT / "Cargo.toml"
LOCKS = [ROOT / "Cargo.lock", ROOT / "fuzz/Cargo.lock"]
CRATES = {tomllib.loads(path.read_text())["package"]["name"]: path for path in ROOT.glob("crates/*/Cargo.toml")}


def current():
    version = tomllib.loads(MANIFEST.read_text())["workspace"]["package"]["version"]
    wrong = [
        str(path.relative_to(ROOT))
        for path in CRATES.values()
        if tomllib.loads(path.read_text())["package"]["version"] != {"workspace": True}
    ]
    for lock in LOCKS:
        packages = [p for p in tomllib.loads(lock.read_text())["package"] if p["name"] in CRATES]
        if not packages or any(p["version"] != version for p in packages):
            wrong.append(str(lock.relative_to(ROOT)))
    if wrong:
        sys.exit(f"the version isn't {version} in: {', '.join(wrong)}")
    if not re.fullmatch(r"\d+\.\d+\.\d+", version):
        sys.exit(f"{version} isn't a version like 1.2.3")
    return version


def raise_version(kind):
    old = current()
    position = ("major", "minor", "patch").index(kind)
    parts = [int(part) for part in old.split(".")]
    new = ".".join(map(str, parts[:position] + [parts[position] + 1] + [0] * (2 - position)))

    def replace(path, before):
        text, count = re.subn(rf'({before}version = "){re.escape(old)}"', rf'\g<1>{new}"', path.read_text())
        if not count:
            sys.exit(f"no version found in {path}")
        path.write_text(text)

    replace(MANIFEST, r"\[workspace\.package\]\n(?:[^\[].*\n|\n)*?")
    for lock in LOCKS:
        replace(lock, rf'name = "(?:{"|".join(map(re.escape, CRATES))})"\n')
    if current() != new:
        sys.exit("the version didn't change")
    return new


if __name__ == "__main__":
    if len(sys.argv) == 1:
        print(current())
    elif sys.argv[1:] in (["patch"], ["minor"], ["major"]):
        print(raise_version(sys.argv[1]))
    else:
        sys.exit(__doc__)
