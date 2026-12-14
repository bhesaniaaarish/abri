#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Aarish Bhesania
"""Check that every reference in docs/ATTACKS-TESTED.md resolves.

A `path::name` token must name an existing file that defines `fn name`; a
`redteam::ID` token must be a row id defined under crates/abri-cli/src/redteam;
a `docs/formal/X.cfg` token must exist. With `--names`, print the unique test
function names, one per line (for running them).
"""
import pathlib
import re
import sys

root = pathlib.Path(__file__).resolve().parent.parent
doc = (root / "docs" / "ATTACKS-TESTED.md").read_text()
tokens = set(re.findall(r"`([^`\n]+)`", doc))
red_src = "".join(p.read_text() for p in (root / "crates/abri-cli/src/redteam").glob("*.rs"))
errors, names = [], set()
for t in sorted(tokens):
    if t.startswith("redteam::"):
        rid = t.split("::", 1)[1]
        if not re.fullmatch(r"[A-Z]\d+[a-z]?", rid):
            continue
        if f'"{rid}"' not in red_src:
            errors.append(f"unknown red team row {t}")
    elif t.startswith("crates/") and "::" in t:
        path, name = t.split("::", 1)
        f = root / path
        if not f.is_file():
            errors.append(f"missing file {path}")
        elif not re.search(r"fn " + re.escape(name) + r"\b", f.read_text()):
            errors.append(f"missing test {t}")
        else:
            names.add(name)
    elif t.startswith("docs/formal/") and t.endswith(".cfg"):
        if not (root / t).is_file():
            errors.append(f"missing config {t}")
if "--names" in sys.argv:
    print("\n".join(sorted(names)))
    sys.exit(0)
if errors:
    print("\n".join(errors))
    sys.exit(1)
print(f"check_attacks: ok ({len(names)} tests, red team rows resolve)")
