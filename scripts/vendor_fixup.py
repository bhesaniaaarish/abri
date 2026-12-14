#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Aarish Bhesania
"""Make a vendor/ tree portable across case-insensitive file systems.

Some vendored crates ship two documentation files whose names differ only in
case (README.md and Readme.md). On macOS and Windows they collide and Cargo then
reports a changed checksum. This script removes the second copy of any such
non-source file and drops its entry from the crate's .cargo-checksum.json, which
Cargo permits (files without a listed checksum are not checked). Source files
are never removed; a collision on a .rs file is an error.
"""
import json, os, sys

def fix(vendor):
    changed = []
    for crate in sorted(os.listdir(vendor)):
        root = os.path.join(vendor, crate)
        ck = os.path.join(root, ".cargo-checksum.json")
        if not os.path.isfile(ck):
            continue
        data = json.load(open(ck))
        seen = {}
        for rel in sorted(data["files"]):
            key = rel.lower()
            if key in seen:
                if rel.endswith(".rs"):
                    sys.exit(f"case collision on a source file: {crate}/{rel}")
                os.remove(os.path.join(root, rel))
                del data["files"][rel]
                changed.append(f"{crate}/{rel}")
            else:
                seen[key] = rel
        if changed and any(c.startswith(crate + "/") for c in changed):
            with open(ck, "w") as f:
                json.dump(data, f, separators=(",", ":"))
    return changed

if __name__ == "__main__":
    for c in fix(sys.argv[1] if len(sys.argv) > 1 else "vendor"):
        print("removed case duplicate:", c)
