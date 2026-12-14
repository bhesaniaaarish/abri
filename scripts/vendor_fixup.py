#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Aarish Bhesania
"""Make a vendor/ tree portable to macOS and Windows file systems.

Some vendored crates ship two documentation files whose names differ only in
case (README.md and Readme.md). On macOS and Windows they collide and Cargo then
reports a changed checksum. This script removes the second copy of any such
non-source file and drops its entry from the crate's .cargo-checksum.json, which
Cargo permits (files without a listed checksum are not checked). Source files
are never removed; a collision on a .rs file is an error. A source file named
after a Windows reserved device (aux.rs in hbs-lms) is renamed and its mod.rs
declaration gains a #[path] attribute; both checksums are updated.
"""
import hashlib, json, os, re, sys

# Windows cannot store files named after its reserved devices.
RESERVED = {"con", "prn", "aux", "nul"} | {f"com{i}" for i in range(1, 10)} | {f"lpt{i}" for i in range(1, 10)}


def sha256(path):
    return hashlib.sha256(open(path, "rb").read()).hexdigest()


def rename_reserved(root, data, changed, crate):
    """Rename src/**/aux.rs (and the like) and point the declaring mod.rs at it with #[path]."""
    for rel in sorted(list(data["files"])):
        stem, ext = os.path.splitext(os.path.basename(rel))
        if ext != ".rs" or stem.lower() not in RESERVED:
            continue
        d = os.path.dirname(rel)
        parent = os.path.join(d, "mod.rs")
        if parent not in data["files"]:
            sys.exit(f"cannot relocate {crate}/{rel}: no mod.rs beside it")
        new = os.path.join(d, stem + "_module.rs")
        os.rename(os.path.join(root, rel), os.path.join(root, new))
        data["files"][new] = data["files"].pop(rel)
        pp = os.path.join(root, parent)
        src = open(pp).read()
        pat = re.compile(r"^(\s*)((?:pub(?:\([^)]*\))?\s+)?mod\s+" + re.escape(stem) + r"\s*;)", re.M)
        src, n = pat.subn(lambda m: f'{m.group(1)}#[path = "{stem}_module.rs"]\n{m.group(1)}{m.group(2)}', src)
        if n != 1:
            sys.exit(f"cannot find the declaration of mod {stem} in {crate}/{parent}")
        open(pp, "w").write(src)
        data["files"][parent] = sha256(pp)
        changed.append(f"{crate}/{rel} -> {new}")

def fix(vendor):
    changed = []
    for crate in sorted(os.listdir(vendor)):
        root = os.path.join(vendor, crate)
        ck = os.path.join(root, ".cargo-checksum.json")
        if not os.path.isfile(ck):
            continue
        data = json.load(open(ck))
        before = len(changed)
        rename_reserved(root, data, changed, crate)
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
        if len(changed) > before:
            with open(ck, "w") as f:
                json.dump(data, f, separators=(",", ":"))
    return changed

if __name__ == "__main__":
    for c in fix(sys.argv[1] if len(sys.argv) > 1 else "vendor"):
        print("removed case duplicate:", c)
