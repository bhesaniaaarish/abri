#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Aarish Bhesania
"""Checks that bounds.toml matches the source: the ADJUSTABLE table in crates/abri/src/bounds.rs
and every fixed `const` it lists. Exit status 1 on any difference."""
import re
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def evaluate(expr: str) -> int:
    expr = expr.replace("_", "").strip()
    if not re.fullmatch(r"[0-9 *<()+\-]+", expr):
        raise ValueError(f"unsupported expression {expr!r}")
    return int(eval(expr, {"__builtins__": {}}, {}))  # noqa: S307 (digits and operators only)


def main() -> int:
    reg = tomllib.loads((ROOT / "bounds.toml").read_text())
    errors = []
    src = (ROOT / "crates/abri/src/bounds.rs").read_text()
    table = {}
    for m in re.finditer(
        r'Bound \{ name: "(\w+)", default: ([\d_]+), min: ([\d_]+), max: ([\d_]+), '
        r"larger_is_weaker: (true|false) \}",
        src,
    ):
        table[m.group(1)] = (
            int(m.group(2).replace("_", "")),
            int(m.group(3).replace("_", "")),
            int(m.group(4).replace("_", "")),
            m.group(5) == "true",
        )
    listed = {}
    for e in reg.get("adjustable", []):
        listed[e["name"]] = (e["default"], e["min"], e["max"], e["larger_is_weaker"])
        if not e["min"] <= e["default"] <= e["max"]:
            errors.append(f"{e['name']}: default outside its range")
    for name in sorted(set(table) | set(listed)):
        if table.get(name) != listed.get(name):
            errors.append(f"{name}: bounds.rs {table.get(name)} differs from bounds.toml {listed.get(name)}")
    for e in reg.get("fixed", []):
        text = (ROOT / e["file"]).read_text()
        m = re.search(rf"const {e['const']}:\s*[\w:]+\s*=\s*([^;]+);", text)
        if not m:
            errors.append(f"{e['const']}: not found in {e['file']}")
            continue
        try:
            value = evaluate(m.group(1))
        except ValueError as ex:
            errors.append(f"{e['const']}: {ex}")
            continue
        if value != e["value"]:
            errors.append(f"{e['const']}: source has {value}, bounds.toml has {e['value']}")
    for line in errors:
        print("check_bounds:", line)
    if errors:
        return 1
    print(f"check_bounds: ok ({len(listed)} adjustable, {len(reg.get('fixed', []))} fixed)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
