#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Aarish Bhesania
"""Checks that every domain-separation label is defined in the core registry.

Every production label lives in crates/abri-core/src/labels.rs. Elsewhere in the
Rust sources an "ABRI-" string literal is allowed only in comments, in test code,
or when it starts with the reserved test prefix "ABRI-TEST-". Test code is the item
that follows a #[cfg(test)] attribute (a module, a function or a use; its extent is
found by counting braces, so production code after it is checked again) and every
file under a tests/ directory. A literal is any string that starts with "ABRI-",
including byte strings, raw strings, format strings and strings that continue on the
next line.

Usage: check_labels.py [all]       check every crate (the default)
Exit status 1 lists offenders.
"""
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
REGISTRY = ROOT / "crates" / "abri-core" / "src" / "labels.rs"
LITERAL = re.compile(r'(?:br|rb|b|r)?#*"(ABRI-[^"]*)')
STRING = re.compile(r'"(?:[^"\\]|\\.)*"')
CHAR = re.compile(r"'(?:[^'\\]|\\.)'")


def code_part(line: str) -> str:
    """Returns the line up to a // comment that is not inside a string literal."""
    in_str = False
    i = 0
    while i < len(line):
        c = line[i]
        if in_str:
            if c == "\\":
                i += 2
                continue
            if c == '"':
                in_str = False
        elif c == '"':
            in_str = True
        elif line.startswith("//", i):
            return line[:i]
        i += 1
    return line


def stripped_code(line: str) -> str:
    """Returns the code of a line without comments, string contents and char literals."""
    return CHAR.sub("", STRING.sub('""', code_part(line)))


def offenders_in_text(text: str):
    """Yields (line number, label) for production labels in one file's text."""
    skipping = False  # inside the item that follows #[cfg(test)]
    opened = False
    depth = 0
    for number, line in enumerate(text.splitlines(), 1):
        stripped = line.strip()
        if not skipping and stripped.startswith("#[cfg(test)]"):
            skipping, opened, depth = True, False, 0
            continue
        if skipping:
            if stripped.startswith("#[") or stripped.startswith("#!["):
                continue
            code = stripped_code(line)
            depth += code.count("{") - code.count("}")
            opened = opened or "{" in code
            if (opened and depth <= 0) or (not opened and ";" in code):
                skipping = False
            continue
        for match in LITERAL.finditer(code_part(line)):
            if not match.group(1).startswith("ABRI-TEST-"):
                yield number, match.group(1)


def offenders(path: pathlib.Path):
    if path == REGISTRY or "tests" in path.relative_to(ROOT).parts:
        return
    yield from offenders_in_text(path.read_text(encoding="utf-8"))


def main(argv) -> int:
    if argv[1:] not in ([], ["all"]):
        print("usage: check_labels.py [all]", file=sys.stderr)
        return 2
    found = []
    for path in sorted((ROOT / "crates").rglob("*.rs")):
        if "target" in path.parts:
            continue
        for number, label in offenders(path):
            found.append(f"{path.relative_to(ROOT)}:{number}: {label}")
    if found:
        print("Labels must be defined in crates/abri-core/src/labels.rs:")
        print("\n".join(found))
        return 1
    print("labels: every ABRI- label is defined in the core registry")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
