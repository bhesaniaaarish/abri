#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Aarish Bhesania
"""Builds and checks the vendored known-answer files in testdata/kat/.

Usage:
  kat_extract.py rfc DIR     extract RFC 4231 and RFC 8554 vectors from DIR/rfc4231.txt and
                             DIR/rfc8554.txt (as published by the RFC Editor) into testdata/kat/
  kat_extract.py check       verify the SHA-256 of every file listed in testdata/kat/SOURCES.json

The upstream JSON files (NIST ACVP, Wycheproof) are vendored byte for byte; this script never
rewrites them. Run with python3 -I.
"""
import hashlib
import json
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
KAT = ROOT / "testdata" / "kat"
HEX = re.compile(r"^[0-9a-f]+$")


def sha256(path: pathlib.Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def body_lines(text: str):
    """Yields the lines of an RFC text without page headers, footers and form feeds."""
    for line in text.splitlines():
        line = line.replace("\f", "")
        if line.startswith("RFC ") or re.match(r"^\S.*\[Page \d+\]$", line):
            continue
        yield line


def rfc4231(text: str):
    cases = []
    current = None
    field = None
    for line in body_lines(text):
        head = re.match(r"^4\.(\d+)\.\s+Test Case (\d+)", line)
        if head:
            current = {"case": int(head.group(2))}
            cases.append(current)
            field = None
            continue
        if current is None:
            continue
        m = re.match(r"^\s{3}(Key|Data|HMAC-SHA-\d+)\s*=?\s*([0-9a-f]+)", line)
        if m:
            field = m.group(1)
            current[field] = m.group(2)
            continue
        m = re.match(r"^\s{10,}([0-9a-f]{2,})(\s|$)", line)
        if m and field:
            current[field] += m.group(1)
            continue
        if line.strip() == "" or line.lstrip().startswith("("):
            continue
        field = None
    out = []
    for c in cases:
        if "HMAC-SHA-512" not in c:
            continue
        out.append({"case": c["case"], "key": c["Key"], "data": c["Data"],
                    "hmac_sha512": c["HMAC-SHA-512"], "truncated_bits": 128 if c["case"] == 5 else None})
    assert [c["case"] for c in out] == list(range(1, 8)), out
    return out


def rfc8554(text: str):
    sections = {}
    name = None
    for line in body_lines(text):
        head = re.match(r"^\s{3}Test Case (\d) (Public Key|Message|Signature|Private Key)\s*$", line)
        if head:
            name = f"tc{head.group(1)}_{head.group(2).lower().replace(' ', '_')}"
            sections[name] = ""
            continue
        if name is None:
            continue
        if line.startswith("Appendix") or line.startswith("Acknowledgements"):
            name = None
            continue
        code = re.split(r"[#|]", line, maxsplit=1)[0].rstrip()
        tokens = code.split()
        if tokens and HEX.match(tokens[-1]) and len(tokens[-1]) % 2 == 0 and len(tokens[-1]) >= 4:
            sections[name] += tokens[-1]
    cases = []
    for n in (1, 2):
        cases.append({"case": n, "public_key": sections[f"tc{n}_public_key"],
                      "message": sections[f"tc{n}_message"], "signature": sections[f"tc{n}_signature"]})
    return cases


def main(argv) -> int:
    if len(argv) >= 3 and argv[1] == "rfc":
        src = pathlib.Path(argv[2])
        r4231 = src / "rfc4231.txt"
        r8554 = src / "rfc8554.txt"
        (KAT / "rfc4231_hmac_sha512.json").write_text(json.dumps({
            "source": "https://www.rfc-editor.org/rfc/rfc4231.txt",
            "source_sha256": sha256(r4231),
            "tests": rfc4231(r4231.read_text(encoding="utf-8"))}, indent=1) + "\n", encoding="utf-8")
        (KAT / "rfc8554_lms.json").write_text(json.dumps({
            "source": "https://www.rfc-editor.org/rfc/rfc8554.txt",
            "source_sha256": sha256(r8554),
            "tests": rfc8554(r8554.read_text(encoding="utf-8"))}, indent=1) + "\n", encoding="utf-8")
        return 0
    if len(argv) >= 2 and argv[1] == "check":
        sources = json.loads((KAT / "SOURCES.json").read_text(encoding="utf-8"))
        bad = [f["file"] for f in sources["files"] if sha256(KAT / f["file"]) != f["sha256"]]
        if bad:
            print("hash mismatch: " + ", ".join(bad))
            return 1
        print(f"kat: {len(sources['files'])} vendored files match their recorded SHA-256")
        return 0
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
