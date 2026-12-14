#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Aarish Bhesania
"""Writes an SPDX 2.3 JSON software bill of materials from `cargo metadata`.

Usage: python3 -I scripts/sbom.py [--out FILE] [--offline]

Every package in the resolved dependency graph (all features, all targets) becomes an SPDX
package with its name, version, declared licence, download location, crates.io checksum from
Cargo.lock and a package URL; dependency edges become DEPENDS_ON relationships, and the document
DESCRIBES the workspace members. The output is deterministic for a given Cargo.lock and
SOURCE_DATE_EPOCH (the creation time defaults to the epoch when it is unset), so two runs on the
same tree produce the same bytes.
"""
import datetime
import hashlib
import json
import os
import pathlib
import re
import subprocess
import sys
import tomllib

ROOT = pathlib.Path(__file__).resolve().parent.parent
NAMESPACE = "https://github.com/bhesaniaaarish/abri/spdx"


def spdx_id(pkg_id: str) -> str:
    digest = hashlib.sha256(pkg_id.encode()).hexdigest()[:16]
    return "SPDXRef-Package-" + digest


def licence(expr):
    if not expr:
        return "NOASSERTION"
    return re.sub(r"\s*/\s*", " OR ", expr)


def lock_checksums():
    lock = tomllib.loads((ROOT / "Cargo.lock").read_text(encoding="utf-8"))
    return {(p["name"], p["version"]): p.get("checksum") for p in lock.get("package", [])}


def main(argv) -> int:
    out = None
    if "--out" in argv:
        out = pathlib.Path(argv[argv.index("--out") + 1])
    cmd = ["cargo", "metadata", "--format-version", "1", "--all-features", "--locked"]
    if "--offline" in argv:
        cmd.append("--offline")
    meta = json.loads(subprocess.run(cmd, cwd=ROOT, check=True, capture_output=True, text=True).stdout)
    sums = lock_checksums()
    members = set(meta["workspace_members"])
    epoch = int(os.environ.get("SOURCE_DATE_EPOCH", "0"))
    created = datetime.datetime.fromtimestamp(epoch, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    lock_hash = hashlib.sha256((ROOT / "Cargo.lock").read_bytes()).hexdigest()

    packages = []
    for p in sorted(meta["packages"], key=lambda p: (p["name"], p["version"], p["id"])):
        entry = {
            "SPDXID": spdx_id(p["id"]),
            "name": p["name"],
            "versionInfo": p["version"],
            "supplier": "NOASSERTION",
            "licenseConcluded": "NOASSERTION",
            "licenseDeclared": licence(p.get("license")),
            "copyrightText": "NOASSERTION",
            "filesAnalyzed": False,
        }
        if p["id"] in members:
            entry["downloadLocation"] = p.get("repository") or "NOASSERTION"
            entry["supplier"] = "Person: " + ", ".join(p.get("authors") or ["NOASSERTION"])
            entry["primaryPackagePurpose"] = "LIBRARY"
        else:
            entry["downloadLocation"] = (
                f"https://crates.io/api/v1/crates/{p['name']}/{p['version']}/download"
                if (p.get("source") or "").startswith("registry+") else "NOASSERTION"
            )
            checksum = sums.get((p["name"], p["version"]))
            if checksum:
                entry["checksums"] = [{"algorithm": "SHA256", "checksumValue": checksum}]
            entry["externalRefs"] = [{
                "referenceCategory": "PACKAGE-MANAGER",
                "referenceType": "purl",
                "referenceLocator": f"pkg:cargo/{p['name']}@{p['version']}",
            }]
        packages.append(entry)

    relationships = [
        {"spdxElementId": "SPDXRef-DOCUMENT", "relationshipType": "DESCRIBES", "relatedSpdxElement": spdx_id(m)}
        for m in sorted(members)
    ]
    for node in sorted(meta["resolve"]["nodes"], key=lambda n: n["id"]):
        for dep in sorted(node.get("deps", []), key=lambda d: d["pkg"]):
            relationships.append({
                "spdxElementId": spdx_id(node["id"]),
                "relationshipType": "DEPENDS_ON",
                "relatedSpdxElement": spdx_id(dep["pkg"]),
            })

    doc = {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": "abri",
        "documentNamespace": f"{NAMESPACE}/{lock_hash}",
        "creationInfo": {"created": created, "creators": ["Tool: abri scripts/sbom.py", "Person: Aarish Bhesania"]},
        "packages": packages,
        "relationships": relationships,
    }
    text = json.dumps(doc, indent=1, sort_keys=True) + "\n"
    if out:
        out.write_text(text, encoding="utf-8")
        print(f"sbom: {len(packages)} packages, {len(relationships)} relationships -> {out}")
    else:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
