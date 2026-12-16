#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Aarish Bhesania
"""Workflow supply-chain checks, run by CI: python3 scripts/check_workflows.py

1. Every `uses:` in .github/workflows pins a full 40-character commit SHA. Local actions
   (`./...`) and Docker images pinned by digest (`docker://...@sha256:<64 hex>`) are allowed.
2. A job that reads a secret (other than GITHUB_TOKEN) must be gated to a tag
   (`if: github.ref_type == 'tag' ...`) and run in the protected environment crates-io.
3. .github/dependabot.yml keeps the github-actions ecosystem enabled, so pins are refreshed.

The job parser expects the two-space job indentation used in this repository.
"""
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
WORKFLOWS = ROOT / ".github" / "workflows"
DEPENDABOT = ROOT / ".github" / "dependabot.yml"
USES = re.compile(r"^\s*(?:-\s+)?uses:\s*(?P<ref>[^\s#]+)")
PINNED = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+@[0-9a-f]{40}$")
DOCKER = re.compile(r"^docker://[^@\s]+@sha256:[0-9a-f]{64}$")
JOB = re.compile(r"^  (?P<name>[A-Za-z0-9_-]+):\s*$")
SECRET = re.compile(r"\$\{\{\s*secrets\.(?!GITHUB_TOKEN\b)")
TAG_GATE = re.compile(r"^    if:.*github\.ref_type\s*==\s*'tag'")
ENV_GATE = re.compile(r"^    environment:\s*crates-io\s*$")
ECOSYSTEM = re.compile(r"package-ecosystem:\s*[\"']?github-actions[\"']?")


def unpinned(text):
    """Yield (line number, reference) for every `uses:` that is not pinned to a commit SHA."""
    for n, line in enumerate(text.splitlines(), 1):
        m = USES.match(line)
        if not m:
            continue
        ref = m.group("ref").strip("'\"")
        if ref.startswith("./") or PINNED.match(ref) or DOCKER.match(ref):
            continue
        yield n, ref


def jobs(text):
    """Split the top-level `jobs:` block into (job name, body lines)."""
    out, name, body, inside = [], None, [], False
    for line in text.splitlines():
        if not inside:
            inside = line.rstrip() == "jobs:"
            continue
        if line and not line[0].isspace() and not line.startswith("#"):
            break
        m = JOB.match(line)
        if m:
            if name is not None:
                out.append((name, body))
            name, body = m.group("name"), []
        elif name is not None:
            body.append(line)
    if name is not None:
        out.append((name, body))
    return out


def ungated_secret_jobs(text):
    """Yield the name of every job that reads a secret without the tag and environment gates."""
    for name, body in jobs(text):
        if not any(SECRET.search(line) for line in body):
            continue
        tag = any(TAG_GATE.match(line) for line in body)
        env = any(ENV_GATE.match(line) for line in body)
        if not (tag and env):
            yield name


def main(argv) -> int:
    problems = []
    paths = sorted(WORKFLOWS.glob("*.yml")) + sorted(WORKFLOWS.glob("*.yaml"))
    if not paths:
        problems.append(".github/workflows: no workflow files found")
    for path in paths:
        rel = path.relative_to(ROOT)
        text = path.read_text(encoding="utf-8")
        for n, ref in unpinned(text):
            problems.append(f"{rel}:{n}: {ref} is not pinned to a full commit SHA")
        for name in ungated_secret_jobs(text):
            problems.append(
                f"{rel}: job {name} reads a secret without "
                "`if: github.ref_type == 'tag'` and `environment: crates-io`"
            )
    if not DEPENDABOT.is_file() or not ECOSYSTEM.search(DEPENDABOT.read_text(encoding="utf-8")):
        problems.append(".github/dependabot.yml: enable the github-actions ecosystem")
    if problems:
        print("\n".join(problems))
        return 1
    print("workflows: every action pinned by SHA, secrets only in tag-gated crates-io jobs")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
