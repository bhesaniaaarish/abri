# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Aarish Bhesania
"""Print the publishable workspace crates in dependency order (dependencies first).

Reads `cargo metadata --no-deps --format-version 1` on stdin. The publish workflow uses this
order, so a new path dependency between crates can never make an upload fail because a
dependency is not on crates.io yet.
"""
import json
import sys


def order(meta):
    pkgs = {p["name"]: p for p in meta["packages"] if p.get("publish") != []}
    deps = {
        n: sorted(d["name"] for d in p["dependencies"] if d["name"] in pkgs and d.get("kind") != "dev")
        for n, p in pkgs.items()
    }
    out, state = [], {}

    def visit(n):
        if state.get(n) == 2:
            return
        if state.get(n) == 1:
            raise SystemExit(f"dependency cycle at {n}")
        state[n] = 1
        for d in deps[n]:
            visit(d)
        state[n] = 2
        out.append(n)

    for n in sorted(pkgs):
        visit(n)
    return out


if __name__ == "__main__":
    print(" ".join(order(json.load(sys.stdin))))
