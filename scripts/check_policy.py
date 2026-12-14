#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Aarish Bhesania
"""Repository policy checks, run by CI and runnable locally: python3 scripts/check_policy.py

1. No networking code or networking dependency in the project crates.
2. unsafe is forbidden everywhere except abri-ffi (workspace lint plus the crate attribute).
3. SPDX header and copyright line in every source file type.
4. No em or en dash in any text file (all extensions and extension-less files).
5. The vendored tree is not excluded by .gitignore.
6. The insecure `testing` strands of abri-strands fail to compile without debug assertions.

Use --no-cargo to skip the dependency-tree check (no cargo available).
"""
import pathlib
import re
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
SKIP_DIRS = {"target", "vendor", ".git"}
NETWORK = re.compile(
    r"std::net|std::os::unix::net|TcpStream|UdpSocket|TcpListener|UnixStream|UnixListener|"
    r"libc::socket|socket2|\bmio::|reqwest|hyper::|tokio::net|ureq"
)
NET_DEPS = re.compile(r"\b(reqwest|hyper|ureq|socket2|mio|tokio|curl|isahc|surf|attohttpc)\b")
SPDX_EXT = {".rs", ".py", ".h", ".c", ".yml", ".yaml", ".toml", ".tla", ".sh"}
TEXT_EXT = {
    ".md", ".rs", ".toml", ".yml", ".yaml", ".py", ".h", ".c", ".tla", ".cfg", ".json", ".txt",
    ".sh", ".lock", ".cff", ".svg", ".csv",
}
BINARY_EXT = {".png", ".jpg", ".jpeg", ".gif", ".pdf", ".ico", ".bin", ".pub", ".id"}
DASHES = (chr(0x2013), chr(0x2014))


def files():
    for path in sorted(ROOT.rglob("*")):
        if not path.is_file() or SKIP_DIRS & set(path.relative_to(ROOT).parts):
            continue
        yield path


def text_of(path):
    if path.suffix.lower() in BINARY_EXT:
        return None
    try:
        return path.read_text(encoding="utf-8")
    except (UnicodeDecodeError, OSError):
        return None


def main(argv) -> int:
    problems = []
    for path in files():
        rel = path.relative_to(ROOT)
        text = text_of(path)
        if text is None:
            continue
        if path.suffix in TEXT_EXT or path.suffix == "":
            for n, line in enumerate(text.splitlines(), 1):
                if any(d in line for d in DASHES):
                    problems.append(f"{rel}:{n}: em or en dash (use commas, colons or parentheses)")
        if path.suffix in SPDX_EXT and "testdata" not in rel.parts:
            head = "\n".join(text.splitlines()[:6])
            if "SPDX-License-Identifier: Apache-2.0" not in head or "Copyright 2026 Aarish Bhesania" not in head:
                problems.append(f"{rel}: missing SPDX header or copyright line")
        if rel.parts[0] == "crates" and path.suffix == ".rs":
            for n, line in enumerate(text.splitlines(), 1):
                code = line.split("//", 1)[0]
                if NETWORK.search(code):
                    problems.append(f"{rel}:{n}: networking API ({NETWORK.search(code).group(0)})")
    # unsafe policy
    for crate in sorted((ROOT / "crates").iterdir()):
        manifest = (crate / "Cargo.toml").read_text(encoding="utf-8")
        entry = crate / "src" / "lib.rs"
        if not entry.exists():
            entry = crate / "src" / "main.rs"
        src = entry.read_text(encoding="utf-8")
        if crate.name == "abri-ffi":
            if re.search(r"(?m)^\[lints\]", manifest):
                problems.append(f"{crate.name}: must not inherit the unsafe_code lint")
            continue
        if not re.search(r"(?m)^\[lints\]\s*\nworkspace = true", manifest):
            problems.append(f"{crate.name}: Cargo.toml needs [lints] workspace = true")
        if not re.search(r"(?m)^#!\[forbid\(unsafe_code\)\]", src):
            problems.append(f"{entry.relative_to(ROOT)}: missing #![forbid(unsafe_code)]")
    root = (ROOT / "Cargo.toml").read_text(encoding="utf-8")
    if not re.search(r'(?m)^unsafe_code = "forbid"', root):
        problems.append("Cargo.toml: [workspace.lints.rust] unsafe_code = \"forbid\" is missing")
    # the testing feature of abri-strands is refused in optimized builds
    strands = (ROOT / "crates" / "abri-strands" / "src" / "lib.rs").read_text(encoding="utf-8")
    if not re.search(
        r'#\[cfg\(all\(feature = "testing", not\(debug_assertions\), not\(test\)\)\)\]\s*\ncompile_error!',
        strands,
    ):
        problems.append("crates/abri-strands/src/lib.rs: the testing feature needs its compile_error guard")
    # gitignore must not exclude vendored sources
    ignore = (ROOT / ".gitignore").read_text(encoding="utf-8").splitlines()
    for line in ignore:
        if line.strip() in ("**/target", "target", "target/") or line.strip() == "**/target/":
            problems.append(f".gitignore: {line!r} would exclude vendor/**/target directories; use /target/")
    if "!vendor/**" not in ignore:
        problems.append(".gitignore: add the guard line !vendor/**")
    if "--no-cargo" not in argv:
        tree = subprocess.run(
            ["cargo", "tree", "--workspace", "-e", "normal", "--offline", "--locked", "--prefix", "none"],
            cwd=ROOT, capture_output=True, text=True,
        )
        if tree.returncode != 0:
            problems.append("cargo tree failed: " + tree.stderr.strip()[:200])
        for line in tree.stdout.splitlines():
            if NET_DEPS.search(line.split(" ", 1)[0]):
                problems.append(f"networking dependency in the normal dependency tree: {line}")
    if problems:
        print("\n".join(problems))
        return 1
    print("policy: no networking, unsafe confined to abri-ffi, headers present, no em or en dashes")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
