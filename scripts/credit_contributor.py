#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Aarish Bhesania
"""Add the author of a merged pull request to CONTRIBUTORS.md.

Reads LOGIN, NUMBER, TITLE and MERGED_AT from the environment (set by the
credit-contributors workflow). Each merged pull request gets one row, so a
contributor with several merged changes is credited for each of them. The
script is idempotent: a pull request already listed is not added again.

The new row is inserted directly above the marker line, which sits right under the
table, so the row stays part of the table and the footer stays below it. The pull
request title is untrusted text: it is shown as an inline code span with control
characters, backticks, backslashes and pipes removed, so it can never become a link,
an image, HTML or an extra table cell.
"""

import os
import pathlib
import re
import sys

PATH = pathlib.Path(__file__).resolve().parent.parent / "CONTRIBUTORS.md"
MARKER = "<!-- credits: the workflow inserts new rows above this line -->"


def clean(text: str) -> str:
    """Render a pull request title as a safe inline code span for a table cell."""
    text = re.sub(r"[`\\|<>\x00-\x1f\x7f]", " ", text)
    text = re.sub(r" +", " ", text).strip()[:120].strip()
    return f"`{text}`" if text else "`(no title)`"


def credit(text: str, login: str, number: str, title: str, date: str):
    """Return the new file text, the same text when already credited, or None on error."""
    if not re.fullmatch(r"[A-Za-z0-9-]{1,39}", login) or not re.fullmatch(r"[0-9]{1,9}", number):
        return None
    if MARKER not in text:
        return None
    if f"](https://github.com/{login}) |" in text and f"| #{number} |" in text:
        return text
    date = date[:10] if re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}.*", date) else ""
    row = f"| [@{login}](https://github.com/{login}) | {clean(title)} | #{number} | {date} |\n"
    head, tail = text.split(MARKER, 1)
    if not head.endswith("\n"):
        head += "\n"
    return head + row + MARKER + tail


def main() -> int:
    login = os.environ.get("LOGIN", "").strip()
    number = os.environ.get("NUMBER", "").strip()
    title = os.environ.get("TITLE", "")
    date = os.environ.get("MERGED_AT", "")
    text = PATH.read_text(encoding="utf-8")
    new = credit(text, login, number, title, date)
    if new is None:
        print("missing or invalid LOGIN or NUMBER, or credit marker not found", file=sys.stderr)
        return 1
    if new != text:
        PATH.write_text(new, encoding="utf-8")
        print(f"credited @{login} for #{number}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
