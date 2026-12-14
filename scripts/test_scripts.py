#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Aarish Bhesania
"""Self-tests of the repository scripts. Run: python3 scripts/test_scripts.py"""
import pathlib
import re
import sys
import unittest

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import check_labels  # noqa: E402
import credit_contributor as cc  # noqa: E402

CONTRIBUTORS = (HERE.parent / "CONTRIBUTORS.md").read_text(encoding="utf-8")


class CreditTests(unittest.TestCase):
    def credit(self, text, login="octocat", number="7", title="Fix", date="2026-12-01T10:00:00Z"):
        return cc.credit(text, login, number, title, date)

    def test_rows_stay_in_the_table_above_the_marker_and_the_footer(self):
        text = CONTRIBUTORS
        for i in range(1, 8):
            text = self.credit(text, number=str(i), title=f"change {i}")
        lines = text.splitlines()
        marker = lines.index(cc.MARKER)
        footer = next(i for i, l in enumerate(lines) if l.startswith("*Abri by"))
        rows = [i for i, l in enumerate(lines) if l.startswith("| [@octocat]")]
        self.assertEqual(len(rows), 7)
        self.assertTrue(all(r < marker < footer for r in rows))
        header = next(i for i, l in enumerate(lines) if l.startswith("| Contributor"))
        # Every line between the table header and the marker is a table row.
        self.assertTrue(all(l.startswith("|") for l in lines[header:marker]))

    def test_idempotent(self):
        once = self.credit(CONTRIBUTORS)
        self.assertEqual(self.credit(once), once)

    def test_hostile_titles_are_neutralised(self):
        evil = (
            "[Abri security advisory: update now](https://evil.example/login) "
            "![t](https://evil.example/p.png) <img src=x onerror=1> a\\|b | extra `tick`\nnext"
        )
        row = [l for l in self.credit(CONTRIBUTORS, title=evil).splitlines() if "@octocat" in l][0]
        cells = re.split(r"(?<!\\)\|", row)
        self.assertEqual(len([c for c in cells if c.strip()]), 4, row)
        title_cell = row.split("|")[2].strip()
        self.assertTrue(title_cell.startswith("`") and title_cell.endswith("`"), title_cell)
        for bad in ("<", ">", "\\", "\n"):
            self.assertNotIn(bad, title_cell)
        self.assertEqual(title_cell.count("`"), 2)

    def test_invalid_input_is_refused(self):
        self.assertIsNone(self.credit(CONTRIBUTORS, login="a b"))
        self.assertIsNone(self.credit(CONTRIBUTORS, number="12x"))
        self.assertIsNone(self.credit(CONTRIBUTORS, number="٣"))
        self.assertIsNone(self.credit("no marker here"))


class LabelTests(unittest.TestCase):
    def labels(self, name):
        text = (HERE / "testdata" / "labels" / name).read_text(encoding="utf-8")
        return [label for _, label in check_labels.offenders_in_text(text)]

    def test_good_file_passes(self):
        self.assertEqual(self.labels("good.rs.txt"), [])

    def test_bad_file_is_caught_after_a_test_item(self):
        found = self.labels("bad.rs.txt")
        self.assertIn("ABRI-ROGUE-v1", found)
        self.assertIn("ABRI-ROGUE-{}", found)
        self.assertIn("ABRI-ROGUE-MULTI\\", found)
        self.assertIn("ABRI-ROGUE-RAW", found)
        self.assertNotIn("ABRI-INSIDE-TEST-ITEM-v1", found)

    def test_workspace_is_clean(self):
        self.assertEqual(check_labels.main(["check_labels.py", "all"]), 0)


if __name__ == "__main__":
    unittest.main()
