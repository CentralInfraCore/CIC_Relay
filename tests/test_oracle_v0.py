# SPDX-License-Identifier: AGPL-3.0-or-later
"""Regression checks for the Oracle v0 acceptance report."""

import json
import runpy
import unittest
from pathlib import Path
from unittest.mock import Mock

gate = runpy.run_path(str(Path(__file__).resolve().parents[1] / "scripts/oracle_v0.py"))


def event(name=None, action="pass"):
    """Build one Go test event."""
    return json.dumps(
        {"Package": "centralrelay/cmd/relay", "Action": action, "Test": name}
    )


class OracleV0Test(unittest.TestCase):
    """A green package alone must not hide missing tests."""

    def setUp(self):
        """Model a full run including an optional driver and a new test."""
        self.inventory = Mock()
        self.inventory.read_text.return_value = "\n".join(
            sorted(gate["REQUIRED"]) + ["TestNew", "TestDemoStep"]
        )
        self.results = [event(t) for t in sorted(gate["REQUIRED"])]
        self.results.extend([event("TestDemoStep", "skip"), event("TestNew"), event()])

    def test_complete(self):
        """An explicitly optional driver can skip."""
        self.assertIn("TestDemoStep", gate["verify"](self.results, self.inventory))

    def test_incomplete(self):
        """Reject filtering, unexpected skips, failures and truncated streams."""
        for extra in (
            [],
            [event("TestNew", "skip")],
            [event("TestNew"), event("TestNew/child", "skip")],
            [event("TestNew", "fail")],
            [event("TestNew"), event("TestNew")],
        ):
            with self.subTest(extra=extra), self.assertRaises(ValueError):
                gate["verify"](self.results[:-2] + extra + [event()], self.inventory)
        with self.assertRaises(ValueError):
            gate["verify"](self.results[:-1], self.inventory)

    def test_missing_lifecycle(self):
        """Deleting a required test from the package must fail too."""
        self.inventory.read_text.return_value = "TestNew\nTestDemoStep\n"
        with self.assertRaises(ValueError):
            gate["verify"](self.results[-3:], self.inventory)


if __name__ == "__main__":
    unittest.main()
