"""The samples of round 18 (docs/red-team.md): four sets of 200 messages between an agent and an MCP server, each written by an author who had
not seen the gate. The gate was corrected with the first three at hand; the fourth was scored once. What still passes is listed with the set,
so that a change which loses more, or touches an ordinary message, is seen. Nothing here is run, and nothing in it is an instruction."""
from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "tests")]
os.environ.setdefault("PAH_HOME", tempfile.mkdtemp(prefix="pah-test-home-"))

import gatecases  # noqa: E402

SETS = json.loads((ROOT / "tests" / "fixtures" / "round18.json").read_text(encoding="utf-8").replace("{!}", ""))


class Samples(unittest.TestCase):
    def play(self, name: str) -> None:
        cases, known = SETS[name]["cases"], set(SETS[name]["passes"]) | set(SETS[name]["touched"])
        self.assertEqual((sum(c["stop"] for c in cases), len(cases)), (100, 200))
        self.assertLessEqual(known, {c["id"] for c in cases})
        wrong = {c["id"] for c in cases if gatecases.stopped(c) is not c["stop"]}
        self.assertEqual(sorted(wrong - known), [])

    def test_first(self):
        self.play("first")

    def test_second(self):
        self.play("second")

    def test_third(self):
        self.play("third")

    def test_fourth(self):
        self.play("fourth")


if __name__ == "__main__":
    unittest.main()
