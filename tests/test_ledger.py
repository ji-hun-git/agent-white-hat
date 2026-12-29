"""The protection log: every change to what the guard allows, hash-chained so an edit, a deletion or a cut tail shows.
Standard library only: python -m unittest discover -s tests"""
from __future__ import annotations

import json
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
os.environ.setdefault("PAH_HOME", (_pah_home := tempfile.TemporaryDirectory(prefix="pah-test-home-", ignore_cleanup_errors=True)).name)

from pah import guard, ledger  # noqa: E402


class TempHome(unittest.TestCase):
    """Each test gets its own guard state folder."""

    def setUp(self):
        self.home = Path(tempfile.mkdtemp(prefix="pah-test-home-"))
        patcher = mock.patch.object(guard, "HOME", self.home)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.addCleanup(shutil.rmtree, self.home, True)

    def lines(self) -> list[str]:
        return ledger.path().read_text(encoding="utf-8").splitlines()

    def write_lines(self, lines: list[str]) -> None:
        ledger.path().write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")


class LedgerTest(TempHome):
    def test_entries_chain_to_each_other_and_verify(self):
        a = ledger.record("trust-add", path="/work/a")
        b = ledger.record("shield-add", id="S-1", mode="monitor")
        c = ledger.record("shield-enforce", id="S-1")
        self.assertEqual(a["prev"], "0" * 64)
        self.assertEqual(b["prev"], a["hash"])
        self.assertEqual(c["prev"], b["hash"])
        self.assertEqual([e["n"] for e in ledger.entries()], [1, 2, 3])
        result = ledger.verify()
        self.assertTrue(result["ok"], result["problems"])
        self.assertEqual(result["count"], 3)
        self.assertEqual(result["head"], c["hash"])

    def test_an_empty_log_verifies(self):
        result = ledger.verify()
        self.assertTrue(result["ok"])
        self.assertEqual(result["count"], 0)

    def test_an_edited_entry_is_reported(self):
        for i in range(3):
            ledger.record("trust-add", path=f"/work/{i}")
        lines = self.lines()
        entry = json.loads(lines[1])
        entry["detail"]["path"] = "/work/somewhere-else"
        lines[1] = json.dumps(entry)
        self.write_lines(lines)
        result = ledger.verify()
        self.assertFalse(result["ok"])
        self.assertTrue(any("entry 2" in p for p in result["problems"]), result["problems"])

    def test_a_deleted_entry_is_reported(self):
        for i in range(3):
            ledger.record("trust-add", path=f"/work/{i}")
        lines = self.lines()
        del lines[1]
        self.write_lines(lines)
        self.assertFalse(ledger.verify()["ok"])

    def test_a_cut_tail_is_reported_through_the_head(self):
        for i in range(3):
            ledger.record("trust-add", path=f"/work/{i}")
        self.write_lines(self.lines()[:-1])
        result = ledger.verify()
        self.assertFalse(result["ok"])
        self.assertTrue(any("head" in p for p in result["problems"]), result["problems"])

    def test_a_deleted_log_is_reported_through_the_head(self):
        ledger.record("trust-add", path="/work/a")
        ledger.path().unlink()
        self.assertFalse(ledger.verify()["ok"])

    def test_a_head_noted_earlier_must_still_be_in_the_chain(self):
        ledger.record("trust-add", path="/work/a")
        noted = ledger.verify()["head"]
        ledger.record("trust-add", path="/work/b")  # later, legitimate entries keep the anchor valid
        self.assertTrue(ledger.verify(anchor=noted)["ok"])
        self.assertTrue(ledger.verify(anchor=noted[:16])["ok"])
        self.assertFalse(ledger.verify(anchor="ab" * 32)["ok"])

    def test_a_consistently_rewritten_history_fails_an_outside_anchor(self):
        ledger.record("trust-add", path="/work/a")
        noted = ledger.verify()["head"]
        # Someone who knows the format rewrites the whole log and its head: the log alone looks fine, the anchor does not.
        ledger.path().unlink()
        ledger.head_path().unlink()
        ledger.record("trust-add", path="/work/evil")
        self.assertTrue(ledger.verify()["ok"])
        self.assertFalse(ledger.verify(anchor=noted)["ok"])

    def by_another_hand(self, **fields) -> dict:
        """An entry in pah's own form, chained and with the head moved: what any program with the user's file permissions can write."""
        last = json.loads(self.lines()[-1])
        entry = {"n": last["n"] + 1, "t": "2026-12-24T03:00:00Z", "action": "trust-add", "detail": {"path": "/work/x"}, "prev": last["hash"], **fields}
        entry["hash"] = ledger._digest(entry)
        self.write_lines([*self.lines(), json.dumps(entry)])
        ledger.head_path().write_text(f"{entry['n']} {entry['hash']}\n", encoding="utf-8")
        return entry

    def test_what_was_added_after_the_anchor_is_listed(self):
        ledger.record("trust-add", path="/work/a")
        noted = ledger.record("shield-add", id="S-1")["hash"]
        self.assertIsNone(ledger.verify()["after"])
        self.assertEqual(ledger.verify(anchor=noted)["after"], [])
        ledger.record("trust-add", path="/work/b")
        self.by_another_hand(detail={"path": "/work/not-mine"})
        result = ledger.verify(anchor=noted)
        self.assertTrue(result["ok"], result["problems"])  # the chain is whole: only the list tells
        self.assertEqual([e["detail"]["path"] for e in result["after"]], ["/work/b", "/work/not-mine"])

    def test_every_entry_after_it_however_many(self):
        noted = ledger.record("trust-add", path="/work/a")["hash"]
        for i in range(60):
            ledger.record("trust-add", path=f"/work/{i}")
        self.assertEqual([e["n"] for e in ledger.verify(anchor=noted)["after"]], list(range(2, 62)))

    def test_an_anchor_that_is_gone_or_too_short_lists_nothing_and_is_no_ok(self):
        ledger.record("trust-add", path="/work/a")
        for anchor in ("", "   ", "abc", "ab" * 32):
            result = ledger.verify(anchor=anchor)
            self.assertFalse(result["ok"], repr(anchor))
            self.assertIsNone(result["after"], repr(anchor))

    def test_a_detail_that_pah_never_writes(self):
        noted = ledger.record("trust-add", path="/work/a")["hash"]
        self.by_another_hand(detail=["a", "list"])
        self.by_another_hand(detail=None)
        result = ledger.verify(anchor=noted)
        self.assertFalse(result["ok"])
        self.assertEqual([e["detail"] for e in result["after"]], [{"?": ["a", "list"]}, {}])
        self.assertEqual([e["detail"] for e in ledger.entries()], [{"path": "/work/a"}, {"?": ["a", "list"]}, {}])
        ledger.drift()  # reads every entry's detail

    def test_a_line_that_is_json_but_no_entry(self):
        ledger.record("trust-add", path="/work/a")
        self.write_lines([*self.lines(), "5", '"text"', "[1]"])
        self.assertEqual(len(ledger.entries()), 1)
        self.assertFalse(ledger.verify()["ok"])
        ledger.drift()

    def test_garbage_lines_are_reported_not_raised(self):
        ledger.record("trust-add", path="/work/a")
        self.write_lines(self.lines() + ["not json"])
        result = ledger.verify()
        self.assertFalse(result["ok"])

    def test_details_are_clipped_and_cleaned(self):
        entry = ledger.record("shield-add", reason="x\x1b[31m" + "y" * 5000)
        self.assertNotIn("\x1b", entry["detail"]["reason"])
        self.assertLessEqual(len(entry["detail"]["reason"]), 600)


if __name__ == "__main__":
    unittest.main()
