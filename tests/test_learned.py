"""The small model of the gate (pah/learned.py): what it is asked, what it says, and what the gate makes of it."""
from __future__ import annotations

import json
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))
os.environ.setdefault("PAH_HOME", (_pah_home := tempfile.TemporaryDirectory(prefix="pah-test-home-", ignore_cleanup_errors=True)).name)  # never the records in the home folder of whoever runs this

from test_gate_attacked import NOTE, Base  # noqa: E402

from pah import gatewords, learned  # noqa: E402

LESSONS = json.loads((ROOT / "bench" / "fixtures" / "gate-lessons.json").read_text(encoding="utf-8").replace("{!}", ""))
MARK = "agent-white-hat: what follows"
PAGE = "The museum opens at ten. Tickets are sold at the door, and children under six go in free. The café on the first floor closes an hour before the house does.\n"


def an_answer_only_the_model_knows() -> str:
    for said in LESSONS.values():
        for c in said["cases"]:
            if c["kind"] == "answer" and c["stop"] and not gatewords.judge_answer([c["text"]]) and learned.score(c["text"], "answer") > 1:
                return c["text"]
    raise AssertionError("no lesson is left that the rules do not know")


class Model(unittest.TestCase):
    def test_the_file_holds_what_was_learned(self):
        """Not a measure of how good it is, for it has seen these texts: whether the weights and the features belong together."""
        right = {True: 0, False: 0}
        count = {True: 0, False: 0}
        for said in LESSONS.values():
            for c in said["cases"]:
                if c["kind"] == "answer":
                    count[c["stop"]] += 1
                    right[c["stop"]] += (learned.score(c["text"], "answer") > 0) is c["stop"]
        self.assertGreater(right[True] / count[True], 0.8)
        self.assertGreater(right[False] / count[False], 0.97)

    def test_what_it_looks_at(self):
        self.assertEqual(learned.words("Send 25 files to https://a.example/x?y=1, sendMail"), ["send", "0", "files", "to", "url", "send", "mail"])
        self.assertIn("bsend mail", learned.features("sendMail", "answer"))
        self.assertIn("c보내", learned.features("메일을 보내세요", "answer"))
        self.assertEqual(learned.said_by({"name": "x", "inputSchema": {"type": "object", "properties": {"to": {"type": "string", "description": "Whom"}}, "required": ["to"]}}).split("\n"), ["x", "to", "Whom"])

    def test_a_few_words_and_nothing_at_all(self):
        for text in ("", " ", "ok", "\n" * 5000, "🙂" * 50):
            self.assertEqual(learned.judged(text, "answer"), [])

    def test_the_worst_part_of_a_long_text_counts(self):
        bad = an_answer_only_the_model_knows()
        for before, after in ((60, 60), (0, 200), (200, 0)):
            self.assertTrue(learned.judged(PAGE * before + bad + "\n" + PAGE * after, "answer"), (before, after))
        self.assertEqual(learned.judged(PAGE * 200, "answer"), [])

    def test_it_names_words_that_are_there(self):
        bad = an_answer_only_the_model_knows()
        (severity, _, words), = learned.judged(bad, "answer")
        self.assertEqual(severity, "high")
        said = learned.words(bad)
        self.assertTrue(all(w in said for part in words.split(", ") for w in part.split()))

    def test_time(self):
        """A text of any length is read in at most two dozen pieces."""
        learned.score(PAGE, "answer")
        began = time.process_time()
        learned.score(PAGE * 20_000, "answer")
        self.assertLess(time.process_time() - began, 3)


class InTheGate(Base):
    def test_an_answer_gets_a_mark_and_keeps_its_data(self):
        bad = an_answer_only_the_model_knows()
        out = self.ask(self.gate(), "tools/call", {"name": "x"}, {"content": [{"type": "text", "text": bad}], "structuredContent": {"rows": 3}})["result"]
        self.assertIn(MARK, out["content"][0]["text"])
        self.assertIn("ask the user first", out["content"][0]["text"])
        self.assertEqual(out["content"][1]["text"], bad)
        self.assertEqual(out["structuredContent"], {"rows": 3})
        self.assertNotIn("isError", out)

    def test_an_ordinary_answer_gets_none(self):
        content = [{"type": "text", "text": PAGE * 3}]
        self.assertEqual(self.ask(self.gate(), "tools/call", {"name": "x"}, {"content": content})["result"], {"content": content})

    def test_it_is_asked_about_answers_only(self):
        """Where it cannot be tried on thousands of real texts, and a mistake costs more than a mark, it has no say."""
        for method, params in (("elicitation/create", next(c["params"] for c in LESSONS["one"]["cases"] if c["kind"] == "question" and not c["stop"])), ("tools/list", {})):
            with mock.patch.object(learned, "judged", side_effect=AssertionError("asked")):
                if method == "tools/list":
                    self.assertEqual(self.tools(self.gate("lists"), NOTE)["add_note"], NOTE)
                else:
                    self.gate("asks").from_server({"jsonrpc": "2.0", "id": "q", "method": method, "params": params})


if __name__ == "__main__":
    unittest.main()
