"""The report as a page: one file that holds no script, loads nothing and quotes hostile files as text."""
import base64
import contextlib
import hashlib
import html
import io
import os
import re
import sys
import tempfile
import unittest
from html.parser import HTMLParser
from pathlib import Path
from unittest import mock

os.environ.setdefault("PAH_HOME", (_pah_home := tempfile.TemporaryDirectory(prefix="pah-test-home-", ignore_cleanup_errors=True)).name)
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import pah.scan  # noqa: E402,F401  (the rules)
from pah import cli, lang  # noqa: E402
from pah.model import RULES, Finding, Report, Surface  # noqa: E402
from pah.outline import Row, Section  # noqa: E402
from pah.page import RULES_AT, STYLE, page, prose  # noqa: E402

EVIL = "</pre></code><script>alert(1)</script><img src=x onerror=alert(1)>\"'><a href=\"javascript:alert(1)\">&amp;\u202e\x07"
VOID = {"meta", "link", "br", "rect", "path", "img"}


class Page(HTMLParser):
    """The elements of a page with their attributes, and whether each one is closed where it should be."""

    def __init__(self, text: str):
        super().__init__(convert_charrefs=True)
        self.elements, self.open, self.wrong, self.words = [], [], [], []
        self.feed(text)
        self.close()

    def handle_starttag(self, tag, attrs):
        self.elements.append((tag, dict(attrs)))
        if tag not in VOID:
            self.open.append(tag)

    def handle_startendtag(self, tag, attrs):
        self.elements.append((tag, dict(attrs)))

    def handle_endtag(self, tag):
        if not self.open or self.open.pop() != tag:
            self.wrong.append(tag)

    def handle_data(self, data):
        if not self.open or self.open[-1] != "style":
            self.words.append(data)

    def named(self, tag: str) -> list[dict]:
        return [attrs for name, attrs in self.elements if name == tag]


def sample(word: str = "x", n: int = 1) -> Report:
    return Report(target=f"acme {word}", findings=[
        *[Finding("PAH-C004", "high", f"setup{i}.js{word}", 4, f"sends data out {word}", f"send({i}) {word}", "autoexec") for i in range(n)],
        Finding("PAH-A011", "medium", f"AGENTS.md{word}", 12, f"tells {word}", f"do not tell {word}"),
        Finding("PAH-P001", "low", f"package.json{word}", 6, f"postinstall {word}", f"node {word}"),
    ], surfaces=[Surface(f"npm {word}", f"package.json{word}", f"npm install {word}", f"node {word}", 6)] * 7, incomplete=[f"lib.zip{word}: could not open"],
        stats={"files": 14, "seconds": 0.4, "left_out": [f"node_modules{word}"], "antivirus": {"engines": [], "detections": 0, "problems": [word]}, "dependencies": {"pinned_versions": 3, "vulnerable": 1, "problem": word}},
        review={"provider": "x", "model": word, "status": "ok", "verdict": word, "claims": [{"file": word, "line": 1, "claim": word}], "summary": word})




def told(word: str) -> tuple[Section, ...]:
    return (Section(word, word, [Row(word, word, word, ("high", word))], word, " --confirm http://localhost:3000"),)


class ThePage(unittest.TestCase):
    def test_what_stands_in_a_checked_file_stays_text(self):
        for lang_ in ("en", "ko"):
            for subject in ("scan", "app", "computer"):
                quiet, said = Page(page(sample("x", 8), lang_, subject, told("x"))), page(sample(EVIL, 8), lang_, subject, told(EVIL))
                evil = Page(said)
                self.assertEqual((evil.wrong, evil.open), ([], []), (lang_, subject))
                built = [[(tag, sorted(a)) for tag, a in p.elements if a != {"class": "word"}] for p in (quiet, evil)]  # a word of a command stands in an element of its own
                self.assertEqual(built[1], built[0], "an element or an attribute came in with a name")
                self.assertIn("<script>alert(1)</script>", "".join(evil.words))
                self.assertNotRegex(said, "[\x00-\x08\x0b-\x1f\x7f-\x9f\u202a-\u202e]")

    def test_it_holds_no_script_and_loads_nothing(self):
        for lang_ in ("en", "ko"):
            said = page(sample(EVIL, 8), lang_, "scan", told(EVIL))
            there = Page(said)
            for tag in ("script", "iframe", "img", "object", "embed", "form", "input", "base", "video", "audio", "source"):
                self.assertEqual(there.named(tag), [], tag)
            for tag, attrs in there.elements:
                self.assertFalse([a for a in attrs if a.startswith("on") or a in ("style", "srcset", "src", "action", "formaction")], (tag, attrs))
            for link in there.named("a"):  # the rules' own pages, and never a file: a click must not open what was checked
                self.assertTrue(link["href"].startswith(RULES_AT), link)
            self.assertEqual([x["href"][:19] for x in there.named("link")], ["data:image/svg+xml,"])
            self.assertNotIn("@import", STYLE)
            self.assertNotIn("url(", STYLE)

    def test_its_policy_allows_its_own_style_and_nothing_else(self):
        said = page(sample())
        policy = next(m["content"] for m in Page(said).named("meta") if m.get("http-equiv") == "Content-Security-Policy")
        style = re.search(r"<style>(.*?)</style>", said, re.S).group(1)
        self.assertIn(f"'sha256-{base64.b64encode(hashlib.sha256(style.encode()).digest()).decode()}'", policy)
        self.assertIn("default-src 'none'", policy)
        self.assertNotIn("unsafe", policy)
        self.assertLess(said.index("Content-Security-Policy"), said.index("<style>"))

    def test_one_line_is_marked(self):
        for n in (1, 8):
            self.assertEqual(len(Page(page(sample("x", n))).named("mark")), 1)
        self.assertEqual(Page(page(Report("x", stats={"files": 1}))).named("mark"), [])

    def test_it_says_what_the_terminal_says(self):
        from pah.report import text

        for lang_ in ("en", "ko"):
            rep = sample("x", 8)
            there = " ".join(" ".join(Page(page(rep, lang_)).words).split()).replace(" ,", ",")
            for line in text(rep, lang=lang_, color=False, verbose=True, steps=True).split("\n"):
                for piece in re.split(r"\s{2,}", line.strip(" -│")):
                    if piece and "agent-white-hat" not in piece and piece.lower() != "x" and not piece.startswith(("0.4", "그리고", "and ")):
                        whole = " ".join(piece.split()).lower()
                        self.assertIn(whole, there.lower(), (lang_, piece))

    def test_every_place_is_there_and_the_rest_waits_for_a_click(self):
        said = page(sample("x", 12))
        self.assertEqual(sum(f"setup{i}.jsx:4" in said for i in range(12)), 12)
        self.assertLess(said.index("setup4.jsx:4"), said.index("<details>"))
        self.assertGreater(said.index("setup5.jsx:4"), said.index("<details>"))
        self.assertIn("7 more places", said)

    def test_the_language_is_named_in_the_page(self):
        for lang_ in ("en", "ko"):
            self.assertEqual(Page(page(sample(), lang_)).named("html"), [{"lang": lang_}])


class Sentences(unittest.TestCase):
    def test_a_command_in_a_sentence_looks_like_one(self):
        self.assertEqual(prose("Run `pah install codex --yes`."), "Run <code>pah install codex --yes</code>.")
        self.assertEqual(prose("`pah incident show <id>`가 순서를 알려 줍니다"), "<code>pah incident show &lt;id&gt;</code>가 순서를 알려 줍니다")

    def test_backticks_that_are_meant_stay_and_markup_stays_text(self):
        for text in ("A line written !`command` in a skill", "a tagged sql`` template", "one ` alone", "a`b`c", "` spaced `"):
            self.assertEqual(prose(text), html.escape(text))
        self.assertEqual(prose("`<b>`<script>"), "`&lt;b&gt;`&lt;script&gt;".replace("`&lt;b&gt;`", "<code>&lt;b&gt;</code>"))

    def test_every_rule_reads_the_same_with_and_without(self):
        for rule in RULES.values():
            for language in lang.KNOWN:
                for text in lang.of_rule(rule.id, language):
                    self.assertEqual(html.unescape(re.sub(r"</?code>", "`", prose(text))), text)


class Written(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.there = Path(self.tmp.name, "project")
        self.there.mkdir()
        (self.there / "README.md").write_text("# hello\n", encoding="utf-8")

    def run_it(self, *argv) -> tuple[int, str, str, list]:
        out, err, opened = io.StringIO(), io.StringIO(), []
        with mock.patch("webbrowser.open", opened.append), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err), mock.patch.dict(os.environ, {"PAH_LANG": "en"}):
            code = cli.main(list(argv))
        lang.speak("en")
        return code, out.getvalue(), err.getvalue(), opened

    def test_the_page_comes_beside_the_text(self):
        file = Path(self.tmp.name, "report.html")
        code, out, err, opened = self.run_it("scan", str(self.there), "--html", str(file))
        self.assertEqual((code, opened), (0, []))
        self.assertIn("PASS", out)
        self.assertIn(str(file), err)
        self.assertTrue(file.read_text(encoding="utf-8").startswith("<!DOCTYPE html>"))

    def test_open_shows_the_file_it_wrote(self):
        with mock.patch("tempfile.mkdtemp", return_value=self.tmp.name):
            code, _, _, opened = self.run_it("scan", str(self.there), "--open")
        self.assertEqual(code, 0)
        self.assertEqual(opened, [Path(self.tmp.name, "report.html").resolve().as_uri()])

    def test_json_stays_json_with_a_page_beside_it(self):
        import json

        file = Path(self.tmp.name, "report.html")
        _, out, _, _ = self.run_it("scan", str(self.there), "--json", "--html", str(file))
        self.assertEqual(json.loads(out)["verdict"], "pass")
        self.assertTrue(file.is_file())

    def test_the_title_names_the_verdict_first(self):
        file = Path(self.tmp.name, "r.html")
        self.run_it("scan", str(self.there), "--html", str(file))
        self.assertRegex(html.unescape(file.read_text(encoding="utf-8")), r"<title>PASS: ")


if __name__ == "__main__":
    unittest.main()
