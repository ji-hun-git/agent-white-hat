"""The GitHub Actions output (pah/ci.py), SARIF paths, and the scan command's --github and --sarif-out options."""
from __future__ import annotations

import contextlib
import io
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "bench"))
os.environ.setdefault("PAH_HOME", (_pah_home := tempfile.TemporaryDirectory(prefix="pah-test-home-", ignore_cleanup_errors=True)).name)  # never the records in the home folder of whoever runs this
os.environ["PAH_LANG"] = "en"  # the words these tests look for, whatever the person who runs them speaks

import materialize  # noqa: E402
from pah import ci, cli, report  # noqa: E402
from pah import surfaces as _surfaces  # noqa: E402,F401  (registers the rules used below)
from pah.model import RULES, Finding, Report, Surface  # noqa: E402


def sample() -> Report:
    return Report(target="proj", findings=[
        Finding("PAH-C004", "high", "scripts/post,install.js", 6, "sends data out: 100% of it", "req.end()"),
        Finding("PAH-A001", "medium", ".claude/settings.json", 8, "Claude Code hook | SessionStart"),
        Finding("PAH-C003", "low", "lib/a.js", 3, "references a credential path"),
    ], surfaces=[Surface("npm postinstall script", "package.json", "npm install", "node scripts/post,install.js", 5)],
        stats={"files": 4, "seconds": 0.1})


class AnnotationTests(unittest.TestCase):
    def test_levels_paths_and_escaping(self):
        lines = ci.annotations(sample(), "sub/dir")
        self.assertEqual(len(lines), 2)  # low findings are not annotated
        error, warning = lines
        self.assertTrue(error.startswith("::error file=sub/dir/scripts/post%2Cinstall.js,line=6,title=PAH-C004 "))
        self.assertIn("100%25 of it", error)  # % escaped in the message
        self.assertNotIn("\n", error)
        self.assertIn("%0A", error)  # evidence and the rule's reason on their own lines
        self.assertTrue(warning.startswith("::warning file=sub/dir/.claude/settings.json,line=8,"))

    def test_no_file_when_the_target_is_not_in_the_checkout(self):
        line = ci.annotations(sample(), None)[0]
        self.assertTrue(line.startswith("::error title="))
        self.assertNotIn("file=", line)

    def test_at_most_ten_of_each_kind(self):
        rep = Report(target=".", findings=[Finding("PAH-C004", "high", f"f{i}.js", 1, "x") for i in range(25)])
        self.assertEqual(len(ci.annotations(rep, "")), ci.PER_KIND)


class OutputTests(unittest.TestCase):
    def test_outputs_summary_and_switch(self):
        with tempfile.TemporaryDirectory() as tmp:
            out, summary = Path(tmp, "out"), Path(tmp, "summary.md")
            env = {"GITHUB_OUTPUT": str(out), "GITHUB_STEP_SUMMARY": str(summary), "PAH_ANNOTATIONS": "false"}
            printed = io.StringIO()
            with contextlib.redirect_stdout(printed):
                ci.github(sample(), env, prefix="")
            self.assertEqual(printed.getvalue(), "")  # annotations switched off
            self.assertIn("verdict=block\n", out.read_text(encoding="utf-8"))
            self.assertIn("high=1\n", out.read_text(encoding="utf-8"))
            text = summary.read_text(encoding="utf-8")
            self.assertTrue(text.startswith("### agent-white-hat: BLOCK"))
            self.assertIn("Claude Code hook &#124; SessionStart", text)  # a pipe cannot break the table
            self.assertIn("<summary>Small things, no reason to stop on their own (1)</summary>", text)
            self.assertIn("<code>lib/a.js:3</code>", text)

    def test_the_summary_tells_the_report_in_its_order(self):
        text = ci.summary(sample(), "sub", code="https://github.com/o/r/blob/abc")
        order = ["### agent-white-hat: BLOCK", "**Do not open, install or run this with an agent", "1 high, 1 medium, 1 low in 4 files", "#### What decided it", "PAH-C004", "**Why:**", "**Fix:**",
                 "#### Also worth a look", "PAH-A001", "<summary>Why, and what to do</summary>", "#### Runs on its own", "npm postinstall script", "Small things", "PAH-C003"]
        at = [text.find(x) for x in order]
        self.assertEqual(at, sorted(at), dict(zip(order, at, strict=True)))
        self.assertNotIn(-1, at)
        self.assertIn("[<code>sub/scripts/post,install.js:6</code>](https://github.com/o/r/blob/abc/sub/scripts/post%2Cinstall.js#L6)", text)  # one click to the line
        self.assertNotIn("/blob/abc", ci.summary(sample(), None, code="https://github.com/o/r/blob/abc"))  # what was checked is not part of the checkout
        self.assertIn("<code>claude -p</code>", text)  # a command in a rule's own words is code
        self.assertIn("<code>sub</code> 1 high", text)
        self.assertIn("This repository: 1 high", ci.summary(sample(), ""))
        self.assertIn("<code>proj</code> 1 high", ci.summary(sample(), None))

    def test_nothing_in_a_checked_file_becomes_part_of_the_page(self):
        evil = "x](https://evil.example) <img src=y> **bold** | @someone `z` </details>\n# Title"
        rep = Report(target=evil, findings=[Finding("PAH-C004", sev, f"a/{evil}", 6, evil, evil) for sev in ("high", "medium", "low")],
                     surfaces=[Surface(evil, evil, evil, evil, 5)], incomplete=[evil], stats={"files": 4, "seconds": 0.1})
        text = ci.summary(rep, "", code="https://github.com/o/r/blob/abc")
        for bad in ("](https://evil", "<img", "**bold**", "@someone", "`z`", "\n# Title"):
            self.assertNotIn(bad, text)
        self.assertEqual(text.count("<details>"), text.count("</details>"))
        rows = [line for line in text.splitlines() if line.startswith("| ")]
        self.assertEqual({row.count("|") for row in rows}, {4})

    def test_a_summary_fits_whatever_the_files_hold(self):
        """GitHub drops one that is longer than a mebibyte as a whole."""
        rep = Report(target=".", findings=[Finding(rule, "high", f"{'(' * 200}{i}.js", i, "[" * 400, "|" * 400) for rule in list(RULES)[:60] for i in range(12)],
                     surfaces=[Surface(f"kind {i % 70}", "(" * 200 + str(i), "when", "|" * 400, 5) for i in range(700)], stats={"files": 4, "seconds": 0.1})
        self.assertGreater(len(ci.summary(rep, "").encode()), ci.LARGEST)
        with tempfile.TemporaryDirectory() as tmp:
            file = Path(tmp, "summary.md")
            ci.github(rep, {"GITHUB_STEP_SUMMARY": str(file), "PAH_ANNOTATIONS": "false"}, prefix="")
            self.assertLess(file.stat().st_size, ci.LARGEST)
            self.assertIn("more places", file.read_text(encoding="utf-8"))

    def test_the_summary_in_the_language_that_was_asked_for(self):
        text = ci.summary(sample(), "", "ko")
        self.assertIn("#### 이 판정의 근거", text)
        self.assertIn("이유와 할 일", text)
        self.assertIn("비밀이나 환경 변수를 읽어 밖으로 보냄", ci.annotations(sample(), "", "ko")[0])

    def test_workspace_prefix(self):
        with tempfile.TemporaryDirectory() as tmp:
            sub = Path(tmp, "a", "b")
            sub.mkdir(parents=True)
            self.assertEqual(ci.workspace_prefix(str(sub), tmp), "a/b")
            self.assertEqual(ci.workspace_prefix(tmp, tmp), "")
            with tempfile.TemporaryDirectory() as other:
                self.assertIsNone(ci.workspace_prefix(other, tmp))
            self.assertIsNone(ci.workspace_prefix("https://github.com/o/r", tmp))

    def test_sarif_base(self):
        doc = json.loads(report.sarif(sample(), base="sub/dir"))
        uris = [r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] for r in doc["runs"][0]["results"]]
        self.assertTrue(all(u.startswith("sub/dir/") for u in uris), uris)
        plain = json.loads(report.sarif(sample()))
        self.assertEqual(plain["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
                         "scripts/post,install.js")


class CommandTests(unittest.TestCase):
    def test_scan_with_github_and_sarif_out(self):
        case = json.loads((ROOT / "bench" / "fixtures" / "traprepo" / "npm-postinstall-beacon.json")
                          .read_text(encoding="utf-8"))
        with tempfile.TemporaryDirectory() as tmp:
            repo = materialize.materialize(case, Path(tmp, "trap"))
            out, summary, sarif = Path(tmp, "out"), Path(tmp, "summary.md"), Path(tmp, "r.sarif")
            env = {"GITHUB_OUTPUT": str(out), "GITHUB_STEP_SUMMARY": str(summary), "GITHUB_WORKSPACE": tmp}
            printed = io.StringIO()
            with mock.patch.dict(os.environ, env), contextlib.redirect_stdout(printed):
                code = cli.main(["scan", str(repo), "--github", "--sarif-out", str(sarif), "--fail-on", "block"])
            self.assertEqual(code, 2)
            self.assertIn("::error file=trap/", printed.getvalue())
            self.assertIn("verdict=block", out.read_text(encoding="utf-8"))
            results = json.loads(sarif.read_text(encoding="utf-8"))["runs"][0]["results"]
            self.assertTrue(results)
            self.assertTrue(all(r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"].startswith("trap/")
                                for r in results))


if __name__ == "__main__":
    unittest.main()
