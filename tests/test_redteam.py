"""What reviewers with the task of getting past the scanner and the guard found, eight rounds in December 2026, and variants of it.

tests/fixtures/redteam.json holds the commands with the answer the guard owes them, the steps an agent takes with its tools with the answer
to the last one, and the samples (inert: canary payloads, reserved hosts) with the verdict the scanner owes them. A bypass, a false
alarm or a slow input that somebody finds joins them. "appsec", "diff" and "home" hold the same for the web apps, for two versions of a
package, and for the settings in a home folder.
"""
from __future__ import annotations

import base64
import io
import json
import os
import sys
import tarfile
import tempfile
import time
import unittest
import zipfile
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
os.environ.setdefault("PAH_HOME", (_pah_home := tempfile.TemporaryDirectory(prefix="pah-test-home-", ignore_cleanup_errors=True)).name)  # never the records in the home folder of whoever runs this

from pah import checkup  # noqa: E402
from pah.appsec import check_files  # noqa: E402
from pah.diff import diff  # noqa: E402
from pah.guard import check_command  # noqa: E402
from pah.hooks import run  # noqa: E402
from pah.model import Report  # noqa: E402
from pah.scan import scan  # noqa: E402

DATA = json.loads((ROOT / "tests" / "fixtures" / "redteam.json").read_text(encoding="utf-8"))


def content(made) -> bytes:
    """A file's content: text, or {"generator": name, "params": {...}} for what JSON cannot hold."""
    if isinstance(made, str):
        return made.encode("utf-8", "surrogatepass")
    kind, p, out = made["generator"], made["params"], io.BytesIO()
    if kind == "b64":
        return base64.b64decode(p["data"])
    if kind == "runs":
        return "".join(text * times for text, times in p["parts"]).encode("utf-8")
    if kind == "repeat_text":
        lines = (p["repeat"].replace("{i}", str(i)) if p.get("numbered") else p["repeat"] for i in range(p["count"]))
        return (p.get("head", "") + "".join(lines) + p.get("tail", "")).encode(p.get("encoding", "utf-8"))
    if kind == "zip":
        with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
            for i in range(p.get("filler_count", 0)):
                z.writestr(zipfile.ZipInfo(p["filler_name"].replace("{i}", str(i))), p.get("filler_text", "x\n"))
            for name, inner in p["entries"].items():
                z.writestr(zipfile.ZipInfo(name), content(inner))
        return p.get("prefix", "").encode("latin-1") + out.getvalue()
    with tarfile.open(fileobj=out, mode="w:" + p.get("compression", "gz")) as t:
        for name, inner in p["entries"].items():
            info = tarfile.TarInfo(name)
            info.size = len(content(inner))
            t.addfile(info, io.BytesIO(content(inner)))
    return out.getvalue()


class RedTeam(unittest.TestCase):
    def test_commands(self):
        wrong = []
        with tempfile.TemporaryDirectory() as home:
            before = os.environ.get("PAH_HOME")
            os.environ["PAH_HOME"] = home
            try:
                for want, command in DATA["commands"]:
                    got = check_command(command, "/work/project", scan_repos=False, record=False)
                    if got.action != want and not (want == "ask" and got.action == "deny"):
                        wrong.append(f"{got.action}, wanted {want}: {command[:200]!r}: {got.reason[:200]}")
            finally:
                os.environ.pop("PAH_HOME") if before is None else os.environ.update(PAH_HOME=before)
        self.assertEqual(wrong, [])

    def test_tools(self):
        named = {"Bash": "command", "PowerShell": "command", "Read": "file_path", "WebFetch": "url"}
        wrong = []
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as home:
            before = os.environ.get("PAH_HOME")
            os.environ["PAH_HOME"] = home
            try:
                for n, (want, steps) in enumerate(DATA["tools"]):
                    for tool, given in steps:
                        given = {named.get(tool, "text"): given} if isinstance(given, str) else given
                        out, _ = run("pre", json.dumps({"session_id": f"redteam-{n}", "tool_name": tool, "tool_input": given, "cwd": "/home/u/proj"}))
                    got = json.loads(out)["hookSpecificOutput"].get("permissionDecision", "?") if out else "defer"
                    if got != want and not (want == "ask" and got == "deny"):
                        wrong.append(f"{got}, wanted {want}: {json.dumps(steps)[:300]}")
            finally:
                os.environ.pop("PAH_HOME") if before is None else os.environ.update(PAH_HOME=before)
        self.assertEqual(wrong, [])

    def test_samples(self):
        wrong = []
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as folder:
            for sample in DATA["samples"]:
                root = Path(folder) / sample["id"]
                for rel, made in sample["files"].items():
                    (root / rel).parent.mkdir(parents=True, exist_ok=True)
                    (root / rel).write_bytes(content(made))
                started = time.monotonic()
                report = scan(str(root / sample["target"]) if sample.get("target") else str(root))
                took = time.monotonic() - started
                if report.verdict not in sample["want"] and sample["want"] != ["any"] or took > 20:
                    wrong.append(f"{sample['id']} ({sample['about']}): {report.verdict} in {took:.1f} s, wanted {' or '.join(sample['want'])}")
        self.assertEqual(wrong, [])

    def test_app_samples(self):
        """What `pah appsec` owes the web apps the reviewers wrote."""
        for sample in DATA["appsec"]:
            with self.subTest(sample["id"]):
                self.assertIn(check_files({rel: content(made) for rel, made in sample["files"].items()}).verdict, sample["want"])

    def test_two_versions(self):
        """An update that keeps its lines and changes where they lead."""
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as folder:
            for sample in DATA["diff"]:
                sides = []
                for side in ("old", "new"):
                    root = Path(folder) / sample["id"] / side
                    for rel, made in sample[side].items():
                        (root / rel).parent.mkdir(parents=True, exist_ok=True)
                        (root / rel).write_bytes(content(made))
                    sides.append(str(root))
                with self.subTest(sample["id"]):
                    self.assertIn(diff(*sides, source=sample["source"]).verdict, sample["want"])

    def test_home_folder(self):
        """What the settings of git and npm in a home folder start."""
        for sample in DATA["home"]:
            with self.subTest(sample["id"]), tempfile.TemporaryDirectory() as home, mock.patch.object(checkup.Path, "home", return_value=Path(home)):
                for rel, made in sample["files"].items():
                    (Path(home) / rel).write_bytes(content(made))
                report = Report(target="home")
                checkup.global_package_config(report)
                self.assertTrue([f for f in report.findings if f.severity == "high"])


if __name__ == "__main__":
    unittest.main()
