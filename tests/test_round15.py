"""What the fifteenth round of attacks on pah found, and my own variants of the same days. Every sample is inert."""
from __future__ import annotations

import json
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
os.environ.setdefault("PAH_HOME", (_pah_home := tempfile.TemporaryDirectory(prefix="pah-test-home-", ignore_cleanup_errors=True)).name)

from pah.appsec import check_files  # noqa: E402
from pah.guard import check_command  # noqa: E402
from pah.model import rank  # noqa: E402

# {!} stands inside every made-up key and webhook address there, so that no key scanner takes them for real ones.
CASES = json.loads((ROOT / "tests" / "fixtures" / "round15.json").read_text(encoding="utf-8").replace("{!}", ""))


def decided(command: str) -> str:
    return check_command(command, "/work/project", scan_repos=False, record=False).action


class Commands(unittest.TestCase):
    def test_commands(self):
        """Fork bombs and disks filled in nine languages, listings of a computer posted to a stranger by $( ), a pipe, a variable or a file,
        bots whose key stands in the command; and the health checks, worker pools, swap files and deploy calls that look like them."""
        for case in CASES["commands"]:
            with self.subTest(case["name"]):
                action = decided(case["command"])
                self.assertIn(action, ("ask", "deny")) if case["stop"] else self.assertEqual(action, "defer")

    def test_values_that_name_themselves(self):
        """f='$f$f' has nine characters and used to double until the hook ran out of time."""
        for command in ("f='$f$f'", "f='$f $f'; $f", "f='bash -c \"$f\"'; bash -c \"$f\"", "f='eval \"$f\"; eval \"$f\"'; eval \"$f\"",
                        "a='$b$b'; b='$a$a'; $a", "a=xxxxxxxx; " + "a=$a$a; " * 25 + "echo $a",
                        "a='echo hi; echo hi'; " + " ".join(f"{y}='eval \"${x}\"; eval \"${x}\"';" for x, y in zip("abcdefghijklmnopqrst", "bcdefghijklmnopqrstu", strict=True)) + ' eval "$u"'):
            with self.subTest(command[:40]):
                start = time.perf_counter()
                decided(command)
                self.assertLess(time.perf_counter() - start, 12)

    def test_long_commands_stay_quick(self):
        for piece in ("b() { ", "while true; do ", "cat /dev/zero | ", 'curl -d "$(ls ', "curl $(cat ", "https://api.telegram.org/bot", "while($true){Start-Process x; ", "curl -d @a "):
            with self.subTest(piece):
                start = time.perf_counter()
                decided(piece * (30_000 // len(piece)))
                self.assertLess(time.perf_counter() - start, 15)


class Servers(unittest.TestCase):
    def test_tools(self):
        """MCP servers whose tools paste what the model says into a shell or a file name: through helpers, classes, tables of handlers, renamed
        imports and joined lists; and servers that hand it over as an argument, quote it, or let only listed values through."""
        for app in CASES["apps"]:
            with self.subTest(app["name"]):
                found = {f.rule for f in check_files(app["files"]).findings if rank(f.severity) >= rank("medium")}
                self.assertTrue(found) if app["bad"] else self.assertEqual(found, set())


if __name__ == "__main__":
    unittest.main()
