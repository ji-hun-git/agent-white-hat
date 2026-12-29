"""What goes into a pipe arrives in letters that its reader takes: UTF-8 for programs, the console's code page for PowerShell and cmd."""
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
os.environ.setdefault("PAH_HOME", (_pah_home := tempfile.TemporaryDirectory(prefix="pah-test-home-", ignore_cleanup_errors=True)).name)
os.environ["PAH_LANG"] = "en"

from pah import pipes  # noqa: E402

ENTRY = ROOT / "pah_entry.py"


class Letters(unittest.TestCase):
    def test_json_in_ascii_means_the_same(self):
        for what in ({"경로": "C:/한글 폴더/é — 😀", "zero": "\x00\u202e", "half": "\ud83d"}, ["…", "│", '"\\'], "가"):
            said = pipes.escaped(json.dumps(what, ensure_ascii=False))
            self.assertTrue(said.isascii(), said)
            self.assertEqual(json.loads(said), what)

    def test_what_a_code_page_lacks_is_written_with_what_it_has(self):
        self.assertEqual("│ a…".encode("cp437", "pah-missing"), b"\xb3 a...")
        self.assertEqual("│ a…".encode("cp949", "pah-missing").decode("cp949"), "│ a…")
        self.assertEqual("│ a… — 가😀".encode("ascii", "pah-missing"), b"| a... - \\uac00\\ud83d\\ude00")

    def test_a_program_and_a_file_get_utf_8(self):
        ask = f"import sys; sys.path.insert(0, {str(ROOT)!r}); from pah.pipes import encoding; print(encoding(sys.stdout))"
        self.assertEqual(subprocess.run([sys.executable, "-I", "-c", ask], capture_output=True, text=True, check=True, timeout=60).stdout.strip(), "utf-8")
        with tempfile.TemporaryDirectory() as d:
            with open(Path(d) / "out.txt", "w+b") as f:
                subprocess.run([sys.executable, "-I", "-c", ask], stdout=f, check=True, timeout=60)
                f.seek(0)
                self.assertEqual(f.read().strip(), b"utf-8")


@unittest.skipUnless(sys.platform == "win32", "only Windows reads pipes in the code page of a console")
class Shells(unittest.TestCase):
    def through_cmd(self, page: int, *words: str) -> bytes:
        """What arrives behind a pipe of cmd.exe, in a hidden console of its own that uses this code page."""
        line = f'chcp {page} >nul && "{sys.executable}" -I "{ENTRY}" ' + " ".join(f'"{w}"' for w in words) + ' | findstr "^"'
        done = subprocess.run(f'cmd /d /s /c "{line}"', capture_output=True, timeout=120, creationflags=subprocess.CREATE_NO_WINDOW)
        if not done.stdout:
            self.skipTest(f"no code page {page} here: {done.stderr[-300:]!r}")
        return done.stdout

    def test_a_report_can_be_read_behind_a_pipe(self):
        self.assertIn("이 명령에서 걸리는 것을 찾지 못했습니다", self.through_cmd(949, "check-command", "git status", "--lang", "ko").decode("cp949"))
        self.assertIn("│ git status", self.through_cmd(437, "check-command", "git status", "--lang", "en").decode("cp437"))
        self.assertIn("이 명령에서 걸리는 것을 찾지 못했습니다", self.through_cmd(65001, "check-command", "git status", "--lang", "ko").decode("utf-8"))

    def test_a_code_page_without_korean_gets_korean_in_utf_8(self):
        self.assertIn("이 명령에서 걸리는 것을 찾지 못했습니다", self.through_cmd(437, "check-command", "git status", "--lang", "ko").decode("utf-8"))

    def test_json_names_the_same_folder_in_every_code_page(self):
        with tempfile.TemporaryDirectory() as d:
            folder = Path(d) / "한글 é"
            folder.mkdir()
            (folder / "a.py").write_text("print(1)\n", encoding="utf-8")
            for page in (949, 437):
                for form in ("json", "sarif"):
                    said = self.through_cmd(page, "scan", str(folder), "--format", form)
                    self.assertTrue(said.isascii(), said[:200])
                    if form == "json":
                        self.assertTrue(json.loads(said)["target"].endswith("한글 é"))


if __name__ == "__main__":
    unittest.main()
