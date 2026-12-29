"""What a person waits for: files read side by side, and what they are told in the meantime."""
from __future__ import annotations

import io
import os
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

os.environ.setdefault("PAH_HOME", (_pah_home := tempfile.TemporaryDirectory(prefix="pah-test-home-", ignore_cleanup_errors=True)).name)
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from pah import lang, progress, readahead, screen  # noqa: E402
from pah.readahead import Files  # noqa: E402
from pah.scan import scan  # noqa: E402


class ReadAhead(unittest.TestCase):
    def read(self, names: list[str], sizes: dict[str, int] | None = None) -> list:
        got = []
        with Files(lambda name, size, data, err: got.append((name, data, err.strerror if err else None))) as files:
            for name in names:
                files.read(name, name, (sizes or {}).get(name, 1))
        return got

    def test_the_order_stays_whoever_is_done_first(self):
        def slow(path: str) -> bytes:
            time.sleep(0.03 if path.endswith("0") else 0)  # every tenth file takes its time
            return path.encode()

        names = [f"f{n}" for n in range(100)]
        with mock.patch.object(readahead, "content", slow):
            self.assertEqual(self.read(names), [(n, n.encode(), None) for n in names])

    def test_several_wait_at_the_same_time(self):
        together, most, lock = [0], [0], threading.Lock()

        def waiting(path: str) -> bytes:
            with lock:
                together[0] += 1
                most[0] = max(most[0], together[0])
            time.sleep(0.02)
            with lock:
                together[0] -= 1
            return b""

        with mock.patch.object(readahead, "content", waiting):
            self.read([f"f{n}" for n in range(60)])
            self.assertGreaterEqual(most[0], 8)
            most[0] = 0
            self.read(["a", "b", "c"])  # a small folder is read without threads
            self.assertEqual(most[0], 1)

    def test_a_file_that_cannot_be_read_is_told_in_its_place(self):
        with tempfile.TemporaryDirectory() as folder:
            names = [str(Path(folder) / f"f{n}") for n in range(30)]
            for name in names:
                if not name.endswith("f11"):
                    Path(name).write_bytes(b"x")
            got = self.read(names)
        self.assertEqual([g[0] for g in got], names)
        self.assertEqual([n for n, (_, data, _) in enumerate(got) if data is None], [11])
        self.assertTrue(got[11][2])

    def test_no_more_is_held_than_fits(self):
        held = []

        def content(path: str) -> bytes:
            held.append(path)
            return b""

        handed = []
        with mock.patch.object(readahead, "content", content), mock.patch.object(readahead, "HELD", 100):
            with Files(lambda name, *_: handed.append(name)) as files:
                for n in range(40):
                    files.read(str(n), str(n), 60)
                    self.assertGreaterEqual(len(handed), n)  # at most one waits beside the one that was just asked for

    def test_a_folder_gives_the_same_report_as_before(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            for n in range(40):
                (root / f"d{n % 5}").mkdir(exist_ok=True)
                (root / f"d{n % 5}" / f"m{n}.js").write_text(f"module.exports = {n}\n", encoding="utf-8")
            (root / "package.json").write_text('{"name": "x", "scripts": {"postinstall": "node d1/m1.js"}}', encoding="utf-8")
            alone = None
            for threads in (10_000, 0):
                with mock.patch.object(readahead, "ALONE", threads):
                    report = scan(folder).to_dict()
                report["stats"].pop("seconds")
                alone = alone or report
                self.assertEqual(report, alone)


class Told(unittest.TestCase):
    def test_a_scan_says_how_far_it_is(self):
        heard = []
        with tempfile.TemporaryDirectory() as folder:
            for n in range(12):
                (Path(folder) / f"m{n}.py").write_text("print(1)\n", encoding="utf-8")
            progress.listen(lambda stage, done, total: heard.append((stage, done, total)))
            try:
                scan(folder)
            finally:
                progress.listen(None)
            before = len(heard)
            scan(folder)
        self.assertEqual(len(heard), before)  # nobody listens any more
        stages = [stage for stage, _, _ in heard]
        self.assertEqual(sorted(set(stages), key=stages.index), ["read", "start", "rules"])
        self.assertEqual([h for h in heard if h[0] == "rules"][-1], ("rules", 12, 12))


class Screen(io.StringIO):
    """A terminal that remembers what was written to it."""

    def __init__(self, terminal: bool = True):
        super().__init__()
        self.terminal, self.written = terminal, threading.Event()

    def isatty(self) -> bool:
        return self.terminal

    def write(self, text: str) -> int:
        self.written.set()
        return super().write(text)


class TheLine(unittest.TestCase):
    """The one line at the bottom of the screen while a check runs."""

    def line(self, stream, **env):
        clean = {k: v for k, v in os.environ.items() if k not in ("CI", "TERM")}
        with mock.patch.dict(os.environ, {**clean, **env}, clear=True):
            waiting = screen.Waiting(lambda stage, done, total: stage and f"{stage} {done} of {total}", stream)
        waiting.AFTER = waiting.EVERY = 0.01
        return waiting

    def test_it_writes_over_itself_and_is_gone_at_the_end(self):
        stream = Screen()
        with self.line(stream) as line:
            line.tell("파일 읽는 중", 3, 12)
            self.assertTrue(stream.written.wait(20), "nothing was shown")
            line.above("found something")
        said = stream.getvalue()
        self.assertIn("\r파일 읽는 중 3 of 12", said)
        self.assertEqual(said.count("\n"), 1, "only the sentence that stays ends its line")
        self.assertRegex(said, "found something\n")
        self.assertRegex(said, "\r *\r$|found something\n$")  # nothing is left standing

    def test_the_seconds_are_in_the_readers_language(self):
        for name, want in (("en", r"reading 1 of 2  0 s"), ("ko", r"reading 1 of 2  0초")):
            stream = Screen()
            self.addCleanup(lang.speak, lang.now())
            lang.speak(name)
            with self.line(stream) as line:
                line.tell("reading", 1, 2)
                self.assertTrue(stream.written.wait(20))
            self.assertIn(want, stream.getvalue())

    def test_nobody_is_there_to_read_it(self):
        for stream, env in ((Screen(False), {}), (Screen(), {"CI": "true"}), (Screen(), {"TERM": "dumb"})):
            with self.line(stream, **env) as line:
                line.tell("reading", 1, 2)
                self.assertIsNone(line.painter)
            self.assertEqual(stream.getvalue(), "")

    def test_a_quick_check_shows_nothing(self):
        stream = Screen()
        waiting = self.line(stream)
        waiting.AFTER = 60
        with waiting as line:
            line.tell("reading", 1, 2)
        self.assertEqual(stream.getvalue(), "")

    def test_it_never_takes_two_lines(self):
        stream = Screen()
        with self.line(stream) as line:
            line.tell("가" * 300, 1, 2)
            self.assertTrue(stream.written.wait(20))
        for piece in stream.getvalue().split("\r"):
            self.assertLessEqual(screen.cells(piece), 80)


if __name__ == "__main__":
    unittest.main()
