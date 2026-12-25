"""What a person waits for: files read side by side, and what they are told in the meantime."""
from __future__ import annotations

import os
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

os.environ.setdefault("PAH_HOME", tempfile.mkdtemp(prefix="pah-waiting-"))
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from pah import progress, readahead  # noqa: E402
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


if __name__ == "__main__":
    unittest.main()
