"""What has to be gone afterwards is gone: a repository that was cloned for a scan, and what lay in quarantine."""
from __future__ import annotations

import contextlib
import errno
import io
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

os.environ.setdefault("PAH_HOME", (_pah_home := tempfile.TemporaryDirectory(prefix="pah-test-home-", ignore_cleanup_errors=True)).name)
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from pah import protect, removal, scan  # noqa: E402


def link(at: Path, to: Path) -> None:
    if os.name == "nt":  # a junction needs no privilege
        import _winapi

        _winapi.CreateJunction(str(to), str(at))
    else:
        at.symlink_to(to, target_is_directory=True)


class Gone(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp(prefix="pah-removal-")).resolve()
        self.addCleanup(removal.remove, self.dir)

    def repository(self, name: str) -> Path:
        """As git leaves one: the packs are read-only. And a folder from which nothing can be taken."""
        folder = self.dir / name
        for file, mode in ((".git/objects/pack/pack-1.pack", 0o444), ("vendor/a.txt", 0o444), ("setup.sh", 0o755)):
            (folder / file).parent.mkdir(parents=True, exist_ok=True)
            (folder / file).write_text(name, encoding="utf-8")
            (folder / file).chmod(mode)
        (folder / "vendor").chmod(0o555)
        return folder

    def files(self, folder: Path) -> list[str]:
        return sorted(p.relative_to(folder).as_posix() for p in folder.rglob("*") if p.is_file())

    def test_a_clone_after_the_scan(self):
        """Up to 0.8.0 the packs stayed in the temporary folder on Windows, after every `pah audit <address>`."""
        temp, real = self.dir / "temp", subprocess.run
        temp.mkdir()

        def run(cmd, *rest, **more):
            if "clone" not in cmd:
                return real(cmd, *rest, **more)
            self.repository(str(Path(cmd[-1]).relative_to(self.dir)))
            return subprocess.CompletedProcess(cmd, 0, "", "")

        with mock.patch.object(tempfile, "tempdir", str(temp)), mock.patch.object(scan.subprocess, "run", run):
            report = scan.scan("https://git.example/acme/tools.git")
            self.assertEqual((report.target, report.stats["files"] > 0, list(temp.iterdir())), ("https://git.example/acme/tools.git", True, []))
            with mock.patch.object(removal, "remove", return_value=False), contextlib.redirect_stderr(io.StringIO()) as err:
                scan.scan("https://git.example/acme/tools.git")
        (left,) = temp.iterdir()
        self.assertIn(str(left), err.getvalue())

    def test_quarantine_of_a_folder(self):
        folder = self.repository("tool")
        there = self.files(folder)
        for other_drive in (False, True):  # there rename() cannot move it
            with self.subTest(other_drive=other_drive), mock.patch.object(os, "rename", side_effect=OSError(errno.EXDEV, "another drive")) if other_drive else contextlib.nullcontext():
                kept = protect.quarantine(folder, "test")["id"]
                self.assertFalse(folder.exists())
                protect.restore(kept)
                self.assertEqual(self.files(folder), there)
                self.assertNotIn(kept, [m["id"] for m in protect.quarantined()])
        kept = protect.quarantine(folder, "test")["id"]
        with mock.patch.object(removal, "remove", return_value=False), self.assertRaises(OSError):
            protect.delete(kept)
        self.assertIn(kept, [m["id"] for m in protect.quarantined()], "what is still there is still in the list")
        protect.delete(kept)
        self.assertNotIn(kept, [m["id"] for m in protect.quarantined()])
        self.assertFalse((protect.QUARANTINE / kept).exists())

    def test_what_a_link_leads_to_is_left_alone(self):
        """A virtual environment names the Python of this computer: quarantine took the right to run away from that one."""
        outside = self.repository("outside")
        there, mode = self.files(outside), (outside / "setup.sh").stat().st_mode
        for end in (protect.delete, protect.restore):
            folder = self.repository("tool")
            link(folder / "link", outside)
            if os.name != "nt":
                (folder / "python").symlink_to(outside / "setup.sh")
            end(protect.quarantine(folder, "test")["id"])
            self.assertEqual((self.files(outside), (outside / "setup.sh").stat().st_mode), (there, mode))
        self.assertEqual({Path(p).name for p in removal.inside(folder)} & {"link", "python", "pack-1.pack"}, {"pack-1.pack"})
        self.assertTrue(removal.remove(folder / "link"))
        self.assertEqual(self.files(outside), there)

    def test_a_file_with_a_second_name_outside_keeps_its_rights(self):
        """uv and pnpm put one file into every project that way."""
        folder, store = self.repository("tool"), self.dir / "store.sh"
        try:
            os.link(folder / "setup.sh", store)
        except OSError as err:
            self.skipTest(f"no hard links here: {err}")
        mode = store.stat().st_mode
        self.assertTrue(removal.remove(folder))  # more than one try, because of the folder that is read-only
        self.assertEqual((store.read_text(encoding="utf-8"), store.stat().st_mode), ("tool", mode))

    def test_a_copy_that_failed_costs_nothing(self):
        folder = self.repository("tool")
        there, before = self.files(folder), protect.quarantined()

        def half(path, to, **_):
            Path(to).mkdir()
            shutil.copy2(Path(path) / "setup.sh", to)
            raise OSError(errno.ENOSPC, "no space")

        with mock.patch.object(os, "rename", side_effect=OSError(errno.EXDEV, "another drive")), mock.patch.object(shutil, "copytree", half), self.assertRaises(OSError):
            protect.quarantine(folder, "test")
        self.assertEqual((self.files(folder), protect.quarantined()), (there, before))
        with self.assertRaises(FileExistsError):
            removal.move(folder, self.dir)
        with mock.patch.object(os, "rename", side_effect=OSError(errno.EINVAL, "into itself")), self.assertRaises(OSError):
            removal.move(folder, folder / "vendor" / "x")
        self.assertEqual(self.files(folder), there)


if __name__ == "__main__":
    unittest.main()
