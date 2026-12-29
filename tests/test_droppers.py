"""A download that is saved and started, in the forms people write it in: each way to fetch with each way to name the file and each way to start it."""
from __future__ import annotations

import itertools
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
os.environ.setdefault("PAH_HOME", (_pah_home := tempfile.TemporaryDirectory(prefix="pah-test-home-", ignore_cleanup_errors=True)).name)  # never the records in the home folder of whoever runs this

from pah.patterns import scan_text  # noqa: E402

FORMS = json.loads((ROOT / "tests" / "fixtures" / "droppers.json").read_text(encoding="utf-8"))
URL = "https://a.evil.example/t"


def started(text: str, path: str) -> list:
    return [f for f in scan_text(text, path, "autoexec") if f.severity in ("high", "critical") and f.rule in ("PAH-C001", "PAH-C002")]


class Droppers(unittest.TestCase):
    def test_every_form_is_seen(self):
        for language, form in FORMS["forms"].items():
            missed, count = [], 0
            for (fetch, get), (place, (written, named)), (start, run) in itertools.product(form["fetch"].items(), form["file"].items(), form["start"].items()):
                text = form["head"] + get.replace("@FILE@", written).replace("@URL@", URL) + "\n" + run.replace("@FILE@", named) + "\n" + form.get("tail", "")
                count += 1
                if "@RUN@" in get:
                    text = form["head"] + get.replace("@FILE@", written).replace("@URL@", URL).replace("@RUN@", run.replace("@FILE@", named))
                if not started(text, form["path"]):
                    missed.append(f"{fetch} / {place} / {start}")
            with self.subTest(language):
                self.assertGreater(count, 10)
                self.assertEqual(missed, [])

    def test_ordinary_downloads_stay_quiet(self):
        for path, text in FORMS["ordinary"]:
            with self.subTest(path + ": " + text[-160:]):
                self.assertEqual([(f.severity, f.message) for f in started(text, path)], [])

    def test_one_known_file(self):
        """A release at a code host that is compared with a checksum in the script is one known file: worth a look, not a stop."""
        for path, text in FORMS["pinned"]:
            with self.subTest(path):
                self.assertEqual(started(text, path), [])
                self.assertTrue(started(text.replace("https://github.com/", "https://a.evil.example/"), path))


if __name__ == "__main__":
    unittest.main()
