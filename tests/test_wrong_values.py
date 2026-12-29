"""A value of the wrong kind in a settings file (a number where a list belongs, null where a table belongs) may not stop a check.

tests/fixtures/settings.json holds one small example of each kind of settings file the scanner reads. Every place in each of them gets a
value of another kind, and the scan has to come to an end: one file that nobody can read would otherwise turn the whole result into
INCOMPLETE, which is a cheap way to keep a repository from being judged.
"""
from __future__ import annotations

import copy
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
os.environ.setdefault("PAH_HOME", (_pah_home := tempfile.TemporaryDirectory(prefix="pah-test-home-", ignore_cleanup_errors=True)).name)  # never the records in the home folder of whoever runs this

from pah.scan import scan_files  # noqa: E402

SHAPES = json.loads((ROOT / "tests" / "fixtures" / "settings.json").read_text(encoding="utf-8"))
WRONG = [None, 1.5, "x", [], {}, [None], {"a": [1.5]}]


def as_yaml(value, depth: int = 0) -> str:
    pad = "  " * depth
    if isinstance(value, dict):
        return "".join(f"{pad}{json.dumps(k)}:" + (f"\n{as_yaml(v, depth + 1)}" if isinstance(v, (dict, list)) and v else f" {json.dumps(v)}\n") for k, v in value.items()) or pad + "{}\n"
    if isinstance(value, list):
        return "".join(f"{pad}-\n{as_yaml(v, depth + 1)}" if isinstance(v, (dict, list)) and v else f"{pad}- {json.dumps(v)}\n" for v in value) or pad + "[]\n"
    return pad + json.dumps(value) + "\n"


def in_toml(value) -> str:
    if value is None:
        return '""'
    if isinstance(value, list):
        return "[" + ", ".join(map(in_toml, value)) + "]"
    if isinstance(value, dict):
        return "{" + ", ".join(f"{json.dumps(k)} = {in_toml(v)}" for k, v in value.items()) + "}"
    return json.dumps(value)


def as_toml(value) -> str:
    return "".join(f"{json.dumps(k)} = {in_toml(v)}\n" for k, v in value.items()) if isinstance(value, dict) else f"x = {in_toml(value)}\n"


def places(value, path=()):
    yield path
    for key, inner in value.items() if isinstance(value, dict) else enumerate(value) if isinstance(value, list) else ():
        yield from places(inner, (*path, key))


def changed(value, path, new):
    if not path:
        return new
    out = copy.deepcopy(value)
    at = out
    for key in path[:-1]:
        at = at[key]
    at[path[-1]] = new
    return out


class WrongValues(unittest.TestCase):
    def test_every_place_of_every_settings_file(self):
        stopped, tried = {}, 0
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as home:
            before = os.environ.get("PAH_HOME")
            os.environ["PAH_HOME"] = home
            try:
                for kind, write in (("json", json.dumps), ("yaml", as_yaml), ("toml", as_toml)):
                    for name, shape in SHAPES[kind].items():
                        for path in places(shape):
                            for new in WRONG:
                                tried += 1
                                text = write(changed(shape, path, new))
                                if scan_files({name: text.encode()}).incomplete:
                                    stopped.setdefault(f"{name}: {'.'.join(map(str, path))}", new)
            finally:
                os.environ.pop("PAH_HOME") if before is None else os.environ.update(PAH_HOME=before)
        self.assertEqual(stopped, {})
        self.assertGreater(tried, 5000)


if __name__ == "__main__":
    unittest.main()
