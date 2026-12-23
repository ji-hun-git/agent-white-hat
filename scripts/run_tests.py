#!/usr/bin/env python3
"""Every test, as `python -m unittest discover -s tests` runs them. On GitHub each failure is also written as an annotation, so that it
stands on the page of the commit or pull request and can be read without signing in to see the log."""
from __future__ import annotations

import os
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def _escaped(text: str) -> str:
    return text.replace("%", "%25").replace("\r", "").replace("\n", "%0A")


def main() -> int:
    os.chdir(ROOT)
    tests = unittest.defaultTestLoader.discover("tests")
    result = unittest.TextTestRunner(verbosity=2 if "-v" in sys.argv[1:] else 1).run(tests)
    if os.environ.get("GITHUB_ACTIONS") == "true":
        seen = {}
        for test, trace in [*result.errors, *result.failures]:
            seen.setdefault(test.id().split(" ")[0], []).append(f"{test}\n{trace[-1500:]}")
        for name, traces in list(seen.items())[:9]:
            print(f"::error title={_escaped(name).replace(',', '%2C').replace(':', '%3A')}::{_escaped((chr(10) * 2).join(traces)[:3500])}")
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    sys.exit(main())
