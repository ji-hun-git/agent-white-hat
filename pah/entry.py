"""Where every command and every hook begins: `pah`, `python -m pah`, the pah_entry.py of a clone, and this file started by its own path.

A hook runs before every step of an agent, so it goes straight to its work and past the command-line parser. Started by its path, this file
makes the package it lies in known to Python as pah_entry.py does, and for the same reason: the folder around it stays out of the import path.
"""
from __future__ import annotations

import os
import sys

if not __package__:  # by its path: the scan a hook starts, and the worker processes of that scan
    from _frozen_importlib_external import PathFinder

    class Around:
        folder = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

        @classmethod
        def find_spec(cls, name, path=None, target=None):
            return PathFinder.find_spec(name, [cls.folder]) if name == "pah" else None

    sys.meta_path.insert(0, Around)


def main() -> int:
    said = sys.argv[1:]
    if said[:1] == ["hook"] and said[1:2] in (["pre"], ["post"], ["session-start"]) and (len(said) == 2 or len(said) == 4 and said[2] == "--agent"):
        from pah.agents import AGENTS
        from pah.hooks import main as hook

        if len(said) == 2 or said[3] in AGENTS:
            return hook(said[1], said[3] if len(said) == 4 else "claude")
    if said[:1] == [SCAN] and len(said) == 4:
        import json

        from pah.guard import scan_entry

        sys.stdout.write(json.dumps(scan_entry(said[1], float(said[2]), int(said[3]), True)))
        return 0
    from pah.cli import main as command

    return command()


SCAN = "scan-for-guard"  # folder, seconds, findings: the guard's own scan, in a process it can stop

if __name__ == "__main__":
    sys.exit(main())
