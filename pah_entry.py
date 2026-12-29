"""Entry point for the hooks and commands of a clone and of the Claude Code plugin. Always run it with `python -I`, and hooks with `-I -S`.

Isolated mode keeps the current directory (the project being worked on, which may be hostile) and PYTHON* variables out of the import path;
-S keeps out what packages left in site-packages: a .pth file there runs whenever Python starts, and hooks start it before every step.
This folder stays out of the import path as well. Only the package `pah` in it can be imported, so a json.py or a shlex.py that somebody puts
beside this file is never taken for Python's own.
"""
import sys

if sys.version_info < (3, 10):  # noqa: UP036 (whatever Python the hook finds, say why the guard is off)
    sys.stdout.write('{"systemMessage": "agent-white-hat needs Python 3.10 or newer; the guard is not running."}\n')
    sys.exit(0)

import os  # noqa: E402
from _frozen_importlib_external import PathFinder  # noqa: E402 - importlib.machinery's own, without the time it takes to load that


class Beside:
    folder = os.path.dirname(os.path.abspath(__file__))

    @classmethod
    def find_spec(cls, name, path=None, target=None):
        return PathFinder.find_spec(name, [cls.folder]) if name == "pah" else None


sys.meta_path.insert(0, Beside)

# Worker processes of a large scan import this file under another name; only the program itself goes on from here.
if __name__ == "__main__":
    from pah.entry import main

    sys.exit(main())
