"""Deleting and moving that leaves nothing behind: a repository that was cloned to be scanned, and what goes into quarantine or out of it.

git keeps its packs read-only. Windows deletes no such file, and elsewhere nothing can be taken out of a folder that is read-only. So up to 0.8.0
the history of every repository that was checked by its address stayed in the temporary folder on Windows. What a link leads to is neither changed
nor deleted.
"""
from __future__ import annotations

import os
import shutil
import stat
import time
from collections.abc import Iterator
from contextlib import suppress


def _is_link(path: str) -> bool:
    """A link, or a junction of Windows."""
    try:
        there = os.lstat(path)
    except OSError:
        return False
    return stat.S_ISLNK(there.st_mode) or getattr(there, "st_reparse_tag", 0) == getattr(stat, "IO_REPARSE_TAG_MOUNT_POINT", None)


def inside(path: str | os.PathLike) -> Iterator[str]:
    """The path itself and everything in it, without the links and what they lead to."""
    left = [os.fspath(path)]
    while left:
        at = left.pop()
        if _is_link(at) or not os.path.lexists(at):
            continue
        yield at  # whoever asks may make a folder readable before it is looked into
        if os.path.isdir(at):
            with suppress(OSError):
                left += [os.path.join(at, name) for name in os.listdir(at)]


def remove(path: str | os.PathLike) -> bool:
    """Deletes a file or a folder with everything in it, also what is read-only, and says whether it is gone."""
    path = os.fspath(path)
    for wait in (None, 0, 0.2, 0.8):  # an antivirus program, or a git that is just ending, may hold a file for a moment
        if wait is not None:
            for at in inside(path):
                with suppress(OSError):
                    if os.path.isdir(at):
                        os.chmod(at, stat.S_IRWXU)
                    elif os.name == "nt":  # elsewhere the folder decides, and the file may have a second name in the store of a package manager
                        os.chmod(at, stat.S_IWRITE)
            time.sleep(wait)
        if os.path.isdir(path) and not _is_link(path):
            shutil.rmtree(path, ignore_errors=True)
        else:
            with suppress(OSError):
                os.unlink(path)
        if not os.path.lexists(path):
            return True
    return False


def move(path: str | os.PathLike, to: str | os.PathLike) -> None:
    """Moves a file or a folder. Another drive gets a copy first, and only when that is whole the original goes."""
    path, to = os.fspath(path), os.fspath(to)
    if os.path.lexists(to):  # elsewhere than on Windows, rename() would write over it
        raise FileExistsError(f"{to} exists; move it away first")
    try:
        os.rename(path, to)
        return
    except OSError:
        if not os.path.lexists(path):
            raise
    if (os.path.realpath(to) + os.sep).startswith(os.path.realpath(path) + os.sep):
        raise OSError(f"{to} lies in {path}")
    try:
        if os.path.isdir(path) and not _is_link(path):
            shutil.copytree(path, to, symlinks=True)
        else:
            shutil.copy2(path, to, follow_symlinks=False)
    except OSError:
        remove(to)  # the original is whole, and half a copy would pass for it
        raise
    if not remove(path):
        raise OSError(f"{path} was copied, and could not be deleted")
