"""Patterns as Python's own compiler prepared them, kept for the next process.

The guard's hook is a new process before every step of an agent, and between a fifth and a half of its time went into preparing the same
patterns again. Python keeps its modules compiled in __pycache__ and its patterns nowhere, so this does: in the same folder and with the same
trust, since whoever can write there can change this program as well. What is kept is what the compiler made, number for number, and it is found by a
hash over the text and the flags of the pattern. In a folder that cannot be written, with another Python, with a damaged file or anything
else that is not as expected, a pattern is compiled as ever.
"""
from __future__ import annotations

import atexit
import os
import re
import sys
from array import array
from binascii import crc32
from struct import Struct
from struct import error as WrongSize

from .hashes import sha256

try:
    import _sre

    try:
        from re import _compiler, _parser
    except ImportError:  # Python 3.10
        import sre_compile as _compiler
        import sre_parse as _parser
    _MARK = b"pah patterns 1\n" + sha256(repr((sys.version, _sre.MAGIC, _sre.CODESIZE, sys.byteorder, sys.maxsize)).encode()).digest()
    _CAN = _sre.CODESIZE == array("I").itemsize == 4
except (ImportError, AttributeError):  # a Python that prepares its patterns in another way
    _MARK, _CAN = b"", False

MOST = 12_000_000  # bytes: twice what all patterns need. Then it holds those of older versions too, and begins anew
_COUNT = Struct("<I")
_ENTRY = Struct("<16sIII")  # which pattern, where it is, how long, a checksum
_HEAD = Struct("<III")  # flags, groups, how many numbers

_kept: dict[bytes, tuple[int, int, int]] | None = None  # what the file holds, once it has been read
_data = b""
_new: dict[bytes, bytes] = {}  # what this process had to prepare


def _file() -> str:
    """Beside the compiled modules, or nothing where Python keeps none."""
    beside = getattr(__spec__, "cached", None)
    return os.path.join(os.path.dirname(beside), f"patterns.{sys.implementation.cache_tag}-{sys.hexversion:08x}.kept") if beside and _CAN else ""


def _read() -> tuple[dict[bytes, tuple[int, int, int]], bytes]:
    try:
        with open(_file(), "rb") as fh:
            data = fh.read()
        if not data.startswith(_MARK):
            return {}, b""
        first = len(_MARK) + _COUNT.size
        body = first + _COUNT.unpack_from(data, len(_MARK))[0] * _ENTRY.size
        return {which: (body + where, size, check) for which, where, size, check in _ENTRY.iter_unpack(data[first:body])}, data
    except (OSError, ValueError, WrongSize):
        return {}, b""


def _again(source: str, where: int, size: int, check: int) -> re.Pattern:
    record = _data[where:where + size]
    if crc32(record) != check:
        raise ValueError("damaged")
    flags, groups, numbers = _HEAD.unpack_from(record)
    code, end = array("I"), _HEAD.size + 4 * numbers
    code.frombytes(record[_HEAD.size:end])
    index: dict[str, int] = {}
    names: list[str | None] = [None] * (groups + 1)
    for line in record[end:].decode().split("\n") if len(record) > end else ():
        name, _, n = line.rpartition("=")
        index[name] = int(n)
        names[int(n)] = name
    return _sre.compile(source, flags, code.tolist(), groups, index, tuple(names))


def _prepare(source: str, flags: int) -> tuple[re.Pattern, bytes]:
    """What re.compile does, with the numbers in hand."""
    tree = _parser.parse(source, flags)
    code = _compiler._code(tree, flags)
    flags, groups, index = int(flags | tree.state.flags), tree.state.groups, tree.state.groupdict
    names: list[str | None] = [None] * groups
    for name, n in index.items():
        names[n] = name
    record = _HEAD.pack(flags, groups - 1, len(code)) + array("I", code).tobytes() + "\n".join(f"{name}={n}" for name, n in index.items()).encode()
    return _sre.compile(source, flags, code, groups - 1, index, tuple(names)), record


def pattern(source: str | bytes, flags: int = 0) -> re.Pattern:
    """re.compile(source, flags), for the patterns of this program: never for one that is made of a name on this computer."""
    global _kept, _data
    if not _CAN:
        return re.compile(source, flags)
    kind, text = (b"text", source.encode("utf-8", "surrogatepass")) if isinstance(source, str) else (b"bytes", source)
    which = sha256(b"%b %d\n%b" % (kind, int(flags), text)).digest()[:16]
    if _kept is None:
        _kept, _data = _read()
    try:
        if there := _kept.get(which):
            return _again(source, *there)
    except Exception:  # noqa: BLE001 - whatever is wrong with the file, the pattern itself is at hand
        pass
    try:
        made, record = _prepare(source, int(flags))
    except Exception:  # noqa: BLE001 - re.compile says what is wrong with a pattern, or knows a way that is not known here
        return re.compile(source, flags)
    if not _new:
        atexit.register(keep)
    _new[which] = record
    return made


def forget() -> None:
    """Before an installed copy is removed: pip takes out only what it put there, and would leave this file and its folder behind."""
    sys.dont_write_bytecode = True  # so that this process writes none either
    folder, name = os.path.split(_file())
    try:
        for there in [n for n in os.listdir(folder or os.curdir) if name and n.startswith("patterns.") and ".kept" in n]:
            os.unlink(os.path.join(folder, there))
    except OSError:
        pass


def keep() -> None:
    """Writes down what this process had to prepare, beside what is there already. When its work is done, and only where Python writes its own."""
    new = dict(_new)
    _new.clear()
    if not new or sys.dont_write_bytecode or not (file := _file()):
        return
    kept, data = _read()  # once more: another process may have been here
    if not new.keys() - kept.keys():
        return
    records = {which: data[where:where + size] for which, (where, size, _) in kept.items()} | new
    if sum(map(len, records.values())) > MOST:
        records = new
    entries, at = [], 0
    for which, record in records.items():
        entries.append(_ENTRY.pack(which, at, len(record), crc32(record)))
        at += len(record)
    aside = f"{file}.{os.getpid()}"
    try:
        with open(aside, "wb") as fh:
            fh.write(b"".join((_MARK, _COUNT.pack(len(records)), *entries, *records.values())))
        os.replace(aside, file)
    except OSError:  # a folder that is not ours to write, or a reader at this very moment: the next process tries again
        try:
            os.unlink(aside)
        except OSError:
            pass
