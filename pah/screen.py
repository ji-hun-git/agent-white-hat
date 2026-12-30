"""How this program looks on a terminal: a few colours, lines broken at the terminal's width, and one line that says how far a long
check has come. Into a pipe or a file goes the same text without colours, and with every sentence on one line.
"""
from __future__ import annotations

import os
import re
import sys
import threading
import time
import unicodedata
from pathlib import Path

from .lang import say
from .lazyre import lazy

RESET = "\033[0m"
# The verdict colours and the marker are those of the figures and the HTML report (docs/design.md). The marker lies on one line of a
# report: the line that decided it.
CODES = {
    "block": "\033[1;38;5;231;48;5;160m", "warn": "\033[1;38;5;16;48;5;178m", "pass": "\033[1;38;5;231;48;5;29m", "incomplete": "\033[1;38;5;16;48;5;250m",
    "critical": "\033[1;31m", "high": "\033[1;31m", "medium": "\033[33m", "low": "\033[36m", "info": "\033[2m",
    "mark": "\033[38;5;16;48;5;221m", "strong": "\033[1m", "quiet": "\033[2m",
    "said": "\033[1m",  # a sentence in strong letters: it goes on in the next line like any other, a name or a command does not
}
WIDEST, NARROWEST = 100, 48
_COLOR = lazy(r"\033\[[\d;]*m")
_PLAIN = lazy(r"[\w./\\:+=~-]+")


def _escapes_work(stream) -> bool:
    """Windows' own console window shows colours only when it is asked to, and one too old for them shows the codes instead."""
    if os.name != "nt" or os.environ.get("WT_SESSION") or os.environ.get("TERM_PROGRAM"):
        return True
    try:
        import ctypes
        import msvcrt

        kernel = ctypes.windll.kernel32
        handle, mode = ctypes.c_void_p(msvcrt.get_osfhandle(stream.fileno())), ctypes.c_uint32()
        return bool(kernel.GetConsoleMode(handle, ctypes.byref(mode)) and (mode.value & 4 or kernel.SetConsoleMode(handle, mode.value | 4)))
    except (AttributeError, ImportError, OSError, ValueError):
        return False


def _terminal(stream) -> bool:
    try:
        return bool(stream.isatty())
    except (AttributeError, ValueError):
        return False


def in_color(stream) -> bool:
    """https://no-color.org and FORCE_COLOR are followed; a pipe or a file gets no colours unless it is told to."""
    if os.environ.get("NO_COLOR"):
        return False
    if os.environ.get("FORCE_COLOR", "0") not in ("", "0"):
        return True
    return _terminal(stream) and os.environ.get("TERM") != "dumb" and _escapes_work(stream)


def width_of(stream) -> int | None:
    """Where lines are broken: the terminal's width, or None where nothing is."""
    if not _terminal(stream):
        return None
    try:
        columns = os.get_terminal_size(stream.fileno()).columns
    except (AttributeError, OSError, ValueError):
        columns = 80
    return max(NARROWEST, min(WIDEST, columns - 1))


def cells(text: str) -> int:
    """How many columns a text takes: a Korean letter takes two, an accent that sits on another letter none, a colour none."""
    if "\033" in text:
        text = _COLOR.sub("", text)
    if text.isascii():
        return len(text)
    return sum(2 if unicodedata.east_asian_width(c) in "WF" else 0 if unicodedata.combining(c) else 1 for c in text)


def _homes(home: str = "") -> set[str]:
    """The names of the home folder. On a Mac /var/x is /private/var/x as well."""
    from .places import no_private

    names = {home} if home else {os.environ.get("PAH_INSTALL_HOME") or "", str(Path.home())}
    names |= {no_private(name) for name in names}
    return names | {longer for name in names if no_private(longer := "/private" + name) == name}


def at_home(path: str | os.PathLike) -> str:
    """A path as a person writes it, with ~ for their own folder."""
    text = str(path)
    for home in _homes():
        if home and len(home) > 3 and os.path.normcase(text).startswith(os.path.normcase(home)) and text[len(home):len(home) + 1] in ("", "/", "\\"):
            return "~" + text[len(home):]
    return text


def homes_in(text: str, home: str = "") -> str:
    """A sentence with paths in it, each of them as a person writes it. home: another home folder than that of this computer's user."""
    for one in _homes(home):
        if len(one) > 3:
            written = r"[\\/]".join(map(re.escape, re.split(r"[\\/]", one.rstrip("\\/"))))
            text = re.sub(rf"(?<![\w.~\\/]){written}(?=[\\/])", "~", text, flags=re.I if os.name == "nt" else 0)
    return text


def typed(path: str | os.PathLike, unknown: str = "<folder>") -> str:
    """A path as one word of a command that a person copies into a shell. Whoever made a folder chose its name, and `a;b` or `$(b)` in it must
    start nothing there. Where no quotes hold it in PowerShell, cmd and Git Bash alike, `unknown` stands in its place."""
    text = str(path)
    if _PLAIN.fullmatch(text) and (os.name == "nt" or "\\" not in text):
        return text
    if os.name != "nt":
        import shlex

        return shlex.quote(text)
    text = text.rstrip("\\")  # behind a backslash the closing quote would be a letter
    return unknown if any(c in text for c in "\"$`\u201c\u201d\u201e\n\r") else f'"{text}"'


def clock(stamp: str) -> str:
    """A time from a record ("2026-12-25T14:06:32Z") as the clock on the reader's wall had it."""
    from datetime import datetime, timezone

    try:
        return datetime.strptime(stamp, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).astimezone().strftime("%Y-%m-%d %H:%M")
    except (OSError, OverflowError, TypeError, ValueError):
        return str(stamp)[:40]


class Look:
    """Writes lines the way the reader's screen shows them: `color` and `width` say what it can do."""

    def __init__(self, color: bool = False, width: int | None = None):
        self.color, self.width = color, width

    @classmethod
    def at(cls, stream) -> Look:
        return cls(in_color(stream), width_of(stream))

    def ink(self, style: str, text: str) -> str:
        return f"{CODES[style]}{text}{RESET}" if self.color and style and text else text

    def flow(self, parts: str | list[tuple[str, str]], first: str = "", rest: str | None = None) -> list[str]:
        """Words that go on in the next line, under `rest`, where the screen ends. Parts are (style, text), with two spaces between them.
        A part in strong letters is a name or a command, and one with a space before it is a badge: these move to the next line as a whole."""
        parts = [("", parts)] if isinstance(parts, str) else [p for p in parts if p[1]]
        if self.width is None:
            return [first + "  ".join(self.ink(style, text) for style, text in parts)]
        rest = " " * cells(first) if rest is None else rest
        lines, line, used = [], first, cells(first)
        empty = True
        for n, (style, text) in enumerate(parts):
            run: list[str] = []  # the words of this part that stand in the present line
            gap = 2 if n else 0
            for word in [text] if n and (style == "strong" or text[0] == " ") else text.split(" "):
                need = cells(word)
                if not empty and used + gap + need > self.width:
                    line += self.ink(style, " ".join(run))
                    lines.append(line)
                    line, used, run, gap, empty = rest, cells(rest), [], 0, True
                if gap and not run:
                    line += " " * gap
                run.append(word)
                used, gap, empty = used + gap + need, 1, False
            line += self.ink(style, " ".join(run))
        return [*lines, line]

    def code(self, text: str, first: str = "", style: str = "", most: int = 4) -> list[str]:
        """A quoted line of code: cut where the screen ends, with what stands before it repeated."""
        if self.width is None:
            return [first + self.ink(style, text)]
        room, pieces, piece, used = max(20, self.width - cells(first)), [], "", 0
        for c in text:
            wide = cells(c)
            if used + wide > room:
                at = piece.rfind(" ")
                keep = at if at > room * 0.6 else len(piece)  # rather between two words
                pieces.append(piece[:keep])
                piece = piece[keep:].lstrip(" ")
                used = cells(piece)
            piece, used = piece + c, used + wide
        pieces.append(piece)
        if len(pieces) > most:
            pieces = [*pieces[:most - 1], pieces[most - 1][:-1] + "…"]
        return [first + self.ink(style, p) for p in pieces]

    def between(self, parts: list[tuple[str, str]], right: str, first: str = "") -> list[str]:
        """Parts on one line with a small word at the right edge. Where they do not fit, all but the first part go to the next line."""
        parts = [p for p in parts if p[1]]
        if self.width is None:
            return [first + "  ".join(self.ink(style, text) for style, text in [*parts, ("quiet", right)])]
        for some in (parts, parts[:1]):
            room = self.width - cells(right) - cells(first) - sum(cells(t) for _, t in some) - 2 * (len(some) - 1)
            if room >= 2:
                line = first + "  ".join(self.ink(style, text) for style, text in some) + " " * room + self.ink("quiet", right)
                return [line, *(self.flow(parts[1:], " " * cells(first)) if len(some) < len(parts) else [])]
        return self.flow([*parts, ("quiet", right)], first)


class Waiting:
    """One line at the bottom of the screen while a check runs, written over itself and gone at the end. Only for a person at a terminal,
    and only when the check takes longer than a moment."""

    AFTER, EVERY = 0.6, 0.12

    def __init__(self, words, stream=None, only: str = ""):
        """words(stage, done, total) -> the sentence to show, or an empty one. `only` one stage counts, where a check is made of checks."""
        self.words, self.stream, self.only = words, sys.stderr if stream is None else stream, only
        self.on = _terminal(self.stream) and os.environ.get("TERM") != "dumb" and not os.environ.get("CI")
        self.now: tuple[str, int, int] = ("", 0, 0)
        self.shown = 0
        self.done, self.pen = threading.Event(), threading.Lock()
        self.painter: threading.Thread | None = None

    def tell(self, stage: str, done: int, total: int) -> None:
        if not self.only or stage == self.only:
            self.now = (stage, done, total)

    def above(self, said: str) -> None:
        """A sentence that stays, above the line."""
        with self.pen:
            if self.shown:
                self._over("")
            print(said, file=self.stream, flush=True)

    def _paint(self) -> None:
        began, wait = time.monotonic(), self.AFTER
        while not self.done.wait(wait) and self.on:
            wait = self.EVERY
            if said := self.words(*self.now):
                past = f"{time.monotonic() - began:.0f}"
                with self.pen:
                    self._over(said + "  " + say(f"{past} s", f"{past}초"))

    def _over(self, said: str) -> None:
        room = (width_of(self.stream) or 80) - 1
        while cells(said) > room:
            said = said[:-1]
        try:
            self.stream.write("\r" + said + " " * max(0, self.shown - cells(said)) + ("" if said else "\r"))
            self.stream.flush()
        except (OSError, ValueError):
            self.on = False
        self.shown = cells(said)

    def __enter__(self) -> Waiting:
        if self.on:
            from .progress import listen

            listen(self.tell)
            self.painter = threading.Thread(target=self._paint, daemon=True)
            self.painter.start()
        return self

    def __exit__(self, *_) -> None:
        if self.painter:
            from .progress import listen

            listen(None)
            self.done.set()
            self.painter.join()
            if self.shown:
                self._over("")
