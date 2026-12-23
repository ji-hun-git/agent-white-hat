"""Where a check stopped before the end, so the report can say so.

Some rules stop at a size or a number of steps, so that no file can hold up a scan. That limit is something an attacker can aim
for: a payload behind 20,000 harmless lines. A check that stops early in a file that runs by itself says it here, and the scan
becomes "incomplete", never "pass".
"""
from __future__ import annotations

_notes: list[str] = []
_deep = False


class Found(list):
    """The findings for one text, with what its checks left out."""

    notes: tuple = ()
    tools: tuple = ()  # texts of an MCP server that give the model orders: (severity, line, message, text)


def set_deep(on: bool) -> None:
    """The text that follows runs in everything that loads the package: it is read as far as one that starts by itself."""
    global _deep
    _deep = on


def deep() -> bool:
    return _deep


def gave_up(what: str) -> None:
    if what not in _notes and len(_notes) < 20:
        _notes.append(what)


def first(text: str, most: int = 1_500_000) -> str:
    """As much of a text as a check reads. What is behind that is said to be unread."""
    if len(text) <= most:
        return text
    gave_up(f"some checks read only the first {most:,} characters")
    return text[:most]


def taken() -> tuple[str, ...]:
    """What was left out since the last call."""
    out = tuple(_notes)
    _notes.clear()
    return out
