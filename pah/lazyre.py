"""Regular expressions compiled when they are first used, and tried only where they can match.

The guard's hook is a new process for every step an agent takes. Compiling every pattern pah knows took longer than
judging the step, and an ordinary command needs few of them. `lazy` stands where `re.compile` stood: after the first use
the compiled pattern's own methods sit on the object, so later calls cost what they did before.

A pattern that asks for one of many words, in capitals or not, is tried at every character of a text. `starts` names the
words its matches begin with (and how many characters before the word a match may begin): the words are found first, which
is many times faster, and the pattern is tried there. What it finds is the same.
"""
from __future__ import annotations

import re
from collections.abc import Iterator

from .prepared import pattern

_METHODS = ("search", "match", "fullmatch", "finditer", "findall", "sub", "subn", "split", "pattern", "flags", "groups", "groupindex")
_SHORT = 2_000  # characters: a shorter text is read through sooner than its words are looked up

_lowered: tuple[str, str] = ("", "")


def lowered(text: str) -> str:
    """text.lower(), kept for the next pattern that asks for the same text."""
    global _lowered
    held = _lowered
    if held[0] is not text:
        held = _lowered = (text, text.lower())
    return held[1]


def at_words(compiled: re.Pattern, text: str, starts: dict[str, int]) -> Iterator[re.Match]:
    """compiled.finditer(text), for a pattern whose every match begins at one of the words or that many characters before."""
    low = lowered(text)
    if len(low) != len(text):  # a letter that is two in small letters: the positions no longer agree
        yield from compiled.finditer(text)
        return
    places: list[tuple[int, int]] = []
    for word, back in starts.items():
        at = low.find(word)
        while at >= 0:
            places.append((max(0, at - back), at))
            at = low.find(word, at + 1)
    places.sort()
    match, free = compiled.match, 0  # free: where the next match may begin
    for first, last in places:
        free = max(first, free)
        while free <= last:
            m = match(text, free)
            if m:
                yield m
            free = max(m.end(), free + 1) if m else free + 1


class Lazy:
    def __init__(self, source: str, flags: int = 0, starts: dict[str, int] | None = None):
        self._source, self._flags, self._starts = source, flags, starts

    def __getattr__(self, name: str):  # only called while the attribute is missing: before the first use
        if name not in _METHODS:
            raise AttributeError(name)
        compiled = pattern(self._source, self._flags)
        self.__dict__.update((m, getattr(compiled, m)) for m in _METHODS)
        if self._starts:
            self.__dict__.update(whole=compiled, finditer=self._finditer, search=self._search)
        return self.__dict__[name]

    def _finditer(self, text: str, *where: int) -> Iterator[re.Match]:
        return self.whole.finditer(text, *where) if where or len(text) < _SHORT else at_words(self.whole, text, self._starts)

    def _search(self, text: str, *where: int) -> re.Match | None:
        return self.whole.search(text, *where) if where or len(text) < _SHORT else next(at_words(self.whole, text, self._starts), None)


def lazy(source: str, flags: int = 0, starts: dict[str, int] | None = None) -> re.Pattern:
    return Lazy(source, flags, starts)  # type: ignore[return-value]


def words(*names: str, back: int = 0) -> dict[str, int]:
    return dict.fromkeys(names, back)
