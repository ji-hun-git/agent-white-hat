"""The words without which a pattern cannot match, worked out from the pattern itself.

An instruction file is judged sentence by sentence, with some two hundred patterns for each. Nearly all of them ask for words that the sentence
does not have, and to look for a few words is ten times faster than to try a pattern at every character. `Needed` wraps a pattern: after some
use it works out a set of words of which every match contains at least one, and from then on looks for these first. What it finds is the same.
"""
from __future__ import annotations

import re

from .lazyre import Lazy

try:
    from re import _casefix, _constants, _parser
    _ALIKE = _casefix._EXTRA_CASES
except ImportError:  # Python 3.10
    import sre_compile
    import sre_constants as _constants
    import sre_parse as _parser
    _ALIKE = {c: tuple(o for o in group if o != c) for group in getattr(sre_compile, "_equivalences", ()) for c in group}

_AFTER = 150  # searches: to take a pattern apart costs as much as some hundred of them
_MOST = 160  # words
_WAYS = 48  # spellings of one passage that are kept apart

# Letters that `re.I` takes for each other although neither is the small form of the other: s and the long s, k and the Kelvin sign.
_ONE = {c: chr(min((c, *others))) for c, others in _ALIKE.items() if min((c, *others)) != c}
_ONE[0x130] = "i"

_held: tuple[str, str] = ("", "")


def plain(text: str) -> str:
    """The text in small letters, with one letter for those that a pattern takes for the same; kept for the next pattern."""
    global _held
    held = _held
    if held[0] is not text:
        held = _held = (text, text.lower() if text.isascii() else text.replace("\u0130", "i").lower().translate(_ONE))
    return held[1]


def _better(a: frozenset[str] | None, b: frozenset[str] | None) -> frozenset[str] | None:
    """The set that says more: long words before short ones, few before many."""
    def worth(s: frozenset[str]) -> float:
        return min(min(map(len, s)), 6) * 12 - len(s)
    if not a or not b:
        return a or b
    return a if worth(a) >= worth(b) else b


def _of(tree) -> tuple[frozenset[str] | None, frozenset[str] | None]:
    """(all texts the passage can be, or None when they are too many; words of which one is in every match, or None)"""
    run: frozenset[str] = frozenset(("",))  # what the last few parts can be, written out
    need: frozenset[str] | None = None
    broken = False  # something stood in between that cannot be written out

    for op, value in tree:
        part: frozenset[str] | None = None
        inner: frozenset[str] | None = None
        if op is _constants.LITERAL:
            part = frozenset((plain(chr(value)),))
        elif op is _constants.IN and len(value) <= 6 and all(o is _constants.LITERAL for o, _ in value):
            part = frozenset(plain(chr(v)) for _, v in value)
        elif op is _constants.BRANCH:
            ways = [_of(branch) for branch in value[1]]
            if all(w[0] is not None for w in ways):
                part = frozenset().union(*(w[0] for w in ways))
            elif all(w[1] for w in ways):
                inner = frozenset().union(*(w[1] for w in ways))
        elif op is _constants.SUBPATTERN:
            part, inner = _of(value[3])
        elif op is getattr(_constants, "ATOMIC_GROUP", None):
            part, inner = _of(value)
        elif op in (_constants.MAX_REPEAT, _constants.MIN_REPEAT, getattr(_constants, "POSSESSIVE_REPEAT", None)):
            low, high, what = value
            whole, words = _of(what)
            if whole is not None and high == 1:
                part = whole | {""} if low == 0 else whole
            elif low >= 1:
                inner = words
        elif op in (_constants.AT, _constants.ASSERT, _constants.ASSERT_NOT):
            part = frozenset(("",))
        if part is not None and len(run) * len(part) <= _WAYS:
            run = frozenset(a + b for a in run for b in part)
            continue
        broken = True
        need = _better(_better(need, _said(run)), inner)
        run = part if part is not None else frozenset(("",))
    need = _better(need, _said(run))
    return None if broken else run, need


def _said(run: frozenset[str]) -> frozenset[str] | None:
    return run if "" not in run else None


def words_of(source: str, flags: int = 0) -> tuple[str, ...]:
    """Words of which every match of the pattern has at least one, in the spelling of `plain`. Empty when there are none worth looking for."""
    need = _of(_parser.parse(source, flags & ~re.UNICODE))[1]
    kept: list[str] = []
    for w in sorted(need or (), key=lambda w: (len(w), w)):  # "sends" is no news where "send" is asked for
        if not any(k in w for k in kept):
            kept.append(w)
    return tuple(kept) if kept and len(kept) <= _MOST and len(kept[0]) >= 2 else ()


_METHODS = ("pattern", "flags", "match", "fullmatch", "finditer", "findall", "sub", "split")


class Needed:
    """A pattern that looks for its words before it searches."""

    def __init__(self, whole: re.Pattern):
        self.whole = whole  # compiled, or a Lazy that is compiled on its first use
        self._used, self._words, self._latin = 0, (), ()

    def __getattr__(self, name: str):  # only called while the attribute is missing: before the first use
        if name not in _METHODS:
            raise AttributeError(name)
        self.__dict__.update((m, getattr(self.whole, m)) for m in _METHODS)
        return self.__dict__[name]

    def search(self, text: str, *where: int) -> re.Match | None:
        if self._used < _AFTER:
            self._used += 1
            if self._used == _AFTER:
                self._words = words_of(self.pattern, self.flags)
                self._latin = tuple(w for w in self._words if w.isascii())
        elif self._words:
            held = _held
            low = held[1] if held[0] is text else plain(text)
            for w in self._latin if text.isascii() else self._words:
                if w in low:
                    break
            else:
                return None
        return self.whole.search(text, *where)


def _bare(value) -> bool:
    return isinstance(value, re.Pattern) or isinstance(value, Lazy) and not value._starts


def needed(value):
    """The same with every pattern wrapped, in tuples too."""
    if _bare(value):
        return Needed(value)
    if isinstance(value, tuple) and any(isinstance(v, (re.Pattern, Lazy, tuple)) for v in value):
        return tuple(needed(v) for v in value)
    return value


def wrap(names: dict) -> None:
    """Every pattern of a module: `wrap(globals())` on its last line."""
    names.update({k: needed(v) for k, v in names.items() if isinstance(v, (re.Pattern, Lazy, tuple)) and not k.startswith("__")})
