"""A small reader for TOML, for Python 3.10, which has none of its own. It takes what the settings files of build tools use, leaves dates
and numbers as text, and passes over a line that it cannot read, so that one odd line does not hide the rest."""
from __future__ import annotations

import re

from .lazyre import lazy

_KEY = lazy(r"[ \t]*(\"(?:[^\"\\\n]|\\.){0,300}\"|'[^'\n]{0,300}'|[A-Za-z0-9_-]{1,300})[ \t]*")
_BARE = lazy(r"[^\s,\]\}#]{1,200}")
_ESCAPE = lazy(r"\\(?:u([0-9a-fA-F]{4})|U([0-9a-fA-F]{8})|(\r?\n)\s*|(.))", re.S)
_LETTERS = {"n": "\n", "t": "\t", "r": "\r", "b": "\b", "f": "\f", "e": "\x1b"}
DEEP = 60


def _plain(m: re.Match) -> str:
    code = m.group(1) or m.group(2)
    if code:
        return chr(int(code, 16)) if int(code, 16) < 0x110000 else ""
    return "" if m.group(3) else _LETTERS.get(m.group(4), m.group(4))


def _blank(text: str, i: int) -> int:
    """Past spaces, line ends and remarks."""
    n = len(text)
    while i < n:
        if text[i] in " \t\r\n":
            i += 1
        elif text[i] == "#":
            j = text.find("\n", i)
            i = n if j < 0 else j
        else:
            break
    return i


def _keys(text: str, i: int) -> tuple[list[str], int]:
    out = []
    while m := _KEY.match(text, i):
        word = m.group(1)
        out.append(_ESCAPE.sub(_plain, word[1:-1]) if word[0] == '"' else word.strip("'"))
        i = m.end()
        if text[i:i + 1] != ".":
            break
        i += 1
    return out, i


def _value(text: str, i: int, depth: int = 0):
    while text[i:i + 1] in (" ", "\t"):
        i += 1
    for mark in ('"""', "'''"):
        if text.startswith(mark, i):
            start, j = i + 3, i + 3
            while (j := text.find(mark, j)) >= 0 and mark == '"""' and (j - len(text[start:j].rstrip("\\")) - start) % 2:
                j += 1
            j = len(text) if j < 0 else j
            while text.startswith(mark, j + 1):  # a quotation mark just before the end belongs to the text
                j += 1
            body = text[start:j]
            body = body[1:] if body[:1] == "\n" else body[2:] if body[:2] == "\r\n" else body
            return (_ESCAPE.sub(_plain, body) if mark == '"""' else body), j + 3
    c = text[i:i + 1]
    if c in ("'", '"') and c:
        m = re.compile(r"\"((?:[^\"\\\n]|\\.)*)\"" if c == '"' else r"'([^'\n]*)'").match(text, i)
        if not m:
            raise ValueError("unclosed text")
        return (_ESCAPE.sub(_plain, m.group(1)) if c == '"' else m.group(1)), m.end()
    if c in ("[", "{") and depth < DEEP:
        several: list = []
        table: dict = {}
        i = _blank(text, i + 1)
        while text[i:i + 1] not in ("]" if c == "[" else "}", ""):
            if c == "[":
                item, i = _value(text, i, depth + 1)
                several.append(item)
            else:
                names, i = _keys(text, i)
                if not names or text[i:i + 1] != "=":
                    raise ValueError("no key")
                item, i = _value(text, i + 1, depth + 1)
                _put(table, names, item)
            i = _blank(text, i)
            if text[i:i + 1] == ",":
                i = _blank(text, i + 1)
        return (several if c == "[" else table), i + 1
    m = _BARE.match(text, i)
    if not m:
        raise ValueError("no value")
    word = m.group()
    return (word == "true" if word in ("true", "false") else int(word) if re.fullmatch(r"[+-]?\d{1,18}", word) else word), m.end()


def _put(table: dict, names: list[str], value) -> None:
    for name in names[:-1]:
        inner = table.setdefault(name, {})
        inner = inner[-1] if isinstance(inner, list) and inner and isinstance(inner[-1], dict) else inner
        if not isinstance(inner, dict):
            return
        table = inner
    table[names[-1]] = value


def _open(root: dict, names: list[str], several: bool) -> dict:
    table = root
    for n, name in enumerate(names):
        last = n == len(names) - 1
        inner = table.get(name)
        if last and several:
            inner = table[name] = inner if isinstance(inner, list) else []
            inner.append({})
        elif not isinstance(inner, (dict, list)) or inner == []:
            inner = table[name] = {}
        table = inner[-1] if isinstance(inner, list) else inner
        if not isinstance(table, dict):
            return {}
    return table


def loads(text: str) -> dict:
    root: dict = {}
    table, i, n = root, 0, len(text)
    while (i := _blank(text, i)) < n:
        try:
            if text[i] == "[":
                several = text.startswith("[[", i)
                names, j = _keys(text, i + 1 + several)
                if not names or not text.startswith("]" * (1 + several), j):
                    raise ValueError("no table")
                table, i = _open(root, names, several), j + 1 + several
            else:
                names, j = _keys(text, i)
                if not names or text[j:j + 1] != "=":
                    raise ValueError("no key")
                value, i = _value(text, j + 1)
                _put(table, names, value)
        except (ValueError, RecursionError):
            pass
        j = text.find("\n", i)
        i = n if j < 0 else j + 1
    return root
