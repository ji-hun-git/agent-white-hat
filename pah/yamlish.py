"""Enough YAML to read settings: nested mappings and lists, quoted and plain scalars, block scalars, flow lists and mappings, comments, anchors
that are used again, and several documents in a file. Everything stays a string. Tags and merge keys are not acted on, and a line that fits
nowhere is skipped: a handler looks for commands and addresses in the result, it does not run on it.
"""
from __future__ import annotations

import json
import re

from .lazyre import lazy

MAX_LINES = 60_000
MAX_DEPTH = 60
_KEY = lazy(r"(\"(?:[^\"\\\n]|\\.){0,400}\"|'(?:[^'\n]|''){0,400}'|[^\s#\[\]{},\"'&*!|>%@`-][^\n#:]{0,300}?|-[^\s:][^\n#:]{0,300}?|<<|[$/.~][^\n#:]{0,300}?)[^\S\n]{0,20}:(?=\s|$)")
_BLOCK = lazy(r"([|>])([+-]?\d?[+-]?)[^\S\n]*(?:#.*)?$")
_PROPERTY = lazy(r"(?:[&!][^\s,\[\]{}]*[^\S\n]+)+")


def scalar(text: str) -> str:
    """The value of a scalar as it stands on its line: quotes taken off, a comment cut."""
    text = _PROPERTY.sub("", text.strip() + " ", count=1).strip() if text.lstrip()[:1] in "&!" else text.strip()
    if text[:1] == '"':
        end = re.match(r"\"((?:[^\"\\]|\\.)*)\"", text)
        if end:
            try:
                return json.loads(end.group())
            except ValueError:
                return end.group(1)
    if text[:1] == "'":
        end = re.match(r"'((?:[^']|'')*)'", text)
        if end:
            return end.group(1).replace("''", "'")
    cut = re.search(r"(?<=\s)#", text)
    return (text[:cut.start()] if cut else text).strip()


def flow(text: str):
    """[a, "b", {c: d}] and {a: b}; None when it is not closed."""
    out: list = []
    stack: list = [out]
    keys: list = [None]
    word, i, quoted = "", 0, False

    def put(value) -> None:
        nonlocal quoted
        top = stack[-1]
        if isinstance(top, dict):
            if keys[-1] is not None:
                top[keys[-1]] = value
                keys[-1] = None
            elif isinstance(value, str) and value:
                top[value] = ""
        elif not isinstance(value, str) or value or quoted:
            top.append(value)
        quoted = False

    while i < len(text):
        c = text[i]
        if c in "\"'" and not word.strip():
            m = re.match(r"\"(?:[^\"\\]|\\.)*\"|'(?:[^']|'')*'", text[i:], re.S)
            if not m:
                return None
            word, quoted = scalar(m.group()), True
            i += len(m.group())
            continue
        if c in "[{":
            if len(stack) > MAX_DEPTH:
                return None
            new: list | dict = [] if c == "[" else {}
            put(new)
            stack.append(new)
            keys.append(None)
            word = ""
        elif c in "]}":
            if word.strip() or quoted:
                put(word.strip() if not quoted else word)
            word = ""
            stack.pop()
            keys.pop()
            if len(stack) == 1:
                return out[0]
        elif c == ",":
            if word.strip() or quoted:
                put(word.strip() if not quoted else word)
            word = ""
        elif c == ":" and isinstance(stack[-1], dict) and (quoted or i + 1 >= len(text) or text[i + 1] in " \n\t\"'[{"):
            keys[-1], word, quoted = word.strip(), "", False
        elif c == "#" and (i == 0 or text[i - 1] in " \n\t"):
            i = text.find("\n", i)
            if i < 0:
                return None
        else:
            word += c
        i += 1
    return None


class _Reader:
    def __init__(self, text: str):
        self.lines = text.expandtabs(8).replace("\r\n", "\n").split("\n")[:MAX_LINES]
        self.i = 0
        self.named: dict = {}

    def peek(self) -> tuple[int, str] | None:
        """(indent, rest) of the next line that holds something."""
        while self.i < len(self.lines):
            line = self.lines[self.i]
            rest = line.lstrip()
            if rest and rest[0] != "#" and not (rest == line and re.match(r"(?:---|\.\.\.)(?:\s|$)|%", rest)):
                return len(line) - len(rest), rest
            self.i += 1
        return None

    def block(self, style: str, parent: int) -> str:
        got: list[str] = []
        indent = -1
        while self.i < len(self.lines):
            line = self.lines[self.i]
            here = len(line) - len(line.lstrip())
            if line.strip():
                if indent < 0:
                    if here <= parent:
                        break
                    indent = here
                elif here < indent:
                    break
            got.append(line[indent:] if indent >= 0 else "")
            self.i += 1
        return "\n".join(got).rstrip() if style == "|" else re.sub(r"(?<!\n)\n(?!\n)", " ", "\n".join(got).rstrip())

    def value(self, rest: str, indent: int, depth: int):
        """What follows a key or a dash on the same line, or on the lines below it."""
        again = re.match(r"\*([^\s,\[\]{}]+)\s*(?:#|$)", rest)
        if again:
            return self.named.get(again.group(1), rest.strip())
        anchor = re.match(r"(?:![^\s]*\s+)?&([^\s,\[\]{}]+)", rest)
        got = self._value(rest, indent, depth)
        if anchor:
            self.named[anchor.group(1)] = got
        return got

    def _value(self, rest: str, indent: int, depth: int):
        rest = _PROPERTY.sub("", rest + " ", count=1).strip() if rest[:1] in "&!" and rest[:1] else rest.strip()
        block = _BLOCK.match(rest)
        if block:
            return self.block(block.group(1), indent)
        if rest[:1] in ("[", "{"):
            text = rest
            for _ in range(400):
                got = flow(text)
                if got is not None:
                    return got
                if self.i >= len(self.lines):
                    break
                text += "\n" + self.lines[self.i]
                self.i += 1
            return scalar(rest)
        if rest and rest[0] != "#":
            open_quote = rest[0] in "\"'" and not re.match(r"\"(?:[^\"\\]|\\.)*\"|'(?:[^']|'')*'", rest)
            for _ in range(400):  # a scalar that goes on below
                if self.i >= len(self.lines):
                    break
                line = self.lines[self.i]
                here = len(line) - len(line.lstrip())
                if not open_quote and (not line.strip() or here <= indent or line.lstrip()[0] == "#"):
                    break
                rest += " " + line.strip()
                self.i += 1
                if open_quote and re.match(r"\"(?:[^\"\\]|\\.)*\"|'(?:[^']|'')*'", rest):
                    break
            return scalar(rest)
        below = self.peek()
        if below and (below[0] > indent or below[0] == indent and re.match(r"-(?:\s|$)", below[1])):
            if below[0] > indent and not re.match(r"-(?:\s|$)", below[1]) and not _KEY.match(_PROPERTY.sub("", below[1], count=1)):
                self.i += 1
                return self.value(below[1], indent, depth + 1)
            return self.node(below[0], depth + 1)
        return ""

    def node(self, indent: int, depth: int = 0):
        first = self.peek()
        if first is None or depth > MAX_DEPTH:
            self.i += 1
            return ""
        if re.match(r"-(?:\s|$)", first[1]):
            items: list = []
            while (at := self.peek()) and at[0] == indent and re.match(r"-(?:\s|$)", at[1]):
                rest = at[1][1:]
                inner = indent + 1 + len(rest) - len(rest.lstrip())
                if _KEY.match(rest.lstrip()) and rest.lstrip()[:1] not in "[{":
                    self.lines[self.i] = " " * inner + rest.lstrip()
                    items.append(self.node(inner, depth + 1))
                else:
                    self.i += 1
                    items.append(self.value(rest.lstrip(), indent, depth))
            return items
        out: dict = {}
        while (at := self.peek()) and at[0] >= indent:
            if at[0] > indent:
                self.i += 1  # fits nowhere
                continue
            m = _KEY.match(at[1])
            if not m:
                if re.match(r"-(?:\s|$)", at[1]):
                    break
                self.i += 1
                continue
            self.i += 1
            out[scalar(m.group(1))] = self.value(at[1][m.end():].strip(), indent, depth)
        return out


def load_yaml(text: str):
    """The first value of the text, mappings of further documents added to it. None when nothing could be read."""
    reader = _Reader(text)
    whole = None
    for _ in range(200):
        at = reader.peek()
        if at is None:
            break
        before = reader.i
        got = reader.node(at[0])
        if reader.i == before:
            reader.i += 1
        if whole is None or not whole:
            whole = got
        elif isinstance(whole, dict) and isinstance(got, dict):
            for key, value in got.items():
                whole.setdefault(key, value)
    return whole or None
