"""Python of another version, written so that this one can read it.

pah runs on whatever Python is there, from 3.10 on, and what it checks may be written for a newer or a much older one. A single line that this
Python does not know used to cost the whole line: `os.system(f'sh {'/tmp/x'}')` is ordinary in 3.12 and an error in 3.11, and `exec code` is
ordinary in Python 2. Here such lines are put into words that every version knows. Only the meaning counts, not the exact result, and every
line stays the line it was."""
from __future__ import annotations

import re
import sys

from .lazyre import lazy
from .lexspans import STRING, _holding_end, _python

_EXCEPT = lazy(r"(?m)^([^\S\n]*except)[^\S\n]{1,9}([\w.]{1,120}(?:[^\S\n]?,[^\S\n]?[\w.]{1,120}){1,20})[^\S\n]*:")
_GENERIC = lazy(r"(?m)^([^\S\n]*(?:async[^\S\n]+)?(?:def|class)[^\S\n]+\w{1,120})\[[^\n()]{1,400}\](?=[^\S\n]*[(:])")
_ALIAS = lazy(r"(?m)^([^\S\n]*)type[^\S\n]+(\w{1,120})(?:\[[^\n=]{1,400}\])?[^\S\n]*=(?!=)")
_LAZY_IMPORT = lazy(r"(?m)^([^\S\n]*)lazy[^\S\n]+(?=(?:import|from)[^\S\n])")
_SPREAD = lazy(r"(?<=[\[({])([^\S\n]{0,9})\*{1,2}(?=\w(?:[^\n\[\](){}*,]|\([^\n()]{0,100}\)|\[[^\n\[\]]{0,100}\]){0,100}?\sfor\s)")
_EXEC = lazy(r"(?m)^([^\S\n]*(?:[^\n#=]{0,200}[:;][^\S\n]*)?)exec[^\S\n]+(?![=(.,])([^\n;#]{1,2000}?)(?:[^\S\n]+in[^\S\n]+[^\n;#]{1,200})?(?=[^\S\n]*(?:$|;|#))")
_PRINT = lazy(r"(?m)^([^\S\n]*(?:[^\n#=]{0,200}[:;][^\S\n]*)?)print[^\S\n]+(?:>>[^\S\n]*[\w.]{1,80}[^\S\n]*,)?(?![=(.,])([^\n;#]{1,2000}?)[^\S\n]*,?(?=[^\S\n]*(?:$|;))")
_OCTAL = lazy(r"(?<![\w.])0(?=[0-7]{2,12}(?![\w.]))")
_OLD_TEXT = lazy(r"(?<!\w)[uU][rR](?=_)")  # before a string that is crossed out
_UNEQUAL = lazy(r"<>")
_AS_TEXT = lazy(r"(?<![=!<>])=\s{0,9}$|\s{0,9}![rsa]\s{0,9}$")


def _spoken(text: str, start: int, at: int, end: int, cuts: list) -> str:
    """f'a {b} c' as ('a '+str(b)+' c')."""
    prefix = text[start:at].lower().translate({102: None, 116: None})
    quotes = text[at] * 3 if text.startswith(text[at] * 3, at) else text[at]
    out, last = [], at + len(quotes)
    for a, b, shut in [*cuts, (end - len(quotes), 0, 0)]:
        said = text[last:a - 1 if b else a].replace("{{", "{").replace("}}", "}")
        if said:
            out.append(prefix + quotes + said + quotes)
        if b:
            value = _AS_TEXT.sub("", _AS_TEXT.sub("", text[a:b]))
            out.append("str(" + texts_with_code(value, True) + "\n" * text.count("\n", b, shut) + ")")
            last = shut + 1
    return "(" + ("+".join(out) or "''") + ")"


def texts_with_code(text: str, every: bool = False) -> str:
    """f-strings that hold the quotes they stand in, or a backslash, taken apart; and t-strings, which older versions do not have."""
    out, last, before = [], 0, -1
    seen = depth = 0  # brackets open where the string stands: only inside them does a string on the next line go on
    left = 4 * len(text) + 10_000  # characters that may be read in vain for strings that never close
    for a, b, kind in _python(text):
        code, seen = text[seen:a], b
        depth += sum(map(code.count, "([{")) - sum(map(code.count, ")]}"))
        if kind != STRING or left < 0:
            continue
        start = a
        while start > last and text[start - 1] in "fFtTrR" and a - start < 2:
            start -= 1
        prefix = text[start:a].lower()
        cuts: list = []
        end = _holding_end(text, a, "py", cuts) if "f" in prefix or "t" in prefix else 0
        left -= max(~end - a, 0)
        if end == b and (every or "t" in prefix or any(
                text[a] in text[x:y] or "\\" in text[x:y] or "\n" in text[x:y] or "#" in text[x:y] for x, _, y in cuts)):
            glued = before >= 0 and not (between := text[before:start]).strip() and (depth or "\n" not in between)
            after = re.compile(r"\s*(?:[rRbBfFtTuU]{0,2})[\"']").match(text, b)
            goes_on = after and (depth or "\n" not in after.group())
            out += [text[last:start], "+" if glued else "", _spoken(text, start, a, b, cuts), "+" if goes_on else ""]
            last, before = b, -1 if goes_on else b
        else:
            before = b
    return "".join(out) + text[last:] if out else text


def _masked(text: str) -> str:
    """The text with the inside of its strings and comments crossed out, every character in its place."""
    out, last = [], 0
    for a, b, kind in _python(text):
        out += [text[last:a], re.sub(r"[^\n]", "_", text[a:b]) if kind == STRING else re.sub(r"[^\n#]", " ", text[a:b])]
        last = b
    return "".join(out) + text[last:]


def _written(text: str, pattern, *parts: int | str) -> str:
    """Each match put together anew out of its groups and other words. Strings and comments are never changed."""
    masked = _masked(text)
    out, last = [], 0
    for m in pattern.finditer(masked):
        out += [text[last:m.start()], *(text[m.start(p):m.end(p)] if isinstance(p, int) else p for p in parts)]
        last = m.end()
    return "".join(out) + text[last:] if out else text


def readable(text: str) -> str:
    """The same program in the grammar of this Python, as far as the differences between versions go."""
    old, new = sys.version_info < (3, 12), sys.version_info < (3, 14)
    if new and (old or re.search(r"(?<!\w)(?:[rR]?[tT]|[tT][rR])[\"']", text)):
        text = texts_with_code(text)
    text = _written(text, _EXCEPT, 1, " (", 2, "):")
    text = _written(text, _LAZY_IMPORT, 1)
    text = _written(text, _SPREAD, 1)
    if old:
        text = _written(_written(text, _GENERIC, 1), _ALIAS, 1, 2, " =")
    text = _written(_written(text, _EXEC, 1, "exec(", 2, ")"), _PRINT, 1, "print(", 2, ")")
    return _written(_written(_written(text, _OCTAL, "0o"), _UNEQUAL, "!="), _OLD_TEXT, "r")
