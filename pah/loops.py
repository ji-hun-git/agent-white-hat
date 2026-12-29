"""Loops written out: `for f in ~/*; do rm -rf "$f"; done` runs `rm -rf ~/*`, and `ls -d ~/* | while read f; do ...` does the same.

What a loop goes through stands beside it, and the rules look at one command at a time: without this, the name `$f` says nothing.
Nothing is listed or looked up. `ls` and `find` stand for "everything in that folder", and a loop over what nobody knows stays as it is.
"""
from __future__ import annotations

import re

from .cmdread import AS_IT_CAME
from .lazyre import lazy

_LOOP = lazy(r"\bfor[ \t]{1,9}(?P<each>[A-Za-z_]\w{0,60})[ \t]{1,9}in[ \t]{1,9}(?P<words>[^;\n]{1,2000})[;\n]\s{0,40}do\b"
             r"|\bwhile[ \t]{1,9}(?:IFS=\S{0,9}[ \t]{1,9})?read[ \t]{1,9}(?:-(?:r|d[ \t]{0,3}(?:''|\"\"|\$'\\0'))[ \t]{1,9}){0,3}(?P<line>[A-Za-z_]\w{0,60})[ \t]{0,9}[;\n]\s{0,40}do\b")
_CMD = lazy(r"\bfor[ \t]{1,9}(?:/[a-z][ \t]{1,9}(?:\"[^\"\n]{0,200}\"[ \t]{1,9})?)?%{1,2}([a-z])[ \t]{1,9}in[ \t]{0,9}\(([^()\n]{1,2000})\)[ \t]{0,9}do[ \t]{1,9}([^\n]{1,4000})", re.I)
_DO = lazy(r"(?<![\w.$/\"'-])(?:do|done)(?![\w.=/\"'-])")
_FED = lazy(r"\s{0,9}<[ \t]{0,9}<\(([^()\n]{1,1000})\)|\s{0,9}<<<[ \t]{0,9}\"?\$\(([^()\n]{1,1000})\)\"?")  # done < <(find ~)
_WORD = lazy(r"(?:[^\s\"'\\`$]|\\.|'[^']*'|\"(?:[^\"\\]|\\.)*\"|\$\([^()]*\)|`[^`]*`|\$)+")
_IN_BRACKETS = lazy(r"\$\((.+)\)|`(.+)`", re.S)
_QUOTED = lazy(r"([\"'])(.*?)\1", re.S)
_FEWER = lazy(r"-(?:i?name|i?path|i?regex|[acm]?newer\w*|[acm](?:time|min)|size|user|group|perm|empty|links|inum|samefile|exec\w*|ok\w*|delete)$")  # find ~ -name x
EACH, MOST = 12, 40_000  # words that are filled in one by one, and characters of what is written out


def _bare(word: str) -> str:
    return _QUOTED.sub(r"\2", word)


def listed(source: str) -> list[str]:
    """What `ls -d ~/*`, `find ~` or `echo a b` hands to a loop. [] when that cannot be said from here."""
    first, *later = source.split("|")
    words = [_bare(w) for w in _WORD.findall(first)]
    if not words or any(stage.split()[:1] and stage.split()[0] not in AS_IT_CAME for stage in later):
        return []
    program, rest = words[0].replace("\\", "/").rsplit("/", 1)[-1].lower().removesuffix(".exe"), words[1:]
    paths = [w for w in rest if not w.startswith("-") and not (program == "dir" and w.startswith("/"))]
    if program in ("echo", "printf"):
        return paths[program == "printf":]
    if program == "find":
        ends = next((n for n, w in enumerate(rest) if w[0] in "-(!" or w.startswith("\\(")), len(rest))
        return [] if any(_FEWER.match(w) for w in rest) else [p.rstrip("/") + "/*" for p in rest[:ends] or ["."]]
    if program == "dir" and any(w.lower() == "/s" for w in rest):
        return [p if "*" in p else p.rstrip("/\\") + "\\*" for p in paths]
    if program in ("ls", "dir"):  # the names alone, unless it was given them itself
        return paths if any("*" in p for p in paths) or any(re.match(r"-\w*d", w) for w in rest) else ["*"]
    return []


def _through(said: str) -> list[str]:
    """The words of a `for`, with what a listing in brackets gives."""
    out: list[str] = []
    for w in _WORD.findall(said):
        inner = _IN_BRACKETS.fullmatch(w)
        out += listed(inner.group(1) or inner.group(2)) if inner else [_bare(w)]
    return out


def _filled(body: str, name: str, words: list[str]) -> str:
    """The body with each word in turn, and with all of them at once when there are many."""
    use = re.compile(rf"\"([^\"\\$`\s]{{0,200}})\$(?:\{{{name}\}}|{name}(?!\w))([^\"\\$`\s]{{0,200}})\"|\$(?:\{{{name}\}}|{name}(?!\w))")
    turns = words if len(words) <= EACH else [*words[:EACH // 2], " ".join(words), *words[-EACH // 2:]]
    return "; ".join(use.sub(lambda m, w=w: (m.group(1) or "") + w + (m.group(2) or ""), body).strip().rstrip(";") for w in turns)


def _ends(text: str, begin: int) -> int:
    """Where the `done` stands that belongs to the `do` before `begin`. -1 when there is none."""
    depth = 1
    for m in _DO.finditer(text, begin):
        depth += 1 if m.group() == "do" else -1
        if not depth:
            return m.start()
    return -1


def _last_one(text: str) -> str:
    """The text with the last of its loops written out that can be: an inner one comes before the one around it."""
    for m in reversed(list(_LOOP.finditer(text))):
        begin, end = m.start(), _ends(text, m.end())
        if end < 0:
            continue
        after = end + len("done")
        if m["each"]:
            words = _through(m["words"])
        elif text[:begin].rstrip().endswith("|"):
            start = max(text.rfind(c, 0, begin) for c in ";&\n({") + 1
            words, begin = listed(text[start:begin].rstrip().removesuffix("|")), start
        elif fed := _FED.match(text, after):
            words, after = listed(fed.group(1) or fed.group(2)), fed.end()
        else:
            continue
        if words:
            return text[:begin] + _filled(text[m.end():end], m["each"] or m["line"], words) + text[after:]
    return text


def written_out(text: str) -> str:
    """The text with its loops replaced by what they run."""
    for _ in range(8):
        said = _last_one(text)
        if said == text or len(said) > MOST:
            break
        text = said
    for m in list(_CMD.finditer(text))[:8]:  # for /d %i in (...) do ...
        inner = re.fullmatch(r"\s*'([^'\n]{1,400})'\s*", m.group(2))
        words = listed(inner.group(1)) if inner else [_bare(w) for w in m.group(2).split()]
        use = re.compile(rf"%{{1,2}}(?:~[a-z]{{0,9}})?{m.group(1)}(?![a-z0-9_%])", re.I)
        lines = " & ".join(use.sub(lambda _, w=w: w, m.group(3)) for w in words[:EACH])
        if lines and len(text) + len(lines) < MOST:
            text += "\n" + lines
    return text
