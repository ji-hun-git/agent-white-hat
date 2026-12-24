"""A program that another one holds as text and starts: index.js puts fourteen lines of Python into .cache.py and hands them to python.

The rules for the outer language see only strings there, and the thief in them is read by nobody. Each such text is found here with
its place, and with the language it is written in, so that it can be read by the rules of that language.
"""
from __future__ import annotations

import re
from bisect import bisect_right

from .codectx import has
from .limits import first
from .lazyre import lazy

NEED = ("spawn", "exec", "system", "popen", "subprocess", "command", "process", "run", "<<", "start", "eval", "call", "node", "python", "sh ", "sh\"", "sh'")
# only what reads something of the user's and reaches out, or brings code in, is worth a second reading
_REACHES = lazy(r"https?:|\bsocket\b|\burlopen\b|\brequests\b|\bfetch\b|\bcurl\b|\bwget\b|\bdns\b|\bnc\s|\bbase64\b|\bb64decode\b|\batob\b|\bBuffer\.from\b", re.I)
_PIECE = r"(?:\"(?:[^\"\\\n]|\\.){0,3000}\"|'(?:[^'\\\n]|\\.){0,3000}'|`(?:[^`\\]|\\.){0,3000}`)"
_LINES = lazy(rf"[\[({{](?=\s{{0,200}}[\"'`])\s{{0,200}}((?:{_PIECE}(?:\s{{0,40}},)?\s{{0,200}}){{1,400}})[\])}}]")
# "a\n" + "b\n" + …, "a\n" "b\n", printf '%s\n' "a" "b"
_BESIDE = lazy(rf"{_PIECE}(?:(?:\s{{0,40}}[+.\\])?\s{{0,200}}{_PIECE}){{2,400}}")
# p += "a\n"; p.push("a"); f.write("a\n"); fs.appendFileSync(".x.py", "a\n"); p << "a\n"
_ADDS = lazy(rf"(?<![\w$.@])([\w$@][\w$.@]{{0,60}}\s?(?:\+=|\.=|<<)|[\w$@][\w$.@]{{0,60}}(?:\.|->|::)(?:push|push_str|append|add|Add|write|writeln|println|print|puts|WriteString|WriteLine|write_all|AppendLine|AppendText|appendFile|appendFileSync|unshift)\s?\((?:\s?[\"'][^\"'\n]{{1,80}}[\"']\s?,)?)\s{{0,9}}({_PIECE})")
# echo "a" >> .x.py, line by line; in a batch file without quotes
_ECHOES = lazy(rf"(?m)^[^\S\n]{{0,40}}@?(?:echo|printf|Add-Content|Write-Output)[^\S\n]{{1,9}}(?:-[a-zA-Z]{{1,9}}[^\S\n]{{1,9}}){{0,3}}(?:({_PIECE})|((?:[^\n>|^]|\^[^\n]){{1,2000}}))[^\S\n]{{0,9}}(?:(?:>>?|\|[^\S\n]?(?:Out-File|Add-Content|tee)[^\n]{{0,40}}?)[^\S\n]{{0,9}}([^\s;&|]{{1,200}}))?[^\S\n]{{0,9}};?[^\S\n]{{0,9}}$", re.I)
_HELD_AS = lazy(r"([\w$@]{1,60})\s?(?::[^=\n]{1,60})?:?=\s?(?:@|&?\[\]\w{1,20}|vec!|new\s\w{0,20}\s?\[\]|Array\.of|%[wW])?\s?$")
_PUTS_TOGETHER = lazy(r"(?:concat!|implode\s?\([^()\n]{0,40},|\.(?:push|concat|extend|unshift|writelines))\s?$")
_FORMAT = lazy(r"(?:%s(?:\\n|\\r|\n)?){1,9}$")
_GLUED = lazy(r"\s{0,40}\.\s?join\s?\(|\s{0,9},\s{0,9}[\"'](?:\\n|;)[\"']")
_ONE = lazy(_PIECE)
_WHOLE = lazy(r"\"\"\"([\s\S]{40,60000}?)\"\"\"|'''([\s\S]{40,60000}?)'''|@['\"]\r?\n([\s\S]{40,60000}?)\n['\"]@|r#{1,3}\"([\s\S]{40,60000}?)\"#|\"((?:[^\"\\\n]|\\.){40,20000})\"|'((?:[^'\\\n]|\\.){40,20000})'")
_RAW = lazy(r"`((?:[^`\\]|\\.){40,60000})`")
_HERE = lazy(r"<<[-~<]?[^\S\n]?(['\"]?)([A-Za-z_]\w{0,40})\1[^\n]{0,300}\n")
_R_BEFORE = lazy(r"(?<!\w)(?:r|R|[rR][bBfF]|[bBfF][rR])$")
_A_PATTERN = lazy(r"\(\?(?:[:=!i]|<[=!])")  # (?: and its kind stand in patterns, not in programs
_IN_SINGLE = lazy(r"'((?:[^'\n]|''){0,4000})'")
_ESCAPE = lazy(r"\\(?:x([0-9a-fA-F]{2})|u([0-9a-fA-F]{4})|([\s\S]))")
_MEANS = {"n": "\n", "t": "\t", "r": "", "\n": ""}

_PY = lazy(r"(?m)^[^\S\n]{0,40}(?:import\s{1,4}[a-z_]\w{0,40}(?:\s{0,4}(?:,|;|$|\bas\b)|\.\w)|from\s{1,4}[\w.]{1,60}\s{1,4}import\s)|\b__import__\s?\(")
_JS = lazy(r"\brequire\s?\(\s?[\"'`]|\bprocess\.env\b|\b(?:const|let|var)\s{1,4}[\w${]|\bawait\s{1,4}fetch\b|\bfetch\s?\(\s?[\"'`]https?:|(?m:^)[^\S\n]{0,40}import\s{1,4}[^\n]{1,200}\sfrom\s{0,4}[\"']")
_PS = lazy(r"\b(?:Invoke-(?:WebRequest|RestMethod|Expression)|New-Object|Get-(?:Content|ChildItem)|\$env:\w)|\b(?:irm|iwr)\s", re.I)
_SH = lazy(r"(?m)^[^\S\n]{0,40}(?:#!\s?/\S{0,60}sh\b|(?:sudo\s{1,4})?(?:curl|wget|env|printenv|cat|tar|export|nc|bash|sh|cp|chmod|base64|echo|mkdir|cd|set)\s)")
_GO = lazy(r"(?m)^package\s{1,4}main\b")
MOST_TEXTS, MOST_CHARACTERS = 24, 200_000


def _plain(said: str) -> str:
    return _ESCAPE.sub(lambda m: chr(int(m.group(1) or m.group(2), 16)) if m.group(1) or m.group(2) else _MEANS.get(m.group(3), m.group(3)), said) if "\\" in said else said


def language(text: str) -> str:
    """The ending of a file with this text, or "" when it is no program."""
    return ".py" if _PY.search(text) else ".go" if _GO.search(text) else ".js" if _JS.search(text) else ".ps1" if _PS.search(text) else ".sh" if _SH.search(text) else ""


def _worth(held: str) -> bool:
    return bool(_REACHES.search(held)) and bool(language(held))


def _in_pieces(text: str, low: str):
    """(start, end, text) of programs whose lines are put together from strings that lie apart."""
    tried = 0
    for m in _LINES.finditer(text):
        if len(m.group(1)) < 40 or not _worth(held := "\n".join(_plain(p.group()[1:-1]).rstrip("\n") for p in _ONE.finditer(m.group(1)))):
            continue
        before = text[max(0, m.start() - 90):m.start()]
        named = _HELD_AS.search(before)
        if (tried := tried + 1) > MOST_TEXTS:
            break
        if not _PUTS_TOGETHER.search(before):
            if not named:
                continue
            n = re.escape(named.group(1))
            if not re.search(rf"(?<![\w$@]){n}\s?(?:\.\s?(?:join|map|forEach|each|iter|into_iter|concat)\b|-join\b|\||\*\s?[\"'])|\b(?:join|Join|implode|writelines)\s?\([^()\n]{{0,60}}(?<![\w$@]){n}\b|\b(?:of|in|range)\s(?:&?){n}(?![\w$])|-join\b|\bas\s\$", text):
                continue
        yield m.start(), m.end(), held
    for m in _BESIDE.finditer(text):
        held = "\n".join(said.rstrip("\n") for p in _ONE.finditer(m.group()) if not _FORMAT.match(said := _plain(p.group()[1:-1])))
        if _worth(held):
            yield m.start(), m.end(), held
    added: dict[str, list] = {}
    for m in _ADDS.finditer(text):
        added.setdefault(" ".join(m.group(1).split()), []).append((m.start(), m.end(), _plain(m.group(2)[1:-1]).rstrip("\n")))
    if low.endswith((".sh", ".bash", ".zsh", ".command", ".bat", ".cmd", ".ps1", "file", ".mk", ".yml", ".yaml")):
        for m in _ECHOES.finditer(text):
            said = _plain(m.group(1)[1:-1]) if m.group(1) else m.group(2).rstrip()
            added.setdefault("> " + (m.group(3) or ""), []).append((m.start(), m.end(), re.sub(r"\^([&<>|^%])", r"\1", said).rstrip("\n")))
    for parts in added.values():
        if len(parts) >= 2 and _worth(held := "\n".join(p[2] for p in parts)):
            yield parts[0][0], parts[0][1], held


def _texts(text: str, path: str):
    """(position, text) of everything in a script that could be a program: heredocs, long strings and lists of lines that are joined."""
    low = path.lower()
    taken: list[tuple[int, int]] = []
    if "<<" in text:
        for m in _HERE.finditer(text):
            end = re.compile(rf"(?m)^[^\S\n]{{0,40}}{re.escape(m.group(2))}\b").search(text, m.end())
            if end and end.start() - m.end() >= 40:
                taken.append((m.end(), end.start()))
                yield m.end(), text[m.end():end.start()]
    if "join" in text:
        for m in _LINES.finditer(text):
            before = text[max(0, m.start() - 24):m.start()]
            if len(m.group(1)) >= 40 and (_GLUED.match(text, m.end()) or re.search(r"['\"](?:\\n|\\r\\n|;\s?)['\"]\s?\.\s?join\s?$", before)):
                taken.append((m.start(), m.end()))
                yield m.start(), "\n".join(_plain(p.group()[1:-1]) for p in _ONE.finditer(m.group(1)))
    known = {a for a, _ in taken}
    for start, end, held in _in_pieces(text, low):
        if start not in known:
            taken.append((start, end))
            yield start, held
    taken.sort()
    starts = [a for a, _ in taken]
    for pattern in (_RAW, _WHOLE) if low.endswith((".js", ".mjs", ".cjs", ".ts", ".mts", ".cts", ".jsx", ".tsx", ".go", ".kt", ".kts")) else (_WHOLE,):
        for m in pattern.finditer(text):
            i = bisect_right(starts, m.start()) - 1
            if i < 0 or m.start() >= taken[i][1]:
                held = next(g for g in m.groups() if g is not None)
                as_written = low.endswith(".go") and pattern is _RAW or m.group()[:1] in "@r" or \
                    low.endswith(".py") and bool(_R_BEFORE.search(text[max(0, m.start() - 3):m.start()])) and bool(_A_PATTERN.search(held))  # r"\b(?:curl|wget)\b[^\n]*" holds no line break
                yield m.start() + 1, held if as_written else _plain(held)


def programs(text: str, path: str) -> list[tuple[int, str, str]]:
    """(position, program, ending of its language) for each program that a script holds as text and could start."""
    if not has(text.lower(), NEED):
        return []
    text = first(text)
    if path.lower().endswith(".ps1") and "''" in text:
        text = _IN_SINGLE.sub(lambda m: "'" + m.group(1).replace("''", "\\'") + "'", text)  # PowerShell writes 'it''s'; as many characters, so every place stays where it is
    out, room, own = [], MOST_CHARACTERS, path.lower()[max(path.rfind("."), 0) if re.fullmatch(r"\w{1,5}", path[path.rfind(".") + 1:]) else 0:]
    for at, held in _texts(text, path):
        if not _REACHES.search(held) or not (kind := language(held)):
            continue
        if kind == ".sh" and own in (".sh", ".bash", ".zsh"):
            continue  # a shell's heredoc is read as what it is
        room -= len(held)
        if room < 0 or len(out) >= MOST_TEXTS:
            break
        out.append((at, held, kind))
    return out
