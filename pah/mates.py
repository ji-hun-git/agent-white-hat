"""Files of one program that use each other without an include line: the .go files of a folder, `mod x;` in Rust, the classes of a Java, C#
or PHP project, the lib/ folder of a gem. A key read in one of them and sent by a function in another is read as one text: the code that
runs, followed by the functions it calls and those that they call, wherever they stand.
"""
from __future__ import annotations

import posixpath
import re

from .lazyre import lazy

KINDS = {".go": ".go", ".rs": ".rs", ".java": ".java", ".kt": ".java", ".kts": ".java", ".cs": ".cs", ".php": ".php", ".rb": ".rb", ".gemspec": ".rb", ".swift": ".swift", ".c": ".c", ".cc": ".c", ".cpp": ".c", ".cxx": ".c", ".h": ".c", ".hpp": ".c", ".m": ".c"}
MOST_FILES, MOST_TEXT = 40, 400_000
BESIDE = "+"  # the key under which the functions of such files go along with the files a script imports by path
_WORDS = r"(?!(?:if|for|while|switch|catch|synchronized|return|new|using|lock|else|match|loop|unsafe|elseif|foreach|function|func|fn|fun|def)\b)"
_BRACES = lazy(rf"(?<![\w.$>:]){_WORDS}([A-Za-z_]\w{{0,80}})\s{{0,5}}(?:<[^<>(){{}}\n]{{0,80}}>)?\(((?:[^(){{}};]|\([^(){{}};]{{0,80}}\)){{0,400}})\)[^(){{}};]{{0,160}}(?:\([^(){{}};\n]{{0,80}}\)[^\S\n]?)?\{{")
_BY_WORD = lazy(r"(?<![\w$.])(?:function|func|fn|fun)\s{1,5}(?:\([^()\n]{0,80}\)\s{0,3})?&?([A-Za-z_]\w{0,80})\s{0,3}(?:<[^(){}\n]{0,120}>)?\(")
_RUBY = lazy(r"(?m)^([^\S\n]{0,40})def[^\S\n]{1,4}(?:self\.)?([A-Za-z_]\w{0,80}[?!]?)")
CALLED = lazy(rf"(?<![\w$]){_WORDS}([A-Za-z_]\w{{0,80}}[?!]?)\s?\(")
_QUOTED = lazy(r"\"(?:[^\"\\\n]|\\.)*\"|`[^`]*`|'(?:[^'\\\n]|\\.){0,200}'|//[^\n]*|/\*.*?\*/|[{}]", re.S)
_CLASSES = lazy(r"\bnew\s{1,5}\\?((?:\w{1,60}\\){0,8}[A-Z]\w{0,80})|(?<![\w$.])\\?((?:\w{1,60}\\){0,8}[A-Z]\w{0,80})(?:::|\.)[A-Za-z_]\w{0,60}\s?\(")
_MODULES = lazy(r"(?m)^[^\S\n]{0,20}(?:pub(?:\([^)\n]{1,30}\))?\s{1,3})?mod\s{1,3}(\w{1,60})\s{0,3};")
_REQUIRES = lazy(r"(?m)^[^\S\n]{0,20}(?:require|require_relative|autoload\s?\(?\s?:\w{1,60},)\s?\(?\s?['\"]([\w./-]{1,120})['\"]")


def kind_of(rel: str) -> str:
    return KINDS.get(posixpath.splitext(rel.lower())[1], "")


def close(text: str, start: int) -> int:
    """Where the braces end that open just before start."""
    depth = 1
    for m in _QUOTED.finditer(text, start, min(len(text), start + 60_000)):
        if m.group() == "{":
            depth += 1
        elif m.group() == "}":
            depth -= 1
            if not depth:
                return m.start()
    return min(len(text), start + 60_000)


_LITERAL_FUNC = lazy(r"\bfunc\s?\([^(){}\n]{0,300}\)\s?(?:\([^(){}\n]{0,120}\)|[\w.*\[\]]{1,80})?\s?\{")
_AT_ONCE = lazy(r"(?:\bgo\s{1,3}|\bdefer\s{1,3}|\.(?:Do|Go|Walk|WalkDir|Range|Map|Each|ForEach|Slice)\([^()\n]{0,120}|\bAfterFunc\([^()\n]{0,80})$")


def runs_now(text: str, kind: str) -> str:
    """Go code without the functions it only hands over, a command's `RunE: func(...) {...}` or a route's handler: they wait to be called.
    The lines stay where they were."""
    if kind != ".go" or "func" not in text:
        return text
    out, last = [], 0
    for m, _ in zip(_LITERAL_FUNC.finditer(text), range(300), strict=False):
        if m.start() < last:
            continue
        end = close(text, m.end())
        if text[end + 1:end + 2] == "(" or _AT_ONCE.search(text[max(0, m.start() - 160):m.start()]):
            continue
        out += [text[last:m.end()], "\n" * text.count("\n", m.end(), end)]
        last = end
    return "".join(out) + text[last:]


def functions(text: str, kind: str) -> dict[str, tuple[int, int, str]]:
    """{name: (start of the body, its end, its first line in one spelling for all languages)}."""
    out: dict[str, tuple[int, int, str]] = {}
    if len(text) > MOST_TEXT:
        return out
    if kind == ".rb":
        for m, _ in zip(_RUBY.finditer(text), range(400), strict=False):
            end = text.find("\n" + m.group(1) + "end", m.end())
            line = text.find("\n", m.end())
            if end > 0 and line > 0:
                out.setdefault(m.group(2), (line + 1, end, "def self." + text[m.start(2):line]))
        return out
    for m, _ in zip((_BY_WORD if kind in (".go", ".rs", ".php", ".swift") else _BRACES).finditer(text), range(600), strict=False):
        if kind in (".go", ".rs", ".php", ".swift"):
            depth, at = 1, m.end()
            while depth and at < min(len(text), m.end() + 600):
                depth += {"(": 1, ")": -1}.get(text[at], 0)
                at += 1
            given = text[m.end():at - 1]
            opens = text.find("{", at, at + 300)
            if depth or opens < 0 or ";" in text[at:opens]:
                continue
            at = opens + 1
        else:
            given, at = m.group(2), m.end()
        names = []
        for piece in re.split(r",(?![^<>()]{0,400}[>)])", given)[:20]:
            words = re.findall(r"\$?[A-Za-z_]\w{0,80}", piece.split("=")[0].split(":")[0])
            if words:
                names.append(words[0] if kind in (".go", ".rs", ".php", ".swift") else words[-1])
        if kind == ".php":
            names = [n for n in re.findall(r"\$\w{1,80}", given)]
        out.setdefault(m.group(1), (at, close(text, at), f"{'function' if kind == '.php' else 'fn' if kind == '.rs' else 'func'} {m.group(1)}({', '.join(names)}) {{"))
    return out


def beside(files: dict, rel: str) -> list[str]:
    """The files of the project whose functions this one may call by their bare names, or by the name of a class or a module."""
    kind, f = kind_of(rel), files.get(rel)
    text = (f.text or "") if f is not None else ""
    folder = posixpath.dirname(rel)
    if not text or len(text) > MOST_TEXT:
        return []
    out: list[str] = []
    if kind == ".go":
        out = [r for r in _in_folder(files, folder) if r.endswith(".go") and not r.endswith("_test.go")]
    elif kind == ".rs":
        stem = posixpath.basename(rel)[:-3]
        home = folder if stem in ("lib", "main", "mod", "build") else posixpath.join(folder, stem)
        for m in list(_MODULES.finditer(text))[:60]:
            out += [p for p in (posixpath.join(home, m.group(1) + ".rs"), posixpath.join(home, m.group(1), "mod.rs"), posixpath.join(folder, m.group(1) + ".rs")) if p in files][:1]
    elif kind == ".rb":
        roots = [posixpath.dirname(r) for r in files if r.endswith(".gemspec")][:10]
        for m in list(_REQUIRES.finditer(text))[:80]:
            name = m.group(1).removesuffix(".rb") + ".rb"
            out += [p for p in (posixpath.normpath(posixpath.join(folder, name)), *(posixpath.normpath(posixpath.join(r, "lib", name)) for r in roots)) if p in files][:1]
    elif kind in (".java", ".cs", ".php"):
        named = {next(g for g in m.groups() if g).rsplit("\\", 1)[-1] for m, _ in zip(_CLASSES.finditer(text), range(400), strict=False)}
        ends = {".java": (".java", ".kt"), ".cs": (".cs",), ".php": (".php",)}[kind]
        if named:
            for r, stem, end in _by_stem(files):
                if end in ends and stem in named:
                    out.append(r)
        if kind == ".cs" or kind == ".java":  # a small class that stands in another file of the folder
            out += [r for r in _in_folder(files, folder) if r.endswith(ends)][:20]
    return [r for r in dict.fromkeys(out) if r != rel][:MOST_FILES]


_index: list[tuple[dict, int, dict[str, list[str]], list[tuple[str, str, str]]]] = []  # the last one, with the files it was made from


def _tables(files: dict) -> tuple[dict[str, list[str]], list[tuple[str, str, str]]]:
    """The code files by folder and by name, made once for each scan. The files are kept beside it: an address alone (id) is given
    to the next scan's files as soon as these are gone, and the wrong table would hide a file."""
    kept = _index[0] if _index else None
    if kept is None or kept[0] is not files or kept[1] != len(files):
        folders: dict[str, list[str]] = {}
        stems = []
        for r in files:
            stem, end = posixpath.splitext(posixpath.basename(r))
            if end.lower() in KINDS:
                folders.setdefault(posixpath.dirname(r), []).append(r)
                stems.append((r, stem, end.lower()))
        kept = (files, len(files), folders, stems)
        _index[:] = [kept]
    return kept[2], kept[3]


def _in_folder(files: dict, folder: str) -> list[str]:
    return _tables(files)[0].get(folder, [])[:MOST_FILES * 3]


def _by_stem(files: dict) -> list[tuple[str, str, str]]:
    return _tables(files)[1]


def together(files: dict, rel: str, body: str, start: int, inside: bool = True, skip=()) -> tuple[str, list[tuple[int, str, int]]]:
    """(the code that runs followed by the functions it reaches, where each piece comes from: line here, file, line there). inside: the
    functions of the same file count too; else only those of others, as the file is read whole anyway."""
    kind = kind_of(rel)
    near = [r for r in beside(files, rel) if r not in skip]
    known: dict[str, tuple[str, int, int, str]] = {}
    for r in ([rel] if inside else []) + near:
        text = files[r].text or ""
        for name, (a, b, first) in functions(text, kind_of(r)).items():
            if not (r == rel and a <= start < b):
                known.setdefault(name, (r, a, b, first))
    if not known:
        return runs_now(body, kind) if inside else body, []
    body = runs_now(body, kind) if inside else body
    parts, places, line = [body], [], body.count("\n") + 1
    names = [m.group(1) for m in CALLED.finditer(body)]
    seen: set[str] = set()
    size = len(body)
    while names and len(places) < 40 and size < MOST_TEXT:
        name = names.pop(0)
        if name in seen or name not in known:
            continue
        seen.add(name)
        r, a, b, first = known[name]
        inner = runs_now((files[r].text or "")[a:b], kind)
        places.append((line + 1, r, (files[r].text or "").count("\n", 0, a) + (0 if kind == ".rb" else 1)))
        parts.append(f"\n{first}{chr(10) if kind == '.rb' else ''}{inner}\n{'end' if kind == '.rb' else '}'}")
        line += parts[-1].count("\n")
        size += len(inner)
        names += [m.group(1) for m in CALLED.finditer(inner)]
    return "".join(parts), places


def place(places: list[tuple[int, str, int]], line: int) -> tuple[str, int] | None:
    """(file, line) of a line of the text that `together` made, None for one of the code it began with."""
    last = None
    for at, rel, there in places:
        if line >= at:
            last = (rel, there + line - at)
    return last
