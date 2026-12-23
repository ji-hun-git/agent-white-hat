"""Files that are run although their names say they are data: `sh notes.txt`, `. ./settings`, `sed -n 's/^#//p' yarn.lock | sh`,
eval(readFileSync("data.txt")), exec(open("version.txt").read()).

Each is read as code in the language that runs it. What the file holds decides, not the act: running a version file is ordinary.
"""
from __future__ import annotations

import posixpath
import re

from ..lazyre import lazy

_KINDS = (("sh", r"(?:ba|z|da|k|a)?sh|source|\."), ("py", r"python[0-9.]*|py|pypy[0-9.]*"), ("js", r"node|nodejs|bun|deno"), ("rb", r"ruby"), ("pl", r"perl"), ("php", r"php"), ("ps1", r"pwsh|powershell"))
_ANY = "|".join(f"(?P<{k}{{n}}>{v})" for k, v in _KINDS)
_OPTIONS = r"(?:[ \t]+(?!-\w*[cem]\b)-[\w-]+){0,6}"
_GIVEN = lazy(rf"(?<![\w./$-])(?:{_ANY.format(n='')})(?:\.exe)?{_OPTIONS}(?:[ \t]+run)?[ \t]+(?:<(?![<(])[ \t]*)?(?P<file>[\"']?[^\s;|&<>`]{{1,300}})")
_FED = lazy(rf"\|[ \t]*(?:sudo[ \t]+)?(?:{_ANY.format(n='')})(?:\.exe)?{_OPTIONS}(?:[ \t]+(?:-|/dev/stdin))?[ \t]*(?=$|[\n;|&)\"'`>])")
_TAKES = lazy(r"(?<![\w./$-])(cat|head|tail|tac|sed|tr|awk|gawk|perl|rev|cut|base64|base32|xxd|openssl|grep|egrep|dd|gunzip|zcat|gzip|xz|bzip2|strings|od|jq)\b([^\n;|&]{0,600})")
_WORD = lazy(r"\"([^\"\n]{1,300})\"|'([^'\n]{1,300})'|([^\s\"'<>()]{1,300})")
_FOLDER = lazy(r"^(?:\$\([^()\n]*(?:\([^()\n]*\)[^()\n]*)*\)|\$\{[^}\n]*\}|\$\w+|%~dp0|\.(?=[/\\]))[/\\]*")
_ONLY_SHOWS = {"cat", "head", "tail", "zcat", "gunzip"}
# Read by their own handlers, or code already: what is left is a file whose name says "data".
CODE = (".js", ".cjs", ".mjs", ".jsx", ".ts", ".cts", ".mts", ".tsx", ".py", ".pyw", ".sh", ".bash", ".zsh", ".ps1", ".psm1", ".bat", ".cmd", ".rb", ".pl", ".pm", ".php")


JS_ENDS = (".js", ".cjs", ".mjs", ".ts", ".cts", ".mts", ".jsx", ".tsx")


def js_file(files: dict, target: str, depth: int = 0) -> str | None:
    """The file Node, a bundler or TypeScript takes for a path: as written, with an ending added, or what a folder's package.json or
    index file stands for."""
    rel = posixpath.normpath(target.replace("\\", "/")) if target else "."
    rel = "" if rel == "." else rel
    if rel in files:
        return rel
    if rel.startswith(".."):
        return None
    if rel:
        for end in (*JS_ENDS, ".json"):
            if rel + end in files:
                return rel + end
        if rel.endswith((".js", ".mjs", ".cjs", ".jsx")):  # TypeScript names the file it will become
            stem, end = posixpath.splitext(rel)
            for twin in (".ts", ".tsx", end.replace("js", "ts")):
                if stem + twin in files:
                    return stem + twin
    about = files.get(posixpath.join(rel, "package.json")) if depth < 3 else None
    if about is not None and about.text and len(about.text) < 1_000_000:
        named = re.search(r'"main"\s{0,9}:\s{0,9}"([^"\n]{1,300})"', about.text)
        found = js_file(files, posixpath.join(rel, named.group(1).lstrip("/")), depth + 1) if named and named.group(1).strip("./") else None
        if found:
            return found
    return next((posixpath.join(rel, "index" + end) for end in JS_ENDS if posixpath.join(rel, "index" + end) in files), None)


def _found(name: str, base_dir: str, files: dict) -> str | None:
    name = name.strip("\"'").replace("\\", "/")
    for _ in range(3):
        shorter = _FOLDER.sub("", name)
        if shorter == name:
            break
        name = shorter
    if not name or len(name) > 300 or "\0" in name:
        return None
    for cand in (posixpath.normpath(posixpath.join(base_dir, name)), posixpath.normpath(name)):
        if cand in files:
            return cand
    return None


def _kind(m: re.Match) -> str:
    return next(k for k, _ in _KINDS if m.group(k))


def text_runs(cmd: str, base_dir: str, files: dict) -> list[tuple[str, str, bool]]:
    """(file, the language it is run as, whether the command makes something else out of it first) for each file of the project that a
    command hands to an interpreter though its name does not say it is a program."""
    out: list[tuple[str, str, bool]] = []
    for m, _ in zip(_GIVEN.finditer(cmd), range(400), strict=False):
        rel = _found(m.group("file"), base_dir, files)
        if rel and not rel.lower().endswith(CODE):
            out.append((rel, _kind(m), False))
    for m, _ in zip(_FED.finditer(cmd), range(100), strict=False):
        start = max(cmd.rfind("\n", 0, m.start()), cmd.rfind(";", 0, m.start()), cmd.rfind("&", 0, m.start()), m.start() - 1500) + 1
        changed = False
        named: list[str] = []
        for part in _TAKES.finditer(cmd, start, m.start()):
            changed |= part.group(1) not in _ONLY_SHOWS
            for w in _WORD.finditer(part.group(2)):
                rel = _found(next(g for g in w.groups() if g), base_dir, files)
                if rel and rel not in named:
                    named.append(rel)
        for w in re.finditer(r"<[ \t]*([^\s;|&<>()]{1,300})", cmd[start:m.start()]):
            rel = _found(w.group(1), base_dir, files)
            if rel and rel not in named:
                named.append(rel)
        out += [(rel, _kind(m), changed) for rel in named if changed or not rel.lower().endswith(CODE)]
    return list(dict.fromkeys(out))


_JS_NAMED = lazy(r"(?<![\w$.])([\w$]{1,60})\s{0,9}=\s{0,9}(?:await\s{1,9})?[^;\n=]{0,80}\breadFile(?:Sync)?\s?\(([^;\n]{1,300})")
_JS_RUNS = lazy(r"(?<![\w$.])(?:eval|Function|require\(['\"]vm['\"]\)\.\w+)\s?\(|\b(?:runIn\w{0,12}Context|Script|compileFunction|_compile)\s?\(")
_JS_READS = lazy(r"\breadFile(?:Sync)?\s?\(([^;\n]{1,300})")
_QUOTED = lazy(r"[\"'`]([^\"'`\n]{1,200})[\"'`]")
_ENCODINGS = {"utf8", "utf-8", "utf16le", "latin1", "ascii", "binary", "hex", "base64"}


def js_loads(text: str, base_dir: str, files: dict) -> list[str]:
    """The project's files whose text a script hands to eval, new Function or the vm module."""
    if "readFile" not in text:
        return []
    named = {}
    for m, _ in zip(_JS_NAMED.finditer(text), range(300), strict=False):
        named.setdefault(m.group(1), m.group(2))
    out = []
    for m, _ in zip(_JS_RUNS.finditer(text), range(100), strict=False):
        given = text[m.end():m.end() + 400].split("\n\n", 1)[0]
        sources = [r.group(1) for r in _JS_READS.finditer(given)] + [named[w] for w in re.findall(r"(?<![\w$.\"'])[A-Za-z_$][\w$]*", given)[:20] if w in named]
        for source in sources:
            parts = [q for q in _QUOTED.findall(source) if q.lower() not in _ENCODINGS]
            rel = _found("/".join(parts), base_dir, files) if parts else None
            if rel and rel not in out:
                out.append(rel)
    return out
