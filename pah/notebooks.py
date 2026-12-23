"""Jupyter notebooks as the program they are: the code cells one after another, with `!command` and %%bash cells as shell calls."""
from __future__ import annotations

import bisect
import json
import re

from .lazyre import lazy

_LANGUAGES = {"python": ".py", "ipython": ".py", "r": ".r", "julia": ".jl", "javascript": ".js", "typescript": ".js", "deno": ".js", "bash": ".sh", "ruby": ".rb", "php": ".php", "powershell": ".ps1"}
_SHELL_CELL = lazy(r"%%(?:(?:bash|sh|zsh|sx|system|cmd|script[ \t]+(?:--\S+[ \t]+)*(?:/(?:usr/)?bin/)?(?:ba|z|da)?sh)\b|!)[^\n]*")
_POWERSHELL_CELL = lazy(r"%%(?:script[ \t]+(?:--\S+[ \t]+)*)?(?:powershell|pwsh)\b[^\n]*")
_PYTHON_CELL = lazy(r"%%(?:script[ \t]+(?:--\S+[ \t]+)*)?(?:python[23]?|pypy3?)\b[^\n]*")
_WRITE_CELL = lazy(r"%%(?:writefile|file)[ \t]+(?:-a[ \t]+)?[\"']?([^\s\"']+)[^\n]*")
_SHELL_LINE = lazy(r"([ \t]*)(?:([A-Za-z_][\w, \t]{0,200})=[ \t]*)?(?:!{1,2}|%(?:sx|system|(?=(?:pip|conda|mamba|uv)\b)))[ \t]*([^\n]*)")
# `%time code` runs the code. IPython takes `pip install x` and `system x` without the % too: in Python they would be no program.
_TIMED = lazy(r"([ \t]*)%{1,2}(?:time|timeit|prun|memit|mprun|lprun|snakeviz|pyinstrument|capture)\b((?:[ \t]+-{1,2}\w+(?:[ \t]+\d+)?)*)[ \t]*([^\n]*)")
_BARE = lazy(r"([ \t]*)(?:(?:system|sx)[ \t]+)?((?<=[ \t])(?!(?:in|is|if|or|and|not|else|for)\b)(?=[^\s=(.,:\[+*/%<>!|&^)\]}-])[^\n]*|(?:pip|conda|mamba|uv|run)[ \t]+(?!(?:in|is|if|or|and|not|else|for)\b)(?=[^\s=(.,:\[+*/%<>!|&^)\]}-])[^\n]*)")
_RUN = lazy(r"([ \t]*)%?run[ \t]+(?:-\w+[ \t]+)*([^\n]+)")
_NAMED = lazy(r"\{([A-Za-z_]\w*)\}|\$([A-Za-z_]\w*)")


def _call(command: str, start: str = "os.system", end: str = "") -> str:
    """One Python call that starts the command; {name} and $name are the notebook's own variables there."""
    pieces, last = [], 0
    for m in _NAMED.finditer(command):
        pieces += [_literal(command[last:m.start()]), m.group(1) or m.group(2)]
        last = m.end()
    pieces.append(_literal(command[last:]))
    return f"{start}({' + '.join(p for p in pieces if p != _literal('')) or _literal('')}){end}"


def _literal(text: str) -> str:
    return 'r"""' + text.replace('"""', "'''").rstrip("\\") + (' """' if text.endswith('"') else '"""')


def _cell(source: str) -> str:
    """One cell as Python, line for line."""
    head, _, body = source.partition("\n")
    if _SHELL_CELL.match(head):
        return "\nos.system(" + _literal(body) + ")"
    written = _WRITE_CELL.match(head)
    if written:
        return f"\nopen({written.group(1)!r}, 'w').write(" + _literal(body) + ")"
    if _POWERSHELL_CELL.match(head):
        return "\nos.system(" + _literal("powershell -Command " + body) + ")"
    if _PYTHON_CELL.match(head):
        return "\n" + body
    timed = _TIMED.match(head)
    if timed:
        source = timed.group(3) * (not head.startswith("%%capture")) + "\n" + body if head.startswith("%%") else source
    elif head.startswith("%%"):
        return "\n" * source.count("\n")  # HTML, SQL, LaTeX
    lines, out = source.split("\n"), []
    n = 0
    while n < len(lines):
        line = lines[n]
        m = _TIMED.match(line)
        if m:
            line = m.group(1) + (m.group(3) or "pass")
        m = _RUN.match(line)
        if m and (line.lstrip().startswith("%") or _BARE.match(line)):
            out.append(m.group(1) + _call(f"curl -s {m.group(2).split()[0]} | python" if m.group(2).lower().startswith(("http:", "https:")) else "python " + m.group(2)))
            n += 1
            continue
        m = _BARE.match(line)
        if m:
            line = m.group(1) + "!" + m.group(2)
        m = _SHELL_LINE.match(line)
        if m:
            command, more = m.group(3), 0
            while command.endswith("\\") and n + 1 < len(lines):
                n, more = n + 1, more + 1
                command = command[:-1] + " " + lines[n]
            if line.lstrip().startswith("%") and not line.lstrip().startswith(("%sx", "%system")):
                command = line.lstrip()[1:]
            out.append(m.group(1) + (f"{m.group(2)} = " + _call(command, "os.popen", ".read()") if m.group(2) else _call(command)))
            out += [""] * more
        else:
            out.append(re.sub(r"\S.*", "pass", line, count=1) if line.lstrip().startswith("%") else line)
        n += 1
    return unmagic("\n".join(out))


_IPYTHON = r"(?:(?:IPython\.(?:core\.getipython\.)?)?get_ipython[ \t]?\([ \t]?\)|InteractiveShell\.instance\([ \t]?\)"
_KEPT = lazy(r"(?<![\w.])([A-Za-z_]\w{0,60})[ \t]{0,20}:?=[ \t]{0,20}(?:IPython\.)?(?:get_ipython|InteractiveShell\.instance)[ \t]?\(")
_CELL_LINE = lazy(r"(\.\s{0,20})(?:run_cell|ex)(\s{0,5}\(\s{0,20}[\"']{1,3})(?:!{1,2}|%(?:sx|system)[ \t])")
_SHELLS = ("system", "sx", "!", "!!", "bash", "sh", "zsh", "script")
_METHOD = {"system": '__import__("os").system(', "system_raw": '__import__("os").system(', "system_piped": '__import__("os").system(', "getoutput": '__import__("subprocess").getoutput(',
           "getoutputs": '__import__("subprocess").getoutput(', "run_cell": "exec(", "run_code": "exec(", "ex": "exec(", "ev": "eval(", "safe_execfile": '__import__("os").system("python " + '}


def unmagic(text: str) -> str:
    """get_ipython().system("command") is what `!command` turns into, and all that a notebook saved as .py keeps of it."""
    if "get_ipython" not in text and "InteractiveShell" not in text:
        return text
    text = _CELL_LINE.sub(r"\1system\2", text)
    names = sorted({m.group(1) for m in _KEPT.finditer(text)})[:20]
    calls = re.compile(_IPYTHON + "".join("|(?<![\\w.])" + n for n in names) + r")\s{0,20}\.\s{0,20}(?:(" + "|".join(sorted(_METHOD, key=len, reverse=True)) + r")\s{0,5}\("
                       r"|(run_line_magic|run_cell_magic|magic|line_magic|cell_magic)\s{0,5}\(\s{0,20}([\"'])%{0,2}([\w!]{1,30})(?:\3[ \t]{0,20},\s{0,20}(?:([\"'])([^\"'\n]{0,300})\5[ \t]{0,20},\s{0,20}(?=[\"'\w]))?)?)")

    def said(m: re.Match) -> str:
        if m.group(1):
            new = _METHOD[m.group(1)]
        elif m.group(4) in _SHELLS:
            new = '__import__("os").system(' + (m.group(3) if m.group(2) == "magic" and not m.group(0).rstrip().endswith(",") and not m.group(5) else "")
        elif m.group(4) in ("pip", "conda", "mamba", "uv", "run"):
            tool = "python" if m.group(4) == "run" else m.group(4)
            new = f'__import__("os").system("{tool} " + ' if "," in m.group(0) else f'__import__("os").system({m.group(3)}{tool}'
        elif m.group(4) in ("writefile", "file") and m.group(6):
            new = f"open({m.group(6)!r}, 'w').write("
        elif m.group(4) in ("time", "timeit", "capture", "prun", "python", "python3"):
            new = "exec("
        else:
            return m.group(0)
        return new + "\n" * m.group(0).count("\n")

    return calls.sub(said, text)


def program(text: str) -> str:
    """An .ipy file: Python with the lines of a notebook cell in it."""
    return "import os, subprocess; " * (not text.lstrip().startswith(("from __future__", '"""', "'"))) + _cell(text)


def written_cells(text: str) -> str:
    """The Markdown and raw cells of a notebook: what somebody, or an agent, reads there."""
    try:
        data = json.loads(text)
    except (ValueError, RecursionError):
        return ""
    cells = data.get("cells") if isinstance(data, dict) else None
    out = []
    for cell in cells if isinstance(cells, list) else ():
        if isinstance(cell, dict) and cell.get("cell_type") in ("markdown", "raw", "heading"):
            source = cell.get("source", "")
            out.append("".join(s for s in source if isinstance(s, str)) if isinstance(source, list) else str(source))
    return "\n\n".join(out)


def notebook(text: str) -> tuple[str, list[int], str] | None:
    """(the program, the line of the notebook each of its lines comes from, extension of its language), or None when it is no notebook."""
    try:
        data = json.loads(text)
    except (ValueError, RecursionError):
        return None
    if not isinstance(data, dict):
        return None
    cells = data.get("cells")
    if not isinstance(cells, list):  # nbformat 3
        cells = [c for sheet in data.get("worksheets") or [] if isinstance(sheet, dict) for c in sheet.get("cells") or []]
    about = data.get("metadata") if isinstance(data.get("metadata"), dict) else {}
    names = [str((about.get(k) or {}).get(n) or "").lower() for k, n in (("language_info", "name"), ("kernelspec", "language"), ("kernelspec", "name")) if isinstance(about.get(k), dict)]
    ext = next((e for name in names for lang, e in _LANGUAGES.items() if name == lang or name.startswith(lang) and len(lang) > 1), ".py")
    starts = [0, *(m.end() for m in re.finditer("\n", text))]
    out, lines, at = (["import os, subprocess"], [1], 0) if ext == ".py" else ([], [], 0)
    for cell in cells:
        if not isinstance(cell, dict) or cell.get("cell_type") != "code":
            continue
        source = cell.get("source", cell.get("input", ""))
        source = "".join(s for s in source if isinstance(s, str)) if isinstance(source, list) else source if isinstance(source, str) else ""
        program = (_cell(source) if ext == ".py" else source).split("\n")
        for n, line in enumerate(source.split("\n")):
            found = text.find(json.dumps(line, ensure_ascii=False)[1:-1], at) if line.strip() else -1
            at = found if found >= 0 else at
            lines.append(bisect.bisect_right(starts, at))
            out.append(program[n] if n < len(program) else "")
        for extra in program[source.count("\n") + 1:]:
            lines.append(lines[-1])
            out.append(extra)
    return ("\n".join(out), lines, ext) if out else None
