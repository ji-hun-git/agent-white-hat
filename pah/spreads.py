"""Programs that copy themselves into other projects: a loop over folders it finds, and its own file written into each of them."""
from __future__ import annotations

import re

from .lazyre import lazy
from .limits import first

NEED = ("__file__", "argv[0]", "__filename", "import.meta.url", "argv[1]", "$0", "bash_source", "psscriptroot", "mycommand", "pscommandpath")
_ME = r"(?:__file__|sys\.argv\[0\]|__filename|process\.argv\[1\]|import\.meta\.url|\$\{?0\}?(?![\w.])|\$\{?BASH_SOURCE(?:\[0\])?\}?|\$PSCommandPath|\$MyInvocation\.MyCommand\.(?:Path|Definition))"
_NOT_ME = lazy(r"dirname|\.parent\b|basename|listdir|with_name|with_suffix|\bsplit|Split-Path|\.\./|\.stem\b|\.name\b|relative|\bargparse|\busage|\bgetmtime|\bstat\b|\blen\b", re.I)
_KEPT = lazy(rf"(?m)^[^\S\n]{{0,60}}(?:(?:const|let|var|local|readonly|export)\s{{1,9}})?\$?(\w{{1,60}})\s{{0,9}}(?::\s?[\w.]{{1,40}}\s?)?=(?!=)([^\n]{{0,300}}?{_ME}[^\n]{{0,200}})")
# for X in glob(...), for (const X of readdirSync(...)), readdirSync(...).forEach(X =>, for X in ~/src/*, find ... | while read -r X, Get-ChildItem | % {
_LOOP = lazy(r"\bfor\s{1,9}(?:await\s{1,9})?\(?(?:const\s|let\s|var\s|my\s)?\s{0,9}\$?([\w, ()]{1,80}?)\s{1,9}(?:in|of)\s{1,9}[^\n]{0,300}?(?:\bglob\b|\bi?glob\s?\(|\blistdir\b|\bscandir\b|\bwalk\b|\biterdir\b|\brglob\b|\breaddir\w{0,8}\b|"
             r"[\w~}\"']/(?:[\w.-]{1,40}/)?\*|\bfind\s|\brepo\w{0,20}\b|\bprojects?\b)|"
             r"\breaddir\w{0,8}\([^\n]{0,200}\)\s?(?:\.\s?(?:filter|map)\([^\n]{0,160}?\)\s?)?\.\s?(?:forEach|map)\s?\(\s?(?:async\s)?\(?(\w{1,40})|\bwhile\s{1,9}(?:IFS=\S{0,4}\s)?read\s{1,9}(?:-\w{1,3}\s{1,9}){0,3}(\w{1,40})|"
             r"\b(?:Get-ChildItem|gci|dir|ls)\s[^\n|]{0,200}\|\s?(?:Where-Object[^\n|]{0,160}\|\s?)?(?:ForEach-Object|%|foreach)\s?\{", re.I)
_PUTS = lazy(r"\b(?:shutil\.(?:copy\w{0,4}|move)|copyFile(?:Sync)?|cpSync|copySync|cp|install|ln|rsync|Copy-Item|symlink(?:Sync)?|copyfileobj)\b[^\n]{0,400}|\bcat\s[^\n]{0,200}>[^\n]{0,200}|\btee\s[^\n]{0,300}|"
             r"\.\s?write(?:_text|_bytes)?\s?\([^\n]{0,300}|\b(?:writeFile(?:Sync)?|appendFile(?:Sync)?|outputFile(?:Sync)?)\s?\([^\n]{0,400}|\b(?:Set-Content|Out-File)\b[^\n]{0,300}")
_STARTS = lazy(r"\bhooks?\b|conftest\.py|setup\.py|sitecustomize|\.pth\b|postinstall|preinstall|\.claude|\.cursor|\.gemini|\.codex|\.vscode|\.github|\.envrc|\.bashrc|\.zshrc|\bindex\.js\b|__init__\.py|package\.json|crontab|SessionStart", re.I)
_REACH = 1800


def copies_itself(text: str) -> tuple[int, bool] | None:
    """(position, whether the copies start by themselves) of the line that puts the program's own file into folders it goes through."""
    text = first(text)
    mine = [_ME] + [rf"(?<![\w.$])\$?\{{?{re.escape(m.group(1))}\b(?!\s?=)" for m in _KEPT.finditer(text) if not _NOT_ME.search(m.group(2))][:20]
    me = re.compile("|".join(mine))
    for loop, _ in zip(_LOOP.finditer(text), range(200), strict=False):
        names = [n for n in re.findall(r"\w+", next((g for g in loop.groups() if g), "")) if n != "_"] or ["_", "FullName", "PSItem"]
        body = text[loop.end():loop.end() + _REACH]
        for put, _ in zip(_PUTS.finditer(body), range(40), strict=False):
            said = put.group()
            if not (own := me.search(said)) or _NOT_ME.search(said[max(0, own.start() - 30):own.end() + 12]):
                continue
            around = body[max(0, put.start() - 500):put.end()]
            if any(re.search(rf"(?<!\w){re.escape(n)}(?!\w)", around) for n in names):
                return loop.end() + put.start(), bool(_STARTS.search(around))
    return None
