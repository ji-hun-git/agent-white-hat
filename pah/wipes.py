"""Scripts that delete the home folder, a drive or a system folder, read the way a typed command is read.

A pattern sees `rm -rf ~`. It does not see `rm -r -f ~`, `cd ~ && rm -rf *`, `find ~ -delete` or `Get-ChildItem ~ | Remove-Item -Recurse`,
nor a folder that a variable, a loop or a function names. The reader for typed commands does, so what a file runs goes through it as well.
Nothing is looked up on the disk.
"""
from __future__ import annotations

import re

from .lazyre import lazy

MOST = 60_000  # characters of one script
LONGEST = 1_000  # characters that a value may add to a line: no name of a folder is longer
TAKES_AWAY = lazy(r"(?<![\w.$-])(?:rm|rmdir|rd|del|erase|unlink|shred|srm|wipe|rimraf|trash|ri|remove-item|robocopy|rsync|rclone)(?![\w-])|\s-delete\b|\]::Delete\(", re.I)
_NAMES_ALL = lazy(r"~|HOME|USERPROFILE|SYSTEMDRIVE|SYSTEMROOT|WINDIR|GetFolderPath|(?<![\w.}\])*$~/-])/(?![\w.$({/-])|/(?:home|Users|etc|usr|var|bin|sbin|lib|lib64|opt|root|boot|srv|Applications|Library|Volumes|mnt)(?![\w.-])"
                  r"|(?<![A-Za-z])[A-Za-z]:(?:[\\/]|[\"'\s]|$)|\bcd\s*(?:[;&|\n]|$)", re.I)
_IN_TURN = lazy(r"\bdo\b|\(\)|\bfunction\b|\balias\b")  # a loop, or a function that is given the folder
_INNER = lazy(r"\b(?:eval|npx|bunx|pnpx|dlx|busybox|doas|(?:(?:ba|z|da|k)?sh|pwsh|powershell|cmd|su|wsl)(?:\.exe)?)\b", re.I)
_THE_HOME = lazy(r"~|\$\{?HOME\b")
# a test that gives itself a home folder, and takes it away again; `HOME=$(mktemp -d) true` gives it to one command
_OWN_HOME = lazy(r"(?:^|[\n;&])[ \t]*(?:export[ \t]+)?HOME=(?=[^\n;&|]{0,100}(?:mktemp|tmp|temp))(?:\"[^\"\n]{0,200}\"|\$\([^()\n]{0,200}\)|`[^`\n]{0,200}`|[^\s;&|()\"'`]{1,200})[ \t]*(?=[\n;&#]|$)", re.I)
_MAKEFILE = lazy(r"(?:^|/)(?:gnu)?makefile[^/]*$|\.(?:mk|make)$", re.I)
_MADE = lazy(r"(?m)^(\t)[ \t]*[@+-][@+ \t-]*|\$\$|\$\((\w{1,60})\)")


def _whole(text: str) -> list[tuple[int, str]]:
    """(where the command begins, what it names) for each deletion of a whole home folder, drive or system folder."""
    from .cmdread import script_of, touched
    from .places import whole_account

    return [(t.at, t.said) for t in touched(script_of(text, "")) if t.how == "delete" and whole_account(t.path) and (t.deep or "*" in t.path)]


def _forms(text: str, filled: str, shell: str) -> list[str]:
    """What the script stands for where its own lines do not say it: PowerShell, loops, functions, a shell inside the shell."""
    from .shellfold import laid_open, named, unfold

    if shell:
        return [form for form, _, _ in unfold(text, "run by powershell" if shell == "powershell" else "")[0]]
    out = []
    if _IN_TURN.search(filled):
        from .loops import written_out

        out += [written_out(filled), named(filled)]
    for line in filled.split("\n"):
        if len(out) < 40 and _INNER.search(line) and TAKES_AWAY.search(line):
            out += [form for form, _, _ in laid_open(line, "run by bash")[0]]
    return [form for form in dict.fromkeys(out) if form != filled]


def as_shell(text: str, path: str) -> str:
    """The recipes of a Makefile as the shell gets them: $$HOME and $(HOME) are both its $HOME, and @rm is rm."""
    if "$" not in text and "@" not in text or not _MAKEFILE.search(path):
        return text
    return _MADE.sub(lambda m: m.group(1) or ("$" if m.group() == "$$" else "${" + m.group(2) + "}"), text)


def own_home(text: str) -> bool:
    """Whether the script gives itself a home folder among the temporary files."""
    return bool(_OWN_HOME.search(text))


def names_home(said: str) -> bool:
    return bool(_THE_HOME.search(said))


def wiped(text: str, shell: str = "") -> list[tuple[int, str, bool]]:
    """(line, what the command names, whether that is a folder the script made for itself) for each command that takes away all of it.
    shell: "powershell" or "cmd" when the script is written for it."""
    if len(text) > MOST or not TAKES_AWAY.search(text):
        return []
    from .varflow import by_line

    filled = "\n".join(said[0] if said and len(said[0]) < len(line) + LONGEST else line for line, said in by_line(text)) if shell != "powershell" and "$" in text else text
    out = {filled.count("\n", 0, at) + 1: said for at, said in reversed(_whole(filled))}
    own = own_home(text)
    if all(own and names_home(said) for said in out.values()) and _NAMES_ALL.search(filled):
        lines = text.split("\n")
        able = [n for n, line in enumerate(lines, 1) if TAKES_AWAY.search(line)]
        any_name = next((n for n in able if re.search(r"[$%|]", lines[n - 1])), 0) or next(iter(able), 1)
        for said in dict.fromkeys(said for form in _forms(text, filled, shell) for _, said in _whole(form)):
            out.setdefault(next((n for n in able if said in lines[n - 1]), any_name), said)
    return [(line, said, own and names_home(said)) for line, said in sorted(out.items())]
