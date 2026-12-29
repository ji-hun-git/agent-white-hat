"""Lines that go on in the next one, and words that stand further apart than they need to.

A Unix shell takes a backslash at the end of a line away together with the line end; PowerShell does so with a backtick, cmd with a caret.
Behind a pipe, && or || every shell waits for more: line ends and remarks may stand there, and in PowerShell 7 before a pipe as well.
A rule that looks at one line sees neither half of `curl ... \\` with `| sh` below it. Here such lines are put together the way the shell
does it. As many line ends follow them as were taken away, so that everything further down keeps its line number.
Between two words a tab and ten blanks say as much as one blank, and one blank is what the rules know.
"""
from __future__ import annotations

import re
from bisect import bisect_left

from .lazyre import lazy, once

LONGEST = 20_000  # characters of one line put together from a file: macros of C run on for hundreds of lines

_HERE = lazy(r"<<(-?)[ \t]{0,9}((?:[^\s'\"\\;&|()<>`$]|\\[^\n]|'[^'\n]{0,80}'|\"[^\"\n]{0,80}\"){1,80})")
_ORDINARY = lazy(r"[^\\'\"`#<$()\n]+")
_IN_QUOTES = lazy(r"[^\\\"`$]+")
_DOLLAR_QUOTE = lazy(r"\$'(?:[^'\\]|\\[\s\S])*(?:'|$)")
_REMARK = lazy(r"#[^\n]*")
_REMARK_IN_TICKS = lazy(r"#[^\n`]*")
_PAIR = lazy(r"\\(\r?\n|[\s\S])")
_WIDE = lazy(r"[ \t]{2,}|\t")
_APART = lazy(r"[^\s](?:[ \t]{2,}|\t)[^\s]")
_PIPE_FIRST = lazy(r"\n[ \t]*\|(?!\|)")
_OPEN_END = lazy(r"(?:\||&&)&?[ \t\r]*(?:<?#|\n)|\n[ \t]*\|")


def goes_on(text: str) -> bool:
    return "\\\n" in text or "\\\r\n" in text


def open_end(text: str) -> bool:
    """Whether a line may end in a pipe, && or ||, which goes on in the next one."""
    return "\n" in text and bool(_OPEN_END.search(text))


def _body(text: str, start: int, word: str, tabs: bool, literal: bool) -> int:
    """Where the text of a here-document ends that begins at start, or -1."""
    for m in re.compile(("^\t*" if tabs else "^") + re.escape(word) + r"\r?$", re.M).finditer(text, start):
        before = text[start:m.start()].rstrip("\r\n") if m.start() > start else ""
        if literal or not (len(before) - len(before.rstrip("\\"))) % 2:
            return m.start()
    return -1


@once
def joined(text: str, lines: bool = True, ends: bool = True) -> str:
    """A command as a Unix shell reads its lines: '...' keeps its backslash, and so does a here-document whose end word is quoted; a remark ends with its line.
    One blank between words outside of texts. lines: False for PowerShell, where a backslash is a backslash. ends: False leaves the line end behind a pipe, && or ||
    where it is, and the remark before it: a shell that reads the quotes in another way may see something else there."""
    ends = ends and lines and open_end(text)
    if not ends and not (lines and goes_on(text)) and not _APART.search(text):
        return text
    out: list[str] = []
    inside: list[str] = []  # what is open: " for a text, ( for brackets, ` for `...`
    waiting: list[tuple[str, bool, bool]] = []  # here-documents whose text begins with the next line
    gone = i = 0
    size = len(text)
    wants = False  # the last thing was a pipe, && or ||
    while i < size:
        quoted = inside[-1:] == ['"']
        if m := (_IN_QUOTES if quoted else _ORDINARY).match(text, i):
            said = m.group()
            if ends and (quoted or (bare := said.rstrip(" \t\r"))):
                wants = not quoted and bare.endswith(("|", "|&", "&&")) and not bare.endswith((">|", "&|"))  # &| puts a command in the background in zsh
            if not quoted and ("  " in said or "\t" in said or out and out[-1] == ""):
                bare = said.lstrip(" \t")
                last = next((x[-1] for x in reversed(out) if x), "\n")
                said = (said[:len(said) - len(bare)] if last == "\n" else " " if len(bare) < len(said) and last not in " \t" else "") + _WIDE.sub(" ", bare)
            if said or not out or out[-1]:
                out.append(said)
            i = m.end()
            continue
        was, wants = wants, False
        c = text[i]
        if c == "\\":
            m = _PAIR.match(text, i)
            if lines and m and m.group(1) in ("\n", "\r\n"):
                gone += 1
                wants = was
                if not out or out[-1]:
                    out.append("")  # so that the blanks of both lines count as one gap
            else:
                out.append(m.group() if m else c)
            i = m.end() if m else i + 1
        elif c == '"':
            if quoted:
                inside.pop()
            else:
                inside.append(c)
            out.append(c)
            i += 1
        elif c == "`":
            if c in inside:
                del inside[len(inside) - 1 - inside[::-1].index(c):]
            else:
                inside.append(c)
            out.append(c)
            i += 1
        elif c == "$" and text.startswith("(", i + 1):
            inside.append("(")
            out.append("$(")
            i += 2
        elif quoted:
            out.append(c)
            i += 1
        elif c == "$" and (m := _DOLLAR_QUOTE.match(text, i)):
            out.append(m.group())
            i = m.end()
        elif c == "'":
            end = text.find(c, i + 1)
            end = size if end < 0 else end + 1
            out.append(text[i:end])
            i = end
        elif c == "(":
            inside.append(c)
            out.append(c)
            i += 1
        elif c == ")":
            if inside[-1:] == ["("]:
                inside.pop()
            out.append(c)
            i += 1
        elif c == "#" and (not (last := next((x for x in reversed(out) if x), "")) or last[-1] in " \t\r\n;&|()`"):
            m = (_REMARK_IN_TICKS if "`" in inside else _REMARK).match(text, i)
            i = m.end()
            if was and text.startswith("\n", i):  # curl ... | # get it
                wants = True
            else:
                out.append(m.group())
        elif c == "<" and text.startswith("<<<", i):
            out.append("<<<")
            i += 3
        elif c == "<" and (m := _HERE.match(text, i)):
            word = re.sub(r"['\"]|\\(?=.)", "", m.group(2))
            waiting.append((word, bool(m.group(1)), word != m.group(2)))
            out.append(m.group())
            i = m.end()
        elif c == "\n" and was and not waiting:
            gone += 1
            wants = True
            if out[-1]:
                out.append("")
            i += 1
        elif c == "\n":
            out.append("\n" * (gone + 1))
            gone = 0
            i += 1
            for word, tabs, literal in waiting:
                end = _body(text, i, word, tabs, literal)
                if end < 0:  # $((1<<2)), or a text without its end
                    continue
                said = text[i:end]
                if lines and not literal and goes_on(said):
                    said, gone = _PAIR.subn(lambda m: "" if m.group(1) in ("\n", "\r\n") else m.group(), said)[0], 0
                    gone = text.count("\n", i, end) - said.count("\n")
                out.append(said)
                i = end
            waiting = []
        else:
            out.append(c)
            i += 1
    return "".join(out)


# -------------------------------------------------------------------------------------------------------------- files

_COMMANDS = lazy(r"\.(?:sh|bash|zsh|ksh|dash|ash|fish|command|bats|envrc|ps1|psm1|bat|cmd|mk|make|dockerfile|containerfile)$|(?:^|/)(?:gnu)?makefile[^/]*$|(?:^|/)(?:docker|container|just|proc)file[^/]*$|(?:^|/)configure$", re.I)
# what git starts by its name alone, and husky, whose files carry no #! line
_GIT_HOOK = lazy(r"(?:^|/)(?:(?:pre|post)-(?:commit|push|merge|merge-commit|checkout|rebase|rewrite|applypatch|receive|update|auto-gc|index-change)|(?:prepare-)?commit-msg|applypatch-msg|\.husky/[\w-]+)$", re.I)
_BETWEEN = lazy(r"(?<=[^\s])(?:[ \t]{2,}|\t)(?=[^\s#])")
_ENDS = {sign: lazy(rf"(?<!{re.escape(sign)})(?:{re.escape(sign) * 2})*({re.escape(sign)}\r?\n)") for sign in "\\`^"}
_TICK_IS_THE_SIGN = lazy(r"(?:[ \t]*#[^\n]*\n){0,5}[ \t]*#[ \t]*escape[ \t]*=[ \t]*`", re.I)  # Dockerfile: # escape=`
_SKIPPED = lazy(r"[ \t]*(?:#[^\n]*)?\r?\n")


_QUOTE_OR_HASH = lazy(r"[\"'#\\`^]")
_UP_TO_QUOTE = {"\\": lazy(r"[^\"\\]*(?:\\.[^\"\\]*)*"), "`": lazy(r"[^\"`]*(?:`.[^\"`]*)*"), "^": lazy(r"[^\"]*")}


def git_hook(path: str) -> bool:
    """Whether git starts a file of this name by itself."""
    return bool(_GIT_HOOK.search(path))


def commands_only(path: str, text: str = "") -> bool:
    """Whether a file of this name holds the lines of a shell and nothing else."""
    if text.startswith("#!") and "sh" in text[:80].split("\n")[0]:
        return True
    return bool(_COMMANDS.search(path.rsplit("/", 1)[-1])) or not text.startswith("#!") and git_hook(path)


def sign_of(path: str) -> str:
    """What takes the meaning away from the sign behind it, and at the end of a line the line end, in a file of this name."""
    name = path.lower()
    return "`" if name.endswith((".ps1", ".psm1")) else "^" if name.endswith((".bat", ".cmd")) else "\\"


def _said(line: str, sign: str) -> tuple[str, bool]:
    """The line without the remark at its end, and whether a block remark <# ... #> begins there that does not end in this line. A # inside a text is none."""
    i, open_, alone = 0, False, ""  # alone: a quotation mark that nothing closes
    while m := _QUOTE_OR_HASH.search(line, i):
        i, c = m.start(), m.group()
        if c == "#" and sign != "^":
            if sign == "`" and i and line[i - 1] == "<":
                stop = line.find("#>", i + 1)
                if stop < 0:
                    line, open_ = line[:i - 1], True
                    break
                i = stop + 2
                continue
            if not i or line[i - 1] in " \t|&;(":
                line = line[:i]
                break
        elif c == sign:
            i += 1
        elif c in "\"'" and c not in alone and not (c == "'" and sign == "^"):
            stop = line.find("'", i + 1) if c == "'" else _UP_TO_QUOTE[sign].match(line, i + 1).end()
            if stop < 0 or stop >= len(line):
                alone += c
            else:
                i = stop
        i += 1
    line = line.rstrip()
    while sign == "`" and line.endswith("#>") and (at := line.rfind("<#")) >= 0:
        line = line[:at].rstrip()
    return line, open_


def _goes_on(line: str, sign: str) -> bool:
    """Whether the line ends in a pipe, && or ||."""
    if not line.endswith(("|", "|&", "&&")) or line.endswith((">|", "&|")):
        return False
    before = line[:-1]
    return line[-1] != "|" or not (len(before) - len(before.rstrip(sign))) % 2


def _next(lines: list[str], ends: list[int], n: int, sign: str, within: bool) -> tuple[int, int]:
    """The next line that says something, from line n on, and where in it that begins. within: a block remark is open. ends: the lines in which one ends."""
    while n < len(lines):
        line, at = lines[n], 0
        while True:
            if within:
                stop = line.find("#>", at)
                if stop < 0:
                    break
                at, within = stop + 2, False
            at = len(line) - len(line[at:].lstrip())
            within = sign == "`" and line.startswith("<#", at)
            if not within:
                break
            at += 2
        if within:
            k = bisect_left(ends, n + 1)
            if k == len(ends):
                break
            n = ends[k]
        elif line[at:at + 1] in ("", "#"):
            n += 1
        else:
            return n, at
    return -1, 0


def _ends(lines: list[str], sign: str) -> list[int]:
    return [n for n, line in enumerate(lines) if "#>" in line] if sign == "`" else []


def pipes_up(lines: list[str]) -> set[int]:
    """The lines of a PowerShell script that go on in the next one: behind a pipe, && or ||, and in PowerShell 7 before a line that begins with a pipe. That pipe moves up
    to the end of the line before it, and the remarks between the two are blanked, so that every reader sees one command. Every line stays in its place."""
    on: set[int] = set()
    ends = _ends(lines, "`")
    n, at = _next(lines, ends, 0, "`", False)
    while n >= 0:
        line = lines[n]
        begun, within = _said(line, "`")
        k, there = _next(lines, ends, n + 1, "`", within)
        if k < 0:
            break
        below, up = lines[k], _goes_on(begun, "`")
        if not up and below[there] == "|" and below[there:there + 2] != "||" and line[at] != "|":
            begun, below, up = begun + " |", below[:there] + " " + below[there + 1:], True
        if up:
            lines[n] = begun.ljust(len(line))
            lines[n + 1:k] = [" " * len(between) for between in lines[n + 1:k]]
            lines[k] = " " * max(0, there - max(0, len(begun) - len(line))) + below[there:]
            on.update(range(n, k))
        n, at = k, there
    return on


def either_way(text: str) -> tuple[str, ...]:
    """A script that may be one of PowerShell 7: as it stands, and with the pipes that begin a line at the end of the line before. No other shell reads such a line."""
    if not _PIPE_FIRST.search(text):
        return (text,)
    lines = text.split("\n")
    pipes_up(lines)
    return text, "\n".join(lines)


def over_lines(text: str, sign: str = "\\", most: int = 5000) -> list[tuple[int, int, str]]:
    """The commands of a file that go on in the next line behind a pipe, && or ||, or because the next line begins with a pipe (PowerShell 7), each in one line, with the numbers
    of its first line and its last. This is judged on top of the lines themselves: such a sign may be part of a text, and no line may go unseen because it was put behind another one."""
    out: list[tuple[int, int, str]] = []
    if not open_end(text):
        return out
    lines, n = text.split("\n"), 0
    ends = _ends(lines, sign)
    while n < len(lines):
        if lines[n].lstrip()[:1] in ("", "#", "|"):  # | a | b | is a row of a table
            n += 1
            continue
        first, parts, size, at = n, [], 0, 0
        while True:
            begun, within = _said(lines[n][at:], sign)
            k, there = _next(lines, ends, n + 1, sign, within)
            if k < 0 or size > LONGEST or not _goes_on(begun, sign) and (lines[k][there] != "|" or lines[k][there:there + 2] == "||"):
                break
            parts.append(begun if not parts else begun.lstrip())
            size += len(begun)
            n, at = k, there
        if parts:
            if len(out) >= most:
                from .limits import gave_up

                gave_up(f"only the first {most:,} commands that go on behind a pipe were read as one line")
                break
            out.append((first + 1, n + 1, " ".join([*parts, lines[n][at:].strip()])))
        if size <= LONGEST:  # else the last line of this piece is the first of the next
            n += 1
    return out


def in_one_line(text: str, path: str, longest: int = LONGEST) -> str:
    """A file of code with such lines put together, whatever language it is written in: Python, C, Ruby and JavaScript take the line end away as a shell does, and
    where it stays (r'...', a here-document) the shell that is given the text takes it away. No line goes on after a remark: what stands below is judged as what it is."""
    from .text import in_comment

    name = path.rsplit("/", 1)[-1].lower()
    docker = name.startswith(("dockerfile", "containerfile")) or name.endswith((".dockerfile", ".containerfile"))
    sign = "`" if docker and _TICK_IS_THE_SIGN.match(text) else sign_of(name)
    if commands_only(path, text):
        text = _BETWEEN.sub(" ", text)
    if sign + "\n" not in text and sign + "\r\n" not in text:
        return text
    out: list[str] = []
    done = gone = long = 0

    def take(piece: str) -> None:
        nonlocal gone, long
        end = piece.find("\n")
        if end >= 0:
            piece, gone = piece[:end] + "\n" * gone + piece[end:], 0
            long = len(piece) - piece.rfind("\n")
        else:
            long += len(piece)
        out.append(piece)

    for m in _ENDS[sign].finditer(text):
        at = m.start(1)
        if at < done or in_comment(text, at, path):
            continue
        begin = max(done, text.rfind("\n", done, at) + 1)
        if at - begin + (long if begin == done else 0) > longest:
            continue
        take(text[done:at])
        done, gone = m.end(), gone + 1
        while docker and (skipped := _SKIPPED.match(text, done)):  # an empty line or a remark between the lines of a RUN is left out
            done, gone = skipped.end(), gone + 1
    if not done:
        return text
    take(text[done:])
    return "".join(out)


# --------------------------------------------------------------------------------------- the same lines in PowerShell

_NOT_THE_DRIVE = frozenset(("ssh", "autossh", "mosh", "wsl", "find"))  # the word goes to another computer, or find complains that something is missing behind it
_ENDS_IN_ONE = lazy(r"(?m)^([^\n]*?)([^\S\n]?)\\(?=\n)")
_REMOVES = frozenset(("remove-item", "rm", "ri", "del", "erase", "rd", "rmdir"))
_COPIES = frozenset(("copy-item", "cp", "copy", "cpi", "move-item", "mv", "move", "mi"))
_SWITCHES = ("recurse", "force", "whatif", "confirm", "verbose", "debug", "passthru", "container", "usetransaction")
_TAKE_A_VALUE = ("path", "literalpath", "destination", "filter", "include", "exclude", "credential", "stream", "erroraction", "warningaction", "informationaction", "errorvariable", "warningvariable",
                 "informationvariable", "outvariable", "outbuffer", "pipelinevariable", "progressaction", "tosession", "fromsession")
_SHORT = {"ea": "erroraction", "wa": "warningaction", "infa": "informationaction", "ev": "errorvariable", "wv": "warningvariable", "iv": "informationvariable", "ov": "outvariable", "ob": "outbuffer",
          "pv": "pipelinevariable", "lp": "literalpath", "pspath": "literalpath", "vb": "verbose", "db": "debug", "wi": "whatif", "cf": "confirm"}


def _taken_by_powershell(words: list[str]) -> bool:
    """Whether Remove-Item or Copy-Item goes to work at all with these words: it refuses -rf, which could be -Recurse no more than -Force, and one path too many."""
    copies = words[0].lower() in _COPIES
    known = [x for x in (*_SWITCHES, *_TAKE_A_VALUE) if copies or x not in ("destination", "passthru", "container", "tosession", "fromsession")]
    places, n = 0, 1
    while n < len(words):
        word, n = words[n], n + 1
        if not re.match(r"-[A-Za-z]", word):
            places += 1
            continue
        said, value, _ = word[1:].lower().partition(":")
        fits = [said] if said in known else [_SHORT[said]] if said in _SHORT else [x for x in known if x.startswith(said)]
        if len(fits) != 1:
            return False
        if fits[0] in _TAKE_A_VALUE and not value:
            n += 1
        places += fits[0] in ("path", "literalpath", "destination")
    return places <= 1 + copies


def _without(text: str, cuts: list[tuple[int, int]]) -> str:
    """The text with a blank in place of each of these pieces. The line ends in them follow where the line that goes on ends."""
    out: list[str] = []
    done = gone = 0
    for begin, end in [*sorted(cuts), (len(text), len(text))]:
        if begin < done:
            continue
        piece = text[done:begin]
        if gone and (at := piece.find("\n")) >= 0:
            piece, gone = piece[:at] + "\n" * gone + piece[at:], 0
        out += [piece, " "]
        gone += text.count("\n", begin, end)
        done = end
    return "".join(out[:-1])


def for_powershell(typed: str) -> str:
    """A command as PowerShell reads its lines: one that ends in a pipe, && or || goes on in the next, and so does one before a line that begins with a pipe.
    None goes on after a backslash: it is the last word there and means the top of the drive, here written as /. It is left out where that
    harms nobody: PowerShell refuses `rm -rf \\`, a copy at the top of the drive is only a copy, and in a container or on another computer it is a word like any other. A text keeps it."""
    from .cmdread import _CONTAINER, script_of
    from .psread import lines_that_go_on, places_of_texts

    typed = typed.replace("\r\n", "\n")
    if open_end(typed) and (cuts := lines_that_go_on(typed)):
        typed = _without(typed, cuts)
    if "\\\n" not in typed:
        return typed
    if (texts := places_of_texts(typed)) is None:
        return typed  # it cannot read this, and so runs nothing of it

    def kept(m: re.Match) -> str:
        if any(a < m.end() <= b for a, b in texts):
            return m.group()
        if not m.group(2):
            return m.group(1) + "/"
        cmd = next((c for c, _, _ in reversed(list(script_of(m.group(1) + " /").each)) if c.program), None)
        if cmd is None:
            return m.group(1)
        name = cmd.program.lower()
        harmless = name in _COPIES or name in _NOT_THE_DRIVE or _CONTAINER.match(name) or name in _REMOVES and not _taken_by_powershell([name, *(w.text for w in cmd.args)])
        return m.group(1) if harmless else m.group(1) + " /"

    return _ENDS_IN_ONE.sub(kept, typed)
